#!/usr/bin/env python3
"""check_apple.py - static checks in the real iOS 27.3 binaries (wave 33).

  A. libsqlite3.dylib 27.3 (sha256 9e269802..., identical 27.3.1):
     _sqlite3_db_copy_compact (0x19e820edc) call sequence after VACUUM INTO:
     ... sqlite3_exec("VACUUM ...") -> [rc==0] sqlite3_open_v2(zOut,..)
     -> sqlite3_exec("PRAGMA journal_mode=wal")
     -> sqlite3_exec("PRAGMA user_version") -> sqlite3_close.

  B. libsystem_malloc.dylib 27.3 (libmalloc-886.60.6, sha256 94db2418...):
     thread-cache threshold cmp x8,#0x100 in __xzm_xzone_malloc_tiny
     (block_size <= 256), zero-on-free threshold cmp x24,#0x400 in
     __xzm_xzone_free_freelist (block_size <= 1024), env strings.
     (Optional: skipped with a note if the dylib is not extracted.)

Usage: LIBSQLITE=... MALLOC=... python3 check_apple.py
"""
import hashlib
import os
import sys

import lief
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

DYL = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")
MALLOC = os.environ.get("MALLOC", "/tmp/xzone-geo/out/libsystem_malloc.dylib")
SHA_SQLITE = "9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e"
SHA_MALLOC = "94db2418889c9f7f81bc31d0f9d7af590caf4ccf840d95c36392529a732c91fd"
fails = 0


def ok(cond, msg):
    global fails
    print(("ok   " + msg) if cond else ("FAIL " + msg))
    if not cond:
        fails += 1


def voff(b, va):
    for s in b.segments:
        if s.virtual_address <= va < s.virtual_address + s.virtual_size:
            return s.file_offset + (va - s.virtual_address)
    return None


def dis(b, blob, va, n):
    o = voff(b, va)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    return list(md.disasm(blob[o:o + n], va))


def rdstr(b, blob, va):
    o = voff(b, va)
    if o is None:
        return None
    e = blob.find(b"\0", o, o + 200)
    return blob[o:e].decode("utf-8", "replace")


def check_sqlite():
    blob = open(DYL, "rb").read()
    ok(hashlib.sha256(blob).hexdigest() == SHA_SQLITE,
       "libsqlite3 27.3 : sha256 9e269802... (identique 27.3.1)")
    for s in (b"VACUUM \"%w\" INTO '%q'", b"PRAGMA journal_mode=wal",
              b"PRAGMA user_version"):
        ok(s in blob, "libsqlite3 27.3 : chaine %r presente" % s.decode())
    b = lief.parse(DYL)
    ins = dis(b, blob, 0x19e820edc, 0x280)
    bls = []
    regs = {}
    for i in ins:
        if i.mnemonic == "adrp":
            r, imm = i.op_str.split(", ")
            try:
                regs[r] = int(imm.lstrip("#"), 0)
            except ValueError:
                pass
        elif i.mnemonic == "add" and len(i.op_str.split(", ")) == 3:
            r, a, c = i.op_str.split(", ")
            if a in regs and c.startswith("#"):
                regs[r] = regs[a] + int(c[1:], 0)
        elif i.mnemonic == "bl":
            tgt = int(i.op_str.lstrip("#"), 0)
            bls.append((i.address, tgt, regs.get("x1")))
        if i.address > 0x19e82113c:
            break
    tgts = [t for _, t, _ in bls]
    want = [0x19e7ac1e4, 0x19e797f74, 0x19e83206c, 0x19e80c784,
            0x19e79099c, 0x19e797f74, 0x19e797f74, 0x19e819e44]
    ok(tgts == want,
       "_sqlite3_db_copy_compact 0x19e820edc : 8 appels directs dans l'ordre "
       "[mprintf(VACUUM), exec, free/aux, aux, open_v2, exec(WAL), "
       "exec(user_version), close]")
    by_addr = {a: t for a, t, _ in bls}
    ok(by_addr.get(0x19e82101c) == 0x19e797f74 and
       by_addr.get(0x19e8210e8) == 0x19e797f74 and
       by_addr.get(0x19e821108) == 0x19e797f74,
       "sqlite3_exec (0x19e797f74) appele 3 fois (VACUUM, WAL, user_version)")
    ok(by_addr.get(0x19e8210c0) == 0x19e79099c and
       by_addr.get(0x19e82111c) == 0x19e819e44,
       "sqlite3_open_v2 (0x19e79099c) puis sqlite3_close (0x19e819e44) apres le VACUUM")
    x1s = {a: x1 for a, _, x1 in bls}
    ok(rdstr(b, blob, x1s.get(0x19e82101c, 0)) == "VACUUM \"%w\" INTO '%q'",
       "1er exec : format VACUUM \"%w\" INTO '%q'")
    ok(rdstr(b, blob, x1s.get(0x19e8210e8, 0)) == "PRAGMA journal_mode=wal",
       "2e exec : PRAGMA journal_mode=wal")
    ok(rdstr(b, blob, x1s.get(0x19e821108, 0)) == "PRAGMA user_version",
       "3e exec : PRAGMA user_version")
    # exported thunks
    t_open = dis(b, blob, 0x19e790998, 8)
    t_close = dis(b, blob, 0x19e7f28a8, 12)
    ok(len(t_open) >= 1 and t_open[0].mnemonic == "b" and
       int(t_open[0].op_str.lstrip("#"), 0) == 0x19e79099c,
       "_sqlite3_open_v2 exporte (0x19e790998) = thunk vers 0x19e79099c")
    ok(len(t_close) >= 2 and t_close[0].mnemonic == "mov" and
       t_close[0].op_str == "w1, #0" and t_close[1].mnemonic == "b" and
       int(t_close[1].op_str.lstrip("#"), 0) == 0x19e819e44,
       "_sqlite3_close exporte (0x19e7f28a8) = mov w1,#0 ; b 0x19e819e44")


def check_malloc():
    if not os.path.exists(MALLOC):
        print("skip libsystem_malloc absent : %s" % MALLOC)
        return
    blob = open(MALLOC, "rb").read()
    ok(hashlib.sha256(blob).hexdigest() == SHA_MALLOC,
       "libsystem_malloc 27.3 : sha256 94db2418... (libmalloc-886.60.6)")
    for s in (b"MallocXzoneThreadCaching",
              b"MallocXzoneThreadCacheActivationPeriod",
              b"MallocXzoneThreadCacheActivationContentions",
              b"MallocXzoneThreadCacheActivationTime",
              b"corrupt tiny freelist"):
        ok(s in blob, "libsystem_malloc 27.3 : chaine %r presente" % s.decode())
    b = lief.parse(MALLOC)
    syms = {s.name: s.value for s in b.symbols if s.name}
    for n, v in (("__xzm_malloc_pac", 0x1805626d0),
                 ("__xzm_free_pac", 0x18054c3a0),
                 ("__xzm_xzone_malloc_tiny", 0x180549094),
                 ("__xzm_xzone_free_freelist", 0x18056a354)):
        ok(syms.get(n) == v, "symbole %s = %#x" % (n, v))
    # thread cache threshold: block_size <= 0x100 then thread cache check
    d = dis(b, blob, 0x1805492dc, 0x30)
    txt = ["%s %s" % (i.mnemonic, i.op_str) for i in d]
    ok(txt[:3] == ["ldr x8, [x1, #0x30]", "cmp x8, #0x100",
                   "b.hi #0x180549224"],
       "__xzm_xzone_malloc_tiny 0x1805492dc : bloc <= 0x100 (256) avant le "
       "chemin cache thread (tpidrro_el0->0x390, drapeau +0x50)")
    ok(any("0x390" in t for t in txt) and any("[x1, #0x50]" in t for t in txt),
       "__xzm_xzone_malloc_tiny : lecture du cache thread (tpidr #0x390) et "
       "du drapeau xzz_thread_cache_enabled (+0x50)")
    # zero-on-free threshold: block_size <= 0x400 then bzero
    d = dis(b, blob, 0x18056a380, 0x30)
    txt = ["%s %s" % (i.mnemonic, i.op_str) for i in d]
    ok(txt[:4] == ["ldr x24, [x1, #0x30]", "cmp x24, #0x400",
                   "b.hi #0x18056a3a4", "str x0, [sp, #8]"] or
       ("ldr x24, [x1, #0x30]" in txt and "cmp x24, #0x400" in txt and
        any("bl #0x180598ec8" in t for t in txt)),
       "__xzm_xzone_free_freelist 0x18056a384 : bloc <= 0x400 (1024) puis "
       "bzero (0x180598ec8)")


print("== A. libsqlite3.dylib 27.3")
check_sqlite()
print("== B. libsystem_malloc.dylib 27.3")
check_malloc()
print()
if fails:
    print("== %d FAIL" % fails)
    sys.exit(1)
print("== ALL OK")
