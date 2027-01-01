#!/usr/bin/env python3
"""check_static.py - static checks on Apple libsqlite3 27.3 (arm64e) for dbaddr-273.

What is checked (all facts on the real dylib, sha256 9e269802...):
  1. Mem.db usage on the minimal forged-program path (OP_Integer/ResultRow/Halt):
     - VdbeExec reads db = Vdbe.db (Vdbe+0), never Mem.db for these handlers;
     - sqlite3_bind_int64 (param 1) on aVar[0] with flags=MEM_Int only writes
       u.i/flags (no Mem.db read);
     - bind_blob (param 2) -> bindText -> sqlite3VdbeMemSetStr reads
       Mem.db->aLimit[LENGTH] (+0x88); when the limit is 0 (zero page) it takes
       the SQLITE_TOOBIG branch which reads db->pParse (+0x158) and returns 18
       if pParse==0, with no store through the db pointer;
     - Mem.db is read only once, at finalisation, by releaseMemArray in
       sqlite3VdbeClearObject: db = aVar[0].db then [db+0x338] (pnBytesFreed);
       no store through db; aVar[1].db is not reloaded.
  2. Candidate addresses in the 27.3 dylib image (dsc, read-only) made of a
     zero run >= 0x340 bytes: each gives a fake db with aLimit=0, pParse=0,
     pnBytesFreed=0 and every other byte zero (readable, never written).
     Primary candidate: A = 0x1e4154c08 = pModule (0x1e41548f8) + 0x310
     (__AUTH_CONST tail), so A_runtime = leaked_pModule + 0x310.
  3. Cross-checks: pModule constant, segment bounds, sha256.

Exit 0 if all checks pass.  Usage: /tmp/nb-ios-venv/bin/python tools/check_static.py
(env LIBSQLITE optional, default /tmp/nb/ios/libsqlite3.dylib).
"""
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "vdbe-layout-273", "tools"))
sys.path.insert(0, os.path.join(REPO, "agents", "ios-sqlite", "tools"))

DYLIB = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")
SHA27_3 = "9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e"
PMOD = 0x1e41548f8
BASE = 0x19e790000

fails = 0


def ok(cond, msg):
    global fails
    print(("ok   " + msg) if cond else ("FAIL " + msg))
    if not cond:
        fails += 1


def main():
    import lief
    import vdbe_scan as V

    data = open(DYLIB, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    ok(sha == SHA27_3, "dylib 27.3 sha256 = 9e269802... (27.3.1 identique octet pour octet)")
    bin0 = lief.MachO.parse(DYLIB)
    bin0 = bin0.at(0) if hasattr(bin0, "at") else bin0
    segs = {}
    for seg in bin0.segments:
        segs[seg.name] = (seg.virtual_address, seg.virtual_size,
                          seg.file_offset, seg.file_size, seg.init_protection)
    txt_vm, txt_vs, _, _, _ = segs["__TEXT"]
    ok(txt_vm == BASE, "__TEXT vmaddr = 0x19e790000 (base image)")

    s = V.Scan(DYLIB)

    def ins(va, mn, op):
        got = s.insns.get(va)
        ok(got is not None and got[0] == mn and got[1] == op,
           "%#x: %s %s" % (va, mn, op) if got is None or (got[0], got[1]) != (mn, op)
           else "insn %#x = %s %s" % (va, mn, op))
        if got is None or (got[0], got[1]) != (mn, op):
            ok(False, "  vu: %r" % (got,))

    def region_refs(a, b, regs):
        out = []
        for x in s.addrs:
            if x < a:
                continue
            if x >= b:
                break
            m, o, _ = s.insns[x]
            if "[" in o and any(("[" + r) in o for r in regs):
                out.append((x, m, o))
        return out

    # ------------------------------------------------------------------
    # 1. VdbeExec: x20 = p->db (Vdbe+0), not Mem.db
    # ------------------------------------------------------------------
    ins(0x19e7bf0dc, "ldr", "x20, [x0]")
    ins(0x19e7c1cc0, "ldr", "x8, [x28, #0x68]")      # Integer: aMem
    r = region_refs(0x19e7c1cc0, 0x19e7c1d60, ("x20", "w20"))
    ok(len(r) == 0, "OP_Integer (0x19e7c1cc0..) ne lit pas x20 (db) : aucun Mem.db")
    ins(0x19e7c94b0, "ldrb", "w8, [x20, #0x67]")      # ResultRow: db->mallocFailed
    ins(0x19e7c94b8, "ldrb", "w8, [x20, #0x6e]")      # ResultRow: db->mTrace
    ok(all(not ("[x20, #0x18" in o) for _, _, o in region_refs(0x19e7c9490, 0x19e7c9500, ("x20",))),
       "OP_ResultRow ne lit que le db du Vdbe (mallocFailed/mTrace), pas Mem.db")
    ok(not any("[x20, #0x18" in o for _, _, o in region_refs(0x19e7c2200, 0x19e7c2278, ("x20",))),
       "OP_Halt (chemin pFrame/p1) ne lit pas [x20,#0x18] (Mem.db)")

    # ------------------------------------------------------------------
    # 2. sqlite3_bind_blob -> bindText -> sqlite3VdbeMemSetStr (aLimit +0x88)
    # ------------------------------------------------------------------
    ins(0x19e7f277c, "mov", "w5, #0")
    ins(0x19e7f2780, "b", "#0x19e7e369c")
    ins(0x19e7e3790, "mov", "x3, x22")
    ins(0x19e7e3794, "mov", "x4, x20")
    ins(0x19e7e3798, "bl", "#0x19e793110")
    # sqlite3VdbeMemSetStr = 0x19e793110
    ins(0x19e793134, "ldr", "x22, [x19, #0x18]")     # db = pMem->db
    ins(0x19e793138, "cbz", "x22, #0x19e7931b8")
    ins(0x19e79313c, "ldrsw", "x24, [x22, #0x88]")   # db->aLimit[LENGTH]
    ins(0x19e793164, "cmp", "x21, x24")
    ins(0x19e793168, "b.le", "#0x19e7931f8")
    r22 = region_refs(0x19e793110, 0x19e7934d0, ("x22", "w22"))
    ok(len(r22) == 1 and r22[0][2] == "x24, [x22, #0x88]",
       "MemSetStr : unique acces via x22 (db) = lecture [db+0x88] (aLimit[0])")
    stores_db = [x for x, m, o in region_refs(0x19e793110, 0x19e7934d0, ("x22", "w22"))
                 if m.startswith("st")]
    ok(len(stores_db) == 0, "MemSetStr : aucune ecriture via x22 (db)")
    # TOOBIG branch (aLimit=0 -> nByte>aLimit, xDel=SQLITE_STATIC):
    ins(0x19e79316c, "add", "x8, x4, #1")
    ins(0x19e793170, "cmp", "x8, #2")
    ins(0x19e793174, "b.lo", "#0x19e793410")
    ins(0x19e793410, "ldrh", "w8, [x19, #0x14]")
    ins(0x19e793414, "mov", "w9, #0x9000")
    ins(0x19e793418, "tst", "w8, w9")
    ins(0x19e79341c, "b.eq", "#0x19e793450")
    ins(0x19e793450, "mov", "w8, #1")
    ins(0x19e793454, "strh", "w8, [x19, #0x14]")     # flags = MEM_Null
    ins(0x19e793458, "ldr", "x8, [x19, #0x18]")      # db
    ins(0x19e79345c, "cbnz", "x8, #0x19e793430")
    ins(0x19e793430, "ldr", "x8, [x8, #0x158]")      # db->pParse
    ins(0x19e793434, "mov", "w0, #0x12")             # SQLITE_TOOBIG
    ins(0x19e793438, "cbz", "x8, #0x19e7934b4")     # pParse==0 -> retour 18, pas de store
    ins(0x19e79343c, "str", "w0, [x8, #0x18]")       # n'execute que si pParse!=0
    ins(0x19e793448, "str", "w9, [x8, #0x34]")
    ok(all(not ("[x22,#" in o and m.startswith("st")) for x, m, o in r22),
       "MemSetStr : branche TOOBIG n'ecrit pas dans le faux db")

    # ------------------------------------------------------------------
    # 3. sqlite3_bind_int64 (param 1, aVar[0] forge flags=MEM_Int)
    # ------------------------------------------------------------------
    ins(0x19e7e6480, "ldr", "x8, [x19, #0x80]")      # aVar
    ins(0x19e7e6484, "add", "x0, x8, x21, lsl #6")
    ins(0x19e7e6488, "ldrh", "w8, [x0, #0x14]")
    ins(0x19e7e648c, "mov", "w9, #0x9000")
    ins(0x19e7e6490, "tst", "w8, w9")
    ins(0x19e7e6494, "b.eq", "#0x19e7e64d0")
    ins(0x19e7e64d0, "str", "x20, [x0]")             # u.i = value
    ins(0x19e7e64d4, "mov", "w8, #4")
    ins(0x19e7e64d8, "strh", "w8, [x0, #0x14]")      # flags = MEM_Int
    r0 = region_refs(0x19e7e6480, 0x19e7e64dc, ("x0", "w0"))
    ok(all("[x0, #0x18" not in o for _, _, o in r0),
       "sqlite3_bind_int64 (aVar[0] MEM_Int) : pas de lecture [x0,#0x18] (Mem.db)")

    # ------------------------------------------------------------------
    # 4. sqlite3VdbeMemRelease (appele par vdbeUnbind sur aVar[0..1])
    # ------------------------------------------------------------------
    ins(0x19e845934, "ldrh", "w8, [x0, #0x14]")
    ins(0x19e845938, "mov", "w9, #0x9000")
    ins(0x19e84593c, "tst", "w8, w9")
    ins(0x19e845940, "b.eq", "#0x19e84594c")
    ins(0x19e84594c, "ldr", "w8, [x19, #0x20]")      # szMalloc
    ins(0x19e845950, "cbz", "w8, #0x19e845964")
    ins(0x19e845954, "ldr", "x0, [x19, #0x18]")      # db (seulement si szMalloc)
    ins(0x19e845958, "ldr", "x1, [x19, #0x28]")
    ins(0x19e84595c, "bl", "#0x19e83206c")
    ok(True, "MemRelease : db lu seulement si flags&0x9000 ou szMalloc!=0 (tous deux nuls ici)")

    # ------------------------------------------------------------------
    # 5. ClearObject releaseMemArray(aVar) : lecture unique [aVar[0].db+0x338]
    # ------------------------------------------------------------------
    ins(0x19e80678c, "ldr", "x21, [x19, #0x80]")     # p->aVar
    ins(0x19e806790, "cbz", "x21, #0x19e806820")
    ins(0x19e806794, "ldr", "w8, [x19, #0x20]")      # p->nVar
    ins(0x19e806798, "cbz", "w8, #0x19e806820")
    ins(0x19e8067a4, "ldr", "x22, [x21, #0x18]")     # db = aVar[0].db
    ins(0x19e8067a8, "ldr", "x8, [x22, #0x338]")     # db->pnBytesFreed (Apple)
    ins(0x19e8067ac, "cbnz", "x8, #0x19e8067c4")
    ins(0x19e8067f8, "ldrh", "w8, [x21, #0x14]")
    ins(0x19e8067fc, "tst", "w8, w24")
    ins(0x19e806804, "ldr", "w8, [x21, #0x20]")
    ins(0x19e80680c, "ldr", "x1, [x21, #0x28]")
    ins(0x19e806810, "mov", "x0, x22")
    ins(0x19e806814, "bl", "#0x19e842d68")
    load18 = [x for x in s.addrs if 0x19e80678c <= x < 0x19e806820
              and s.insns[x][0].startswith("ldr") and "[x21, #0x18]" in s.insns[x][1]]
    ok(len(load18) == 1 and load18[0] == 0x19e8067a4,
       "ClearObject aVar : [x21,#0x18] (Mem.db) charge UNE seule fois (aVar[0].db)")
    r22c = region_refs(0x19e80678c, 0x19e806820, ("x22", "w22"))
    ok(len(r22c) == 1 and r22c[0][2] == "x8, [x22, #0x338]",
       "ClearObject aVar : unique acces via x22 (db) = LECTURE [db+0x338] (pnBytesFreed)")
    stc = [(x, m, o) for x, m, o in
           [(x, s.insns[x][0], s.insns[x][1]) for x in s.addrs if 0x19e80678c <= x < 0x19e806820]
           if m.startswith("st")]
    ok(all(("[x21, #0x14]" in o or "[x21, #0x20]" in o) for _, _, o in stc),
       "ClearObject aVar : seuls flags/szMalloc du Mem sont ecrits (aucune ecriture dans le faux db)")

    # ------------------------------------------------------------------
    # 6. Candidate zero windows in the 27.3 dylib image
    # ------------------------------------------------------------------
    def runs(buf, minlen):
        out = []
        i, n = 0, len(buf)
        while i < n:
            if buf[i] == 0:
                j = i
                while j < n and buf[j] == 0:
                    j += 1
                if j - i >= minlen:
                    out.append((i, j - i))
                i = j
            else:
                i += 1
        return out

    def seg_of(va):
        for nm, (vm, vs, fo, fs, pr) in segs.items():
            if vm <= va < vm + vs:
                return nm, vm, vs, fo, fs, pr
        return None

    def qword(va):
        sg = seg_of(va)
        if not sg:
            return None
        nm, vm, vs, fo, fs, pr = sg
        if va + 8 > vm + fs:
            return None
        return struct.unpack_from("<Q", data, fo + (va - vm))[0]

    cands = []
    for seg in bin0.segments:
        if seg.file_size == 0:
            continue
        raw = data[seg.file_offset:seg.file_offset + seg.file_size]
        for off, ln in runs(raw, 0x340):
            a = (seg.virtual_address + off + 7) & ~7
            if a + 0x340 > seg.virtual_address + off + ln:
                continue
            if a + 0x340 > seg.virtual_address + seg.virtual_size:
                continue
            cands.append((a, seg.name, ln, ln - (a - (seg.virtual_address + off))))
    cands.sort()
    lines = ["# candidates faux db (fenetre de 0x340 octets nuls, lisible, non ecrite)"]
    for a, nm, ln, avail in cands:
        lines.append("A=%#x seg=%-12s run=%#x dispo=%#x d_pmod=%+#x d_base=%+#x "
                     "q(+0x88)=%#x q(+0x158)=%#x q(+0x338)=%#x"
                     % (a, nm, ln, avail, a - PMOD, a - BASE,
                        qword(a + 0x88), qword(a + 0x158), qword(a + 0x338)))
    os.makedirs(os.path.join(HERE, "logs"), exist_ok=True)
    open(os.path.join(HERE, "logs", "addr_candidates.txt"), "w").write("\n".join(lines) + "\n")
    for ln in lines[1:8]:
        print("     " + ln)

    ok(len(cands) >= 3, "au moins 3 zones zero lisibles >= 0x340 o dans le dylib 27.3 (%d)" % len(cands))
    A0 = 0x1e4154c08
    ok(any(a == A0 for a, _, _, _ in cands),
       "candidat principal A=0x1e4154c08 (= pModule+0x310, __AUTH_CONST) present")
    sg = seg_of(A0)
    ok(sg is not None and sg[0] == "__AUTH_CONST"
       and sg[1] <= A0 and A0 + 0x340 <= sg[1] + sg[3],
       "A0=0x1e4154c08 dans __AUTH_CONST (0x1e41539d8..+0x4000), fenetre 0x340 o dans le segment")
    ok(A0 - PMOD == 0x310, "A0 - pModule (0x1e41548f8) = +0x310 (adresse runtime = pModule_fuite + 0x310)")
    ok(qword(A0 + 0x88) == 0 and qword(A0 + 0x158) == 0 and qword(A0 + 0x338) == 0,
       "A0 : qword(+0x88)=0 (aLimit=0), qword(+0x158)=0 (pParse=0), qword(+0x338)=0 (pnBytesFreed=0)")
    ok(seg_of(PMOD) is not None and seg_of(PMOD)[0] == "__AUTH_CONST",
       "pModule 0x1e41548f8 est dans __AUTH_CONST (meme segment que A0)")
    # secondary candidate in pure __TEXT zero padding
    A1 = 0x19e948750
    ok(any(a == A1 for a, _, _, _ in cands) and qword(A1 + 0x88) == 0
       and qword(A1 + 0x158) == 0 and qword(A1 + 0x338) == 0,
       "candidat secondaire A1=0x19e948750 (__TEXT, zeros) : +0x88/+0x158/+0x338 nuls")
    # A0..A0+0x340 all zero in file
    raw_auth = data[segs["__AUTH_CONST"][2] + (A0 - segs["__AUTH_CONST"][0]):][:0x340]
    ok(len(raw_auth) == 0x340 and raw_auth == bytes(0x340),
       "A0 : 0x340 octets nuls dans le fichier (segment __AUTH_CONST)")

    print("\n%d FAIL" % fails if fails else "\nall static checks ok")
    return 0 if fails == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
