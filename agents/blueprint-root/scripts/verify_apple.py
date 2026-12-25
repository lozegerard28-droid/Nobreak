#!/usr/bin/env python3
"""verify_apple.py - re-verify every link of the stage-2 blueprint in the real
Apple libsqlite3.dylib 27.3 (arm64e, sha256 9e269802...).

Run with:  /tmp/nb-ios-venv/bin/python scripts/verify_apple.py > out/verify_apple.txt

Sections:
  A. Apple VDBE opcode numbering (decoded from the sqlite3OpcodeName array) and
     diff against vanilla SQLite 3.54.0 amalgamation (if available).
  B. VdbeExec dispatch table: which handler entry each opcode uses.
  C. OP_Halt path (handler 72): p1=11, p2=2, p3=0, p4=0, p4type=0, p5=0
     -> p->rc = 11 -> sqlite3VdbeError("%s", NULL) -> sqlite3VdbeLogAbort(p, 11, pOp, aOp)
     -> _sqlite3_log(11, "statement aborts at %d: %s; [%s%s]", ...).
  D. OP_SetCookie path (handler 102) -> sqlite3BtreeUpdateMeta(pBt, p2, p3)
     -> put4byte(&aData[36 + 4*idx], value) with idx a *signed 32-bit* index.
  E. sqlite3Config window (file values) + xLog / pLogArg in _sqlite3_log.
  F. Signed slots used by the plan (raw 64-bit word in the file + target).
  G. Gadget 0x19e913078, unixClose 0x19e7eb618 ("T"), write-8 thunk 0x19e803ff8 ("F").
"""
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "ios-sqlite", "tools"))
import disasm_libsqlite as D  # noqa: E402

AMAL = os.environ.get("AMAL", "/tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c")

# --- addresses (base image 0x19e790000) -------------------------------------
AZNAME_TABLE = 0x1e0d43d78      # sqlite3OpcodeName's azName[] (Apple, 192 entries)
SW_BASE = 0x19e7c9de4           # VdbeExec opcode switch table (int32 offsets)
SW_PC = 0x19e7bf2a8             # adr x17 base used to resolve the offsets
SW_MAX = 0xba                   # cmp x16,#0xba -> entries 0..186
VDEXEC = 0x19e7bf098
LOG = 0x19e7ab014               # _sqlite3_log
LOGABORT = 0x19e846e74          # sqlite3VdbeLogAbort
UPDATEMETA = 0x19e80d7e0        # sqlite3BtreeUpdateMeta
GADGET = 0x19e913078
UNIXCLOSE = 0x19e7eb618
WRITE8 = 0x19e803ff8
CFG = 0x1edec21e8
XLOG = 0x1edec2378
PLOGARG = 0x1edec2380
XFREE_SLOT = 0x1edec2218
MUNMAP_SLOT = 0x1ef3aacd0
CLOSE_SLOT = 0x1ef3aaac0
SLOT_G = 0x1e4154af8            # -> 0x19e913078
SLOT_T = 0x1e4153eb0            # -> 0x19e7eb618
SLOT_F8 = 0x1e4153a68           # -> 0x19e803ff8
SLOT_WR32 = 0x1e41547d0         # -> 0x19e8c9fe4


def u64(img, va):
    b = img.read(va, 8)
    return struct.unpack("<Q", b)[0] if len(b) == 8 else None


def u32(img, va):
    b = img.read(va, 4)
    return struct.unpack("<I", b)[0] if len(b) == 4 else None


def cstr(img, va):
    off = img.va_to_off(va)
    if off is None:
        return None
    e = img.data.find(b"\0", off)
    return img.data[off:e].decode("latin1")


def decode_apple_ops(img):
    """azName[] entries are 8-byte words; the 32-bit low word = string VA - 0x180000000."""
    out = {}
    for i in range(192):
        w = u64(img, AZNAME_TABLE + 8 * i)
        va = 0x180000000 + (w & 0xffffffff)
        out[i] = cstr(img, va)
    return out


def vanilla_ops(path):
    if not os.path.exists(path):
        return None
    txt = open(path, "r", errors="replace").read()
    m = re.search(r"SQLITE_PRIVATE const char \*sqlite3OpcodeName\(int i\)\{(.*?)\n\}", txt, re.S)
    if not m:
        return None
    body = m.group(1)
    out = {}
    for mo in re.finditer(r"/\*\s*(\d+)\s*\*/\s*\"([A-Za-z0-9]+)\"", body):
        out[int(mo.group(1))] = mo.group(2)
    return out or None


def dis(img, va, n=24):
    return [(x[0], x[1], x[2]) for x in list(img.dis_stream(va, va + 4 * n))][:n]


def show(lines, n=None):
    for k, (a, m, o) in enumerate(lines if n is None else lines[:n]):
        print("  0x%x: %-10s %s" % (a, m, o))


def main():
    img = D.Image()
    print("libsqlite3:", D.DYLIB)
    print()

    # ---------------- A. opcode numbering ----------------
    print("=== A. Apple VDBE opcode numbering (azName table at 0x%x) ===" % AZNAME_TABLE)
    aops = decode_apple_ops(img)
    names = {v: k for k, v in aops.items()}
    vops = vanilla_ops(AMAL)
    if vops:
        print("vanilla table: %s (%d entries)" % (AMAL, len(vops)))
    else:
        print("vanilla table: not available (%s)" % AMAL)
    need = ["Goto", "Once", "Halt", "Null", "Integer", "Blob", "Move", "ResultRow",
            "SetCookie", "Concat", "OpenRead", "String8", "SqlExec"]
    print("%-10s %8s %8s %s" % ("name", "Apple", "vanilla", "delta"))
    for n in need:
        a = names.get(n)
        v = None
        if vops:
            v = [k for k, x in vops.items() if x == n]
            v = v[0] if v else None
        d = ("%+d" % (a - v)) if (a is not None and v is not None) else "-"
        print("%-10s %8s %8s %s" % (n, a, v, d))
    # first divergence
    if vops:
        div = None
        for i in range(min(len(vops), 192)):
            if vops.get(i) != aops.get(i):
                div = i
                break
        print("first divergent index: %s (vanilla %s vs Apple %s)"
              % (div, vops.get(div), aops.get(div)))
        print("entries: vanilla %d, Apple %d" % (len(vops), len(aops)))
        extra = [ (k, aops[k]) for k in aops if aops[k] not in set(vops.values()) ]
        print("Apple-only names:", extra)
    # write the full table next to the result
    out_tsv = os.path.join(HERE, "..", "out", "apple_ops.tsv")
    try:
        with open(out_tsv, "w") as f:
            for k in sorted(aops):
                v = None
                if vops:
                    vv = [i for i, x in vops.items() if x == aops[k]]
                    v = vv[0] if vv else ""
                f.write("%d\t%s\t%s\n" % (k, aops[k], v))
        print("wrote", os.path.normpath(out_tsv))
    except OSError as e:
        print("could not write ops tsv:", e)
    print()

    # ---------------- B. dispatch table ----------------
    print("=== B. VdbeExec switch table (pc=0x%x, base=0x%x, max=%d) ===" % (SW_PC, SW_BASE, SW_MAX))
    data = img.read(SW_BASE, (SW_MAX + 1) * 4)
    tgt = {op: SW_PC + struct.unpack_from("<i", data, op * 4)[0] for op in range(SW_MAX + 1)}
    for n in ("Goto", "Halt", "SetCookie"):
        op = names.get(n)
        print("  %-10s opcode %3d -> handler 0x%x" % (n, op, tgt[op]))
    # sanity: from a few instructions at each handler
    for n, expect in (("Goto", "aOp index from p2"), ("Halt", "rc=p1"), ("SetCookie", "BtreeUpdateMeta")):
        op = names.get(n)
        print("  -- %s (op %d, 0x%x):" % (n, op, tgt[op]))
        show(dis(img, tgt[op], 12), 12)
    print()

    # ---------------- C. OP_Halt path ----------------
    print("=== C. OP_Halt (opcode %d) -> sqlite3VdbeLogAbort -> _sqlite3_log ===" % names["Halt"])
    h = tgt[names["Halt"]]
    print("  handler entry 0x%x (HaltIfNull 0x%x falls through here):" % (h, tgt[names["HaltIfNull"]]))
    show(dis(img, h, 8), 8)
    print("  tail 0x19e7c9340 (p->rc=p1, errorAction=p2):")
    show(dis(img, 0x19e7c9340, 8), 8)
    print("  error path 0x19e7c9368 (p3 / p5 / p4 branches):")
    show(dis(img, 0x19e7c9368, 10), 10)
    print("  p5==0 -> 0x19e7c9690 (zErr = p4):")
    show(dis(img, 0x19e7c9690, 4), 4)
    print("  0x19e7c977c..0x19e7c97ac (sqlite3VdbeError, then LogAbort(p,p1,pOp,aOp)):")
    show(dis(img, 0x19e7c9778, 14), 14)
    print("  sqlite3VdbeLogAbort 0x%x: call to _sqlite3_log at 0x19e846f28:" % LOGABORT)
    show(dis(img, 0x19e846f1c, 6), 6)
    print("  _sqlite3_log 0x%x (xLog [0x1edec2378], pLogArg [0x1edec2380], blraaz):" % LOG)
    show(dis(img, LOG + 0x44, 2), 2)          # 0x19e7ab058.. ldr x8,[x21,#0x378]
    show(dis(img, LOG + 0xb8, 10), 10)        # 0x19e7ab0cc.. blraaz x8
    print("  (check: 0x19e7ab05c = ldr x8,[x21,#0x378] -> %s ; 0x19e7ab0e4 = blraaz x8)"
          % ("ok" if any(a == 0x19e7ab05c for a, m, o in dis(img, LOG, 60)) else "MISSING"))
    print()

    # ---------------- D. OP_SetCookie path ----------------
    print("=== D. OP_SetCookie (opcode %d) -> sqlite3BtreeUpdateMeta -> put4byte(&aData[36+4*idx]) ==="
          % names["SetCookie"])
    sc = tgt[names["SetCookie"]]
    print("  handler entry 0x%x:" % sc)
    show(dis(img, sc, 12), 12)
    print("  sqlite3BtreeUpdateMeta 0x%x (key instructions):" % UPDATEMETA)
    show(dis(img, 0x19e80d89c, 8), 8)
    print("  (idx = w21 signed: lsl w8,w21,#2; sxtw x8,w8; add x8,#0x24; rev; str -> P2 is a SIGNED 32-bit index)")
    print()

    # ---------------- E. config window + slots ----------------
    print("=== E. sqlite3Config window (file values, __DATA_DIRTY) ===")
    for a in range(0x1edec2370, 0x1edec23d0, 8):
        print("  0x%x: 0x%016x" % (a, u64(img, a)))
    print()
    print("=== F. signed slots (raw 64-bit file word; target = low 36 bits for IA/mod0 slots) ===")
    for nm, va in (("xLog", XLOG), ("pLogArg", PLOGARG), ("cb pair @+0x10", 0x1edec2388),
                   ("mxMemdbSize", 0x1edec2398), ("xFree slot", XFREE_SLOT),
                   ("aSyscall.munmap", MUNMAP_SLOT), ("aSyscall.close", CLOSE_SLOT),
                   ("slot G", SLOT_G), ("slot T (xClose)", SLOT_T), ("slot F8", SLOT_F8),
                   ("slot wr32", SLOT_WR32)):
        w = u64(img, va)
        print("  %-18s 0x%x: 0x%016x  low36=0x%x" % (nm, va, w, w & 0xfffffffff))
    print("  xClose table at 0x1e4153ea8: iVersion=0x%x, xClose word=0x%016x"
          % (u32(img, 0x1e4153ea8), u64(img, 0x1e4153eb0)))
    print()

    # ---------------- G. gadget, T, F ----------------
    print("=== G1. gadget 0x%x ===" % GADGET)
    show(dis(img, GADGET, 16), 16)
    print("=== G2. T = unixClose 0x%x (fields + munmap call) ===" % UNIXCLOSE)
    for a, n in ((0x19e7eb648, 6), (0x19e7eb6dc, 12), (0x19e7eb6fc, 4), (0x19e7eb784, 4), (0x19e7eb814, 8)):
        show(dis(img, a, n), n)
    print("=== G3. F = write-8 thunk 0x%x ===" % WRITE8)
    show(dis(img, WRITE8, 6), 6)
    print()

    # ---------------- H. loop bound + mutex slots -------------
    print("=== H. VdbeExec loop (no release bound check) + mutex enter/leave slots ===")
    show(dis(img, 0x19e7bf260, 22), 22)
    ex = {n: a for a, n in img.exports.items()}
    for n in ("_sqlite3_mutex_enter", "_sqlite3_mutex_leave"):
        if n in ex:
            print("  %s 0x%x:" % (n, ex[n]))
            show(dis(img, ex[n], 5), 5)
    print("  T (0x19e7eb618) reads [0x1edec5af8] (file word 0x%x) and calls [0x1edec2280] (enter) "
          "/ [0x1edec2290] (leave)" % (u64(img, 0x1edec5af8) or 0))


if __name__ == "__main__":
    main()
