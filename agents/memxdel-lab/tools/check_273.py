#!/usr/bin/env python3
"""check_273.py - static verification on libsqlite3.dylib (iOS 27.3, 3.54.0 aapl) of
the Mem-release paths that a corrupted aColName Mem exercises (agent memxdel-lab).

Asserted (VA, mnemonic, op_str substring):
  A. sqlite3VdbeSetNumCols 0x19e7bdc74 : release loop, db = aColName[0].db,
     flags&0x9000 -> sqlite3VdbeMemRelease, szMalloc -> sqlite3DbNNFreeNN.
  B. sqlite3VdbeClearObject 0x19e806648 : same release of aColName at finalize
     (aColName [Vdbe+0x98], nResAlloc [Vdbe+0x106], db [aColName[0]+0x18]).
  C. sqlite3VdbeMemRelease 0x19e845920 : dynamic helper, then szMalloc ->
     sqlite3DbFreeNN (db==0 allowed), z=0.
  D. release helper 0x19e845974 : MEM_Agg -> pDef->xFinalize(&ctx) blraaz with
     x0=&ctx (stack); MEM_Dyn -> xDel(Mem.z) blraaz; flags=MEM_Null.
  E. sqlite3DbNNFreeNN 0x19e842d68 : lookaside bounds, pnBytesFreed [db+0x338]
     -> 0x19e8321a0 (*pnBytesFreed += size), else sqlite3Config.bMemstat then
     xFree (0x1edec2218) via braaz.
  F. 0x19e8321a0 : *[db+0x338] += size (add primitive); 0x19e83206c :
     sqlite3DbFreeNN accepts db==0.

Static only; no device.  Run: /tmp/nb-ios-venv/bin/python tools/check_273.py
Exit 0 iff every assertion holds.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "ios-sqlite", "tools"))
from disasm_libsqlite import Image  # noqa: E402

LIB = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")
SHA = "9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e"

A = [  # sqlite3VdbeSetNumCols 0x19e7bdc74
    (0x19e7bdcb4, "ldr", "[x22, #0x18]"),   # db = aColName[0].db
    (0x19e7bdcc0, "mov", "w25, #0x9000"),   # MEM_Agg|MEM_Dyn
    (0x19e7bdd0c, "tst", "w8, w25"),
    (0x19e7bdcf4, "bl", "0x19e845920"),     # sqlite3VdbeMemRelease
    (0x19e7bdd14, "ldr", "[x22, #0x20]"),   # szMalloc
    (0x19e7bdd1c, "ldr", "[x22, #0x28]"),   # zMalloc
    (0x19e7bdd20, "mov", "x0, x23"),        # db = aColName[0].db
    (0x19e7bdd24, "bl", "0x19e842d68"),     # sqlite3DbNNFreeNN(db, zMalloc)
]
B = [  # sqlite3VdbeClearObject 0x19e806648
    (0x19e80666c, "ldr", "[x0, #0x98]"),    # Vdbe.aColName
    (0x19e806674, "ldrh", "[x19, #0x106]"), # nResAlloc
    (0x19e806684, "ldr", "[x21, #0x18]"),   # db = aColName[0].db
    (0x19e8066c4, "bl", "0x19e845920"),     # dynamic -> sqlite3VdbeMemRelease
    (0x19e8066ec, "ldr", "[x21, #0x28]"),   # zMalloc
    (0x19e8066f4, "bl", "0x19e842d68"),     # sqlite3DbNNFreeNN(db, zMalloc)
    (0x19e8066f8, "str", "wzr, [x21, #0x20]"),
    (0x19e806700, "ldr", "[x19, #0x98]"),   # aColName array
    (0x19e806708, "bl", "0x19e842d68"),     # free array with Vdbe->db
]
C = [  # sqlite3VdbeMemRelease 0x19e845920
    (0x19e845938, "mov", "w9, #0x9000"),
    (0x19e84593c, "tst", "w8, w9"),
    (0x19e845948, "bl", "0x19e845974"),     # helper (agg / xDel)
    (0x19e84594c, "ldr", "[x19, #0x20]"),   # szMalloc
    (0x19e845954, "ldr", "[x19, #0x18]"),   # db = Mem.db
    (0x19e845958, "ldr", "[x19, #0x28]"),   # zMalloc
    (0x19e84595c, "bl", "0x19e83206c"),     # sqlite3DbFreeNN (db==0 ok)
    (0x19e845960, "str", "wzr, [x19, #0x20]"),
    (0x19e845964, "str", "xzr, [x19, #8]"), # z = 0
]
D = [  # release helper 0x19e845974 (vdbeMemClearExternAndSetNull + finalize)
    (0x19e8459d8, "ldr", "[x8, #0x20]"),    # pDef->xFinalize
    (0x19e8459dc, "add", "x0, sp, #0x40"),  # &ctx (stack, not chosen)
    (0x19e8459e0, "blraaz", "x8"),          # xFinalize(&ctx)
    (0x19e845a10, "tbz", "#0xc"),           # MEM_Dyn test
    (0x19e845a18, "ldr", "[x19, #0x30]"),   # xDel
    (0x19e845a44, "ldr", "[x19, #8]"),      # x0 = Mem.z
    (0x19e845a48, "blraaz", "x8"),          # xDel(Mem.z)
    (0x19e845a50, "strh", "[x19, #0x14]"),  # flags = MEM_Null
]
E = [  # sqlite3DbNNFreeNN 0x19e842d68
    (0x19e842d68, "ldr", "[x0, #0x200]"),   # lookaside.pEnd
    (0x19e842d74, "ldr", "[x0, #0x1f0]"),
    (0x19e842d80, "ldr", "[x0, #0x1f8]"),
    (0x19e842d8c, "ldr", "[x0, #0x338]"),   # db->pnBytesFreed
    (0x19e842da0, "b", "0x19e8321a0"),      # measureAllocationSize
    (0x19e842da4, "ldr", "[x0, #0x1e8]"),   # lookaside small: p = pSmallFree
    (0x19e842da8, "str", "[x1]"),            # *(u64*)p = pSmallFree (write-what-where)
    (0x19e842dac, "str", "[x0, #0x1e8]"),   # pSmallFree = p
    (0x19e842e70, "ldr", "[x0, #0x1d8]"),   # lookaside big: p = pFree
    (0x19e842e74, "str", "[x1]"),            # *(u64*)p = pFree
    (0x19e842e78, "str", "[x0, #0x1d8]"),   # pFree = p
    (0x19e842dbc, "ldr", "[x8, #0x1e8]"),   # sqlite3Config.bMemstat
    (0x19e842dc0, "cbz", "w8, #0x19e842e80"),
    (0x19e842e84, "ldr", "[x8, #0x218]"),   # sqlite3Config.m.xFree (0x1edec2218)
    (0x19e842e98, "braaz", "x2"),           # xFree(p)
]
F = [  # measureAllocationSize 0x19e8321a0 / sqlite3DbFreeNN 0x19e83206c
    (0x19e8321e0, "ldr", "[x8, #0x228]"),   # sqlite3Config.m.xSize (0x1edec2228)
    (0x19e8321e8, "blraaz", "x8"),
    (0x19e8321ec, "ldr", "[x19, #0x338]"),
    (0x19e8321f0, "ldr", "w9, [x8]"),
    (0x19e8321f4, "add", "w9, w9, w0"),
    (0x19e8321f8, "str", "w9, [x8]"),       # *pnBytesFreed += size
    (0x19e83206c, "cbz", "x0, #0x19e8320ac"),
    (0x19e8320ac, "cbz", "x1, #0x19e832170"),
    (0x19e832094, "ldr", "[x0, #0x338]"),   # db->pnBytesFreed (DbFreeNN)
]


def main():
    data = open(LIB, "rb").read()
    import hashlib
    got = hashlib.sha256(data).hexdigest()
    if got != SHA:
        print("FAIL sha256 %s" % got)
        return 1
    img = Image(LIB)
    ok = 0
    bad = 0
    for name, block in (("A SetNumCols", A), ("B ClearObject", B), ("C MemRelease", C),
                        ("D helper", D), ("E DbNNFreeNN", E), ("F measure/DbFreeNN", F)):
        for va, mn, sub in block:
            out = list(img.dis_stream(va, va + 4))
            if not out:
                print("FAIL %s 0x%x: no insn" % (name, va))
                bad += 1
                continue
            m, o = out[0][1], out[0][2]
            if m == mn and sub in o:
                ok += 1
            else:
                print("FAIL %s 0x%x: got '%s %s' want '%s ...%s'" % (name, va, m, o, mn, sub))
                bad += 1
    # G: inside the two release loops, the per-entry db field (+0x18) is never read
    #    (the db used for sqlite3DbNNFreeNN is the one of aColName[0], loaded before the loop)
    for lo, hi, name in ((0x19e7bdd08, 0x19e7bdd30, "SetNumCols loop"),
                         (0x19e8066d8, 0x19e806700, "ClearObject loop")):
        hits = [a for a, m, o in img.dis_stream(lo, hi) if "#0x18]" in o]
        if hits:
            print("FAIL G %s: per-entry db read at %s" % (name, [hex(h) for h in hits]))
            bad += 1
        else:
            ok += 1
    print("checks: %d ok, %d FAIL" % (ok, bad))
    return 0 if bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
