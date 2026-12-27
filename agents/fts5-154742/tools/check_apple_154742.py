#!/usr/bin/env python3
"""check_apple_154742.py - static check of CVE-2026-154742 in the iOS 27.3
libsqlite3.dylib (sha256 9e269802...).

The upstream fix (check-in 89c3edfb3a / git 2e21a28e, 2026-12-16, after 3.55.0)
adds `p->bDelete = 0;` after sqlite3Fts5HashScanNext() in fts5SegIterNext() and
fts5SegIterNext_None().  In Fts5Index, bDelete is at offset 0x30 (3.53.0:
pConfig 0, zDataTbl 8, nWorkUnit 0x10, pHash 0x18, nPendingData 0x20,
iWriteRowid 0x28 i64, bDelete 0x30).  fts5SegIterHashInit() already contains
the same `p->bDelete = 0` in 3.53.0 -> used as control.

Function addresses are found without symbols: fts5SegIterSetNext() (inlined,
ext/fts5/fts5_index.c) sets pIter->xNext (+0x30) to one of three paciza-signed
pointers (pIter->flags bit1 -> Reverse ; pConfig->eDetail (+0x74) == 1
(FTS5_DETAIL_NONE) -> None ; else -> Next).

Run: LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python check_apple_154742.py
Static only (no device).
"""
import os, re, sys, hashlib
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "ios-sqlite", "tools"))
from disasm_libsqlite import Image  # noqa: E402

LIB = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")

def win(img, st, lo, hi, title):
    ins = img.dis_func(st)
    print("== %s (func 0x%x..0x%x) window 0x%x..0x%x" % (title, img.func_start(st), img.func_end(st), lo, hi))
    for va, mn, op in ins:
        if lo <= va <= hi:
            print("  0x%x: %-9s %s" % (va, mn, op))
    print()

def zero_stores_to(img, st, reg, off):
    ins = img.dis_func(st)
    pat = "[%s, #0x%x]" % (reg, off)
    return [(va, mn, op) for va, mn, op in ins
            if mn in ("str", "stp", "stur") and "wzr" in op and pat in op]

def main():
    img = Image(LIB)
    sha = hashlib.sha256(open(LIB, "rb").read()).hexdigest()
    print("dylib:", LIB)
    print("sha256:", sha)
    for va, s in img.find_strings("2026-04-09"):
        if "fts5" in s or s.startswith("2026"):
            print("source-id string at 0x%x: %r" % (va, s[:90]))
    print()
    # 1. the inlined fts5SegIterSetNext site (one of 5) showing the 3 targets
    print("== fts5SegIterSetNext inlined (inside 0x19e8f76d8 ftS5SetupPrefixIter-like func), site 0x19e8f812c:")
    win(img, 0x19e8f814c, 0x19e8f812c, 0x19e8f8174, "xNext assignment")
    NEXT, NONE, REV = 0x19e90250c, 0x19e90215c, 0x19e90209c
    print("identified: fts5SegIterNext_Reverse=0x%x  fts5SegIterNext_None=0x%x  fts5SegIterNext=0x%x" % (REV, NONE, NEXT))
    print()
    # 2. fts5SegIterNext: hash-scan branch (pSeg==0 -> 0x19e902730)
    print("== fts5SegIterNext (0x%x): hash-scan branch: inline sqlite3Fts5HashScanNext then sqlite3Fts5HashScanEntry;" % NEXT)
    print("   the upstream fix would store p->bDelete = 0 -> 'str wzr, [x21, #0x30]' (x21 = Fts5Index*) between them.")
    win(img, NEXT, 0x19e902730, 0x19e902788, "fts5SegIterNext hash branch")
    z = zero_stores_to(img, NEXT, "x21", 0x30)
    print("   zero stores to [x21, #0x30] in fts5SegIterNext: %d  -> %s" % (len(z), "ABSENT" if not z else "PRESENT %s" % z))
    print()
    # 3. fts5SegIterNext_None
    print("== fts5SegIterNext_None (0x%x): same branch (x20 = Fts5Index*):" % NONE)
    win(img, NONE, 0x19e9021f0, 0x19e90224c, "fts5SegIterNext_None hash branch")
    z2 = zero_stores_to(img, NONE, "x20", 0x30)
    print("   zero stores to [x20, #0x30] in fts5SegIterNext_None: %d -> %s" % (len(z2), "ABSENT" if not z2 else "PRESENT %s" % z2))
    print()
    # 4. control: fts5SegIterHashInit has p->bDelete = 0 (3.53.0 source)
    ctrl = 0x19e8fa258
    z3 = zero_stores_to(img, ctrl, "x20", 0x30)
    print("== control fts5SegIterHashInit (0x%x): str wzr,[x20,#0x30] sites: %s" % (ctrl, [hex(v) for v, _, _ in z3]))
    win(img, ctrl, 0x19e8fa66c, 0x19e8fa68c, "control p->bDelete = 0")
    # 5. verdict
    absent = (not z) and (not z2) and len(z3) > 0
    print("VERDICT: CVE-2026-154742 fix (89c3edfb3a / 2e21a28e) %s in iOS 27.3 libsqlite3" %
          ("ABSENT" if absent else "PRESENT/UNKNOWN"))
    print("(source-id 2026-04-09, fork of 3.53.0 predating the 2026-12-16 fix; control found at 0x%x)" % (z3[0][0] if z3 else 0))

if __name__ == "__main__":
    main()
