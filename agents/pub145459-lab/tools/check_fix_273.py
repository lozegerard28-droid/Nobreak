#!/usr/bin/env python3
"""check_fix_273.py - static check of the 1 Dec 2026 SQLite fix 17ca6256 in
libsqlite3.dylib iOS 27.3 (arm64e, sha256 9e269802...).

Upstream fix (ext/fts5/fts5_index.c, fts5MergePrefixLists()):

    -      if( tmp.n+nTail>nTmp-FTS5_DATA_ZERO_PADDING ){
    +      if( nTail<0 || tmp.n+nTail>nTmp-FTS5_DATA_ZERO_PADDING ){

i.e. the bounds check must also reject a negative nTail (nTail is
pHead->iter.nPoslist - pHead->iOff and becomes negative when a corrupt
poslist ends with a varint continuation byte).

In 27.3, fts5MergePrefixLists = 0x19e90345c (agents/ios-sqlite/RAPPORT.md,
agents/fts5-154742, agents/fce5-aop).  Disassembly at 0x19e903e28-0x19e903e40:

    0x19e903e28  ldr  w8, [x22, #0x18]   ; pHead->iter.nPoslist
    0x19e903e2c  ldr  w9, [x22, #0x28]   ; pHead->iOff
    0x19e903e30  sub  w25, w8, w9        ; nTail   (signed)
    0x19e903e34  add  w8, w26, w25       ; tmp.n + nTail
    0x19e903e38  sub  w9, w20, #8        ; nTmp - FTS5_DATA_ZERO_PADDING
    0x19e903e3c  cmp  w8, w9
    0x19e903e40  b.gt #0x19e9041d0       ; -> FTS5_CORRUPT_IDX

There is no test of w25 (nTail) against 0: the fix is ABSENT.

Run:  /tmp/nb-ios-venv/bin/python tools/check_fix_273.py
Env:  LIBSQLITE (default /tmp/nb/ios/libsqlite3.dylib)
Exit: 0 = analysis done (verdict printed); 2 = unexpected binary/layout.
"""
import os
import sys
import lief
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

LIBSQLITE = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")
EXPECTED_SHA = "9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e"
FUNC = 0x19E90345C          # fts5MergePrefixLists (27.3)
LO, HI = 0x19E903E20, 0x19E903E50   # nTail computation + bounds check


def main():
    import hashlib
    if not os.path.exists(LIBSQLITE):
        print("SKIP: %s not found" % LIBSQLITE)
        return 0
    data = open(LIBSQLITE, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    print("libsqlite3 : %s" % LIBSQLITE)
    print("sha256     : %s%s" % (sha, "" if sha == EXPECTED_SHA else "  (UNEXPECTED)"))
    if sha != EXPECTED_SHA:
        print("RESULT: unexpected binary, not the 27.3 (24C69) libsqlite3")
        return 2
    macho = lief.MachO.parse(LIBSQLITE)[0]
    haddr = None
    for s in macho.sections:
        va, size, off = s.virtual_address, s.size, s.offset
        if va <= LO < va + size:
            haddr = off + (LO - va)
            break
    if haddr is None:
        print("RESULT: address 0x%x not mapped" % LO)
        return 2
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    insns = list(md.disasm(data[haddr:haddr + (HI - LO) + 16], LO))
    print("fts5MergePrefixLists = 0x%x ; extrait 0x%x..0x%x :" % (FUNC, LO, HI))
    for i in insns:
        if i.address > HI:
            break
        print("  0x%x: %-9s %s" % (i.address, i.mnemonic, i.op_str))

    text = ["%s %s" % (i.mnemonic, i.op_str) for i in insns]
    mnems = [i.mnemonic for i in insns]
    need = ["sub w25, w8, w9", "add w8, w26, w25", "sub w9, w20, #8",
            "cmp w8, w9"]
    missing = [n for n in need if n not in text]
    if "b.gt" not in mnems:
        missing.append("b.gt")
    if missing:
        print("RESULT: unexpected code, missing: %s" % ", ".join(missing))
        return 2
    # any compare/test on w25 (nTail) inside the check window?
    tail_test = []
    for i in insns:
        if i.address < 0x19E903E28 or i.address > 0x19E903E48:
            continue
        if "w25" in i.op_str and (i.mnemonic.startswith(("cmp", "tbnz", "tbz",
                                                          "cbnz", "cbz", "cmn"))):
            tail_test.append("0x%x %s %s" % (i.address, i.mnemonic, i.op_str))
    if tail_test:
        print("nTail sign test found: %s" % "; ".join(tail_test))
        print("RESULT: 17ca6256 PRESENT")
        return 0
    print("no compare/test on w25 (nTail) between 0x19e903e28 and 0x19e903e48")
    print("RESULT: 17ca6256 FIX ABSENT -> 27.3 vulnerable (nTail<0 not rejected)")
    # cross-check: source of fixed 3.55.0 if present
    a355 = "/tmp/nb-sq/sqlite-amalgamation-3550000/sqlite3.c"
    a354 = "/tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c"
    if os.path.exists(a355):
        s = open(a355, errors="ignore").read()
        print("source 3.55.0: nTail<0 test present = %s" % ("if( nTail<0 ||" in s))
    if os.path.exists(a354):
        s = open(a354, errors="ignore").read()
        print("source 3.54.0: nTail<0 test present = %s" % ("if( nTail<0 ||" in s))
    return 0


if __name__ == "__main__":
    sys.exit(main())
