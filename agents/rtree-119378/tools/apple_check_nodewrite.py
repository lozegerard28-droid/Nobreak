#!/usr/bin/env python3
"""apple_check_nodewrite.py - static check of CVE-2026-119378 (rtree nodeWrite, fix d21bd37c)
in the iOS 27.3 (24C69) libsqlite3.dylib (sha256 9e269802...).

The rtree functions have no symbols in Apple's dylib.  They are found by the
inlined node hash: nodeHash() = (u32)iNode % 97, compiled as
    mov  w8, #0x7eaf ; movk w8, #0x51d0, lsl #16 ; umull ... ; lsr #6 ; msub ..., #0x61
Six functions contain that pattern (nodeRelease, nodeWrite, nodeAcquire, SplitNode and
two helpers).  nodeWrite is the one that starts with `ldr w8, [x1, #0x14]` (isDirty),
calls _sqlite3_step / _sqlite3_reset and, when pNode->iNode==0 && rc==0, reads
sqlite3.lastRowid ([db+0x38]) and, in the vulnerable build, stores it and inserts the
node into pRtree->aHash (Rtree+0xc0) WITHOUT checking that the value is not 0.
The 3.54.0 fix (d21bd37c) adds `if( pNode->iNode==0 ) rc = SQLITE_CORRUPT_VTAB (0x10b);
else nodeHashInsert(...)` - so a fixed build has a test of x8 and the constant 0x10b
between the store and the aHash insertion.

Run:  LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python apple_check_nodewrite.py
Exit 0 = Apple 27.3 nodeWrite located and guard ABSENT (vulnerable).
"""
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "ios-sqlite", "tools"))
from disasm_libsqlite import Image  # noqa: E402

EXPECTED_SHA = "9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e"
NODEWRITE = 0x19E91CBE0
NODERELEASE = 0x19E91CA64
NODEACQUIRE = 0x19E91D114
SPLITNODE = 0x19E91EBDC


def main():
    path = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")
    if not os.path.isfile(path):
        print("missing dylib:", path)
        return 2
    sha = hashlib.sha256(open(path, "rb").read()).hexdigest()
    print("dylib", path)
    print("sha256", sha)
    if sha != EXPECTED_SHA:
        print("WARNING: sha256 differs from the 27.3 (24C69) libsqlite3.dylib used by the report")
    img = Image(path)
    md = img.cs()
    text = img.read(img.text_va, img.text_size)
    ins = list(md.disasm(text, img.text_va))

    # 1. functions containing the mod-97 hash magic (mov wN, #0x7eaf)
    magic_funcs = set()
    for i in ins:
        if i.mnemonic == "mov" and i.op_str.endswith("#0x7eaf"):
            magic_funcs.add(img.func_start(i.address))
    print("hash-mod-97 functions:", " ".join(hex(f) for f in sorted(magic_funcs)))

    ok = True
    if NODEWRITE not in magic_funcs:
        print("nodeWrite 0x%x: NOT FOUND" % NODEWRITE)
        return 1
    if NODERELEASE not in magic_funcs or NODEACQUIRE not in magic_funcs or SPLITNODE not in magic_funcs:
        print("one of nodeRelease/nodeAcquire/SplitNode not in the hash-mod-97 set")
        ok = False

    fn = [(va, mn, op) for va, mn, op in img.dis_func(NODEWRITE)]
    i_step = any(mn == "bl" and op.startswith("#0x19e7be468") for va, mn, op in fn)   # _sqlite3_step
    i_reset = any(mn == "bl" and op.startswith("#0x19e7e2018") for va, mn, op in fn)  # _sqlite3_reset
    i_dirty = any(mn == "ldr" and op == "w8, [x1, #0x14]" for va, mn, op in fn)
    print("nodeWrite 0x%x: size 0x%x, %d insns; isDirty [x1+0x14]=%s, bl step=%s, bl reset=%s"
          % (NODEWRITE, img.func_end(NODEWRITE) - NODEWRITE, len(fn), i_dirty, i_step, i_reset))
    if not (i_dirty and i_step and i_reset):
        ok = False

    # 2. callers of nodeWrite: nodeRelease and SplitNode (two calls in SplitNode)
    callers = []
    for i in ins:
        if i.mnemonic == "bl" and i.op_str == "#0x%x" % NODEWRITE:
            callers.append((img.func_start(i.address), i.address))
    print("nodeWrite callers:", " ".join("%s@%s" % (hex(f), hex(a)) for f, a in callers))
    if sorted(f for f, _ in callers) != sorted([NODERELEASE, SPLITNODE, SPLITNODE]):
        ok = False

    # 3. the vulnerable tail: `str x8, [x19, #8]` (pNode->iNode = lastRowId) followed by the
    #    hash insert, with no test of x8 and no SQLITE_CORRUPT_VTAB (0x10b).
    idx_store = None
    for k, (va, mn, op) in enumerate(fn):
        if mn == "str" and op == "x8, [x19, #8]":
            idx_store = k
    print("pNode->iNode = lastRowId store:", "0x%x" % fn[idx_store][0] if idx_store is not None else "NOT FOUND")
    if idx_store is None:
        return 1
    tail = fn[idx_store + 1:]
    tail_txt = ["%s %s" % (mn, op) for _, mn, op in tail]
    has_branch = any(t.split()[0] in ("cbz", "cbnz", "tbz", "tbnz") or t.split()[0].startswith("b.")
                     for t in tail_txt)
    has_10b = any("#0x10b" in t for _, _, t in fn)
    has_insert = any(mn == "str" and op.endswith(", uxtw #3]") for _, mn, op in tail)
    print("tail after the store: %s" % " ; ".join(tail_txt[:14]))
    print("branch between store and hash insert:", has_branch)
    print("SQLITE_CORRUPT_VTAB (0x10b) constant in nodeWrite:", has_10b)
    print("aHash insertion in the tail:", has_insert)
    guard_absent = (not has_branch) and (not has_10b) and has_insert
    print("guard (iNode==0 -> SQLITE_CORRUPT_VTAB) %s (fix d21bd37c %s)"
          % ("ABSENT" if guard_absent else "PRESENT/UNEXPECTED", "not in 27.3" if guard_absent else "?"))
    if not guard_absent:
        ok = False

    # 4. context for the report: nodeRelease / nodeAcquire / SplitNode
    rel = img.dis_func(NODERELEASE)
    print("nodeRelease 0x%x: size 0x%x, decrements nRef [x1+0x10], calls nodeWrite, free via sqlite3Config.m.xFree"
          % (NODERELEASE, img.func_end(NODERELEASE) - NODERELEASE))
    acq = img.dis_func(NODEACQUIRE)
    print("nodeAcquire 0x%x: size 0x%x, inlined hash lookup on aHash [x0+0xc0], on hit compares pParent [x21]"
          " and increments nRef [x21+0x10]" % (NODEACQUIRE, img.func_end(NODEACQUIRE) - NODEACQUIRE))
    print("SplitNode 0x%x: size 0x%x, %d bl to nodeWrite"
          % (SPLITNODE, img.func_end(SPLITNODE) - SPLITNODE,
             sum(1 for va, mn, op in img.dis_func(SPLITNODE) if mn == "bl" and op == "#0x%x" % NODEWRITE)))
    print("RESULT", "VULNERABLE (guard absent)" if ok else "CHECK FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
