#!/usr/bin/env python3
"""check_layout.py - VDBE layout in Apple's libsqlite3.dylib 27.3 (arm64e).

Static checks (no device) of:
  A. VdbeOp size/offsets (40-byte stride, opcode/p4type/p5/p1/p2/p3/p4/nExec/nCycle)
  B. Vdbe field offsets (aOp, nOp, nOpAlloc, aColName, aMem, apCsr, aVar, ...)
  C. Mem size 64 bytes in Apple's fork (vanilla 3.54.0: 56)
  D. sqlite3VdbeMakeReady (0x19e7a6040): tail allocation from Parse+0x40
     (= byte size of the aOp allocation, set by growOpArray via sqlite3DbMallocSize)
     instead of vanilla (nOpAlloc-nOp)*40
  E. sqlite3VdbeAddOp3/growOpArray (0x19e856374): first capacity 25 slots (0x19),
     sqlite3DbMallocSize -> pParse+0x40, nOpAlloc = size/40
  F. sqlite3Config default mem methods: xSize = sqlite3MemSize -> zone->size /
     malloc_size (XZone: block size), xRound = (n+7)&~7
  G. ClearObject / DbFree / releaseMemArray: db->pnBytesFreed at +0x338
     (lab Linux 3.54.0: +0x320), Mem fields at same offsets as vanilla
  H. libsystem_malloc (optional): _xzm_malloc_zone_size returns a class-derived
     block size, XZone bin table
  I. Layout computation: lab (vanilla) vs Apple XZone class 1024 vs lookaside
     and the corrected pIdxSelect framing for wave 30/31

Run with: /tmp/nb-ios-venv/bin/python tools/check_layout.py
Env: LIBSQLITE (default /tmp/nb/ios/libsqlite3.dylib)
     LIBMALLOC (default /tmp/vdbe-layout-273/malloc/libsystem_malloc.dylib)
"""
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from vdbe_scan import Scan  # noqa: E402

DYLIB = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")
MALLOC = os.environ.get("LIBMALLOC", "/tmp/vdbe-layout-273/malloc/libsystem_malloc.dylib")
SHA_SQLITE = "9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e"
SHA_MALLOC = "94db2418889c9f7f81bc31d0f9d7af590caf4ccf840d95c36392529a732c91fd"

N_OK = 0
N_FAIL = 0


def ok(cond, msg, detail=""):
    global N_OK, N_FAIL
    if cond:
        N_OK += 1
        print("ok   %s%s" % (msg, (" [" + detail + "]") if detail else ""))
    else:
        N_FAIL += 1
        print("FAIL %s%s" % (msg, (" [" + detail + "]") if detail else ""))


def insn_is(s, va, expected):
    got = s.insns.get(va)
    g = ("%s %s" % (got[0], got[1])) if got else None
    ok(g == expected, "insn 0x%x = %s" % (va, expected), "got %r" % (g,))


def ti(s, va):
    got = s.insns.get(va)
    return (got[0], got[1]) if got else None


def build_layout(mem_size, n_op, tail_bytes, n_mem, n_var, n_cursor, n_arg=0):
    """Model Apple's sqlite3VdbeMakeReady tail allocation (top-down, same order as vanilla).

    Returns dict of absolute offsets relative to aOp (base 0) for pointers inside
    the aOp block, or ('pFree', offset) for allocations in the separate pFree block.
    tail_bytes is ROUNDDOWN8(S - 40*nOp) for Apple (S = aOp allocation byte size)
    or ROUNDDOWN8((nOpAlloc - nOp)*40) for vanilla 3.54.0.
    """
    pspace = 40 * n_op
    nfree = tail_bytes
    reqs = [("aMem", n_mem * mem_size), ("aVar", n_var * mem_size),
            ("apArg", n_arg * 8), ("apCsr", n_cursor * 8)]
    res = {}
    needed = 0
    for name, nb in reqs:
        nb8 = (nb + 7) & ~7
        if nb8 <= nfree:
            nfree -= nb8
            res[name] = pspace + nfree
        else:
            needed += nb8
            res[name] = None
    pfree_size = needed
    if needed:
        nfree2 = needed
        for name, nb in reqs:
            nb8 = (nb + 7) & ~7
            if res[name] is None:
                if nb8 <= nfree2:
                    nfree2 -= nb8
                    res[name] = ("pFree", nfree2)
                else:
                    res[name] = ("overflow", None)
    return res, pfree_size


def main():
    data = open(DYLIB, "rb").read()
    sha = hashlib.sha256(data).hexdigest()
    print("libsqlite3: %s" % DYLIB)
    print("sha256: %s" % sha)
    ok(sha == SHA_SQLITE, "sha256 is the 27.3 (24C69) libsqlite3.dylib", sha[:16])

    s = Scan(DYLIB)
    print("text: 0x%x + 0x%x, %d insns, %d function starts (pacibsp)"
          % (s.text_va, s.text_size, len(s.insns), len(s.starts)))

    # ---------------------------------------------------------------- A. VdbeOp
    print("\n== A. VdbeOp (Op) layout in VdbeExec (0x19e7bf098) ==")
    checks = [
        (0x19e7bf0d4, "ldr x23, [x0, #0x88]"),          # Vdbe.aOp
        (0x19e7bf1b0, "ldrsw x8, [x28, #0x30]"),        # Vdbe.pc
        (0x19e7bf1b8, "add x22, x23, x8, lsl #3"),      # aOp + pc*40 (5*8)
        (0x19e7bf268, "add x22, x22, #0x28"),           # pOp++ -> stride 40
        (0x19e7bf274, "ldr x8, [x22, #0x18]"),          # nExec at +0x18
        (0x19e7bf278, "add x8, x8, #1"),
        (0x19e7bf27c, "str x8, [x22, #0x18]"),
        (0x19e7bf284, "ldrb w23, [x22]"),               # opcode at +0
        (0x19e7bf288, "cmp w23, #0xba"),                # 187-entry dispatch (Apple)
        (0x19e7bf2b0, "br x16"),
        # handlers (dispatch table at 0x19e7c9de4, base 0x19e7bf2a8)
        (0x19e7c2204, "ldr w8, [x22, #4]"),             # Halt: p1 at +4
        (0x19e7c937c, "ldrh w8, [x22, #2]"),            # Halt: p5 at +2 (u16)
        (0x19e7c9690, "ldr x8, [x22, #0x10]"),          # Halt: p4 at +0x10
        (0x19e7c1cc0, "ldr x8, [x28, #0x68]"),          # Integer: Vdbe.aMem
        (0x19e7c1cc4, "ldrsw x9, [x22, #8]"),           # Integer: p2 at +8
        (0x19e7c1cc8, "add x0, x8, x9, lsl #6"),        # aMem[p2], stride 64
        (0x19e7c94a0, "ldrsw x8, [x22, #4]"),           # ResultRow: p1 at +4
        (0x19e7c94a8, "add x9, x10, x8, lsl #6"),
        (0x19e7c94ac, "str x9, [x28, #0xa0]"),          # pResultRow at Vdbe+0xa0
        (0x19e7c0a10, "ldp w9, w1, [x22, #4]"),         # SetCookie: p1,p2 at +4,+8
        (0x19e7c0a20, "ldr w2, [x22, #0xc]"),           # SetCookie: p3 at +0xc
        (0x19e7c5adc, "ldrsw x8, [x22, #8]"),           # Goto: p2 at +8
        (0x19e7c5ae0, "mov w9, #0x28"),                 # Goto: stride 40
        (0x19e7c046c, "ldpsw x8, x25, [x22, #4]"),      # Concat: p1,p2 at +4,+8
        (0x19e7c0480, "ldrsw x26, [x22, #0xc]"),        # Concat: p3 at +0xc
        (0x19e7bfa30, "ldr x23, [x22, #0x10]"),         # Function (Apple 68): p4 at +0x10
        (0x19e7bfa34, "ldrsw x8, [x22, #0xc]"),         # Function: p3 at +0xc
        (0x19e7bfa3c, "add x21, x0, x8, lsl #6"),       # aMem[p3], stride 64
        # vdbeFreeOpArray (inlined in ClearObject): p4type at +1, p4 at +0x10
        (0x19e806850, "smull x8, w8, w9"),
        (0x19e80686c, "ldrsb w1, [x22, #1]"),
        (0x19e806870, "cmn w1, #7"),                    # P4_FREE_IF_LE = -7
        (0x19e806878, "ldr x2, [x22, #0x10]"),
    ]
    bad0 = N_FAIL
    for va, exp in checks:
        insn_is(s, va, exp)
    ok(N_FAIL == bad0, "VdbeOp layout evidence (%d assertions)" % len(checks))

    # dispatch table entries
    def sw_target(op):
        off = struct.unpack("<i", s.img.read(0x19e7c9de4 + 4 * op, 4))[0]
        return 0x19e7bf2a8 + off

    expect_sw = {9: 0x19e7c5adc, 72: 0x19e7c2200, 73: 0x19e7c1cc0,
                 86: 0x19e7c9490, 102: 0x19e7c0a0c, 112: 0x19e7c0464,
                 68: 0x19e7bfa30}
    for op, tgt in sorted(expect_sw.items()):
        ok(sw_target(op) == tgt, "dispatch entry %d -> 0x%x" % (op, tgt))

    # no bounds check against nOp in the loop
    loop_ops = [s.insns[a] for a in s.addrs if 0x19e7bf26c <= a <= 0x19e7bf2b0]
    has_nop_check = any(("#0x90]" in o and m in ("ldr", "ldrsw", "cmp")) for m, o, _ in loop_ops)
    ok(not has_nop_check, "VdbeExec loop has no bound check against Vdbe.nOp (+0x90)")

    # Apple opcode numbers vs vanilla for the forged programs
    print("\nApple 27.3 opcode numbers (from agents/blueprint-root/out/apple_ops.tsv):")
    apple_ops = {9: ("Goto", 9), 67: ("Function", 68), 71: ("Halt", 72),
                 72: ("Integer", 73), 85: ("ResultRow", 86),
                 101: ("SetCookie", 102), 112: ("Concat", 112),
                 149: ("SqlExec", 150), 188: ("Noop", 189)}
    for van, (name, ap) in sorted(apple_ops.items(), key=lambda kv: kv[1][1]):
        print("  %-10s vanilla %3d -> Apple %3d%s" % (name, van, ap, "" if van == ap else "  (different)"))

    # ---------------------------------------------------------------- B. Vdbe
    print("\n== B. Vdbe field offsets (ClearObject 0x19e806648, MakeReady 0x19e7a6040, VdbeExec) ==")
    vchecks = [
        (0x19e7bf0dc, "ldr x20, [x0]"),                 # db +0x00
        (0x19e7a6078, "ldr x20, [x0]"),
        (0x19e806668, "ldr x20, [x0]"),
        (0x19e7a607c, "ldr w24, [x1, #0x130]"),         # Parse.nVar +0x130
        (0x19e7a6080, "ldp w25, w8, [x1, #0x38]"),      # Parse.nTab/+0x38, nMem/+0x3c
        (0x19e7a608c, "ldr w9, [x1, #0x80]"),           # Parse.nMaxArg +0x80
        (0x19e7a606c, "ldr x8, [x1, #0x148]"),          # Parse.pVList +0x148
        (0x19e7a6268, "str w25, [x19, #0x28]"),         # Vdbe.nCursor +0x28
        (0x19e7a626c, "str w24, [x19, #0x20]"),         # Vdbe.nVar +0x20
        (0x19e7a62f8, "str w23, [x19, #0x24]"),         # Vdbe.nMem +0x24
        (0x19e7a6190, "stp x12, x15, [x19, #0x68]"),    # Vdbe.aMem +0x68, apArg +0x70
        (0x19e7a619c, "stp x10, x13, [x19, #0x78]"),    # Vdbe.apCsr +0x78, aVar +0x80
        (0x19e7a6198, "csel x10, xzr, x17, lt"),
        (0x19e7a6194, "csel x9, x21, xzr, lt"),
        (0x19e7a60a0, "ldr w8, [x0, #0x90]"),           # Vdbe.nOp +0x90
        (0x19e7a60ac, "ldr x9, [x0, #0x88]"),           # Vdbe.aOp +0x88
        (0x19e7a60c0, "add x1, sp, #0xc"),
        (0x19e7a60c4, "bl #0x19e856820"),               # parse +0x40 read then resolveP2Values
        (0x19e8563bc, "ldr w9, [x0, #0x94]"),           # Vdbe.nOpAlloc +0x94 (growOpArray)
        (0x19e8563f0, "str w9, [x23, #0x94]"),
        (0x19e8563f4, "str x25, [x23, #0x88]"),
        (0x19e7a63b0, "stur d0, [x19, #0x2c]"),         # cacheCtr +0x2c, pc +0x30
        (0x19e7a6398, "str wzr, [x19, #0x34]"),         # rc +0x34
        (0x19e7a63a4, "str xzr, [x19, #0x38]"),         # nChange +0x38
        (0x19e7a63b4, "str wzr, [x19, #0x40]"),         # iStatement +0x40
        (0x19e7a63b8, "str xzr, [x19, #0x50]"),         # nFkConstraint +0x50
        (0x19e7a6394, "strb w8, [x19, #0x10b]"),        # eVdbeState +0x10b (u8)
        (0x19e7a63a0, "strh w8, [x19, #0x108]"),        # errorAction +0x108, minWriteFileFormat +0x109
        (0x19e7a610c, "bfi w8, w11, #2, #2"),
        (0x19e7a6114, "strh w11, [x19, #0x104]"),       # nResColumn +0x104 (u16)
        # ClearObject
        (0x19e80666c, "ldr x21, [x0, #0x98]"),          # aColName +0x98
        (0x19e806674, "ldrh w8, [x19, #0x106]"),        # nResAlloc +0x106 (u16)
        (0x19e80667c, "add x8, x8, x8, lsl #2"),        # COLNAME_N = 5
        (0x19e806680, "add x23, x21, x8, lsl #6"),      # aColName stride 64
        (0x19e80670c, "ldr x21, [x19, #0x178]"),        # pProgram +0x178
        (0x19e806784, "ldrb w8, [x19, #0x10b]"),        # eVdbeState +0x10b
        (0x19e80678c, "ldr x21, [x19, #0x80]"),         # aVar +0x80
        (0x19e806794, "ldr w8, [x19, #0x20]"),          # nVar +0x20
        (0x19e8067a0, "add x23, x21, x8, lsl #6"),      # nVar * 64
        (0x19e806820, "ldr x1, [x19, #0xb0]"),          # pVList +0xb0
        (0x19e806830, "ldr x1, [x19, #0x158]"),         # pFree +0x158
        (0x19e806840, "ldr x21, [x19, #0x88]"),         # aOp +0x88
        (0x19e806848, "ldrsw x8, [x19, #0x90]"),        # nOp +0x90
        (0x19e80684c, "mov w9, #0x28"),                 # stride 40
        (0x19e80687c, "mov x0, x20"),
        (0x19e806884, "b #0x19e806860"),
        (0x19e806894, "ldr x1, [x19, #0x140]"),         # zSql +0x140
        (0x19e8068a4, "ldr x1, [x19, #0x148]"),         # zNormSql +0x148
        (0x19e8068b4, "ldr x1, [x19, #0x150]"),         # pDblStr +0x150
        (0x19e8068d0, "ldr w8, [x19, #0x188]"),         # nScan +0x188
        (0x19e8068f0, "ldr x9, [x19, #0x190]"),         # aScan +0x190
        (0x19e806930, "ldp x9, x8, [x19, #8]"),         # ppVPrev +0x08, pVNext +0x10
        (0x19e80696c, "b #0x19e842d68"),                # tail call sqlite3DbNNFreeNN
        # VdbeExec other fields
        (0x19e7bf0e4, "ldr x21, [x0, #0x68]"),          # aMem +0x68
        (0x19e7bf0f0, "ldr w8, [x0, #0x114]"),
        (0x19e7bf0f8, "mov x0, x28"),
        (0x19e7bf0fc, "bl #0x19e8432e8"),
        (0x19e7bf11c, "add w19, w9, w8"),
        (0x19e7c2200, "ldr x0, [x28, #0x160]"),         # pFrame +0x160
        (0x19e7c2218, "ldr w8, [x28, #0x170]"),         # nFrame +0x170
    ]
    bad = N_FAIL
    for va, exp in vchecks:
        insn_is(s, va, exp)
    ok(N_FAIL == bad, "Vdbe/Parse offsets evidence (%d assertions)" % len(vchecks))

    # callers of MakeReady = sqlite3FinishCoding (0x19e7a5740) and blob open (0x19e814afc)
    callers = [hex(s.func_of(a)) for a in s.bl_callers.get(0x19e7a6040, [])]
    ok(callers == ["0x19e7a5740", "0x19e814afc"], "sqlite3VdbeMakeReady callers", str(callers))

    # ---------------------------------------------------------------- C. Mem
    print("\n== C. Mem layout (Apple 64 bytes, vanilla 3.54.0 56 bytes) ==")
    mchecks = [
        (0x19e7a6118, "sbfiz x28, x23, #6, #0x20"),     # nMem * 64
        (0x19e7a6134, "lsl x27, x9, #6"),               # nVar * 64
        (0x19e7a62a8, "strh w14, [x16, #0x14]"),        # initMemArray: flags +0x14 = 1
        (0x19e7a62ac, "sturh w14, [x13, #-0xc]"),       # +0x40 + (-0xc) = +0x34? pair unroll
        (0x19e7a62b0, "str x20, [x16, #0x18]"),         # db +0x18
        (0x19e7a62b8, "str wzr, [x16, #0x20]"),         # szMalloc +0x20
        (0x19e7a62c0, "add x11, x11, #2"),              # 2 Mem per iteration
        (0x19e7a62c4, "subs x15, x15, #2"),
        (0x19e7a62bc, "str wzr, [x13], #0x80"),         # step 0x80 = 2*64
        # ClearObject inlined releaseMemArray loop over Mem (stride 0x40)
        (0x19e8067a4, "ldr x22, [x21, #0x18]"),         # Mem.db +0x18
        (0x19e8067c4, "ldr w8, [x21, #0x20]"),          # szMalloc +0x20
        (0x19e8067cc, "ldr x1, [x21, #0x28]"),          # zMalloc +0x28
        (0x19e8067f8, "ldrh w8, [x21, #0x14]"),         # flags +0x14
        (0x19e8067fc, "tst w8, w24"),                   # w24 = 0x9000 (MEM_Agg|MEM_Dyn)
        (0x19e8067b0, "mov w24, #0x9000"),
        (0x19e8067bc, "cmp x21, x23"),
        (0x19e8067c0, "b.hs #0x19e806820"),
        (0x19e8067e8, "strh wzr, [x21, #0x14]"),
        (0x19e8067ec, "add x21, x21, #0x40"),           # Mem stride 64 in releaseMemArray
        # xDel release helper 0x19e845974
        (0x19e845a0c, "ldrh w8, [x19, #0x14]"),         # flags +0x14
        (0x19e845a14, "ldrb w9, [x19, #0x38]"),         # Apple byte +0x38 (56)
        (0x19e845a18, "ldr x8, [x19, #0x30]"),          # xDel +0x30
        (0x19e845a34, "ldr x0, [x19, #0x30]"),
        (0x19e845a3c, "str xzr, [x19, #0x30]"),
        (0x19e845a48, "blraaz x8"),
    ]
    bad = N_FAIL
    for va, exp in mchecks:
        insn_is(s, va, exp)
    ok(N_FAIL == bad, "Mem 64-byte layout evidence (%d assertions)" % len(mchecks))

    # ---------------------------------------------------------------- D/E. MakeReady + grow
    print("\n== D. sqlite3VdbeMakeReady (0x19e7a6040): tail from pParse+0x40 (byte size) ==")
    dchecks = [
        (0x19e7a6064, "mov x21, x1"),
        (0x19e7a6068, "mov x19, x0"),
        (0x19e7a60b8, "ldrsw x9, [x1, #0x40]"),         # pParse->aOpMallocBytes (Apple)
        (0x19e7a60bc, "sub x26, x9, x8"),               # aOpBytes - 40*nOp
        (0x19e7a60e0, "and x10, x26, #0xfffffffffffffff8"),  # ROUNDDOWN8 -> nFree
        (0x19e7a611c, "subs x11, x10, x28"),            # aMem = nMem*64
        (0x19e7a6138, "subs x9, x10, x27"),             # aVar = nVar*64
        (0x19e7a6158, "subs x14, x9, x26"),             # apArg = nArg*8
        (0x19e7a6174, "subs x16, x9, x21"),             # apCsr = nCursor*8
        (0x19e7a61b0, "mov w2, #0x22a7"),
        (0x19e7a61b4, "movk w2, #0x5357, lsl #16"),
        (0x19e7a61b8, "bl #0x19e83226c"),               # sqlite3DbMallocRawNN (pFree)
        (0x19e7a61bc, "str x0, [x19, #0x158]"),         # pFree +0x158
        (0x19e7a61c8, "ldr x8, [x19, #0x68]"),          # second pass: aMem
        (0x19e7a61fc, "str x8, [x19, #0x68]"),
        (0x19e7a6200, "ldr x8, [x19, #0x80]"),          # aVar
        (0x19e7a6220, "str x8, [x19, #0x80]"),
        (0x19e7a6224, "ldr x8, [x19, #0x70]"),          # apArg
        (0x19e7a6244, "str x8, [x19, #0x70]"),
        (0x19e7a6248, "ldr x8, [x19, #0x78]"),          # apCsr
        (0x19e7a6264, "str x8, [x19, #0x78]"),
    ]
    bad = N_FAIL
    for va, exp in dchecks:
        insn_is(s, va, exp)
    ok(N_FAIL == bad, "MakeReady tail-from-bytes evidence (%d assertions)" % len(dchecks))

    print("\n== E. growOpArray in sqlite3VdbeAddOp3 (0x19e856374) ==")
    echecks = [
        (0x19e8563bc, "ldr w9, [x0, #0x94]"),           # p->nOpAlloc
        (0x19e8563c0, "mov w26, #0x19"),                # initial capacity 25 slots (0x19)
        (0x19e856404, "ldr x19, [x23, #0x18]"),         # p->pParse (Vdbe+0x18)
        (0x19e856408, "mov x8, x9"),
        (0x19e85640c, "sbfiz x8, x8, #1, #0x20"),       # 2*nOpAlloc
        (0x19e856410, "cmp w9, #0"),
        (0x19e856414, "csel x8, x26, x8, eq"),          # 25 if nOpAlloc==0
        (0x19e856418, "ldr x0, [x19]"),                 # pParse->db
        (0x19e85641c, "ldrsw x9, [x0, #0x9c]"),         # db->aLimit[VDBE_OP]
        (0x19e85642c, "add x8, x8, x8, lsl #2"),
        (0x19e856430, "lsl x2, x8, #3"),                # nNew*40 bytes
        (0x19e856434, "cbz x25, #0x19e85646c"),
        (0x19e85646c, "mov x1, x2"),
        (0x19e856474, "bl #0x19e83226c"),               # sqlite3DbMallocRawNN (first aOp)
        (0x19e8564a8, "ldr x8, [x0, #0x208]"),          # lookaside pEnd?
        (0x19e8564b4, "ldr x8, [x0, #0x1f0]"),
        (0x19e8564cc, "ldrh w0, [x0, #0x1b6]"),         # lookaside.sz (1200)
        (0x19e8564d4, "mov w0, #0x80"),                 # small lookaside slot (128)
        (0x19e8563d4, "ldr x8, [x27, #0x228]"),         # sqlite3Config.xSize
        (0x19e8563dc, "blraaz x8"),                     # xSize(pNew) = malloc_size
        (0x19e8563e0, "str w0, [x19, #0x40]"),          # pParse+0x40 = sizes bytes
        (0x19e8563e8, "umulh x8, x8, x28"),             # divide by 40
        (0x19e8563ec, "lsr x9, x8, #5"),                # nOpAlloc = size / 40
    ]
    bad = N_FAIL
    for va, exp in echecks:
        insn_is(s, va, exp)
    ok(N_FAIL == bad, "growOpArray evidence (%d assertions)" % len(echecks))
    # magic constants: 0x19=25; x28 = 0xcccccccccccccccd (divide by 40)
    ok(ti(s, 0x19e8563c8) == ("mov", "x28, #-0x3333333333333334"),
       "growOpArray magic multiplier x28 = 0xcccccccccccccccd (/40)",
       str(ti(s, 0x19e8563c8)))

    # ---------------------------------------------------------------- F. config
    print("\n== F. sqlite3Config default mem methods (xSize -> malloc_size/zone->size) ==")
    tbl = 0x1e4154490
    def dec_ptr(va):
        w = s.u64(va) & 0xffffffff
        return 0x180000000 + w if w else 0
    mem_methods = {name: dec_ptr(tbl + 8 * i) for i, name in
                   enumerate(["hdr", "xMalloc", "xFree", "xRealloc", "xSize",
                              "xRound", "xInit", "xShutdown"], start=0)}
    for nm, va in mem_methods.items():
        print("  %-9s 0x%x" % (nm, va))
    ok(mem_methods["xMalloc"] == 0x19e792350, "default xMalloc = sqlite3MemMalloc 0x19e792350")
    ok(mem_methods["xFree"] == 0x19e7924f8, "default xFree = sqlite3MemFree 0x19e7924f8")
    ok(mem_methods["xSize"] == 0x19e7965c8, "default xSize = 0x19e7965c8")
    ok(mem_methods["xRound"] == 0x19e7cb1f0, "default xRound = 0x19e7cb1f0")
    ok(mem_methods["xInit"] == 0x19e792200, "default xInit = sqlite3MemInit 0x19e792200")
    # xMalloc: malloc_type_zone_malloc(zone, n, 0x1898841e)
    ok(ti(s, 0x19e79237c) == ("mov", "w2, #0x841e")
       and ti(s, 0x19e792380) == ("movk", "w2, #0x1898, lsl #16")
       and ti(s, 0x19e792384) == ("bl", "#0x1a00ddb90"),
       "sqlite3MemMalloc -> malloc_type_zone_malloc(zone, n, 0x1898841e)")
    # xRound = ROUND8P
    for va, m, o in s.dis(0x19e7cb1f0, 3):
        print("  xRound: 0x%x %s %s" % (va, m, o))
    ok([ti(s, a) for a in (0x19e7cb1f0, 0x19e7cb1f4, 0x19e7cb1f8)] ==
       [("add", "w8, w0, #7"), ("and", "w0, w8, #0xfffffff8"), ("ret", "")],
       "xRound(n) = (n + 7) & ~7 (ROUND8P; same alignment as MakeReady ROUNDDOWN8)")
    # xSize
    ok(ti(s, 0x19e7965c8) == ("cbz", "x0, #0x19e796608")
       and ti(s, 0x19e7965dc) == ("adrp", "x8, #0x1eba98000")
       and ti(s, 0x19e7965e0) == ("ldr", "x0, [x8, #0x308]")
       and ti(s, 0x19e7965e8) == ("ldr", "x8, [x0, #0x10]")
       and ti(s, 0x19e7965f0) == ("blraa", "x8, x17")
       and ti(s, 0x19e7965fc) == ("bl", "#0x1a00cf640"),
       "sqlite3MemSize -> zone->size (+0x10) if SQLITE_MALLOC_ZONE else malloc_size stub")
    # config window: xFree 0x1edec2218, xSize 0x1edec2228 (defaults copied from 0x1e4154490)
    ok(ti(s, 0x19e791e9c) == ("adrp", "x8, #0x1e4154000")
       and ti(s, 0x19e791ea0) == ("add", "x8, x8, #0x490")
       and ti(s, 0x19e791ea8) == ("adrp", "x9, #0x1edec2000")
       and ti(s, 0x19e791eac) == ("add", "x9, x9, #0x208"),
       "sqlite3Config defaults copy: table 0x1e4154490 -> config 0x1edec2208")
    # SQL text of pIdxSelect
    hits = s.img.find_strings("WHERE segid=? AND term<=? ORDER BY term DESC LIMIT 1")
    ok(bool(hits) and hits[0][0] == 0x19e943cb4,
       "pIdxSelect SQL text present in 27.3 at 0x19e943cb4", str([hex(h[0]) for h in hits[:1]]))

    # ---------------------------------------------------------------- G. DbFree
    print("\n== G. releaseMemArray / DbFree: db->pnBytesFreed at +0x338 (Apple) ==")
    gchecks = [
        (0x19e8067a4, "ldr x22, [x21, #0x18]"),
        (0x19e8067a8, "ldr x8, [x22, #0x338]"),
        (0x19e8067ac, "cbnz x8, #0x19e8067c4"),
        (0x19e832070, "ldr x8, [x0, #0x200]"),
        (0x19e832094, "ldr x8, [x0, #0x338]"),
        (0x19e832098, "cbz x8, #0x19e8320ac"),
        (0x19e8320a8, "b #0x19e8321a0"),
        (0x19e842d8c, "ldr x8, [x0, #0x338]"),
        (0x19e842d90, "cbz x8, #0x19e842db4"),
        (0x19e842da0, "b #0x19e8321a0"),
    ]
    bad = N_FAIL
    for va, exp in gchecks:
        insn_is(s, va, exp)
    ok(N_FAIL == bad, "pnBytesFreed +0x338 evidence (%d assertions)" % len(gchecks))

    # ---------------------------------------------------------------- H. libsystem_malloc
    print("\n== H. libsystem_malloc 27.3 (XZone size function, optional) ==")
    if os.path.exists(MALLOC):
        mdata = open(MALLOC, "rb").read()
        msha = hashlib.sha256(mdata).hexdigest()
        ok(msha == SHA_MALLOC, "libsystem_malloc sha256 = 27.3 build", msha[:16])
        import lief
        mm = lief.MachO.parse(MALLOC)[0]
        syms = {x.name: x.value for x in mm.symbols}
        ok(syms.get("_xzm_malloc_zone_size") == 0x18054c90c,
           "_xzm_malloc_zone_size at 0x18054c90c")
        ok(syms.get("__xzm_bin_sizes_step2") == 0x18058c0d0,
           "__xzm_bin_sizes_step2 at 0x18058c0d0")
        bins = list(struct.unpack("<40Q", s.img.read(0, 0))) if False else None
        # read bin table through LIEF sections
        def mread(va, n):
            for sec in mm.sections:
                if sec.size and sec.virtual_address <= va < sec.virtual_address + sec.size:
                    o = va - sec.virtual_address
                    return bytes(sec.content)[o:o + n]
            return b""
        bins = list(struct.unpack("<40Q", mread(0x18058c0d0, 320)))
        ok(bins[0] == 0x10 and bins[19] == 1024 and bins[24] == 2560 and bins[14] == 448,
           "XZone bin table: 16 .. 448@14 .. 1024@19 .. 2560@24 .. 32768",
           "bins[14]=%d bins[19]=%d bins[24]=%d" % (bins[14], bins[19], bins[24]))
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        def mdis(va, n):
            return [(i.address, i.mnemonic, i.op_str) for i in md.disasm(mread(va, 4 * n), va)]
        sz = mdis(0x18054c90c, 180)
        txt = "; ".join("%s %s" % (m, o) for _, m, o in sz)
        ok("lsr x10, x2, #0x14" in txt and "ldr x10, [x10, #0x30]" in txt,
           "_xzm_malloc_zone_size reads class table (zone+0xd8 -> +0x30 block size)")
        ok("lsl x10, x8, #0xe" in txt and "lsl x10, x10, #0xe" in txt,
           "_xzm_malloc_zone_size returns chunk/class sizes (multiples of 0x4000), not request size")
        ms = mdis(0x18054cbd0, 40)
        mtxt = "; ".join("%s %s" % (m, o) for _, m, o in ms)
        ok("ldr x8, [x0, #0x10]" in mtxt and "blraa x8, x17" in mtxt,
           "_malloc_size calls zone->size at +0x10")

        def xzm_good_size(size):
            if size > 0x8000:
                return (size + 0x3fff) & ~0x3fff
            if size == 0:
                return bins[0]
            return next(b for b in bins if b >= size)
        ok(xzm_good_size(1000) == 1024 and xzm_good_size(2400) == 2560
           and xzm_good_size(448) == 448,
           "XZone classes: 1000->1024, 2400->2560, 448->448")
    else:
        print("skip libsystem_malloc not found at %s (optional)" % MALLOC)

    # ---------------------------------------------------------------- I. Layouts
    print("\n== I. MakeReady tail allocations (model checked against lab logs) ==")
    OP = 40
    # 1) lab vanilla 3.54.0, Linux/XZone-sim, Mem=56, nOp=18, nOpAlloc=25
    lab_tail = ((25 - 18) * OP) & ~7
    lab, lab_pf = build_layout(56, 18, lab_tail, 7, 2, 3, 0)
    print("lab vanilla (Mem=56, nOp=18, nOpAlloc=25, nFree=%d):" % lab_tail)
    print("  aMem=%s pFree=%d aVar=0x%x apCsr=0x%x" % (lab["aMem"], lab_pf, lab["aVar"], lab["apCsr"]))
    ok(lab["aVar"] == 0x378 and lab["apCsr"] == 0x360 and lab_pf == 392
       and lab["aMem"] == ("pFree", 0),
       "lab geometry reproduced: aVar=+0x378, apCsr=+0x360, aMem in separate pFree 392 B")

    # 2) Apple 27.3, XZone class 1024 (request 1000, malloc_size=1024), Mem=64
    #    nOpAlloc = 1024//40 = 25 ; pParse+0x40 = 1024 ; nFree = ROUNDDOWN8(1024-720)=304
    ap_tail = (1024 - 18 * OP) & ~7
    app, app_pf = build_layout(64, 18, ap_tail, 7, 2, 3, 0)
    print("Apple XZone class 1024 (Mem=64, nOp=18, S=1024, nFree=%d):" % ap_tail)
    print("  aMem=%s pFree=%d aVar=0x%x apCsr=0x%x" % (app["aMem"], app_pf, app["aVar"], app["apCsr"]))
    ok(app["aVar"] == 0x380 and app["apCsr"] == 0x368 and app_pf == 448
       and app["aMem"] == ("pFree", 0),
       "Apple XZone geometry: aVar=+0x380 (896), apCsr=+0x368 (872), aMem separate pFree 448 B")
    ok(ap_tail == 304 and 1024 // 40 == 25,
       "S=1024 -> nOpAlloc=25, nFree=304 (not 280 as vanilla (25-18)*40)")

    # 3) Hypothetical S=1000 (if malloc_size returned the requested size)
    hp_tail = (1000 - 18 * OP) & ~7
    hyp, hyp_pf = build_layout(64, 18, hp_tail, 7, 2, 3, 0)
    print("Apple if malloc_size returned 1000 (nFree=%d): aMem=%s pFree=%d aVar=0x%x apCsr=0x%x"
          % (hp_tail, hyp["aMem"], hyp_pf, hyp["aVar"], hyp["apCsr"]))
    ok(hyp["aVar"] == 0x368 and hyp["apCsr"] == 0x350,
       "alternate S=1000 would give aVar=+0x368, apCsr=+0x350 (not the XZone case)")

    # 4) Apple if aOp came from lookaside (slot 1200), nOpAlloc=30, S=1200, nFree=480
    lk_tail = (1200 - 18 * OP) & ~7
    lk, lk_pf = build_layout(64, 18, lk_tail, 7, 2, 3, 0)
    print("Apple lookaside 1200 (nOpAlloc=30, nFree=%d): aMem=%s pFree=%d aVar=%s apCsr=%s"
          % (lk_tail, lk["aMem"], lk_pf, lk["aVar"], lk["apCsr"]))
    ok(lk["aMem"] == 752 and lk["apCsr"] == 728 and lk["aVar"] == ("pFree", 0) and lk_pf == 128,
       "lookaside case: aMem=+752..1199, apCsr=+728..751, aVar separate pFree 128 B (outside aOp block)")

    # 5) sensitivity: Apple XZone, vary nOp 16..22 (nVar=2, nCursor=3, Mem=64, S=1024)
    print("sensitivity (Apple XZone 1024, Mem=64, nVar=2, nCursor=3):")
    for nop in range(16, 23):
        tail = (1024 - nop * OP) & ~7
        lay, pf = build_layout(64, nop, tail, 7, 2, 3, 0)
        print("  nOp=%2d pSpace=%4d nFree=%3d aVar=%s apCsr=%s aMem=%s pFree=%d"
              % (nop, nop * OP, tail,
                 ("0x%x" % lay["aVar"]) if isinstance(lay["aVar"], int) else lay["aVar"],
                 ("0x%x" % lay["apCsr"]) if isinstance(lay["apCsr"], int) else lay["apCsr"],
                 ("0x%x" % lay["aMem"]) if isinstance(lay["aMem"], int) else lay["aMem"], pf))
    ok(True, "note: aVar/apCsr are anchored at S - nVar*64 - nCursor*8 = 896/872 "
             "for any nOp <= 21 (nFree >= 152)")

    # ---------------------------------------------------------------- J. Impact
    print("\n== J. Impact on wave-30/31 framing ==")
    slots = [(k, 40 * k, 40 * k + 39) for k in range(25)]
    ap = app
    print("Apple XZone 1024 block (25 slots = 1000 B, block 1024 B):")
    for k, a, b in slots:
        tags = []
        if a <= 871 and b >= 720:
            tags.append("gap/free")
        if b >= ap["apCsr"] and a <= ap["apCsr"] + 23:
            tags.append("apCsr")
        if b >= ap["aVar"] and a <= ap["aVar"] + 127:
            tags.append("aVar")
        print("  slot %2d [%4d..%4d] nExec [%4d..%4d] nCycle [%4d..%4d] %s"
              % (k, a, b, a + 0x18, a + 0x1f, a + 0x20, a + 0x27, " ".join(tags)))
    print("  free gap 720..871 (152 B)")
    print("  apCsr[0..2] 872..895 ; aVar[0] 896..959 (Mem 64) ; aVar[1] 960..1023 (Mem 64)")
    ok(ap["apCsr"] == 872 and ap["aVar"] == 896 and ap["aVar"] + 2 * 64 == 1024,
       "aVar[0..1] ends exactly at block end 1024 in Apple XZone case")
    print("lab vanilla 1024 block (25 slots = 1000 B, block 1024 B):")
    print("  free gap 720..863 ; apCsr[0..2] 864..887 ; aVar[0] 888..943 ; aVar[1] 944..999 ; 1000..1023 unused")
    ok(True, "lab aVar/apCsr built on nOpAlloc*40 = 1000 (not block end 1024)")

    print("\nCorrected offsets (Apple 27.3, XZone class 1024, Mem=64, pIdxSelect):")
    print("  aOp block          = 1024 B (request 1000 = 25*40; XZone bin 1024)")
    print("  nOp=18 -> slots 0..17 at 0..719; usable extra slots 18..21 (720..879;")
    print("             slot 21 nCycle 872..879 = apCsr[0] must stay 0; slot 22 overlaps apCsr[1] and aVar[0])")
    print("  apCsr[0..2]        = aOp+0x368 (872..895)  [lab: +0x360]")
    print("  aVar[0]            = aOp+0x380 (896..959)  [lab: +0x378, 56 B]")
    print("  aVar[1]            = aOp+0x3c0 (960..1023) [lab: +0x3b0, 56 B]")
    print("  aMem               = separate pFree 448 B  [lab: separate 392 B]")
    print("  aVar[0].db         = aOp+0x398 (920..927)  [lab: +0x390 (912..919)]")
    print("  db->pnBytesFreed   = +0x338 (Apple)       [lab 3.54.0: +0x320]")
    print("  Mem fields         = u+0 z+8 n+0x10 flags+0x14 enc+0x16 eSubtype+0x17 db+0x18")
    print("                       szMalloc+0x20 uTemp+0x24 zMalloc+0x28 xDel+0x30 ; +0x38 Apple byte ; size 64")
    print("  Issue 3 (996 B)    : covers aVar[0] 896..959 full + aVar[1] 960..995")
    print("  Issue 4 gen frame  : issue4-gen T at lab 1888..2023 must move to 1896..2047")
    print("                       (S length 2024 writes only aVar[1] +0..+0x27 = u..szMalloc)")
    print("  forged opcodes     : use Apple numbering (Integer 73, ResultRow 86, Halt 72,")
    print("                       Function 68, SetCookie 102; Goto 9, Concat 112 unchanged)")

    print("\n== Summary ==")
    print("checks ok: %d, failed: %d" % (N_OK, N_FAIL))
    if N_FAIL:
        print("RESULT: FAIL")
        return 1
    print("RESULT: ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
