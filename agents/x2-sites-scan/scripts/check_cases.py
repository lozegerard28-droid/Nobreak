#!/usr/bin/env python3
"""check_cases.py - assertive disassembly checks for the cases cited in RAPPORT.md.
Writes out/verified_cases.txt; exit 1 on any failed assertion."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from lookup import Lookup
L = Lookup()
OUT = os.path.join(os.path.dirname(HERE), "out")
lines = []; fails = [0]

def img_for(va):
    for nm, im in L.imgs.items():
        if im.text_va is not None and im.text_va <= va < im.text_hi: return im
    return None

def seq(va, n):
    im = img_for(va)
    assert im is not None, hex(va)
    out = im.dis_stream(va, va + 4*n)
    return [(a, mn, ops) for (a, mn, ops) in out][:n]

def check(name, va, expects):
    got = seq(va, len(expects))
    ok = True; rows = []
    for (a, mn, ops), (emn, eops) in zip(got, expects):
        m = (mn == emn and (eops is None or eops in ops))
        if not m: ok = False
        rows.append("  0x%x  %-8s %-40s %s" % (a, mn, ops, "OK" if m else "MISMATCH (want %s %s)" % (emn, eops)))
    lines.append("[%s] %s @0x%x" % ("PASS" if ok else "FAIL", name, va))
    lines.extend(rows)
    if not ok: fails[0] += 1

# 1. known STR-pointer stores (already in sqllog-static)
check("_storePointerAt: *(u64*)(x0 + 8*x1) = x2 (STR)", 0x180ae4748, [("str", "x2, [x0, x1, lsl #3]"), ("ret", None)])
check("_tls_handshake_ready_callback: w1!=0 -> *(u32*)(x0+0x4c)=w2 (low32 STR)", 0x1895e4418,
      [("cbz", "w1"), ("str", "[x0, #0x4c]"), ("ret", None), ("str", "[x0, #0x48]"), ("cbz", "w2"), ("mov", None), ("b", None), ("mov", None), ("str", "[x0, #0x50]"), ("ret", None)])
# 2. IOKit dispatchers (form C and neighbour)
check("___IOUSBDeviceDataRelease: fn2([A0+0x20], [A0+0x30], fn2, 1)", 0x18f3b81c8,
      [("ldp", "x8, x2, [x0, #0x20]"), ("ldr", "x1, [x0, #0x30]"), ("mov", "x0, x8"), ("braaz", "x2")])
check("___IOHIDNotificationExtFinalize: fn([A0+0x38], [A0+0x40], A0, 1)", 0x18f39a10c, [("pacibsp", None), ("sub", None), ("stp", None), ("stp", None), ("add", None), ("mov", "x19, x0"), ("ldr", "x8, [x0, #0x30]"), ("cbz", "x8"), ("ldp", "x0, x1, [x19, #0x38]"), ("mov", "x2, x19"), ("blraaz", "x8")])
# 3. file-open-ish target: path never comes from x2
check("_fileOpen: strb 1,[x2(STR)] then ldr x0,[x3] -> SIGSEGV when x3=1", 0x1806deea0,
      [("pacibsp", None), ("stp", None), ("stp", None), ("stp", None), ("stp", None), ("stp", None), ("add", None), ("sub", None), ("mov", "x20, x3"), ("mov", "x25, x2"), ("mov", "x19, x1"), ("mov", "x21, x0"), ("adrp", None), ("ldr", None), ("ldr", None), ("stur", None), ("bl", None), ("mov", None), ("bl", None), ("mov", None), ("cmp", None), ("cset", None), ("mov", "w8, #1"), ("strb", "w8, [x25]"), ("ldr", "x0, [x20]")])
# 4. string consumers (read zExpanded as data, not path)
check("_CFStringEncodingPrecomposeLatinCharacter: x1=count (cmp x1,#1), x0=UniChar*", 0x180733b38,
      [("pacibsp", None), ("stp", None), ("stp", None), ("stp", None), ("stp", None), ("stp", None), ("add", None), ("cmp", "x1, #1"), ("b.lt", None), ("mov", "x20, x2"), ("mov", "x22, x0"), ("ldrh", "w19, [x0]")])
check("__IOHIDStringAppendIndendationAndFormat: x1=count (loop), not a format", 0x18f39df34,
      [("pacibsp", None), ("sub", None), ("stp", None), ("stp", None), ("stp", None), ("add", None), ("mov", "x19, x2"), ("mov", "x20, x0"), ("add", None), ("str", None), ("cbz", "w1"), ("mov", "x21, x1"), ("adrp", None), ("add", None), ("mov", "x0, x20"), ("mov", "x1, x22"), ("bl", None), ("subs", "w21, w21, #1"), ("b.ne", None)])
check("_SecKeyRSAVerifyAdaptorCopyResult: x1 kept as data pointer, passed to _SecKeyRunAlgorithmAndCopyResult", 0x1895c5954,
      [("pacibsp", None), ("stp", None), ("stp", None), ("stp", None), ("add", None), ("mov", "x20, x2"), ("mov", "x21, x1"), ("mov", "x22, x0"), ("bl", None), ("mov", "x19, x0"), ("mov", "w8, #3"), ("str", None), ("ldr", "x0, [x22, #0x10]"), ("adrp", None), ("add", None), ("bl", None), ("mov", "x0, x22"), ("mov", "x1, x21"), ("mov", "x2, #0"), ("mov", "x3, x20"), ("bl", None)])
# 5. incidental 4-arg target: u32 decrement at [A0+0x4c] when x2 != 0
check("0x19e832e78: cbz x2; *(u32*)(x0+0x4c) -= 1; return 0", 0x19e832e78,
      [("cbz", "x2"), ("ldr", "w8, [x0, #0x4c]"), ("sub", "w8, w8, #1"), ("str", "w8, [x0, #0x4c]"), ("mov", "w0, #0"), ("ret", None)])
# 6. 0x19e83e8bc: zeroes 24 bytes at [x2] (STR buffer) on entry
check("0x19e83e8bc: stp xzr,xzr,[x2]; str xzr,[x2,#0x10] (24 zero bytes into zExpanded)", 0x19e83e8bc,
      [("pacibsp", None), ("sub", None), ("stp", None), ("stp", None), ("stp", None), ("stp", None), ("stp", None), ("stp", None), ("add", None), ("mov", "x20, x4"), ("mov", "x21, x3"), ("mov", "x19, x2"), ("stp", "xzr, xzr, [x2]"), ("str", "xzr, [x2, #0x10]")])
open(os.path.join(OUT, "verified_cases.txt"), "w").write("\n".join(lines) + "\n")
print("\n".join(l for l in lines if l.startswith("[")))
print("fails=%d" % fails[0])
sys.exit(1 if fails[0] else 0)
