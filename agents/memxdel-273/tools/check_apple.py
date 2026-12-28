#!/usr/bin/env python3
"""check_apple.py - static assertions on libsqlite3.dylib (iOS 27.3, 3.54.0 aapl):
Mem layout (64 o), aColName allocation (sqlite3VdbeSetNumCols), the two Mem.xDel
call sites and their PAC form (blraaz), the release chain, the Apple tail byte.

Run: /tmp/nb-ios-venv/bin/python tools/check_apple.py
Exit 0 iff every assertion holds.  Static only; no device.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "ios-sqlite", "tools"))
from disasm_libsqlite import Image  # noqa: E402

LIB = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")
SHA = "9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e"

# (va, mnemonic, op_str substring) - exact instruction text is asserted by substring.
ASSERTS = [
    # --- sqlite3VdbeSetNumCols (0x19e7bdc74): aColName = nResColumn * COLNAME_N(5) * 64
    (0x19e7bdcac, "add", "lsl #2"),              # nResAlloc*5
    (0x19e7bdcb0, "add", "lsl #6"),              # end = aColName + n*64
    (0x19e7bdcc8, "add", "x22, x22, #0x40"),     # release loop stride 64
    (0x19e7bdcc0, "mov", "w25, #0x9000"),        # MEM_Agg|MEM_Dyn mask
    (0x19e7bdd0c, "tst", "w8, w25"),
    (0x19e7bdcf4, "bl", "0x19e845920"),          # sqlite3VdbeMemRelease
    (0x19e7bdd0c, "tst", ""),
    (0x19e7bdd40, "add", "w20, w20, lsl #2"),    # nResColumn*5
    (0x19e7bdd4c, "sbfiz", "#6"),                # x1 = (nResColumn*5) << 6
    (0x19e7bdd64, "bl", "0x19e83226c"),          # sqlite3DbMallocRawNN
    (0x19e7bdd68, "str", "[x21, #0x98]"),        # Vdbe.aColName
    (0x19e7bdda0, "add", "lsl #6"),              # init loop stride 64
    (0x19e7bdddc, "strh", "[x0, #0x14]"),        # flags = MEM_Null (0x14)
    (0x19e7bdde0, "str", "[x0, #0x18]"),         # db (0x18)
    (0x19e7bdde4, "str", "[x0, #0x20]"),         # szMalloc = 0 (0x20)
    (0x19e7bdde8, "add", "x0, x0, #0x40"),       # stride 64
    # --- sqlite3VdbeMemRelease (0x19e845920) -> release helper
    (0x19e845938, "mov", "w9, #0x9000"),
    (0x19e84593c, "tst", "w8, w9"),
    (0x19e845948, "bl", "0x19e845974"),
    (0x19e845964, "str", "[x19, #8]"),
    # --- release helper (0x19e845974): Finalize inlined (64-byte copy) + xDel
    (0x19e84598c, "ldrsh", "[x0, #0x14]"),
    (0x19e8459e0, "blraaz", "x8"),               # pFunc->xFinalize(&ctx)
    (0x19e8459fc, "ldp", "[sp]"),
    (0x19e845a00, "stp", "[x19]"),
    (0x19e845a04, "ldp", "[sp, #0x20]"),
    (0x19e845a08, "stp", "[x19, #0x20]"),        # 64 bytes copied (32 + 32)
    (0x19e845a0c, "ldrh", "[x19, #0x14]"),
    (0x19e845a10, "tbz", "#0xc"),                # MEM_Dyn (0x1000) test
    (0x19e845a14, "ldrb", "[x19, #0x38]"),       # Apple tail byte 56
    (0x19e845a18, "ldr", "[x19, #0x30]"),        # xDel
    (0x19e845a2c, "mov", "x0, x8"),
    (0x19e845a30, "blraa", "x10, x9"),           # wrapper path (byte56 != 0)
    (0x19e845a44, "ldr", "[x19, #8]"),           # x0 = Mem.z
    (0x19e845a48, "blraaz", "x8"),               # xDel(Mem.z), zero diversifier
    (0x19e845a4c, "mov", "w8, #1"),
    (0x19e845a50, "strh", "[x19, #0x14]"),       # flags = MEM_Null
    # --- sqlite3VdbeMemGrow (0x19e7bde10): second xDel site
    (0x19e7bde30, "ldr", "[x0, #0x20]"),         # szMalloc
    (0x19e7bdf44, "ldrh", "[x19, #0x14]"),
    (0x19e7bdf48, "tbz", "#0xc"),                # MEM_Dyn test
    (0x19e7bdf4c, "ldrb", "[x19, #0x38]"),       # Apple tail byte 56
    (0x19e7bdf50, "ldr", "[x19, #0x30]"),        # xDel
    (0x19e7bdf60, "ldr", "[x9, #0x10]!"),        # wrapper path
    (0x19e7bdf68, "blraa", "x10, x9"),
    (0x19e7bdf78, "ldr", "[x19, #8]"),
    (0x19e7bdf7c, "blraaz", "x8"),               # xDel(Mem.z)
    (0x19e7bdf88, "str", "[x19, #8]"),           # z = zMalloc
    (0x19e7bdf90, "and", "#0xffff8fff"),         # clear MEM_Dyn|...
    # --- Mem array stride 64 in a Vdbe aMem (caller, 0x19e7c08c4)
    (0x19e7c08c4, "add", "lsl #6"),
    (0x19e7c08cc, "ldrh", "[x21, #0x14]"),
    (0x19e7c08d4, "tst", "w8, w9"),
    (0x19e7c08e0, "bl", "0x19e845974"),
]


def main():
    data = open(LIB, "rb").read()
    import hashlib
    got = hashlib.sha256(data).hexdigest()
    assert got == SHA, "unexpected libsqlite3 sha256 %s" % got
    img = Image(LIB)
    ok = fail = 0
    for va, mn, sub in ASSERTS:
        ins = list(img.dis_stream(va, va + 4))
        a, m, o = (ins[0].address, ins[0].mnemonic, ins[0].op_str) if ins and not isinstance(ins[0], tuple) else ins[0]
        good = (a == va and m == mn and sub in o)
        print("%s %#x: %-7s %-32s (attendu %s '%s')" % ("ok  " if good else "FAIL", va, m, o, mn, sub))
        if good:
            ok += 1
        else:
            fail += 1
    # functions present in LC_FUNCTION_STARTS
    for st in (0x19e7bdc74, 0x19e7bde10, 0x19e845920, 0x19e845974):
        good = st in set(img.starts)
        print("%s function start %#x" % ("ok  " if good else "FAIL", st))
        ok, fail = (ok + 1, fail) if good else (ok, fail + 1)
    # aColName size for a 2-column statement = 10 * 64 = 640 (the public "640 class")
    print("aColName(n=2) = 2*5*64 = %d bytes ; aColName(n=1) = %d" % (2 * 5 * 64, 1 * 5 * 64))
    print("checks: %d ok, %d FAIL" % (ok, fail))
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
