#!/usr/bin/env python3
"""pac_check_273.py - static PAC check on libsqlite3.dylib iOS 27.3 (arm64e).

Question: is MemPage.xParseCell (offset 0x80) / xCellSize (0x78) called with
PAC authentication, and does libsqlite3 contain any unauthenticated call?
Reads /tmp/ios-sqlite/out/libsqlite3.dylib (sha256 9e269802..., base
0x19e790000) and prints: branch mnemonic histogram, every indirect branch whose
target was loaded from [reg, #0x80] (xParseCell) or #0x78 (xCellSize), and
plain `blr` sites with a prior load.

Run: /tmp/ios-sqlite-venv/bin/python pac_check_273.py > pac_xparsecell_273.txt
"""
import sys
from collections import Counter
import lief
from capstone import *

PATH = "/tmp/ios-sqlite/out/libsqlite3.dylib"
bin_ = lief.MachO.parse(PATH).at(0)
text = [s for s in bin_.sections if s.name == "__text"][0]
code = text.content
base = text.virtual_address
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
ins = []
for off in range(0, len(code), 4):
    got = list(md.disasm(code[off:off + 4], base + off))
    if got:
        ins.append((got[0].address, got[0].mnemonic, got[0].op_str))
    else:
        ins.append((base + off, "(inv)", ""))

BR = ("blraaz", "blraa", "blrabz", "blrab", "braaz", "braa", "brabz", "brab",
      "blr", "br", "retab", "retaa")
print("== branch histogram (__text, %d decoded words) ==" % len(ins))
print(dict(Counter(x[1] for x in ins if x[1] in BR)))


def sites(off_hex, off_dec):
    out = []
    for i, (a, m, o) in enumerate(ins):
        if m in BR:
            tgt = o.replace(" ", "").split(",")[0]
            for j in range(i - 1, max(0, i - 14), -1):
                pa, pm, po = ins[j]
                po2 = po.replace(" ", "")
                if pm in ("ldr", "ldur") and po2.startswith(tgt + ",") and (
                        "#" + off_hex + "]" in po2 or "#" + str(off_dec) + "]" in po2):
                    out.append((a, m, tgt, pa, po, i))
                    break
    return out


for off_hex, off_dec, name in (("0x80", 128, "xParseCell"), ("0x78", 120, "xCellSize")):
    s = sites(off_hex, off_dec)
    auth = [x for x in s if x[1] in ("blraaz", "blraa", "blrabz", "blrab", "braaz", "braa", "brabz", "brab")]
    plain = [x for x in s if x[1] in ("blr", "br")]
    print("\n== %s (+%s): %d sites, authenticated=%d, plain=%d ==" % (name, off_hex, len(s), len(auth), len(plain)))
    for a, m, tgt, pa, po, i in s:
        print("site 0x%x %-7s %-3s <- 0x%x %s" % (a, m, tgt, pa, po))
        for k in range(max(0, i - 4), min(len(ins), i + 1)):
            print("     0x%x %-7s %s" % ins[k])

plain_ldr = []
for idx, (a, m, o) in enumerate(ins):
    if m in ("blr", "br"):
        tgt = o.replace(" ", "")
        for j in range(idx - 1, max(0, idx - 12), -1):
            pa, pm, po = ins[j]
            if pm in ("ldr", "ldur") and po.replace(" ", "").startswith(tgt + ","):
                plain_ldr.append((a, m, o, pa, po))
                break
print("\nplain blr/br sites: %d; with a prior load of the target register: %d"
      % (sum(1 for x in ins if x[1] in ("blr", "br")), len(plain_ldr)))
for r in plain_ldr:
    print("  0x%x %s %s <- 0x%x %s" % r)
