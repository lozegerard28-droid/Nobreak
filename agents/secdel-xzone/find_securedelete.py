#!/usr/bin/env python3
"""find_securedelete.py - locate fts5FlushSecureDelete / fts5DoSecureDelete in
Apple libsqlite3.dylib 27.3 (arm64e) by string xref + call graph.

Usage: /tmp/nb-ios-venv/bin/python find_securedelete.py [dylib]
"""
import sys
import lief
from capstone import *

PATH = sys.argv[1] if len(sys.argv) > 1 else "/tmp/nb-ios-sqlite/out/libsqlite3.dylib"
STR = b"REPLACE INTO %Q.'%q_config' VALUES ('version', %d)"

bin_ = lief.MachO.parse(PATH).at(0)
sections = {s.name: s for s in bin_.sections if s.type != lief.MachO.Section.TYPE.ZEROFILL}
text = sections["__text"]
code = bytes(text.content)
base = text.virtual_address

# find string
found = []
for name, s in sections.items():
    if not s.size:
        continue
    try:
        data = bytes(s.content)
    except Exception:
        continue
    i = data.find(STR)
    while i >= 0:
        found.append((name, s.virtual_address + i, i))
        i = data.find(STR, i + 1)
print("string xref candidates (section, VA, off):", [hex(x[1]) for x in found])
str_vas = set(x[1] for x in found)

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
ins = []
for off in range(0, len(code), 4):
    got = list(md.disasm(code[off:off + 4], base + off))
    if got:
        ins.append((got[0].address, got[0].mnemonic, got[0].op_str))
    else:
        ins.append((base + off, "(inv)", ""))
print("decoded", len(ins), "instructions, __text VA 0x%x..0x%x" % (base, base + len(code)))

# ADRP + ADD xrefs to the string(s)
adrp = {}
xrefs = []
for idx, (a, m, o) in enumerate(ins):
    if m == "adrp":
        try:
            reg, imm = [x.strip() for x in o.split(",")]
            adrp[reg] = int(imm, 0)
        except Exception:
            pass
    elif m == "add":
        parts = [x.strip() for x in o.split(",")]
        if len(parts) == 3 and parts[1] in adrp and parts[2].startswith("#"):
            tgt = adrp[parts[1]] + int(parts[2][1:], 0)
            if tgt in str_vas:
                xrefs.append((idx, a, parts[0], tgt))
print("xrefs to string:")
for idx, a, reg, tgt in xrefs:
    print("  0x%x (idx %d) -> 0x%x" % (a, idx, tgt))
    for k in range(max(0, idx - 12), min(len(ins), idx + 6)):
        print("    0x%x %-8s %s" % ins[k])

# function start heuristic: scan back for the prologue (stp x29, x30 ...) - just print
# the 60 instructions before the xref to see the function body start.
if xrefs:
    idx0 = xrefs[0][0]
    print("\n-- 80 instructions before first xref (raw) --")
    for k in range(max(0, idx0 - 80), idx0 - 11):
        print("  0x%x %-8s %s" % ins[k])
    print("\n-- 160 instructions after first xref (calls) --")
    for k in range(idx0, min(len(ins), idx0 + 220)):
        a, m, o = ins[k]
        if m in ("bl", "b", "ret", "retab", "blr"):
            print("  0x%x %-8s %s" % (a, m, o))
