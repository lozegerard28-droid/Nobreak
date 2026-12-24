#!/usr/bin/env python3
"""find_xrefs.py - robust xref search for a string VA in libsqlite3 27.3."""
import sys, struct
import lief
from capstone import *

PATH = sys.argv[1] if len(sys.argv) > 1 else "/tmp/nb-ios-sqlite/out/libsqlite3.dylib"
TARGET = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x19e943b99
STR = b"REPLACE INTO %Q.'%q_config' VALUES ('version', %d)"

bin_ = lief.MachO.parse(PATH).at(0)
sections = {s.name: s for s in bin_.sections if s.type != lief.MachO.Section.TYPE.ZEROFILL}
text = sections["__text"]
code = bytes(text.content)
base = text.virtual_address

# 1) raw 8-byte pointer occurrences in all sections
for name, s in sections.items():
    try:
        data = bytes(s.content)
    except Exception:
        continue
    needle = struct.pack("<Q", TARGET)
    i = data.find(needle)
    while i >= 0:
        print("raw ptr to 0x%x at %s VA 0x%x" % (TARGET, name, s.virtual_address + i))
        i = data.find(needle, i + 1)

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
ins = []
for off in range(0, len(code), 4):
    got = list(md.disasm(code[off:off + 4], base + off))
    ins.append((got[0].address, got[0].mnemonic, got[0].op_str) if got else (base + off, "(inv)", ""))

lo, hi = TARGET, TARGET + len(STR)
print("scanning for adrp+add/ldr -> [0x%x, 0x%x)" % (lo, hi))
hits = []
for idx, (a, m, o) in enumerate(ins):
    if m != "adrp":
        continue
    parts = [x.strip() for x in o.split(",")]
    if len(parts) != 2:
        continue
    reg, page = parts[0], int(parts[1].lstrip("#"), 0) if parts[1].startswith("#") else None
    if page is None:
        continue
    for k in range(idx + 1, min(len(ins), idx + 8)):
        a2, m2, o2 = ins[k]
        if m2 not in ("add", "ldr"):
            continue
        p2 = [x.strip() for x in o2.split(",")]
        if len(p2) == 3 and p2[0] in ("x", "w") or True:
            pass
        # add xD, xN, #imm
        if m2 == "add" and len(p2) == 3 and p2[1] == reg and p2[2].startswith("#"):
            try:
                tgt = page + int(p2[2].lstrip("#"), 0)
            except Exception:
                continue
            if lo <= tgt < hi:
                hits.append((idx, a, k, a2, tgt))
        if m2 == "ldr" and len(p2) == 2 and ("[" + reg in p2[1]):
            # ldr xD, [xN, #imm]
            try:
                immtxt = p2[1].split(",")[1].strip().rstrip("]")
                tgt = page + int(immtxt.replace("#", ""), 0)
                if lo <= tgt < hi:
                    hits.append((idx, a, k, a2, tgt))
            except Exception:
                pass
for idx, a, k, a2, tgt in hits:
    print("xref: adrp 0x%x + 0x%x -> 0x%x" % (a, a2, tgt))
    for j in range(max(0, idx - 6), min(len(ins), k + 8)):
        print("    0x%x %-8s %s" % ins[j])
print("total hits", len(hits))
