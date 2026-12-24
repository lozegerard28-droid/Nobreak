#!/usr/bin/env python3
"""dump_range.py - dump instructions of libsqlite3 27.3 between two VAs;
optionally only branches/calls (mode=br)."""
import sys
import lief
from capstone import *

dylib = sys.argv[1]
start = int(sys.argv[2], 0)
end = int(sys.argv[3], 0)
mode = sys.argv[4] if len(sys.argv) > 4 else "all"

bin_ = lief.MachO.parse(dylib).at(0)
sections = {s.name: s for s in bin_.sections if s.type != lief.MachO.Section.TYPE.ZEROFILL}
text = sections["__text"]
base = text.virtual_address
code = bytes(text.content)
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
for off in range(start - base, end - base, 4):
    if off < 0 or off >= len(code):
        continue
    got = list(md.disasm(code[off:off + 4], base + off))
    if not got:
        continue
    i = got[0]
    if mode == "br" and i.mnemonic not in ("bl", "b", "ret", "retab", "blr", "braa", "braaz",
                                           "blraa", "blraaz", "br", "cbz", "cbnz", "tbz", "tbnz", "b.eq", "b.ne"):
        continue
    print("0x%x  %-8s %s" % (i.address, i.mnemonic, i.op_str))
