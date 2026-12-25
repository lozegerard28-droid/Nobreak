#!/usr/bin/env python3
"""xref_slot.py - show how a given signed slot in a dsc image is used:
track adrp/add register values in __text, find loads/stores whose address is
the slot VA (or covers it with ldp), and print the surrounding instructions
(is the loaded value called with blraaz/braaz mod 0?).

Usage: xref_slot.py <dylib> <slot_hex> [max]
"""
import re
import sys

import lief
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM


def imm(s):
    s = s.strip().lstrip("#")
    try:
        return int(s, 0)
    except Exception:
        return None


def main():
    p = sys.argv[1]
    slot = int(sys.argv[2], 0)
    maxhits = int(sys.argv[3]) if len(sys.argv) > 3 else 4
    raw = open(p, "rb").read()
    m = lief.MachO.parse(p)
    m = m.at(0) if hasattr(m, "at") else m
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.skipdata = True
    hits = 0
    for s in m.sections:
        if s.segment_name != "__TEXT" or not (int(s.flags) & 0x80000000) or not s.size or not s.offset:
            continue
        code = raw[s.offset:s.offset + s.size]
        insns = list(md.disasm(code, s.virtual_address))
        for i, ins in enumerate(insns):
            if ins.mnemonic != "adrp":
                continue
            parts = [x.strip() for x in ins.op_str.split(",")]
            if len(parts) != 2:
                continue
            page = imm(parts[1])
            if page is None:
                continue
            regs = {parts[0]: page}
            for j in range(i + 1, min(len(insns), i + 10)):
                t = insns[j]
                op = t.op_str
                if t.mnemonic in ("add", "sub"):
                    ps = [x.strip() for x in op.split(",")]
                    if len(ps) == 3 and ps[1] in regs:
                        v = imm(ps[2])
                        if v is not None:
                            regs[ps[0]] = regs[ps[1]] + (v if t.mnemonic == "add" else -v)
                            continue
                if t.mnemonic in ("ldr", "ldp", "ldur", "ldrb", "ldrh", "ldrsw"):
                    mm = re.match(r"(\S+),\s*\[(\w+)(?:,\s*#(-?0x[0-9a-f]+|-?\d+))?\]", op)
                    if mm and mm.group(2) in regs:
                        off = imm(mm.group(3)) if mm.group(3) else 0
                        addr = regs[mm.group(2)] + (off or 0)
                        if slot <= addr < slot + 8:
                            hits += 1
                            print("== ref at 0x%x (file %s)" % (ins.address, p.split("/")[-1]))
                            for k in range(i, min(len(insns), i + 16)):
                                u = insns[k]
                                print("   0x%x: %s %s" % (u.address, u.mnemonic, u.op_str))
                            break
                if t.mnemonic in ("bl", "br", "ret", "retab", "b"):
                    break
            if hits >= maxhits:
                return


if __name__ == "__main__":
    main()
