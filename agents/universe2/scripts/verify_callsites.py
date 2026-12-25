#!/usr/bin/env python3
"""verify_callsites.py - for a dylib, check that the portable signed slots
(rows of out/auth_div0.tsv for that lib) are actually loaded and called through
blraaz/braaz mod 0 in __text. Prints examples and counts.

Usage: verify_callsites.py <dylib> <libname_in_tsv> [max_examples]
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
    p, libname = sys.argv[1], sys.argv[2]
    maxex = int(sys.argv[3]) if len(sys.argv) > 3 else 6
    slots = {}
    for line in open("/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/universe2/out/auth_div0.tsv"):
        f = line.rstrip("\n").split("\t")
        if len(f) < 7 or f[0] == "slot":
            continue
        if f[1] == libname:
            slots[int(f[0], 16)] = f[5]
    raw = open(p, "rb").read()
    m = lief.MachO.parse(p)
    m = m.at(0) if hasattr(m, "at") else m
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.skipdata = True
    ex = 0
    total_refs = set()
    called = set()
    for s in m.sections:
        if s.segment_name != "__TEXT" or not (int(s.flags) & 0x80000000) or not s.size or not s.offset:
            continue
        insns = list(md.disasm(raw[s.offset:s.offset + s.size], s.virtual_address))
        for i, ins in enumerate(insns):
            if ins.mnemonic != "adrp":
                continue
            ps = [x.strip() for x in ins.op_str.split(",")]
            if len(ps) != 2:
                continue
            page = imm(ps[1])
            if page is None:
                continue
            regs = {ps[0]: page}
            for j in range(i + 1, min(len(insns), i + 10)):
                t = insns[j]
                op = t.op_str
                if t.mnemonic in ("add", "sub"):
                    q = [x.strip() for x in op.split(",")]
                    if len(q) == 3 and q[1] in regs:
                        v = imm(q[2])
                        if v is not None:
                            regs[q[0]] = regs[q[1]] + (v if t.mnemonic == "add" else -v)
                            continue
                if t.mnemonic == "ldr":
                    mm = re.match(r"(\S+),\s*\[(\w+)(?:,\s*#(-?0x[0-9a-f]+|-?\d+))?\]", op)
                    if mm and mm.group(2) in regs:
                        off = imm(mm.group(3)) if mm.group(3) else 0
                        addr = regs[mm.group(2)] + (off or 0)
                        if addr in slots:
                            dst = mm.group(1)
                            total_refs.add(addr)
                            for k in range(j + 1, min(len(insns), j + 12)):
                                u = insns[k]
                                if u.mnemonic in ("blraaz", "braaz") and u.op_str.strip() == dst:
                                    called.add(addr)
                                    if ex < maxex:
                                        ex += 1
                                        print("== slot 0x%x -> %s, called by %s at 0x%x" % (addr, slots[addr], u.mnemonic, u.address))
                                        for q in range(max(i, j - 3), min(len(insns), k + 2)):
                                            v = insns[q]
                                            print("   0x%x: %s %s" % (v.address, v.mnemonic, v.op_str))
                                    break
                                if u.mnemonic in ("blraa", "braa") and u.op_str.startswith(dst + ","):
                                    break
                if t.mnemonic in ("bl", "br", "ret", "retab", "b"):
                    break
    print("portable slots in %s: %d ; loaded via adrp/ldr: %d ; called via blraaz/braaz: %d" % (
        libname, len(slots), len(total_refs), len(called)))


if __name__ == "__main__":
    main()
