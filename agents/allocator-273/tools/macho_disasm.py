#!/usr/bin/env python3
"""Small Mach-O arm64e disassembler used for the allocator-273 report.

Usage:
  macho_disasm.py <macho> dis <hex_vaddr> [length]
  macho_disasm.py <macho> sym <regex>
  macho_disasm.py <macho> mem <hex_vaddr> <length>
  macho_disasm.py <macho> str <hex_vaddr>          # C string at address (walk back to NUL)

Needs lief + capstone (venv /tmp/ios-sqlite-venv).
"""
import bisect
import re
import sys

import lief
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, CS_OP_IMM, Cs

if len(sys.argv) < 3:
    sys.exit(__doc__)
BIN, CMD = sys.argv[1], sys.argv[2]
b = lief.MachO.parse(BIN).at(0)
syms = sorted((int(s.value), s.name) for s in b.symbols if s.value)
addrs = [a for a, _ in syms]
sym_by_addr = dict(syms)


def next_sym(a):
    i = bisect.bisect_right(addrs, a)
    return addrs[i] if i < len(addrs) else None


def read(addr, n):
    for sec in b.sections:
        if sec.virtual_address <= addr < sec.virtual_address + sec.size:
            off = addr - sec.virtual_address
            return bytes(sec.content)[off:off + n]
    return None


def disasm(addr, n=None):
    if n is None:
        ns = next_sym(addr)
        n = (ns - addr) if ns and ns > addr else 64
        if n > 0x2000:
            n = 0x800
    data = read(addr, n)
    if data is None:
        sys.exit(f"no data at {addr:#x}")
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    for ins in md.disasm(data, addr):
        extra = ""
        for op in ins.operands:
            if op.type == CS_OP_IMM:
                tgt = op.imm & 0xFFFFFFFFFFFFFFFF
                for cand in (tgt, tgt & ~(1 << 63)):
                    if cand in sym_by_addr:
                        extra += f" ; {sym_by_addr[cand]}"
                        break
        print(f"{ins.address:016x}: {ins.mnemonic:8s} {ins.op_str}{extra}")


if CMD == "dis":
    disasm(int(sys.argv[3], 16), int(sys.argv[4], 0) if len(sys.argv) > 4 else None)
elif CMD == "sym":
    pat = re.compile(sys.argv[3], re.I)
    for a, n in syms:
        if pat.search(n):
            print(f"{a:016x} {n}")
elif CMD == "mem":
    addr, n = int(sys.argv[3], 16), int(sys.argv[4], 0)
    d = read(addr, n)
    if d is None:
        sys.exit("no data")
    for i in range(0, len(d), 16):
        print(f"{addr + i:016x}: " + " ".join(f"{x:02x}" for x in d[i:i + 16]) + "  " +
              "".join(chr(x) if 32 <= x < 127 else "." for x in d[i:i + 16]))
elif CMD == "str":
    addr = int(sys.argv[3], 16)
    # find section base and walk back to the preceding NUL
    for sec in b.sections:
        if sec.virtual_address <= addr < sec.virtual_address + sec.size:
            d = bytes(sec.content)
            start = addr - sec.virtual_address
            s = start
            while s > 0 and d[s - 1] != 0:
                s -= 1
            e = d.find(b"\0", start)
            print(repr(d[s:e if e >= 0 else len(d)].decode("latin1", "replace")))
            break
    else:
        sys.exit("unmapped address")
else:
    sys.exit(__doc__)
