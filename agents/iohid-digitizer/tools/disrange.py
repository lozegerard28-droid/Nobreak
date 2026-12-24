#!/usr/bin/env python3
"""disrange.py <macho> <va_start> <n_insns> — désassemblage annoté (chaînes ADRP+ADD, cibles BL/B)."""
import sys, bisect, struct
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/kernel-nday")
from kexttool import MachO
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OP_IMM, CS_OP_REG, CS_OP_MEM
M64 = 0xFFFFFFFFFFFFFFFF
m = MachO(sys.argv[1]); va = int(sys.argv[2], 0); n = int(sys.argv[3])
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
b = m.read_va(va, n * 4)
fs = m.funcs()
reg = {}
def cstr(a):
    x = m.read_va(a, 120)
    if x is None: return None
    o = []
    for c in x:
        if 0x20 <= c < 0x7f: o.append(chr(c))
        elif c == 0: break
        else: return None
    s = "".join(o)
    return s if len(s) >= 3 else None
for k, ins in enumerate(md.disasm(b, va)):
    note = ""
    mn, op = ins.mnemonic, ins.op_str
    ops = ins.operands
    if mn == "adrp" and len(ops) == 2 and ops[1].type == CS_OP_IMM:
        reg[ops[0].reg] = ops[1].imm & M64
    elif mn == "add" and len(ops) == 3 and ops[0].type == CS_OP_REG and ops[1].type == CS_OP_REG and ops[2].type == CS_OP_IMM:
        if ops[1].reg in reg:
            p = (reg[ops[1].reg] + ops[2].imm) & M64; reg[ops[0].reg] = p
            s = cstr(p); note = ("; STR %r" % s[:60]) if s else ("; DATA %#x" % p)
    elif mn == "ldr" and len(ops) == 2 and ops[1].type == CS_OP_MEM and ops[1].mem.base in reg:
        p = (reg[ops[1].mem.base] + ops[1].mem.disp) & M64
        s = cstr(p); note = ("; STR %r" % s[:60]) if s else ("; DATA %#x" % p)
    if mn in ("b", "bl") or mn.startswith(("b.", "cbz", "cbnz", "tbz", "tbnz")):
        for o in ops:
            if o.type == CS_OP_IMM:
                t = o.imm & M64
                i = bisect.bisect_right(fs, t) - 1
                if i >= 0 and fs[i] == t and not (va <= t < va + n * 4):
                    note += " ; ->FUNC %#x" % t
    print("%#x: %-8s %-40s %s" % (ins.address, mn, op, note))
