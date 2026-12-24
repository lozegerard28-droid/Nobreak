#!/usr/bin/env python3
"""findstrref.py <macho> <va1> [va2 ...] — cherche ADRP+ADD/LDR (capstone linéaire sur __text) vers ces VA (±0x40)."""
import sys
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/kernel-nday")
from kexttool import MachO
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OP_IMM, CS_OP_REG, CS_OP_MEM
M64 = 0xFFFFFFFFFFFFFFFF
m = MachO(sys.argv[1])
targets = [int(x, 0) for x in sys.argv[2:]]
sec = m.sec('__TEXT_EXEC', '__text') or m.sec('__TEXT', '__text')
_, _, addr, size, _ = sec
b = m.read_va(addr, size)
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
reg = {}
hits = []
for ins in md.disasm(b, addr):
    ops = ins.operands; mn = ins.mnemonic
    if mn == 'adrp' and len(ops) == 2 and ops[0].type == CS_OP_REG and ops[1].type == CS_OP_IMM:
        reg[ops[0].reg] = ops[1].imm & M64
    elif mn in ('add', 'ldr') and ops:
        p = None
        if mn == 'add' and len(ops) == 3 and ops[0].type == CS_OP_REG and ops[1].type == CS_OP_REG and ops[2].type == CS_OP_IMM:
            base = reg.get(ops[1].reg)
            if base is not None:
                p = (base + ops[2].imm) & M64
                reg[ops[0].reg] = p
        elif mn == 'ldr' and len(ops) == 2 and ops[1].type == CS_OP_MEM and ops[1].mem.base in reg and ops[1].mem.index == 0:
            p = (reg[ops[1].mem.base] + ops[1].mem.disp) & M64
        if p is not None:
            for t in targets:
                if t - 0x80 <= p < t + 0x40:
                    hits.append((ins.address, p, t))
for a, p, t in hits:
    print("insn %#x -> %#x (cible %#x, delta %+#x)" % (a, p, t, p - t))
