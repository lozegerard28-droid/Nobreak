#!/usr/bin/env python3
"""CFG disassembly of unixFileControl (0x19e7f6b4c) with annotations (calls, strings) and op->case map."""
import os, sys, struct, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OP_IMM, CS_OP_REG, CS_OP_MEM

img = Image()
ST = XFC
EN = img.func_end(ST)
stubs = load_stub_names()
exports = img.exports

md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True
code = img.read(ST, EN - ST)
# linear decode
insns = {}
order = []
for i in md.disasm(code, ST):
    insns[i.address] = i
    order.append(i.address)
print("decoded insns:", len(order), file=sys.stderr)

def symname(va):
    if va in stubs:
        return stubs[va]
    if va in exports:
        return exports[va]
    s = img.func_start(va)
    if s == va:
        return "func_0x%x" % va
    return "0x%x" % va

# switch table
tbl = img.read(SWITCH_BASE, 0xcc * 4)
op2tgt = {}
for i in range(0, 0xcc):
    off = struct.unpack_from('<i', tbl, i * 4)[0]
    op2tgt[i + 1] = SWITCH_PC + off

# BFS over decoded instructions: successors
def succs(ins):
    m = ins.mnemonic
    a = ins.address
    nxt = a + 4
    out = []
    if m in ('ret', 'retab', 'br', 'brk', 'retaa', 'retab'):
        return out
    if m == 'b':
        if ins.operands and ins.operands[0].type == CS_OP_IMM:
            return [ins.operands[0].imm]
        return out
    # conditional branches
    if m.startswith('b.') or m in ('cbz', 'cbnz', 'tbz', 'tbnz'):
        if ins.operands and ins.operands[-1].type == CS_OP_IMM:
            out.append(ins.operands[-1].imm)
        out.append(nxt)
        return out
    if m in ('bl',):
        return [nxt]
    return [nxt]

reach = set()
todo = [ST]
tgt_set = set(op2tgt.values())
todo.extend(tgt_set)
while todo:
    a = todo.pop()
    if a in reach or a not in insns:
        continue
    reach.add(a)
    for s in succs(insns[a]):
        if s in insns and s not in reach:
            todo.append(s)
print("reachable insns:", len(reach), "of", len(order), file=sys.stderr)

# annotate
def annotate(a, ins):
    notes = []
    m = ins.mnemonic
    if m == 'bl' and ins.operands[0].type == CS_OP_IMM:
        notes.append("CALL " + symname(ins.operands[0].imm))
    if m == 'adrp':
        r = ins.reg_name(ins.operands[0].reg)
        # find matching add within next 4 insns
        for k in range(1, 5):
            j = insns.get(a + 4 * k)
            if j is None: break
            if j.mnemonic in ('add',) and len(j.operands) == 3 and j.operands[0].type == CS_OP_REG and j.operands[1].type == CS_OP_REG \
               and j.reg_name(j.operands[1].reg) == r and j.operands[2].type == CS_OP_IMM:
                va = ins.operands[1].imm + j.operands[2].imm
                s = cstr(img, va)
                if s: notes.append('STR @0x%x %r' % (va, s[:90]))
                else: notes.append('@0x%x' % va)
                break
    return notes

out = open(os.path.join(REPO, 'agents', 'xfc-scan', 'out', 'xfc_disasm.txt'), 'w')
for a in order:
    ins = insns[a]
    tag = '' if a in reach else '  ;[unreach]'
    nt = annotate(a, ins)
    nt = ('   ; ' + ' | '.join(nt)) if nt else ''
    out.write("%x  %-8s %-40s%s%s\n" % (a, ins.mnemonic, ins.op_str, nt, tag))
out.close()

# op -> target, grouped
byt = {}
for op, t in op2tgt.items():
    byt.setdefault(t, []).append(op)
r = open(os.path.join(REPO, 'agents', 'xfc-scan', 'out', 'ops_to_cases.txt'), 'w')
for t in sorted(byt, key=lambda x: min(byt[x])):
    ops = byt[t]
    r.write("case 0x%x  ops: %s\n" % (t, ','.join(str(o) for o in ops)))
r.close()
print("wrote out/xfc_disasm.txt, out/ops_to_cases.txt")
