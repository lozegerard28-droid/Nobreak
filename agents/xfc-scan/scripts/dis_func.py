#!/usr/bin/env python3
"""Annotated disassembly of functions of libsqlite3: calls (stub symbols), string refs (adrp/add/ldr)."""
import os, sys, struct, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OP_IMM, CS_OP_REG

img = Image()
stubs = load_stub_names()
exports = img.exports
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
md.detail = True

def symname(va):
    if va in stubs: return stubs[va]
    if va in exports: return exports[va]
    s = img.func_start(va)
    if s == va: return "func_0x%x" % va
    return "0x%x" % va

def dump(va, out=sys.stdout, maxn=4000):
    st = img.func_start(va)
    en = img.func_end(va)
    code = img.read(st, en - st)
    ins = list(md.disasm(code, st))
    out.write("== func 0x%x..0x%x (%d insns) %s\n" % (st, en, len(ins), symname(st)))
    adr = {}
    notes = {}
    for i in ins:
        m = i.mnemonic
        if m == 'adrp':
            r = i.reg_name(i.operands[0].reg)
            adr[r] = i.operands[1].imm
        elif m in ('add', 'sub') and len(i.operands) == 3 and i.operands[0].type == CS_OP_REG and i.operands[1].type == CS_OP_REG and i.operands[2].type == CS_OP_IMM:
            r0 = i.reg_name(i.operands[0].reg); r1 = i.reg_name(i.operands[1].reg)
            if r1 in adr:
                v = adr[r1] + (i.operands[2].imm if m == 'add' else -i.operands[2].imm)
                adr[r0] = v
                s = cstr(img, v)
                if s: notes[i.address] = "STR %r" % s[:120]
                else: notes[i.address] = "0x%x" % v
        elif m in ('ldr', 'ldrb', 'ldrh', 'ldrsw', 'ldrsh') and i.operands[1].type == 3:  # MEM
            base = i.reg_name(i.operands[1].mem.base)
            if base in adr:
                v = adr[base] + i.operands[1].mem.disp
                notes[i.address] = "MEM 0x%x" % v
        if m == 'bl':
            try: notes[i.address] = (notes.get(i.address, '') + ' CALL ' + symname(int(i.op_str.lstrip('#'), 16))).strip()
            except ValueError: pass
    for i in ins[:maxn]:
        n = ("   ; " + notes[i.address]) if i.address in notes else ""
        out.write("%x  %-8s %-42s%s\n" % (i.address, i.mnemonic, i.op_str, n))

if __name__ == '__main__':
    for a in sys.argv[1:]:
        dump(int(a, 16))
