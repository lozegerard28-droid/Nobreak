#!/usr/bin/env python3
"""Scan __text for adrp(+add/ldr) references to target VAs and bl callers of a target VA."""
import sys
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OPT_SKIPDATA
from capstone.arm64 import ARM64_OP_REG, ARM64_OP_IMM, ARM64_OP_MEM
sys.path.insert(0, 'scripts')
from lib import Img

im = Img()
md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.skipdata = True; md.detail = True

def text_insns():
    o = im.text['off']; raw = im.data[o:o+im.text['size']]; va = im.text['va']
    for i in md.disasm(raw, va):
        yield i

def scan(targets):
    """targets: dict va -> label. Returns list of (site_va, target_va, how)."""
    res = []
    adrp = {}   # reg -> page va
    adrp_site = {}
    for i in text_insns():
        m = i.mnemonic
        if m == '.byte' or m.startswith('.'):
            continue
        try:
            ops = i.operands
        except Exception:
            continue
        if m == 'adrp' and len(ops) == 2 and ops[0].type == ARM64_OP_REG and ops[1].type == ARM64_OP_IMM:
            adrp[ops[0].reg] = ops[1].imm; adrp_site[ops[0].reg] = i.address
            continue
        if m in ('add', 'ldr') and len(ops) >= 2 and ops[1].type == ARM64_OP_MEM and ops[1].mem.base in adrp:
            base_page = adrp[ops[1].mem.base]; disp = ops[1].mem.disp
            t = (base_page + disp) & ((1<<64)-1)
            # normalise: page from adrp is already absolute
            t = base_page + disp
            if t in targets:
                res.append((i.address, t, 'add' if m == 'add' else 'ldr', adrp_site[ops[1].mem.base]))
        if m == 'add' and len(ops) == 3 and ops[1].type == ARM64_OP_REG and ops[1].reg in adrp and ops[2].type == ARM64_OP_IMM:
            t = adrp[ops[1].reg] + ops[2].imm
            if t in targets:
                res.append((i.address, t, 'add', adrp_site[ops[1].reg]))
        # invalidate adrp on reg overwrite (rough)
        if m not in ('adrp',) and len(ops) >= 1 and ops[0].type == ARM64_OP_REG and m not in ('str','stp','strb','strh','strq','stur','sturq','stp','cmp','cmn','tst','cbz','cbnz','tbz','tbnz'):
            adrp.pop(ops[0].reg, None)
    return res

def callers(target):
    out = []
    for i in text_insns():
        try:
            ops = i.operands
        except Exception:
            continue
        if i.mnemonic in ('bl', 'b') and ops and ops[0].type == ARM64_OP_IMM and ops[0].imm == target:
            out.append((i.address, i.mnemonic))
    return out

if __name__ == '__main__':
    mode = sys.argv[1]
    if mode == 'refs':
        t = {int(x, 16): x for x in sys.argv[2:]}
        for site, tv, how, psite in scan(t):
            print(hex(site), '->', hex(tv), how, 'adrp@', hex(psite), 'fn', im.sym_at(site))
    elif mode == 'callers':
        tv = int(sys.argv[2], 16)
        for site, m in callers(tv):
            print(m, hex(site), im.sym_at(site))
    elif mode == 'dis':
        va = int(sys.argv[2], 16); n = int(sys.argv[3]) if len(sys.argv) > 3 else 60
        o = im.off(va)
        for i in md.disasm(im.data[o:o+n*4], va):
            tgt = ''
            if i.mnemonic in ('bl', 'b') and i.operands and i.operands[0].type == ARM64_OP_IMM:
                tgt = ' ; ' + im.sym_at(i.operands[0].imm)
            print(hex(i.address), i.mnemonic, i.op_str, tgt)
