#!/usr/bin/env python3
"""seqdiff.py <old.macho> <new.macho> <old_va> — séquence des appels / chaînes / données (adresses relatives)
alignée entre 27.3 et 27.4b1, pour voir les changements sémantiques (pas le bruit de registres)."""
import sys, bisect, difflib, re
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/kernel-nday")
sys.path.insert(0, "/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/iohid-digitizer/tools")
from kexttool import MachO
from hid_scan import load_map, fsize, _mnh, read_cstr
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_OP_IMM, CS_OP_REG, CS_OP_MEM
M64 = 0xFFFFFFFFFFFFFFFF
fmap = load_map(); inv = {v: k for k, v in fmap.items()}

def seq(m, va, is_old):
    size = fsize(m, va); b = m.read_va(va, size)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
    reg = {}; out = []
    fs = m.funcs()
    for ins in md.disasm(b, va):
        ops = ins.operands; mn = ins.mnemonic
        if mn == 'adrp' and len(ops) == 2 and ops[0].type == CS_OP_REG and ops[1].type == CS_OP_IMM:
            reg[ops[0].reg] = ops[1].imm & M64
        elif mn in ('add', 'ldr') and ops:
            p = None
            if mn == 'add' and len(ops) == 3 and ops[0].type == CS_OP_REG and ops[1].type == CS_OP_REG and ops[2].type == CS_OP_IMM:
                base = reg.get(ops[1].reg)
                if base is not None:
                    p = (base + ops[2].imm) & M64; reg[ops[0].reg] = p
            elif mn == 'ldr' and len(ops) == 2 and ops[1].type == CS_OP_MEM and ops[1].mem.base in reg and ops[1].mem.index == 0:
                p = (reg[ops[1].mem.base] + ops[1].mem.disp) & M64
            if p is not None:
                s = read_cstr(m, p)
                if s: out.append("STR %r" % s[:50])
                elif 0xfffffff007800000 <= p < 0xfffffff009a00000: out.append("DATA_const")
                elif 0xfffffff008000000 <= p < 0xfffffff009a00000: out.append("DATA_dc")
        if mn in ('bl',):
            for o in ops:
                if o.type == CS_OP_IMM:
                    t = o.imm & M64
                    if not (va <= t < va + size):
                        i = bisect.bisect_right(fs, t) - 1
                        if i >= 0 and fs[i] == t and fsize(m, t) < 0x20:
                            continue  # fragment de compilation (landing pad / cold part)
                        if i >= 0 and fs[i] == t:
                            if is_old and t in fmap: out.append("CALL MOD:%#x" % t)
                            elif (not is_old) and t in inv: out.append("CALL MOD:%#x" % inv[t])
                            else: out.append("CALL H:%s" % _mnh(m, t))
                        else: out.append("JUMP_EXT %#x" % t)
    return out

om, nm = MachO(sys.argv[1]), MachO(sys.argv[2]); ova = int(sys.argv[3], 0); nva = fmap[ova]
a = seq(om, ova, True); b = seq(nm, nva, False)
sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
print("== seq old %d events, new %d events, ratio %.3f" % (len(a), len(b), sm.ratio()))
for tag, i1, i2, j1, j2 in sm.get_opcodes():
    if tag == 'equal': continue
    print("@@ %s old[%d:%d] new[%d:%d]" % (tag, i1, i2, j1, j2))
    for x in a[i1:i2]: print("  - " + x)
    for x in b[j1:j2]: print("  + " + x)
