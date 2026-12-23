#!/usr/bin/env python3
"""List XNU's SPTM gate stubs (GENTER-like) and the x16 endpoint/table value each loads.

Usage: python3 xnu_gates.py <kernelcache.bin> [out.tsv]
Needs capstone (pip install capstone). Parses the com.apple.kernel fileset entry.
"""
import sys, re, bisect, struct, collections
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from kernelcache import Kernel

GATE_WORDS = ('20142000', '00142000')      # genter-family instruction (little-endian hex)
FALLBACK = '0000e0d4'                      # alternate path when [0xfffffff007c7fe68] != 0

def main():
    path = sys.argv[1]; out = sys.argv[2] if len(sys.argv) > 2 else None
    k = Kernel(path); e = k.entry('com.apple.kernel')
    funcs = sorted(e.funcs)
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.skipdata = True
    # 1) all gate instructions in executable sections
    gates = []
    for s in e.sects:
        if s['name'] not in ('__text', '__bootcode', '__hib_text'):
            continue
        raw = k.data[s['offset']:s['offset'] + s['size']]
        for ins in md.disasm(raw, s['addr']):
            if ins.bytes.hex() in GATE_WORDS:
                gates.append(ins.address)
    gate_func = collections.defaultdict(list)
    for g in gates:
        i = bisect.bisect_right(funcs, g) - 1
        gate_func[funcs[i]].append(g)
    # 2) BL callers of each gate stub
    bl = collections.defaultdict(list)
    for s in e.sects:
        if s['name'] not in ('__text', '__bootcode', '__hib_text'):
            continue
        raw = k.data[s['offset']:s['offset'] + s['size']]
        for ins in md.disasm(raw, s['addr']):
            if ins.mnemonic == 'bl' and ins.op_str.startswith('#'):
                bl[int(ins.op_str[1:], 16)].append(ins.address)
    # 3) x16 setup before the first gate in each stub
    rows = []
    for f, gs in sorted(gate_func.items()):
        raw = k.read_va(e, f, 4 * 80)
        x16 = None; dyn = False; found = False
        for ins in md.disasm(raw, f):
            if ins.mnemonic in ('mov', 'movz') and re.match(r'x16, #', ins.op_str):
                x16 = int(ins.op_str.split('#')[1], 0)
            elif ins.mnemonic == 'movk' and ins.op_str.startswith('x16, #'):
                m = re.match(r'x16, #(0x[0-9a-f]+|\d+), lsl #(\d+)', ins.op_str)
                if m and x16 is not None:
                    x16 |= int(m.group(1), 0) << int(m.group(2))
            elif ins.mnemonic == 'mov' and ins.op_str.startswith(('w16, w', 'x16, x')):
                dyn = True
            if ins.address == gs[0]:
                found = True; break
        callers = bl.get(f, [])
        rows.append((f, x16, 'dynamic' if dyn else '', len(callers),
                     ','.join(hex(c) for c in callers[:6])))
    lines = ['# wrapper_va\tx16\tn1\tnote\tn_bl_callers\tfirst_callers']
    for f, x16, note, n, first in rows:
        hx = '0x%x' % x16 if x16 is not None else '?'
        lines.append('0x%x\t%s\t%s\t%s\t%d\t%s' % (f, hx, '', note, n, first))
    txt = '\n'.join(lines) + '\n'
    if out:
        open(out, 'w').write(txt)
    else:
        sys.stdout.write(txt)

if __name__ == '__main__':
    main()
