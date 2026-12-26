#!/usr/bin/env python3
"""Regénère out/ : tables VFS memvfs/memdb, listes de pointeurs, désassemblages clés."""
import sys, struct
sys.path.insert(0, 'scripts')
from lib import Img

im = Img()
im.md.detail = True

def dec_struct(base, n=0x98):
    rows = []
    for i in range(0, n, 8):
        w = im.u64(base + i); k, t = im.ptr_target(w)
        rows.append('+%02x %016x %-11s %s %s' % (i, w, k, hex(t) if t else '', im.sym_at(t) if t else ''))
    return rows

with open('out/vfs_tables.txt', 'w') as f:
    for base, nm in ((0x1edec1b00, 'memvfs'), (0x1edec27e0, 'memdb')):
        f.write('=== %s @ %s\n' % (nm, hex(base)))
        f.write('\n'.join(dec_struct(base)) + '\n')
        f.write('zName = %r\n\n' % im.cstr(im.ptr_target(im.u64(base + 0x18))[1], 40))
    f.write('=== 9 VFS unix @ 0x1edec1bc0 (pas 0xa8)\n')
    for i in range(9):
        b = 0x1edec1bc0 + 0xa8 * i
        nm = im.cstr(im.ptr_target(im.u64(b + 0x18))[1], 40)
        f.write('%d %s ver=%d szOsFile=%d mxPath=%d zName=%r\n' % (i, hex(b), im.u64(b) & 0xffffffff, im.u64(b) >> 32, im.u64(b + 8) & 0xffffffff, nm))
    f.write('\n=== memvfs io_methods @ 0x1e4153a38\n')
    f.write('\n'.join(dec_struct(0x1e4153a38)) + '\n')

with open('out/strings_refs.txt', 'w') as f:
    import subprocess
    f.write(subprocess.run(['sh', '-c', "/tmp/nb-ios-venv/bin/python scripts/scan_refs.py refs 0x19e93f7a3 0x19e93a47d 0x19e93a4d5 0x19e93a3d3 0x19e93a451 0x19e93a462 0x19e93a476 0x1edec1b00 0x1edec27e0 0x19e93b631 0x19e93b5aa 0x19e93a4d5"], capture_output=True, text=True).stdout)

def dis(file, va, n):
    md = im.md
    o = im.off(va)
    with open(file, 'w') as f:
        for i in md.disasm(im.data[o:o + n * 4], va):
            tgt = ''
            try:
                if i.mnemonic in ('bl', 'b') and i.operands and i.operands[0].type == 2:
                    tgt = ' ; ' + im.sym_at(i.operands[0].imm)
            except Exception:
                pass
            f.write('%x %s %s%s\n' % (i.address, i.mnemonic, i.op_str, tgt))

dis('out/activate_see_dis.txt', 0x19e830e04, 130)
dis('out/memvfs_dis.txt', 0x19e803cfc, 180)
dis('out/memdb_open_dis.txt', 0x19e83e8bc, 80)
dis('out/os_init_tail_dis.txt', 0x19e80b4b8, 30)
dis('out/memdb_init_dis.txt', 0x19e818b88, 60)
dis('out/autoext_dis.txt', 0x19e8168e8, 12)
dis('out/key_v3_dis.txt', 0x19e83103c, 90)
print('out/*.txt regenerated')
