#!/usr/bin/env python3
"""Find every static module registration in libsqlite3.dylib: direct bl/b to the
sqlite3_create_module_v2 implementation (target of _sqlite3_create_module_v2's thunk or
the function reached from _sqlite3_csv_init at 0x19e830208 -> 0x19e797b5c), then decode
the x1 module-name string materialised just before the call."""
import sys, re
HERE = '/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/sql-surface-static/scripts'
sys.path.insert(0, HERE)
from lib import Img

def main():
    im = Img()
    ex = {f.name: f.address for f in im.m.exported_functions}
    print('exports create_module:', {k: hex(v) for k, v in ex.items() if 'module' in k})
    tgt = 0x19e797b5c
    # find direct bl and b to tgt: calls_to only handles bl/b with #imm; also 'b' tail calls
    sites = im.calls_to(tgt, maxn=200)
    print('call sites to %#x: %d' % (tgt, len(sites)))
    for s in sites:
        # look back up to 10 insns for adrp/add into x1
        name = '?'
        regs = {}
        for x, m, o in im.dis(s - 0x40, 22):
            if x >= s: break
            if m == 'adrp':
                mm = re.match(r'(\w+),\s*#(0x[0-9a-f]+)', o)
                if mm: regs[mm.group(1)] = int(mm.group(2), 16)
            elif m == 'add':
                mm = re.match(r'(\w+),\s*(\w+),\s*#(0x[0-9a-f]+|\d+)', o)
                if mm and mm.group(2) in regs:
                    v = regs[mm.group(2)] + int(mm.group(3), 0)
                    regs[mm.group(1)] = v
                    if mm.group(1) == 'x1':
                        c = im.cstr(v, 40)
                        if c: name = c
        print('  call %#x  x1=%r' % (s, name))

main()
