#!/usr/bin/env python3
"""Scan __text for calls whose w2 (op) immediate is one of the Apple xFileControl ops
101,102,103,104,106,107,108 (0x65,0x66,0x67,0x68,0x6a,0x6b,0x6c): prints call address,
enclosing function, op, and the bl target."""
import sys, re, importlib.util
HERE = '/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/sql-surface-static/scripts'
sys.path.insert(0, HERE)
from lib import Img
_spec = importlib.util.spec_from_file_location('joplib', '/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/jop-step2/scripts/lib.py')
joplib = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(joplib)

OPS = {0x65: 101, 0x66: 102, 0x67: 103, 0x68: 104, 0x6a: 106, 0x6b: 107, 0x6c: 108}

def main():
    im = Img()
    J = joplib.Image('/tmp/nb-ios-sqlite/out/libsqlite3.dylib')
    ex = {f.name: f.address for f in im.m.exported_functions}
    exp_by_addr = {a: n for n, a in ex.items()}
    raw = im.data[im.text['off']:im.text['off'] + im.text['size']]
    ins = list(im.md.disasm(raw, im.text['va']))
    n = len(ins)
    hits = 0
    for i, x in enumerate(ins):
        op = None
        if x.mnemonic in ('mov', 'orr', 'movz') and re.match(r'w2,\s*#', x.op_str):
            mm = re.search(r'#(0x[0-9a-f]+|\d+)', x.op_str)
            if mm:
                v = int(mm.group(1), 0)
                if v in OPS: op = v
        if op is None: continue
        # look ahead for a bl within 8 instructions
        for j in range(i + 1, min(n, i + 9)):
            t = ins[j]
            if t.mnemonic == 'bl' and t.op_str.startswith('#0x'):
                tgt = int(t.op_str[1:], 16)
                fs = J.func_start(x.address)
                print('op %3d (0x%x) set at %#x, bl %#x -> %#x  func %#x %s' % (OPS[op], op, x.address, t.address, tgt, fs, exp_by_addr.get(fs, '')))
                hits += 1
                break
            if t.mnemonic in ('bl', 'br', 'b', 'ret', 'retab'):
                break
    print('total hits:', hits)

main()
