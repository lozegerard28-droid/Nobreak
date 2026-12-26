#!/usr/bin/env python3
"""Dump the key disassembly evidence quoted in RAPPORT.md to out/key_disasm.txt."""
import sys, os, re, importlib.util
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from lib import Img
_spec = importlib.util.spec_from_file_location('joplib', '/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/jop-step2/scripts/lib.py')
joplib = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(joplib)
OUT = os.path.join(os.path.dirname(HERE), 'out')

def dump(im, label, start, count, mark=None):
    print('=== %s (from %#x)' % (label, start))
    for x, m, o in im.dis(start, count):
        print('%#x: %-8s %s%s' % (x, m, o, '   <<<' if x == mark else ''))

def main():
    im = Img(); J = joplib.Image('/tmp/nb-ios-sqlite/out/libsqlite3.dylib')
    sys.stdout = open(os.path.join(OUT, 'key_disasm.txt'), 'w')
    ex = {f.name: f.address for f in im.m.exported_functions}
    rev = {a: n for n, a in ex.items()}
    print('libsqlite3.dylib sha256', __import__('hashlib').sha256(im.data).hexdigest())
    print('builtin extension init sequence in open (0x19e791694..0x19e7917e8):')
    for x, m, o in im.dis(0x19e791694, 86):
        if x > 0x19e7917e8: break
        tgt = ''
        if m == 'bl' and o.startswith('#0x'):
            a = int(o[1:], 16); tgt = '  ; func %#x %s' % (a, rev.get(a, ''))
        print('%#x: %-8s %s%s' % (x, m, o, tgt))
    dump(im, '_sqlite3_csv_init (export %#x): sqlite3_create_module(db,"csv",...)' % ex['_sqlite3_csv_init'], 0x19e8301ac, 40)
    dump(im, 'fts5 init registers "fts5" (0x19e8bdd3c)', 0x19e8bdd3c, 14, mark=0x19e8bdd3c)
    dump(im, 'PragTyp 44 (PRAGMA key/...) handler 0x19e8a0fa8: strcmp key/hexkey/textkey + sqlite3_key_v3', 0x19e8a0fa8, 160)
    dump(im, 'SEE/attach func 0x19e7a84d4: call site sqlite3_file_control(db,0,103,..) at 0x19e7a86ac', 0x19e7a8690, 20, mark=0x19e7a86b0)
    dump(im, 'SEE activation checks (getprogname vs testfixture/sqlite3/xctest) 0x19e7a86e8', 0x19e7a86e8, 24)
    dump(im, 'sqllog extsrc: fopen callers 0x19e92fb90 (sqllogOpenlogTrace?)', 0x19e92fb90, 20)
    sys.stdout.close()

main()
