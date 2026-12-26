#!/usr/bin/env python3
"""List the direct call sites of sqlite3_file_control in libsqlite3.dylib (iOS 27.3):
enclosing function (function starts decoded from LC_FUNCTION_STARTS), the op (w2 immediate
when found just before the bl)."""
import sys, re, importlib.util
HERE = '/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/sql-surface-static/scripts'
sys.path.insert(0, HERE)
from lib import Img
_spec = importlib.util.spec_from_file_location('joplib', '/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/jop-step2/scripts/lib.py')
joplib = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(joplib)

def main():
    im = Img()
    J = joplib.Image('/tmp/nb-ios-sqlite/out/libsqlite3.dylib')
    ex = {f.name: f.address for f in im.m.exported_functions}
    fc = ex['_sqlite3_file_control']
    exp_by_addr = {a: n for n, a in ex.items()}
    rows = []
    for s in im.calls_to(fc):
        fs = J.func_start(s)
        op = None
        ins = list(im.dis(s - 0x50, 28))
        for x, m, o in ins:
            if x >= s: break
            if re.match(r'w2,', o):
                mm = re.search(r'#(0x[0-9a-f]+|\d+)', o)
                if mm: op = int(mm.group(1), 0)
        rows.append((s, fs, exp_by_addr.get(fs, ''), op))
        print('call %#x  func %#x %-40s op=%s' % (s, fs, exp_by_addr.get(fs, ''), hex(op) if op is not None else '?'))

main()
