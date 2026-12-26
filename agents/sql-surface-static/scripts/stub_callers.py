#!/usr/bin/env python3
"""For selected imported libc stubs (open, fopen, unlink, mkstemp, dlopen, rename, write, pwrite,
system/popen/exec absent from the stub table), list the libsqlite3 __text call sites and their
enclosing functions."""
import sys, importlib.util
HERE = '/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/sql-surface-static/scripts'
sys.path.insert(0, HERE)
from lib import Img
_spec = importlib.util.spec_from_file_location('joplib', '/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/jop-step2/scripts/lib.py')
joplib = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(joplib)
STUBS = '/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/stubs-resolve/out/stub_symbols_all.tsv'

def main():
    im = Img(); J = joplib.Image('/tmp/nb-ios-sqlite/out/libsqlite3.dylib')
    ex = {f.name: f.address for f in im.m.exported_functions}
    exp_by_addr = {a: n for n, a in ex.items()}
    rows = [l.split('\t') for l in open(STUBS).read().splitlines()[1:]]
    want = {'_fopen', '_open', '_unlink', '_dlopen', '_dlsym', '_mkstemp', '_rename', '_write', '_pwrite', '_csops', '___mac_syscall', '_copyfile', '_fcopyfile', '_truncate', '_fprintf'}
    for st, n, kind, val, sym in rows:
        if sym not in want: continue
        a = int(st, 16)
        sites = im.calls_to(a, maxn=80)
        fns = {}
        for s in sites:
            fs = J.func_start(s)
            fns.setdefault(fs, []).append(s)
        print('%s stub %#x: %d call sites in %d funcs' % (sym, a, len(sites), len(fns)))
        for fs, ss in fns.items():
            print('    func %#x %-34s sites=%s' % (fs, exp_by_addr.get(fs, ''), [hex(x) for x in ss][:6]))

main()
