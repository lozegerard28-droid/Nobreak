#!/usr/bin/env python3
"""Assert: every name in the binary FuncDef tables is a vanilla 3.54.0 name (no Apple-added SQL
function), and list the vanilla names absent from the binary (compile-gated)."""
import re, sys, difflib
HERE = '/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/sql-surface-static/scripts'
sys.path.insert(0, HERE)
import funcs_table as F
SRC = F.SRC
OUT = '/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/sql-surface-static/out'

def vanilla_all(src=SRC):
    lines = open(src, encoding='latin1').read().split('\n')
    names = []
    rx = re.compile(r'\b(?:FUNCTION2?|VFUNCTION|SFUNCTION|MFUNCTION|JFUNCTION|INLINE_FUNC|TEST_FUNC|DFUNCTION|PURE_DATE|STR_FUNCTION|LIKEFUNC|TRIM_FUNC|WINDOWFUNC\w*|INTERNAL_FUNCTION|WAGGREGATE)\(\s*(\w+|->>?)')
    for marker in ('static FuncDef aBuiltinFunc[] = {', 'static FuncDef aAlterTableFuncs[] = {',
                   'static FuncDef aWindowFuncs[] = {', 'static FuncDef aDateTimeFuncs[] = {',
                   'static FuncDef aJsonFunc[] = {'):
        for l in F._table(lines, marker):
            m = rx.search(l)
            if m: names.append(m.group(1))
    return names

def main():
    im = F.Img(); bt = F.bin_table(im); va = vanilla_all(); bn = [e['name'] for e in bt]
    extra = sorted(set(bn) - set(va)); missing = sorted(set(va) - set(bn))
    with open(OUT + '/functions_vs_vanilla.txt', 'w') as f:
        f.write('binary FuncDef table entries: %d (unique names %d)\n' % (len(bt), len(set(bn))))
        f.write('vanilla 3.54.0 table names: %d (unique %d)\n' % (len(va), len(set(va))))
        f.write('binary names NOT in vanilla tables (Apple additions?): %s\n' % extra)
        f.write('vanilla names absent from binary (compile-gated): %s\n' % missing)
    print(open(OUT + '/functions_vs_vanilla.txt').read())

main()
