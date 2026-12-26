#!/usr/bin/env python3
"""Decode the binary FuncDef tables in libsqlite3.dylib (__DATA_DIRTY.__data, starts 0x1edec2888,
stride 0x48, zName pointer at entry+0x38) and compare with vanilla 3.54.0 tables
(aBuiltinFunc, aAlterTableFuncs, aWindowFuncs, aDateTimeFuncs, aJsonFunc)."""
import re, sys, difflib
sys.path.insert(0, '/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/sql-surface-static/scripts')
from lib import Img

TBL = 0x1edec2888
END = 0x1edec5a50
SRC = '/tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c'

def bin_table(im=None):
    im = im or Img()
    out = []; a = TBL
    while a < END:
        name = None
        w = im.u64(a + 0x38)
        k, t = im.ptr_target(w)
        if t: name = im.cstr(t, 80)
        out.append(dict(va=a, nArg=im.u32(a) & 0xff, flags=im.u32(a + 4), xS=im.u64(a + 24), xF=im.u64(a + 32),
                        xV=im.u64(a + 40), xI=im.u64(a + 48), name=name, kind=k))
        a += 0x48
    return out

def _table(lines, marker):
    a = next(i for i, l in enumerate(lines) if marker in l)
    b = next(i for i in range(a + 1, len(lines)) if lines[i].strip().startswith('};'))
    return lines[a:b]

def vanilla_order(src=SRC):
    lines = open(src, encoding='latin1').read().split('\n')
    names = []
    blk = _table(lines, 'static FuncDef aBuiltinFunc[] = {')
    rx = re.compile(r'\b(?:FUNCTION2?|VFUNCTION|SFUNCTION|MFUNCTION|JFUNCTION|INLINE_FUNC|TEST_FUNC|DFUNCTION|PURE_DATE|STR_FUNCTION|LIKEFUNC|TRIM_FUNC|WINDOWFUNC\w*|INTERNAL_FUNCTION)\(\s*(\w+)')
    for l in blk:
        m = rx.search(l)
        if m: names.append(m.group(1))
    for marker in ('static FuncDef aAlterTableFuncs[] = {', 'static FuncDef aWindowFuncs[] = {', 'static FuncDef aDateTimeFuncs[] = {', 'static FuncDef aJsonFunc[] = {'):
        for l in _table(lines, marker):
            m = rx.search(l)
            if m: names.append(m.group(1))
    return names

if __name__ == '__main__':
    im = Img(); bt = bin_table(im); vo = vanilla_order()
    bn = [e['name'] for e in bt]
    print('binary entries:', len(bt), 'vanilla entries:', len(vo))
    sm = difflib.SequenceMatcher(a=vo, b=bn, autojunk=False)
    ndiff = 0
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag != 'equal':
            ndiff += 1
            print(tag, 'vanilla[%d:%d]=%s' % (i1, i2, vo[i1:i2]), 'binary[%d:%d]=%s' % (j1, j2, bn[j1:j2]))
    print('diff opcodes:', ndiff)
    for e in bt:
        if not e['name']:
            print('NO NAME at', hex(e['va']))
