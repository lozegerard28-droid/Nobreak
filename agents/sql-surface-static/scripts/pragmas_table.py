#!/usr/bin/env python3
"""Decode the binary aPragmaName table (__DATA_CONST.__const, first entry 0x1e0d444d0,
stride 0x18, zName ptr at +0; ePragTyp u8 at +8, mPragFlg u8 at +9, iPragCName +10, nPragCName +11,
u64 iArg at +16) and compare its names with the vanilla 3.54.0 aPragmaName list."""
import re, sys
HERE = '/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/sql-surface-static/scripts'
sys.path.insert(0, HERE)
from lib import Img
SRC = '/tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c'
START = 0x1e0d444d0

def bin_pragmas(im=None):
    im = im or Img()
    out = []; a = START
    while True:
        k, t = im.ptr_target(im.u64(a))
        name = im.cstr(t, 80) if t else None
        if not name or not re.fullmatch(r'[a-z_][a-z0-9_]*', name): break
        typ = im.data[im.off(a + 8)]
        if typ > 44: break          # end of aPragmaName (next table = pragCName column names)
        out.append(dict(va=a, name=name, typ=typ, flg=im.data[im.off(a + 9)],
                        iC=im.data[im.off(a + 10)], nC=im.data[im.off(a + 11)], iArg=im.u64(a + 16)))
        a += 0x18
    return out

def vanilla_pragmas(src=SRC):
    lines = open(src, encoding='latin1').read().split('\n')
    a = next(i for i, l in enumerate(lines) if 'static const PragmaName aPragmaName[] = {' in l)
    b = next(i for i in range(a + 1, len(lines)) if lines[i].startswith('};'))
    names = []
    for l in lines[a:b]:
        m = re.search(r'zName:\s*\*/\s*"(\w+)"', l)
        if m: names.append(m.group(1))
    return sorted(set(names))

if __name__ == '__main__':
    im = Img(); bp = bin_pragmas(im); vp = vanilla_pragmas()
    bn = [e['name'] for e in bp]; vn = vp
    print('binary pragmas: %d, vanilla pragmas: %d' % (len(bp), len(vp)))
    print('binary not in vanilla:', [n for n in bn if n not in set(vn)])
    print('vanilla not in binary:', [n for n in vn if n not in set(bn)])
    for e in bp:
        vi = next((v for v in vn if v == e['name']), None)
        print('%-28s typ=%-2d flg=0x%02x iC=%-3d nC=%-2d iArg=%-12d vanilla=%s' % (e['name'], e['typ'], e['flg'], e['iC'], e['nC'], e['iArg'], 'yes' if vi else 'NO'))
