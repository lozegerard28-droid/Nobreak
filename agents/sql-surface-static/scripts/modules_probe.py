#!/usr/bin/env python3
"""For a list of module/function-name candidate strings: find every exact NUL-terminated
occurrence in the cstring section, then report data pointers to it (chained fixup scan)
and text adrp/add references."""
import sys, re
HERE = '/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/sql-surface-static/scripts'
sys.path.insert(0, HERE)
from lib import Img, text_refs

CANDS = ['fts5','fts5vocab','fts3','fts4','fts3tokenize','fts4aux','rtree','rtree_i32','dbstat',
         'bytecode','tables_used','carray','sqlite_dbpage','dbpage','csv','zipfile','fsdir',
         'sqlite_stmt','completion','json_each','json_tree','generate_series','sqlite_dbdata',
         'sqlite_dbptr','sqlar','sqlite_dbephemeral','sqlite_btreeinfo','sqlite_dbpage']

def cstring_occs(im, name):
    sec = [s for s in im.secs if s['name'] == '__cstring'][0]
    raw = im.data[sec['off']:sec['off'] + sec['size']]
    pat = b'\0' + name.encode() + b'\0'
    out = []
    i = 0
    while True:
        i = raw.find(pat, i)
        if i < 0: break
        out.append(sec['va'] + i + 1)
        i += 1
    # also start of section
    if raw.startswith(name.encode() + b'\0'): out.append(sec['va'])
    return out

def main():
    im = Img()
    allt = {}
    occs = {}
    for c in CANDS:
        o = cstring_occs(im, c)
        if o:
            occs[c] = o
            for v in o: allt[v] = c
    # data pointer scan in one pass
    data_refs = {}
    for s in im.secs:
        if s['seg'] == '__TEXT' and s['name'] != '__const': continue
        if not s['off']: continue
        raw = im.data[s['off']:s['off'] + s['size']]
        for i in range(0, len(raw) - 7, 8):
            w = int.from_bytes(raw[i:i + 8], 'little')
            k, t = im.ptr_target(w)
            if t in allt:
                data_refs.setdefault(t, []).append((s['va'] + i, k, s['name'], s['seg']))
    trefs = {}
    for a, t in text_refs(im, set(allt), window=8):
        trefs.setdefault(t, []).append(a)
    for c in CANDS:
        if c not in occs:
            print('%-16s NOT IN CSTRING' % c); continue
        for v in occs[c]:
            print('%-16s str@%#x data_refs=%s text_refs=%s' % (c, v,
                  [(hex(a), k, n) for a, k, n, g in data_refs.get(v, [])][:6],
                  [hex(x) for x in trefs.get(v, [])][:6]))

if __name__ == '__main__':
    main()
