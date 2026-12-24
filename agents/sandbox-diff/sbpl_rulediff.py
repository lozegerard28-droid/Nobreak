#!/usr/bin/env python3
"""Apparie les règles retirées/ajoutées (similarité) et montre le diff par jetons.
Usage : sbpl_rulediff.py 273.json 274b1.json <profil>"""
import json, sys, re, difflib
from sbpl_diff import parse, canon, flat
A = {x['name']: x for x in json.load(open(sys.argv[1]))}
B = {x['name']: x for x in json.load(open(sys.argv[2]))}
TOK = re.compile(r'"(?:[^"\\]|\\.)*"|#"(?:[^"\\]|\\.)*"|[^\s()]+')
def rules(x): return sorted({flat(canon(f)) for f in parse(x)})
n = sys.argv[3]
ra = rules(A[n]['sbpl']); rb = rules(B[n]['sbpl'])
sa, sb = set(ra), set(rb)
rem = sorted(sa - sb); add = sorted(sb - sa)
def toks(r): return TOK.findall(r)
pairs = []
for r in rem:
    tr = toks(r)
    best = max(add, key=lambda a: difflib.SequenceMatcher(None, tr, toks(a)).ratio(), default=None)
    ratio = difflib.SequenceMatcher(None, tr, toks(best)).ratio() if best else 0
    pairs.append((r, best, ratio))
used = set()
for i, (r, best, ratio) in enumerate(pairs):
    print(f'\n--- MODIFIÉE (similarité {ratio:.2f}) ---' if ratio > 0.6 else '\n--- RETIRÉE ---')
    if ratio > 0.6 and best not in used:
        used.add(best)
        ta, tb = toks(r), toks(best)
        sm = difflib.SequenceMatcher(None, ta, tb)
        out = []
        for op, i1, i2, j1, j2 in sm.get_opcodes():
            if op == 'equal':
                seg = ta[i1:i2]
                out.append(' '.join(seg[:3]) + (' … ' if len(seg) > 6 else ' ') + (' '.join(seg[-3:]) if len(seg) > 3 else '') if len(seg) > 6 else ' '.join(seg))
            elif op in ('delete', 'replace'):
                out.append('[-' + ' '.join(ta[i1:i2]) + '-]')
            if op in ('insert', 'replace'):
                out.append('[+' + ' '.join(tb[j1:j2]) + '+]')
        s = ' '.join(out)
        print(s[:4000])
    else:
        print(flat(parse('(x)')) if False else r[:2500])
for a in add:
    if a not in used:
        print('\n--- AJOUTÉE (sans paire) ---\n' + a[:2500])
