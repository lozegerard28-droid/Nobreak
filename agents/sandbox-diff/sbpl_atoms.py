#!/usr/bin/env python3
"""Atomes (symboles/chaînes) ajoutés/retirés par profil entre deux JSON ipsw sb dec.
Usage : sbpl_atoms.py 273.json 274b1.json [profil...]"""
import json, sys, re, collections
from sbpl_diff import parse, canon, flat
A = {x['name']: x for x in json.load(open(sys.argv[1]))}
B = {x['name']: x for x in json.load(open(sys.argv[2]))}
only = set(sys.argv[3:])
TOK = re.compile(r'"(?:[^"\\]|\\.)*"|#"(?:[^"\\]|\\.)*"|[^\s()]+')
def atoms(sbpl):
    c = collections.Counter()
    for f in parse(sbpl):
        for t in TOK.findall(flat(canon(f))):
            c[t] += 1
    return c
for n in sorted(A):
    if only and n not in only: continue
    if A[n]['sbpl'] == B.get(n, {}).get('sbpl'): continue
    ca, cb = atoms(A[n]['sbpl']), atoms(B[n]['sbpl'])
    da = {k: v - cb.get(k, 0) for k, v in ca.items() if v - cb.get(k, 0) > 0}
    db = {k: v - ca.get(k, 0) for k, v in cb.items() if v - ca.get(k, 0) > 0}
    print(f'##### {n}')
    if da: print('  -27.3 :', ', '.join(f'{k}×{v}' + ('×' + str(cb.get(k,0)) if cb.get(k,0) else '') for k, v in sorted(da.items())))
    if db: print('  +27.4b1:', ', '.join(f'{k}×{v}' + ('×' + str(ca.get(k,0)) if ca.get(k,0) else '') for k, v in sorted(db.items())))
