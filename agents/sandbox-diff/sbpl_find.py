#!/usr/bin/env python3
"""Cherche un motif dans les règles d'un profil (JSON ipsw) et affiche les règles correspondantes.
Usage : sbpl_find.py A.json B.json <profil> <motif>"""
import json, sys
from sbpl_diff import parse, canon, flat
A = {x['name']: x for x in json.load(open(sys.argv[1]))}
B = {x['name']: x for x in json.load(open(sys.argv[2]))}
n, pat = sys.argv[3], sys.argv[4]
for tag, D in (('27.3', A), ('27.4b1', B)):
    print(f'=== {tag} / {n} / {pat!r}')
    if n not in D: print('  (absent)'); continue
    for f in parse(D[n]['sbpl']):
        s = flat(canon(f))
        if pat in s: print('  ' + (s if len(s) < 1200 else s[:1200] + ' …'))
