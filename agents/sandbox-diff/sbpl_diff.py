#!/usr/bin/env python3
"""Diff sémantique des profils sandbox décompilés par `ipsw sb dec --format json`.
Usage : sbpl_diff.py dec/273.json dec/274b1.json [profil]"""
import json, sys, re

def tokenize(s):
    toks = []; i = 0; n = len(s)
    while i < n:
        c = s[i]
        if c in ' \t\r\n': i += 1; continue
        if c == ';':
            while i < n and s[i] != '\n': i += 1
            continue
        if c == '(' or c == ')':
            toks.append(c); i += 1; continue
        if c == '"':
            j = i + 1
            while j < n:
                if s[j] == '\\': j += 2; continue
                if s[j] == '"': break
                j += 1
            toks.append(s[i:j+1]); i = j + 1; continue
        if c == '#' and i + 1 < n and s[i+1] == '"':
            j = i + 2
            while j < n:
                if s[j] == '\\': j += 2; continue
                if s[j] == '"': break
                j += 1
            toks.append(s[i:j+1]); i = j + 1; continue
        j = i
        while j < n and s[j] not in ' \t\r\n()"': j += 1
        toks.append(s[i:j]); i = j
    return toks

def parse(s):
    toks = tokenize(s); pos = 0
    def rd():
        nonlocal pos
        t = toks[pos]; pos += 1
        if t == '(':
            out = []
            while toks[pos] != ')': out.append(rd())
            pos += 1
            return out
        return t
    forms = []
    while pos < len(toks): forms.append(rd())
    return forms

SORT_OPS = {'require-all', 'require-any'}
def canon(f):
    if isinstance(f, str): return f
    if f and f[0] in SORT_OPS:
        return [f[0]] + sorted((canon(c) for c in f[1:]), key=lambda x: repr(x))
    return [canon(c) for c in f]

def flat(f, depth=0):
    """Écrit une forme en SBPL lisible sur une ligne (pour les règles simples)."""
    if isinstance(f, str): return f
    return '(' + ' '.join(flat(c, depth+1) for c in f) + ')'

def main():
    a = {x['name']: x for x in json.load(open(sys.argv[1]))}
    b = {x['name']: x for x in json.load(open(sys.argv[2]))}
    only = sys.argv[3] if len(sys.argv) > 3 else None
    for n in sorted(a):
        if only and n != only: continue
        if a[n]['sbpl'] == b.get(n, {}).get('sbpl'): continue
        fa = [canon(x) for x in parse(a[n]['sbpl'])]
        fb = [canon(x) for x in parse(b[n]['sbpl'])]
        sa = {flat(x) for x in fa}; sb = {flat(x) for x in fb}
        rem = sorted(sa - sb); add = sorted(sb - sa)
        print(f'##### {n}  (règles: 27.3={len(sa)} 27.4b1={len(sb)} ; retirées={len(rem)} ajoutées={len(add)})')
        if only:
            for r in rem: print('  - ' + r)
            for r in add: print('  + ' + r)

if __name__ == '__main__':
    main()
