#!/usr/bin/env python3
"""Add a symbol column to the decoded stub tables.

Inputs:
    /tmp/stubs-resolve/a2s_all.txt    `ipsw dyld a2s` results: `0x<addr> _symbol` / `<hex> _ptr._symbol`
    /tmp/stubs-resolve/dsc/*.dylib    extracted dsc images (LIEF symbol tables, fallback)
Outputs:
    out/stub_symbols.tsv      (from out/decode_all.tsv: the 65 stubs used by the 428 scan_ext sites)
    out/stub_symbols_all.tsv  (from out/all_stubs_raw.tsv: all 169 stubs called in __text)
"""
import bisect
import glob
import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, '..', 'out')
A2S = os.environ.get('A2S', '/tmp/stubs-resolve/a2s_all.txt')
DSC = os.environ.get('IMGDIR', '/tmp/stubs-resolve/dsc')
DEDUCED = {
    '1e1f2ae50': '_strcmp (déduit)',
    '1e1f2ae98': '_strncmp (déduit)',
}


def load_a2s(path):
    m = {}
    if not os.path.exists(path):
        return m
    for l in open(path):
        f = l.split()
        if len(f) >= 2:
            a = f[0].lower()
            if a.startswith('0x'):
                a = a[2:]
            sym = f[1]
            if sym.startswith('_ptr.'):
                sym = sym[5:]
            if sym and sym != '?':
                m[a] = sym
    return m


def load_liEF():
    try:
        import lief
    except Exception:
        return {}
    m = {}
    for p in glob.glob(os.path.join(DSC, '*.dylib')):
        try:
            b = lief.MachO.parse(p)
            if not b:
                continue
            b = b.at(0)
        except Exception:
            continue
        for s in b.symbols:
            if s.value and s.name and s.value not in m:
                m[s.value] = s.name
    return m


def resolve(src, dst, header, a2s, le):
    la = sorted(le)
    rows = []
    for l in open(os.path.join(OUT, src)).read().splitlines():
        if not l or l.startswith('stub\t'):
            continue
        f = l.split('\t')
        stub, n, kind, val = f[0], f[1], f[2], f[3]
        a = val.lower().lstrip('0x')
        sym = a2s.get(a, '')
        if not sym:
            v = int(val, 16)
            if v in le:
                sym = le[v]
            elif la:
                i = bisect.bisect_right(la, v) - 1
                if i >= 0 and v - la[i] < 0x40:
                    sym = le[la[i]] + ('+%d' % (v - la[i]) if v != la[i] else '')
        if not sym:
            sym = DEDUCED.get(a, '?')
        rows.append((stub, n, kind, val, sym))
    with open(os.path.join(OUT, dst), 'w') as w:
        w.write(header + '\n')
        for r in rows:
            w.write('\t'.join(r) + '\n')
    print('%s: %d stubs, %d unresolved' % (dst, len(rows), sum(1 for r in rows if r[4] == '?')))


def main():
    a2s = load_a2s(A2S)
    le = load_liEF()
    print('a2s entries: %d ; LIEF symbols: %d' % (len(a2s), len(le)))
    resolve('decode_all.tsv', 'stub_symbols.tsv', 'stub\tn_calls\tkind\tvalue\tsymbol', a2s, le)
    resolve('all_stubs_raw.tsv', 'stub_symbols_all.tsv', 'stub\tn_calls\tkind\tvalue\tsymbol', a2s, le)


if __name__ == '__main__':
    main()
