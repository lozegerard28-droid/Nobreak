#!/usr/bin/env python3
"""Decode the libsqlite3 external stubs (stub island dsc.08, base 0x1a00c8000) -> target VA,
then resolve each target VA to a symbol with the symbol tables of the extracted dsc images.

Usage (venv with lief + capstone):
    DSCDIR=/tmp/stubs-resolve/sysx/24C69__iPhone14,2/System/Library/Caches/com.apple.dyld \
    IMGDIR=/tmp/stubs-resolve/dsc \
    /tmp/nb-ios-venv/bin/python agents/stubs-resolve/scripts/decode_stubs.py > out/stub_symbols.tsv
"""
import bisect
import collections
import glob
import os
import re
import struct

import lief

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
DSCDIR = os.environ.get('DSCDIR', '/tmp/stubs-resolve/sysx/24C69__iPhone14,2/System/Library/Caches/com.apple.dyld')
ISLAND = os.path.join(DSCDIR, 'dyld_shared_cache_arm64e.08')
IMG = os.environ.get('IMGDIR', '/tmp/stubs-resolve/dsc')
LIBSQLITE = os.environ.get('LIBSQLITE', '/tmp/nb-ios-sqlite/out/libsqlite3.dylib')
SCAN = os.path.join(REPO, 'agents', 'jop-step2', 'out', 'scan_ext.txt')
BASE = 0x1a00c8000


def sx(v, b):
    return v - (1 << b) if (v >> (b - 1)) & 1 else v


def decode_stub(d, a):
    """adrp x16, page ; add x16|x17, x16, #imm{,lsl#12} ; br x16|x17 (0xd61f0200/0x220)."""
    off = a - BASE
    if off < 0 or off + 16 > len(d):
        return None
    w0, w1, w2, w3 = struct.unpack_from('<IIII', d, off)
    if (w0 & 0x9f000000) != 0x90000000:
        return None
    rd0 = w0 & 31
    immlo = (w0 >> 29) & 3
    immhi = (w0 >> 5) & 0x7ffff
    imm = sx((immhi << 2) | immlo, 21) << 12
    page = (a & ~0xfff) + imm
    if (w1 & 0xff800000) != 0x91000000:      # ADD (immediate), 64-bit
        return None
    shift = (w1 >> 22) & 1
    imm12 = (w1 >> 10) & 0xfff
    rn = (w1 >> 5) & 31
    rd1 = w1 & 31
    if rn != rd0 or rd1 not in (16, 17):
        return None
    t = page + (imm12 << (12 if shift else 0))
    if w2 not in (0xd61f0200, 0xd61f0220):   # br x16 / br x17 (non-authenticated)
        return None
    return t, rd1, w2


def syms_of(paths):
    m = {}
    for p in paths:
        try:
            b = lief.MachO.parse(p)
            if not b:
                continue
            b = b.at(0)
        except Exception:
            continue
        for s in b.symbols:
            if s.value and s.name:
                m.setdefault(s.value, s.name)
        for f in b.exported_functions:
            m.setdefault(f.address, f.name)
    return m


def main():
    d = open(ISLAND, 'rb').read()
    freq = collections.Counter()
    for l in open(SCAN):
        mm = re.search(r' (bl|b) (0x1a00[0-9a-f]+)', l)
        if mm:
            freq[int(mm.group(2), 16)] += 1
    imgs = sorted(glob.glob(os.path.join(IMG, '*.dylib')))
    if os.path.exists(LIBSQLITE):
        imgs.append(LIBSQLITE)
    sm = syms_of(imgs)
    saddr = sorted(sm)

    def lookup(t):
        if t in sm:
            return sm[t], 0
        i = bisect.bisect_right(saddr, t) - 1
        if i >= 0 and t - saddr[i] < 0x2000:
            return sm[saddr[i]], t - saddr[i]
        return None, None

    print("stub\tn_calls\ttarget\tsymbol\t+off\tbr_insn")
    for a in sorted(freq):
        r = decode_stub(d, a)
        if not r:
            print("%x\t%d\tDECODE_FAIL\t\t\t" % (a, freq[a]))
            continue
        t, rn, w2 = r
        name, off = lookup(t)
        print("%x\t%d\t%x\t%s\t%s\t%x" % (a, freq[a], t, name, '' if off is None else hex(off), w2))


if __name__ == '__main__':
    main()
