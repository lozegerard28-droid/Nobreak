#!/usr/bin/env python3
"""Decode all libsqlite3 stub-island stubs into direct targets or GOT slots."""
import collections, os, re, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
DSCDIR = os.environ.get('DSCDIR', '/tmp/stubs-resolve/sysx/24C69__iPhone14,2/System/Library/Caches/com.apple.dyld')
BASE = 0x1a00c8000
SCAN = os.path.join(REPO, 'agents', 'jop-step2', 'out', 'scan_ext.txt')

def sx(v, b):
    return v - (1 << b) if (v >> (b - 1)) & 1 else v

def adrp(a, w):
    if (w & 0x9f000000) != 0x90000000: return None
    immlo = (w >> 29) & 3; immhi = (w >> 5) & 0x7ffff
    return (a & ~0xfff) + (sx((immhi << 2) | immlo, 21) << 12)

def add_imm(w, rn):
    if (w & 0xff800000) != 0x91000000: return None
    if ((w >> 5) & 31) != rn: return None
    shift = (w >> 22) & 1; imm = (w >> 10) & 0xfff
    return (w & 31), (imm << (12 if shift else 0))

def decode(d, a):
    off = a - BASE
    w0, w1, w2, w3 = struct.unpack_from('<IIII', d, off)
    page = adrp(a, w0)
    if page is not None:
        rd0 = w0 & 31
        r = add_imm(w1, rd0)
        if r:
            rd1, imm = r
            t = page + imm
            if w2 in (0xd61f0200, 0xd61f0220):   # br x16/x17
                return ('DIRECT', t)
            if rd1 == 17 and w2 == 0xf9400230 and w3 in (0xd71f0a11, 0xd61f0220):
                return ('GOT', t)            # adrp x17; add x17,#imm; ldr x16,[x17]; braa/br
            return ('UNKNOWN', t)
        return ('UNKNOWN', page)
    # delay stub: adr x16 ; mov x17,#imm ; add x16,x16,x17,lsl#21 ; br x16
    if (w0 & 0x9f000000) == 0x10000000:
        rd0 = w0 & 31
        immlo = (w0 >> 29) & 3; immhi = (w0 >> 5) & 0x7ffff
        t = a + (sx((immhi << 2) | immlo, 21))
        if (w1 & 0xffe00000) == 0xd2800000 and (w1 & 31) == 17:
            imm = (w1 >> 5) & 0xffff
            if w2 == 0x8b115610 and w3 == 0xd61f0200:
                return ('DELAY', t + (imm << 21))
        return ('ADR?', t)
    return ('FAIL', 0)

def main():
    d = open(os.path.join(DSCDIR, 'dyld_shared_cache_arm64e.08'), 'rb').read()
    c = collections.Counter()
    for l in open(SCAN):
        m = re.search(r' (bl|b) (0x1a00[0-9a-f]+)', l)
        if m: c[int(m.group(2), 16)] += 1
    for a in sorted(c):
        k, v = decode(d, a)
        print("%x\t%d\t%s\t%x" % (a, c[a], k, v))

if __name__ == '__main__':
    main()
