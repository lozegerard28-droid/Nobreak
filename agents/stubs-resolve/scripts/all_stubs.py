#!/usr/bin/env python3
"""List every stub-island call in the whole libsqlite3 __text -> out/all_stubs_raw.tsv
(stub, n_calls, kind, value)."""
import collections, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, '..', '..', 'jop-step2', 'scripts'))
from lib import Image
import decode_all as da

def main():
    img = Image()
    d = open(os.path.join(da.DSCDIR, 'dyld_shared_cache_arm64e.08'), 'rb').read()
    c = collections.Counter()
    for va, mn, op in img.dis_stream(img.text_va, img.text_va + img.text_size):
        if mn == 'bl':
            m = re.match(r'#0x([0-9a-f]+)', op)
            if m:
                t = int(m.group(1), 16)
                if 0x1a00c8000 <= t < 0x1a00c8000 + 0x3c000:
                    c[t] += 1
    for a in sorted(c):
        k, v = da.decode(d, a)
        print("%x\t%d\t%s\t%x" % (a, c[a], k, v))

if __name__ == '__main__':
    main()
