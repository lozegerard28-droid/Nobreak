#!/usr/bin/env python3
"""stubs_tables.py: decode the two libsqlite3 tables that hold the vtab-like stubs
(group A near 0x1edec1b30 after __sqlite3_apple_unarchive, group B near 0x1edec2818 after
_sqlite3_rekey_v2) and disassemble each target (3 insns). -> out/stubs_tables.tsv"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "x2-sites-scan", "scripts"))
from lookup import Lookup
L = Lookup()
im = L.imgs["libsqlite3.dylib"]
def dec(w):
    if w is None: return None
    if (w >> 56) & 0x80:
        return 0x180000000 + (w & 0xffffffff), (w >> 56) & 0xff
    return None, None
def scan_group(name, lo, hi):
    rows = []
    for va in range(lo, hi, 8):
        w = im.u64(va)
        tgt, key = dec(w)
        if tgt is None: continue
        ins = im.dis_stream(tgt, tgt + 16)[:4]
        txt = " ; ".join("%s %s" % (m, o) for a, m, o in ins)
        rows.append((name, va, w, key, tgt, L.nearest(tgt) or "?", txt))
    return rows
rows = scan_group("A", 0x1edec1b20, 0x1edec1b98) + scan_group("B", 0x1edec2800, 0x1edec2878)
with open(os.path.join(HERE, "..", "out", "stubs_tables.tsv"), "w") as f:
    f.write("group\tslot\tword\tkeybyte\ttarget\tnearest\tfirst_insns\n")
    for r in rows:
        f.write("%s\t0x%x\t%016x\t0x%02x\t0x%x\t%s\t%s\n" % r)
for r in rows:
    print("%s 0x%x %016x key=0x%02x -> 0x%x %-28s | %s" % (r[0], r[1], r[2], r[3], r[4], r[5], r[6]))
