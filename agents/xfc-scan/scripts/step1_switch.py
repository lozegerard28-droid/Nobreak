#!/usr/bin/env python3
"""Decode the 204-entry switch of unixFileControl 0x19e7f6b4c and dump the first instructions of each case."""
import os, sys, struct
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from common import *

img = Image()
st = XFC
en = img.func_end(st)
print("function 0x%x .. 0x%x  size 0x%x" % (st, en, en - st))
tbl = img.read(SWITCH_BASE, 0xcb * 4 + 4)
tgt = {}
for i in range(0, 0xcc):
    off = struct.unpack_from('<i', tbl, i * 4)[0]
    tgt[i] = SWITCH_PC + off
print("unique targets:", len(set(tgt.values())))
bad = [i for i, t in tgt.items() if not (st <= t < en)]
print("targets outside function:", bad)
for i in range(0, 0xcc):
    print("%3d (op %d) 0x%x" % (i, i + 1, tgt[i]))
