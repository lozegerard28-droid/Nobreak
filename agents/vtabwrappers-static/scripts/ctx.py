#!/usr/bin/env python3
"""ctx.py VA [n] [--before k]: disasm + function boundary info + nearest symbol."""
import sys, os
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "x2-sites-scan", "scripts"))
from lookup import Lookup
L = Lookup()
va = int(sys.argv[1], 16); n = int(sys.argv[2]) if len(sys.argv) > 2 else 20
before = int(sys.argv[sys.argv.index("--before")+1]) if "--before" in sys.argv else 0
im = None
for nm, x in L.imgs.items():
    if x.text_va is not None and x.text_va <= va < x.text_hi: im = x
print("# image=%s func_start=0x%x func_end=0x%x len=0x%x nearest=%s" % (im.name, im.func_start(va), im.func_end(va), im.func_end(va)-im.func_start(va), L.nearest(va) or "?"))
a = va - 4*before
for addr, mn, ops in im.dis_stream(a, a + 4*(n+before) + 16)[:n+before]:
    lab = ""
    if addr == va: lab += " <<<"
    if mn in ("bl","b","blraaz","braa","braaz","blaaz","b.eq","b.ne") and ops.startswith("#0x"):
        t = int(ops[1:],16); lab += "  ; -> %s" % (L.sym(t) or "?")
    print("0x%x  %-8s %s%s" % (addr, mn, ops, lab))
