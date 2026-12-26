#!/usr/bin/env python3
"""dis.py VA [n] [--before k] : disassemble around VA (dsc images + libsqlite3)."""
import sys, os
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "x2-sites-scan", "scripts"))
from lookup import Lookup
L = Lookup()
def find_img(va):
    for nm, im in L.imgs.items():
        for start, end, off, seg, sec in im.sections:
            if start <= va < end: return im
    return None
def dis(va, n=24, before=0):
    im = find_img(va)
    if im is None:
        print("no image for 0x%x" % va); return
    a = va - 4*before
    out = im.dis_stream(a, a + 4*(n+before) + 16)
    for addr, mn, ops in out[:n+before]:
        lab = ""
        if addr == va: lab = " <<<"
        if ops.startswith("#0x") and (mn.startswith("b") and mn not in ("bic","bfi","bl","blr")):
            t = int(ops[1:],16); s = L.sym(t) or "?"; lab += "  ; -> %s" % s
        if mn in ("bl","blraaz","braa","braaz","blaaz") and ops.startswith("#0x"):
            t = int(ops[1:],16); s = L.sym(t) or "?"; lab += "  ; -> %s" % s
        if lab: print("     %s" % lab)
        print("0x%x  %-8s %s" % (addr, mn, ops))
if __name__ == "__main__":
    va = int(sys.argv[1], 16); n = int(sys.argv[2]) if len(sys.argv)>2 else 24
    before = 0
    if "--before" in sys.argv: before = int(sys.argv[sys.argv.index("--before")+1])
    dis(va, n, before)
