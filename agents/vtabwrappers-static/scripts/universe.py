#!/usr/bin/env python3
"""universe.py: for each target VA given, print universe (auth_div0.tsv) slots/libs."""
import os, sys, collections
HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
TSV = os.path.join(REPO, "agents", "universe2", "out", "auth_div0.tsv")
def load():
    out = collections.defaultdict(list)
    with open(TSV) as f:
        head = f.readline().rstrip("\n").split("\t")
        ix = {k: i for i, k in enumerate(head)}
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) < len(head): continue
            t = int(p[ix["target"]], 16)
            out[t].append((p[ix["slot"]], p[ix["lib"]], p[ix["owner"]], p[ix["symbol"]], p[ix.get("div", 0)] if "div" in ix else "?"))
    return out
if __name__ == "__main__":
    U = load()
    for a in sys.argv[1:]:
        va = int(a, 16)
        sl = U.get(va, [])
        print("0x%x: %d slot(s)" % (va, len(sl)))
        for s in sl[:12]: print("   slot=%s lib=%s owner=%s sym=%s" % s[:4])
    print("total targets:", len(U), "total slots:", sum(len(v) for v in U.values()))
