#!/usr/bin/env python3
"""analyze_str.py - resolve the callees of 4-arg-shape call sites that receive x2 (STR = zExpanded,
the attacker-controlled heap SQL string) as an argument.
Inputs (read-only): agents/sqllog-static/out/scan_sqllog.tsv, dsc images (/tmp/sqllog-static/dsc).
Outputs: out/str_sites.tsv (all CALL rows with STR in args, callee resolved), out/summary.txt
"""
import os, sys, collections
HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
REPO = os.path.abspath(os.path.join(AGENT, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "step3-scan", "scripts"))
import lib3
lib3.DSC_DIR = os.environ.get("X2_DSC", "/tmp/sqllog-static/dsc")
SQ = os.path.join(REPO, "agents", "sqllog-static", "out", "scan_sqllog.tsv")
OUT = os.path.join(AGENT, "out")

def main():
    sys.path.insert(0, HERE)
    from lookup import Lookup
    L = Lookup()
    def nearest(va): return None
    def owner_of(va): return L.img_of(va)
    rows = [l.rstrip("\n").split("\t") for l in open(SQ)][1:]
    out = []
    stat = collections.Counter()
    for r in rows:
        if r[0] != "CALL":
            continue
        a = r[7].split("|")
        if "STR" not in a:
            continue
        tc = r[6]
        if tc.startswith("bl#"):
            va = int(tc[3:], 16)
            nm = L.sym(va)
            if nm and va in L.stubs:
                callee = nm; cimg = "stub"; how = "sym"
            elif nm and va in L.syms:
                callee = nm; cimg = L.syms[va][0]; how = "sym"
            elif nm:
                callee = nm; cimg = owner_of(va) or "?"; how = "near"
            else:
                callee = "?"; cimg = owner_of(va) or "?"; how = "none"
        else:
            callee = tc; cimg = ""; how = "indirect"
        stat[(how, callee if how != "indirect" else tc)] += 1
        out.append((r[1], r[2], r[3], r[4], r[5], tc, callee, cimg, how, r[7]))
    with open(os.path.join(OUT, "str_sites.tsv"), "w") as f:
        f.write("T\timg\tsym\tsite\tmn\ttc\tcallee\tcallee_img\thow\targs\n")
        for o in out:
            f.write("\t".join(str(x) for x in o) + "\n")
    with open(os.path.join(OUT, "summary.txt"), "w") as f:
        f.write("rows_with_STR=%d\n" % len(out))
        f.write("how=%s\n" % dict(collections.Counter(o[8] for o in out)))
        f.write("\n== top callees (symbol) ==\n")
        for (how, c), n in stat.most_common(80):
            if how == "indirect": continue
            f.write("%5d  %s  [%s]\n" % (n, c, how))
    print(open(os.path.join(OUT, "summary.txt")).read())

if __name__ == "__main__":
    main()
