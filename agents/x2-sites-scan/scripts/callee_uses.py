#!/usr/bin/env python3
"""callee_uses.py - second pass over out/x2_entry.tsv: keep only the CALL rows where the
callee really reads the argument register that carries STR (x2, zExpanded) before overwriting it
(shallow, linear: first 80 instructions of the callee; a call inside the callee counts as a read
of x0-x7 = PASS). Writes out/x2_used.tsv + out/x2_used.txt.
"""
import os, sys, collections, re
HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
REPO = os.path.abspath(os.path.join(AGENT, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "step3-scan", "scripts"))
import lib3
from lookup import Lookup
lib3.DSC_DIR = os.environ.get("X2_DSC", "/tmp/sqllog-static/dsc")
OUT = os.path.join(AGENT, "out")
REG_RE = re.compile(r"\b([xw])(\d{1,2})\b")

def regs_in(s, width=64):
    out = set()
    for m in REG_RE.finditer(s):
        n = int(m.group(2))
        if n < 31: out.add(n)
    return out

def analyze_callee(im, entry, pos, maxn=80):
    """Return (verdict, detail): does the callee read entry register x<pos> before clobbering it?
    verdict: 'READ' (first op reads it), 'PASS' (passed on in call), 'NO' (clobbered/unused), '?'."""
    end = im.func_end(entry)
    if end <= entry: end = entry + 4*maxn
    insns = im.dis_stream(entry, min(end, entry + 4*maxn))
    for (va, mn, ops) in insns:
        if mn in ("pacibsp","autibsp","paciasp","autiasp","bti","nop","hint","dmb","dsb","isb","yield","retaa","retab"):
            continue
        if mn == "ret":
            return ("NO", "ret@0x%x" % va)
        if mn in ("bl","blraaz","blraa","blr","tailb","braaz","braa"):
            if pos < 8:
                return ("PASS", "%s@0x%x" % (mn, va))
            return ("NO", "call@0x%x" % va)
        op = [x.strip() for x in ops.split(",")] if ops.strip() else []
        # compute sources / dest
        srcs = set(); dst = None
        if mn in ("cmp","cmn","tst","ccmp","ccmn","b.cond","b","cbz","cbnz","tbz","tbnz","br","brk"):
            srcs = regs_in(ops)
        elif mn.startswith("st") and len(op) >= 2 and op[1].startswith("["):
            # store: all regs in operands are read
            srcs = regs_in(ops)
        elif mn.startswith("ld") and len(op) >= 2:
            # load: dest = op[0], sources = mem base (rest)
            dst = regs_in(op[0]); srcs = regs_in(",".join(op[1:]))
        elif op:
            dst = regs_in(op[0]); srcs = regs_in(",".join(op[1:]))
        if pos in srcs:
            return ("READ", "%s %s @0x%x" % (mn, ops, va))
        if dst and pos in dst:
            return ("NO", "clobber %s %s @0x%x" % (mn, ops, va))
    return ("?", "no ret in window")

def main():
    L = Lookup()
    def find_img(va):
        for nm, im in L.imgs.items():
            if im.text_va is not None and im.text_va <= va < im.text_hi: return im
        return None
    rows = [l.rstrip("\n").split("\t") for l in open(os.path.join(OUT, "x2_entry.tsv"))][1:]
    out = []; stat = collections.Counter(); cache = {}
    for r in rows:
        if r[0] != "CALL": continue
        kind, T, img, sym, site, mn, tc, cal, cimg, args = r
        a = args.split("|")
        pos = [i for i, x in enumerate(a) if "STR" in x]
        if not tc.startswith("bl#"):
            out.append(r + ["INDIRECT", "?"]); stat["INDIRECT"] += 1; continue
        va = int(tc[3:], 16)
        cim = find_img(va)
        if cim is None:
            out.append(r + ["NOCALLEEIMG", "?"]); stat["NOCALLEEIMG"] += 1; continue
        verds = []
        for p in pos:
            if p > 7: continue
            key = (va, p)
            if key not in cache: cache[key] = analyze_callee(cim, va, p)
            verds.append("%d:%s(%s)" % (p, cache[key][0], cache[key][1]))
        good = [v for v in verds if ":READ" in v or ":PASS" in v or ":?" in v]
        if good:
            out.append(r + ["USED" if any(":READ" in v for v in good) else "PASS", "; ".join(verds)])
            stat["USED" if any(":READ" in v for v in good) else "PASS"] += 1
        else:
            stat["IGNORED"] += 1
    with open(os.path.join(OUT, "x2_used.tsv"), "w") as f:
        f.write("kind\tT\timg\tsym\tsite\tmn\ttc\tcallee\tcallee_img\targs\tverdict\tdetail\n")
        for r in out: f.write("\t".join(r) + "\n")
    with open(os.path.join(OUT, "x2_used.txt"), "w") as f:
        grp = collections.defaultdict(list)
        for r in out:
            grp[(r[10], r[7], "|".join(r[9].split("|")[:4]))].append(r)
        for (v, cal, a), lst in sorted(grp.items(), key=lambda kv: (-len(kv[1]), kv[0])):
            f.write("== %s %s args=%s (%d)\n" % (v, cal, a, len(lst)))
            seen = set()
            for r in lst:
                k = (r[1], r[4])
                if k in seen: continue
                seen.add(k)
                f.write("   T=0x%x %s %s site=0x%x %s %s [%s] {%s}\n" % (int(r[1]), r[2], r[3], int(r[4]), r[5], r[6], r[9], r[11]))
    s = "rows_in=%d stats=%s\n" % (len(rows), dict(stat))
    open(os.path.join(OUT, "x2_used_summary.txt"), "w").write(s)
    print(s)

if __name__ == "__main__":
    main()
