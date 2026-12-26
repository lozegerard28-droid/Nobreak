#!/usr/bin/env python3
"""scan.py - step 3: search the FULL portable signed-target universe (4 339 function
targets of the 5 440 copyable slots, key IA, addrDiv 0, diversity 0) for an entry
function T such that T(A0) (A0 = pointer to a structure we control) loads >= 3 chosen
argument values from [A0+..] (or chains) and calls something.

Every call instruction of every target body is recorded (direct `bl`, `blraaz`,
`braaz`, `blr`, tail `b`) with the symbolic argument vector; stores of A0-loaded
values are recorded too.

Usage: /tmp/nb-ios-venv/bin/python scripts/scan.py
Writes out/scan_all.tsv, out/calls_3v.tsv, out/calls_2v.tsv, out/stores.tsv, out/summary.txt
"""
import os
import sys
import time
import collections

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import lib3  # noqa: E402
from lib3 import Img, load_images, load_targets, trace_func, classify_arg, show, is_const  # noqa: E402

OUT = os.path.join(lib3.AGENT, "out")


def main():
    t0 = time.time()
    os.makedirs(OUT, exist_ok=True)
    imgs = load_images()
    tgts = load_targets()
    # VA range index over all images' sections
    ranges = []
    for name, im in imgs.items():
        for start, end, off, seg, sec in im.sections:
            ranges.append((start, end, im))
    ranges.sort(key=lambda x: x[0])

    def find_img(va):
        for start, end, im in ranges:
            if start <= va < end:
                return im
        return None

    syms = {}
    for name, im in imgs.items():
        for a, s in im.exports.items():
            syms[a] = "%s:%s" % (im.name, s)

    def describe_target(tgt, im):
        if tgt[0] == "C":
            c = is_const(tgt)
            if c is None:
                return "const?"
            s = im.section_of(c) if im else None
            if s:
                sym = syms.get(c) or (im.sym_at(c) if im else None)
                return "in:0x%x%s" % (c, (":" + sym) if sym else "")
            o = find_img(c)
            if o is not None:
                return "img:%s:0x%x" % (o.name, c)
            return "ext:0x%x" % c
        if tgt[0] == "L" and is_const(tgt[1]) is not None:
            return "slot:0x%x" % (is_const(tgt[1]) + tgt[2])
        if tgt[0] == "UNK":
            return "unk"
        return show(tgt)

    rows = []
    missing = collections.Counter()
    scanned = collections.Counter()
    nfun = 0
    for t in sorted(tgts):
        d = tgts[t]
        im = find_img(t)
        if im is None:
            missing[d["owner"]] += 1
            continue
        if im.text_va is None or not (im.text_va <= t < im.text_hi):
            missing[d["owner"] + " (not __text)"] += 1
            continue
        scanned[d["owner"]] += 1
        nfun += 1
        end = im.func_end(t)
        if end > t + 0x1000:
            end = t + 0x1000
        sym = im.exports.get(t) or im.syms.get(t) or "-"
        calls, stores = trace_func(im, t, end)
        for (va, mn, tgt, args) in calls:
            cls = [classify_arg(a) for a in args[:6]]
            nV = sum(1 for c in cls if c.startswith(("V64", "V32")))
            nD = sum(1 for c in cls if c.startswith(("D64", "D32")))
            nP = sum(1 for c in cls if c.startswith("P("))
            nC = sum(1 for c in cls if c == "C")
            tk = describe_target(tgt, im)
            rows.append((t, d["owner"], sym, va, mn, tk, nV, nD, nP, nC, ",".join(cls)))
        nst = 0
        for (va, mn, base, off, srcs) in stores:
            bcls = classify_arg(base)
            scls = [classify_arg(s) for s in srcs]
            interesting = (bcls.startswith(("V", "P(", "D")) or bcls == "A0"
                           or any(c.startswith(("V", "P(", "D")) for c in scls))
            if interesting:
                rows.append((t, d["owner"], sym, va, "ST:" + mn, "%s+0x%x" % (bcls, off),
                             0, 0, 0, 0, "|".join(scls)))
                nst += 1

    with open(os.path.join(OUT, "scan_all.tsv"), "w") as f:
        f.write("T\towner\tsymbol\tsite\tmn\ttarget\tnV\tnD\tnP\tnC\targs\n")
        for r in rows:
            f.write("\t".join(str(x) for x in r) + "\n")

    # calls only (mn not ST)
    calls = [r for r in rows if not r[4].startswith("ST:")]
    c3 = [r for r in calls if r[6] >= 3]
    c2 = [r for r in calls if r[6] == 2]
    with open(os.path.join(OUT, "calls_3v.tsv"), "w") as f:
        f.write("T\towner\tsymbol\tsite\tmn\ttarget\tnV\tnD\tnP\tnC\targs\n")
        for r in sorted(c3, key=lambda r: (-r[6], -r[7], r[1])):
            f.write("\t".join(str(x) for x in r) + "\n")
    with open(os.path.join(OUT, "calls_2v.tsv"), "w") as f:
        f.write("T\towner\tsymbol\tsite\tmn\ttarget\tnV\tnD\tnP\tnC\targs\n")
        for r in sorted(c2, key=lambda r: (-r[8], -r[9], r[1])):
            f.write("\t".join(str(x) for x in r) + "\n")

    st = [r for r in rows if r[4].startswith("ST:")]
    with open(os.path.join(OUT, "stores.tsv"), "w") as f:
        f.write("T\towner\tsymbol\tsite\tmn\tdst\tnV\tnD\tnP\tnC\tvalues\n")
        for r in st:
            f.write("\t".join(str(x) for x in r) + "\n")

    # summary
    by_owner = collections.defaultdict(lambda: [0, 0, 0, 0])  # targets, calls, c2, c3
    for t, d in tgts.items():
        by_owner[d["owner"]][0] += 1
    for r in calls:
        by_owner[r[1]][1] += 1
        if r[6] == 2:
            by_owner[r[1]][2] += 1
        if r[6] >= 3:
            by_owner[r[1]][3] += 1
    lines = []
    lines.append("step3-scan summary  (%.1fs)" % (time.time() - t0))
    lines.append("images loaded: %d  (%s)" % (len(imgs), ", ".join(sorted(imgs))))
    lines.append("targets total: %d ; scanned in __text: %d ; functions: %d" % (len(tgts), sum(scanned.values()), nfun))
    lines.append("missing targets by owner (image absent or target outside __text): %s" % dict(missing))
    lines.append("calls: %d ; calls with nV==2: %d ; nV>=3: %d ; stores: %d" % (len(calls), len(c2), len(c3), len(st)))
    lines.append("")
    lines.append("%-28s %8s %8s %6s %6s" % ("owner", "targets", "calls", "nV=2", "nV>=3"))
    for o, v in sorted(by_owner.items(), key=lambda kv: -kv[1][0]):
        lines.append("%-28s %8d %8d %6d %6d" % (o, v[0], v[1], v[2], v[3]))
    txt = "\n".join(lines) + "\n"
    open(os.path.join(OUT, "summary.txt"), "w").write(txt)
    print(txt)


if __name__ == "__main__":
    main()
