#!/usr/bin/env python3
"""x01_table.py - distinct callees that receive STR (zExpanded) exactly in x0 or x1
(entry-taint scan out/x2_entry.tsv), with counts + first example. -> out/x2_x01_str.txt"""
import os, collections
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(HERE), "out")
rows = [l.rstrip("\n").split("\t") for l in open(os.path.join(OUT, "x2_entry.tsv"))][1:]
for pos, label in ((0, "x0"), (1, "x1")):
    c = collections.Counter(); ex = {}
    for r in rows:
        if r[0] != "CALL": continue
        a = r[9].split("|")
        if a[pos] == "STR":
            c[r[7]] += 1
            ex.setdefault(r[7], r)
    lines = ["== STR exact at %s : %d appels, %d cibles distinctes ==" % (label, sum(c.values()), len(c))]
    for cal, n in c.most_common():
        r = ex[cal]
        lines.append("%4d  %-46s ex: T=0x%x %s | site=0x%x | args=%s" % (n, cal, int(r[1]), r[3], int(r[4]), r[9]))
    open(os.path.join(OUT, "x2_x01_str_%s.txt" % label), "w").write("\n".join(lines) + "\n\n")
    print("\n".join(lines[:40]))
