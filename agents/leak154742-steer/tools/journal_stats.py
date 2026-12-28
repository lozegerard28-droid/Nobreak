#!/usr/bin/env python3
"""journal_stats.py -- stats on a harness trace (journal A/F/R + [OOB]/[HASH]/[FLUSH]).

At the [OOB] line: how many allocations are live, how many in the 113..128 request
class (= XZone bin 128, the class of the 128-byte Fts5HashEntry), and the histogram
of all allocation request sizes in that class over the whole run.

Usage: journal_stats.py <trace.txt> [...]
"""
import collections
import re
import sys


def analyze(path):
    live = {}
    live128 = {}
    hist = collections.Counter()
    for ln in open(path):
        ln = ln.rstrip("\n")
        if ln.startswith("A "):
            f = ln.split()
            seq, n, p = f[1], int(f[2]), int(f[3], 16)
            live[p] = n
            hist[n] += 1
            if 113 <= n <= 128:
                live128[p] = n
        elif ln.startswith("F "):
            f = ln.split()
            p = int(f[2], 16)
            live.pop(p, None)
            live128.pop(p, None)
        elif ln.startswith("R "):
            f = ln.split()
            old, n, new = int(f[2], 16), int(f[3]), int(f[4], 16)
            live.pop(old, None)
            live128.pop(old, None)
            live[new] = n
            if 113 <= n <= 128:
                live128[new] = n
        elif ln.startswith("[OOB]"):
            print("%s: at [OOB]: live allocs=%d, live in request 113..128=%d %s"
                  % (path, len(live), len(live128), dict(collections.Counter(live128.values()))))
            break
    print("   alloc requests 113..128 (whole run): %s"
          % {k: hist[k] for k in sorted(hist) if 113 <= k <= 128})


for a in sys.argv[1:]:
    analyze(a)
