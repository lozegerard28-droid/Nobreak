#!/usr/bin/env python3
"""symbolize_bt.py - print selected XZALLOC lines of a sim_xz353 trace
(NB_BT=1) with addr2line-symbolized backtraces.
Usage: symbolize_bt.py <run.err> <sim_xz353> [seq ...]"""
import re
import subprocess
import sys

path = sys.argv[1]
binary = sys.argv[2]
want = set(sys.argv[3:])

for ln in open(path, errors="replace"):
    if "XZALLOC" not in ln or "bt=" not in ln:
        continue
    m = re.search(r"seq=(\d+) ", ln)
    if want and (not m or m.group(1) not in want):
        continue
    print(ln.rstrip()[:180])
    addrs = [a for a in re.search(r"bt=([0-9a-fx,]+)", ln).group(1).strip(",").split(",") if a]
    for a in addrs:
        v = hex(int(a, 16) - 4)
        r = subprocess.run(["addr2line", "-f", "-C", "-e", binary, v],
                           capture_output=True, text=True).stdout.strip().splitlines()
        if len(r) >= 2:
            print("     %s @ %s" % (r[0], r[1].split("/")[-1]))
