#!/usr/bin/env python3
"""Summarise an NB_TRACE=1 trace (stderr of sim_trace).

Usage: python3 analyze_trace.py <trace.err>
Prints: NBMERGE start/end, the 1st overflow-copy line, the live SQLite
allocations around the `out` buffer at NBMERGE start, and allocations/frees
after NBMERGE end (pData etc.).
"""
import re
import sys

path = sys.argv[1] if len(sys.argv) > 1 else "trace_run.err"
lines = open(path, errors="replace").read().splitlines()
live = {}
outp = None
for i, l in enumerate(lines):
    m = re.match(r"NBALLOC seq=(\d+) op=M ptr=(0x[0-9a-f]+) size=(\d+)", l)
    if m:
        live[int(m.group(2), 16)] = (int(m.group(3)), int(m.group(1)), "M")
        continue
    m = re.match(r"NBALLOC seq=(\d+) op=R new=(0x[0-9a-f]+) size=(\d+) raw=(0x[0-9a-f]+) old=(0x[0-9a-f]+)", l)
    if m:
        live.pop(int(m.group(5), 16), None)
        live[int(m.group(2), 16)] = (int(m.group(3)), int(m.group(1)), "R")
        continue
    m = re.match(r"NBALLOC seq=(\d+) op=F ptr=(0x[0-9a-f]+)", l)
    if m:
        live.pop(int(m.group(2), 16), None)
        continue
    if l.startswith("NBMERGE start"):
        outp = int(re.search(r"out=(0x[0-9a-f]+)", l).group(1), 16)
        print(l)
        print("live SQLite allocations near out at NBMERGE start:")
        for p, (size, seq, op) in sorted(live.items()):
            if abs(p - outp) < 0x10000:
                print(f"  {op} seq={seq} ptr={p:#x} size={size} rel={p - outp:+#x}")
        for m2 in re.finditer(r"aBuf\[(\d+)\]\.n=(\d+)", "\n".join(lines[i:i + 20])):
            if int(m2.group(2)):
                print(f"  aBuf[{m2.group(1)}].n={m2.group(2)}")
    if l.startswith("NBMERGE copy") and "OVERFLOW" in l:
        print("first overflowing copy:", l[:200])
    if l.startswith("NBMERGE end"):
        print(l)
        for x in lines[i + 1:i + 12]:
            if x.startswith("NBALLOC"):
                print("  after:", x[:140])
