#!/usr/bin/env python3
"""Read logs/mtrace_vacuum.raw (LD_PRELOAD malloc log of the 3.53.0 instrumented
run on pocs/build_vacuum_poc.sql) and answer: after the Fts3SegReader frees, does
any allocation return the freed address before the stale fts3SnippetAdvance read?
Usage: mtrace_check.py logs/mtrace_vacuum.raw
"""
import re
import sys

lines = open(sys.argv[1], encoding="latin1", errors="replace").read().splitlines()
freed = []          # (line index, addr) from "[dbg] SEGFREE p=0x..."
stale = []          # (line index, pIter) from "[dbg] ADV pIter=0x..." whose addr is inside a freed reader
alloc_after = []
for i, l in enumerate(lines):
    m = re.search(r"\[dbg\] SEGFREE p=(0x[0-9a-f]+)", l)
    if m:
        freed.append((i, int(m.group(1), 16)))
    m = re.search(r"\[dbg\] SEGNEW p=(0x[0-9a-f]+) alloc=(\d+)", l)
    if m:
        alloc_after.append(("SEGNEW", i, int(m.group(1), 16), int(m.group(2))))
    m = re.match(r"[MC] (0x[0-9a-f]+) (\d+)", l)
    if m:
        alloc_after.append(("malloc", i, int(m.group(1), 16), int(m.group(2))))

print("reader frees (line, addr):", [(i, hex(a)) for i, a in freed])
# stale pointer = a cached pHead inside one of the freed readers (reader base .. base+179)
for i, l in enumerate(lines):
    m = re.search(r"\[dbg\] ADV pIter=(0x[0-9a-f]+)", l)
    if m:
        p = int(m.group(1), 16)
        for fi, fa in freed:
            if fa <= p < fa + 179 and i > fi:
                stale.append((i, p, fa))

print("stale ADV reads (line, pIter, freed reader):",
      [(i, hex(p), hex(fa)) for i, p, fa in stale])
if stale:
    first_i, first_p, first_fa = stale[0]
    fi = [fi for fi, fa in freed if fa == first_fa][0]
    between = [a for a in alloc_after if fi < a[1] < first_i]
    print("allocations between the free of %s (line %d) and the first stale read (line %d): %d"
          % (hex(first_fa), fi, first_i, len(between)))
    for kind, i, addr, size in between:
        print("   %s line %d addr %s size %d%s" % (kind, i, hex(addr), size,
              "  <-- SAME AS FREED" if addr == first_fa else ""))
    reuse = [(k, i, hex(a), s) for k, i, a, s in alloc_after if i > fi and a == first_fa]
    print("reuse after free (allocations returning the freed address after line %d): %s"
          % (fi, reuse if reuse else "none"))
    big = [(i, a, s) for k, i, a, s in alloc_after if fi < i < first_i and 160 <= s <= 200]
    print("176..184-size class allocations in that window:", [(i, hex(a), s) for i, a, s in big])
