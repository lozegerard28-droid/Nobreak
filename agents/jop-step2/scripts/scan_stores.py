#!/usr/bin/env python3
"""scan_stores.py - store-oriented scan of the 539 signed-slot targets (libsqlite3 27.3).

Three questions (step-2 building blocks, with 2 chosen args F(x0=arg0, x1=arg1)):
  1. stores of x1 (A1) through an A0-rooted address  -> "F(x0, x1) writes x1 somewhere"
  2. stores into [x1 + off]                           -> out-param through chosen arg1
  3. first basic block: direct `str x1/w1, [x0+off]`   -> cleanest setters
Linear over-approximation (same engine as scan_dispatch.py).

Run: python3 scan_stores.py > out/scan_stores.txt
"""
import os
import re
import sys

sys.path.insert(0, os.path.dirname(__file__))
from lib import Image, universe_targets  # noqa: E402
import scan_dispatch as sd  # noqa: E402

TEXT_LO = 0x19e790000
TEXT_HI = 0x19e9309a8


def main():
    img = Image()
    tgt = universe_targets()
    rows_a1, rows_out, rows_first = [], [], []
    for t in sorted(tgt):
        fs, fe = tgt[t]
        if not (TEXT_LO <= t < TEXT_HI):
            continue
        end = min(fe, t + 0xc00) if fe - t > 0xc00 else fe
        calls, stores = sd.trace_func(img, fs, end)
        insns = img.dis_stream(fs, end)
        idx = {va: i for i, (va, mn, op) in enumerate(insns)}
        for (va, mn, base, off, srcs) in stores:
            if any(s == ("A", 1) for s in srcs) and sd.a0_rooted(base):
                rows_a1.append((t, va, idx.get(va, 0), mn, sd.show(base), off, [sd.show(s) for s in srcs]))
            if base == ("A", 1) or (base[0] == "ADD" and base[1] == ("A", 1)):
                rows_out.append((idx.get(va, 0), t, va, mn, off, [sd.show(s) for s in srcs]))
        # first basic block direct store of x1/w1 to [x0+off]
        for va, mn, op in insns[:60]:
            if mn in ("ret", "retab", "brk", "bl", "blraaz") or mn.startswith("b.") or mn in (
                    "cbz", "cbnz", "tbz", "tbnz", "b"):
                break
            if mn in ("str", "strb", "strh") and re.search(r"(^|,\s*)(x1|w1)(\s*,|$)", op) and "[x0" in op:
                rows_first.append((t, va, mn + " " + op))
                break
    print("== 1. stores of x1 (A1) through an A0-rooted address ==")
    for t, va, i, mn, b, off, srcs in rows_a1:
        print("T=0x%x site=0x%x (+%d insns) %-4s base=%s +0x%x srcs=%s" % (t, va, i, mn, b, off, srcs))
    print()
    print("== 2. stores into [x1 + off] (out-param via chosen arg1), first 0x400 bytes ==")
    rows_out.sort()
    for i, t, va, mn, off, srcs in rows_out:
        print("T=0x%x site=0x%x (+%d) %s [A1+0x%x]=%s" % (t, va, i, mn, off, srcs))
    print()
    print("== 3. first basic block: str x1/w1 -> [x0+off] ==")
    for t, va, txt in rows_first:
        print("T=0x%x site=0x%x %s" % (t, va, txt))


if __name__ == "__main__":
    main()
