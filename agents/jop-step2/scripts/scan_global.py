#!/usr/bin/env python3
"""Second pass: indirect calls from the 521 signed targets whose target is loaded from a
*constant* (global) data address (swappable slot, e.g. sqlite3Config / VFS / tables),
with at least one argument loaded from the A0 structure.

Question jop-step2: a target T(A0) that calls a global slot with A0-derived arguments
would turn the 8-byte dsc slot write (already available) into a chosen call with several
arguments (swap the global slot to any of the 882 signed pointers).

Usage: python scan_global.py > out/scan_global.txt
"""
import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from lib import Image, universe_targets  # noqa: E402
import scan_dispatch as sd  # noqa: E402

TEXT_LO = 0x19e790000
TEXT_HI = 0x19e9309a8


def const_addr(e):
    def cval(x):
        if x[0] == "C":
            return x[1]
        if x[0] == "ADD" and x[1][0] == "C":
            return x[1][1] + x[2]
        if x[0] == "ADD" and x[1][0] == "ADD":
            return cval(x[1]) + x[2]
        return None
    if e[0] == "L":
        c = cval(e[1])
        if c is not None:
            return c + e[2]
    if e[0] == "ADD":
        return cval(e)
    return None


def main():
    img = Image()
    tgt = universe_targets()
    rows = []
    for t in sorted(tgt):
        fstart, fend = tgt[t]
        if not (TEXT_LO <= t < TEXT_HI):
            continue
        end = min(fend, t + 0xc00) if fend - t > 0xc00 else fend
        calls, stores = sd.trace_func(img, fstart, end)
        for (va, mn, target, args) in calls:
            addr = const_addr(target)
            if addr is None:
                continue
            cls = [sd.classify_arg(a) for a in args[:6]]
            # keep calls that pass something derived from A0 (value or pointer) or are in
            # writable data (slot candidates)
            sec = img.section_of(addr)
            if sec is None:
                continue
            nd = sum(1 for c in cls if c.startswith(("V", "P(")))
            if nd == 0:
                continue
            rows.append((nd, t, va, mn, addr, sec, cls))
    rows.sort(key=lambda x: (-x[0], x[4]))
    print("== indirect calls via constant/global slot with A0-derived args ==")
    for nd, t, va, mn, addr, sec, cls in rows:
        print("T=0x%x site=0x%x %-7s slot=0x%x (%s) A0args=%d args=[%s]" % (t, va, mn, addr, sec, nd, ", ".join(cls)))


if __name__ == "__main__":
    main()
