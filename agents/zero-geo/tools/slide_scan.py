#!/usr/bin/env python3
"""slide_scan.py - scan dsc dylibs for zero runs that, for some slide, contain
an Issue 4 Mem.db address encodable with nCol <= 168 (wave 34, zero-geo).

Input: data/good168.txt (goodset.py: lines 'B b0 b1 b2 min_ncol' = offsets
o = (B<<32)|0x81000000|o inside the good set) and extracted Mach-O dylibs
(iOS 27.3 shared cache, static vmaddrs, no slide).

Runtime address = static vmaddr + slide, slide multiple of 0x4000 in
[0, SLIDE_MAX] (SLIDE_MAX = 0x30000000, dyld arm64 cache max slide 512 MiB;
0x30000000 used as the upper bound in wave 33).  For every zero run
>= 0x340 bytes in a mapped segment (file bytes or zerofill) and every good
address g, the slides that put g inside [r0+s, r1+s) are the multiples of
0x4000 in (g-r1, g-r0] bounded by [0, SLIDE_MAX].

Outputs a summary (per lib, union slide coverage, examples) as text.
"""
import bisect
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GOOD = os.path.join(HERE, "..", "data", "good168.txt")
SLIDE_MAX = 0x30000000
STEP = 0x4000
MINRUN = 0x340


def load_good(path):
    """Returns sorted list of (g, B, b0, b1, b2, min_ncol)."""
    out = []
    with open(path) as f:
        for ln in f:
            p = ln.split()
            if len(p) != 5:
                continue
            B, b0, b1, b2, mn = (int(x) for x in p)
            g = (B << 32) | 0x81000000 | (b2 << 16) | (b1 << 8) | b0
            out.append((g, B, b0, b1, b2, mn))
    out.sort()
    return out


def zero_runs(path):
    """Yield (seg, r0, r1, kind, seg_start, seg_end) for zero runs >= MINRUN
    in mapped segments (file data and zerofill)."""
    import lief
    b = lief.parse(path)
    blob = open(path, "rb").read()
    for s in b.segments:
        vs = s.virtual_size
        if vs == 0:
            continue
        va = s.virtual_address
        fs = s.file_size
        fo = s.file_offset
        if fs and fo + fs <= len(blob):
            data = blob[fo:fo + fs]
        else:
            data = b""
        seg_end = va + vs
        i = 0
        n = len(data)
        while i < n:
            if data[i] == 0:
                j = i
                while j < n and data[j] == 0:
                    j += 1
                if j - i >= MINRUN:
                    yield (s.name, va + i, va + j, "file", va, seg_end)
                i = j
            else:
                i += 1
        if vs > fs and vs - fs >= MINRUN:
            yield (s.name, va + fs, va + vs, "zerofill", va, seg_end)


def slides_for_run(r0, r1, good_gs, slide_max=SLIDE_MAX):
    """Yield (slide, g_index) for each slide s (multiple of STEP, 0..max)
    such that some good g lies in [r0+s, r1-MINRUN+s): the 0x340 zero bytes
    starting at g must fit inside the shifted run [r0+s, r1+s)."""
    r1e = r1 - MINRUN
    if r1e < r0:
        r1e = r0
    # g must be in [r0, r1e + slide_max)
    lo = bisect.bisect_left(good_gs, r0)
    hi = bisect.bisect_left(good_gs, r1e + slide_max)
    res = []
    for idx in range(lo, hi):
        g = good_gs[idx]
        # s in (g - r1e, g - r0] and s in [0, slide_max], s % STEP == 0
        smax = g - r0
        if smax > slide_max:
            smax = slide_max
        if smax < 0:
            continue
        smin = g - r1e  # strict lower bound
        # smallest multiple of STEP > smin
        s = (smin // STEP + 1) * STEP
        if s <= smax:
            # keep every multiple in the interval (span may exceed STEP)
            while s <= smax:
                res.append((s, idx))
                s += STEP
    return res


def main():
    args = sys.argv[1:]
    max_report = 12
    dump_path = None
    files = []
    for a in args:
        if a.startswith("--max-report="):
            max_report = int(a.split("=", 1)[1])
        elif a.startswith("--dump="):
            dump_path = a.split("=", 1)[1]
        else:
            files.append(a)
    good = load_good(GOOD)
    gs = [g[0] for g in good]
    nslides = SLIDE_MAX // STEP + 1
    cover = [None] * nslides  # cover[k] = (libname, seg, r0, r1, static_addr, g, min_ncol) or None
    total_runs = 0
    total_pairs = 0
    per_lib = []
    for path in files:
        name = os.path.basename(path)
        try:
            runs = list(zero_runs(path))
        except Exception as e:  # noqa: BLE001
            print("SKIP %s: %s" % (name, e))
            continue
        lruns = 0
        lslides = set()
        best = None
        for (seg, r0, r1, kind, sstart, send) in runs:
            total_runs += 1
            lruns += 1
            for (s, idx) in slides_for_run(r0, r1, gs):
                g, B, b0, b1, b2, mn = good[idx]
                total_pairs += 1
                lslides.add(s)
                k = s // STEP
                if cover[k] is None:
                    cover[k] = (name, seg, r0, r1, g - s, g, mn)
                cand = (mn, name, seg, s, g - s, g)
                if best is None or cand < best:
                    best = cand
        per_lib.append((name, len(runs), len(lslides), best))
    cov = sum(1 for x in cover if x is not None)
    if dump_path:
        with open(dump_path, "w") as f:
            for k, c in enumerate(cover):
                if c is None:
                    continue
                f.write("%#x\t%s\t%s\t%#x\t%#x\t%#x\t%#x\t%d\n" %
                        (k * STEP, c[0], c[1], c[4], c[5], c[2], c[3], c[6]))
    print("good addresses=%d  libs=%d  zero_runs=%d  (run,g,slide) pairs=%d" %
          (len(good), len(per_lib), total_runs, total_pairs))
    print("sliderange 0..%#x step %#x -> %d slides; covered=%d (%.1f%%)" %
          (SLIDE_MAX, STEP, nslides, cov, 100.0 * cov / nslides))
    for (name, nruns, nsl, best) in sorted(per_lib):
        if nsl:
            print("  %-34s runs=%-4d slides=%-5d best: min_ncol=%d %s %#x static=%#x g=%#x" %
                  (name, nruns, nsl, best[0], best[2], best[3], best[4], best[5]))
        else:
            print("  %-34s runs=%-4d slides=0" % (name, nruns))
    # example per selected slides
    for s in (0, 0x4000, 0x10000000, 0x20000000, SLIDE_MAX):
        k = s // STEP
        c = cover[k]
        if c:
            print("slide %#010x -> lib=%s seg=%s run=%#x..%#x static=%#x runtime=%#x min_ncol=%d" % (s, c[0], c[1], c[2], c[3], c[4], c[5], c[6]))
        else:
            print("slide %#010x -> NO candidate" % s)
    # first missing slides (if any)
    miss = [k for k, v in enumerate(cover) if v is None]
    print("missing slides: %d" % len(miss))
    if miss and len(miss) <= 40:
        print("  ranges:", ", ".join("%#x" % (k * STEP) for k in miss[:40]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
