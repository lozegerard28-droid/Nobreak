#!/usr/bin/env python3
"""scan_zero.py <dylib> [...] [--ncol N] [--slide S] [--max-report K]

Scan Mach-O dylibs (extracted from the iOS 27.3 shared cache) for zero
runs >= 0x340 bytes in mapped segments (file bytes + zerofill), and test
every possible start address a in [run_start, run_end-0x340]:
  - canonical FTS5 varint parse of the 8 little-endian address bytes
    (tools/model.py: tail_stats; Mem.db appears twice in the fixed tail),
  - delta <= nCol+1 and tail walk range min_ncol <= nCol,
  - exists a start walk value v0 in [0, nCol-1] with 1 not in the colset.
Addresses are cache (non-slid) vmaddrs; add --slide S to test runtime
addresses = vmaddr + S.  Prints the best candidate per zero run."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import model  # noqa: E402


def addr_deltas_fast(addr, ncol):
    """Fast prefilter: parse the 8 address bytes as canonical 1/2-byte
    varints (any 9-byte or 3+-byte varint cannot stay canonical within
    nCol <= 1993).  Returns list of deltas or None."""
    bs = addr.to_bytes(8, "little")
    ds = []
    i = 0
    while i < 8:
        b = bs[i]
        if b < 0x80:
            d = b
            raw = bs[i:i + 1]
            n = 1
        else:
            if i + 1 >= 8:
                return None
            b2 = bs[i + 1]
            if b2 >= 0x80:
                return None
            if b == 0x80 or b > 0x8F:
                return None
            d = ((b & 0x7F) << 7) | b2
            raw = bs[i:i + 2]
            n = 2
            if d > ncol + 1:
                return None
        if model.putvarint_signed(d) != raw:
            return None
        ds.append(d)
        i += n
    return ds


def score(addr, ncol):
    if addr_deltas_fast(addr, ncol) is None:
        return None
    ts = model.tail_stats(addr)
    if not ts["ok"]:
        return None
    if ts["dmax"] > ncol + 1 or ts["min_ncol"] > ncol:
        return None
    lo = max(0, -ts["mn"])
    hi = ncol - 1 - ts["mx"]
    for v0 in range(lo, hi + 1):
        if (1 - v0) not in ts["visited_offsets"]:
            return {"min_ncol": ts["min_ncol"], "dmax": ts["dmax"],
                    "v0": v0, "lo": lo, "hi": hi, "bytes": ts["bytes"]}
    return None


def scan_file(path, ncol, slide=0.0, max_report=8):
    import lief
    b = lief.parse(path)
    blob = open(path, "rb").read()
    hits = []
    nruns = 0
    for s in b.segments:
        if s.virtual_size == 0:
            continue
        va = s.virtual_address
        vsize = s.virtual_size
        fsize = s.file_size
        foff = s.file_offset
        data = blob[foff:foff + fsize] if (fsize and foff + fsize <= len(blob)) else b""
        runs = []
        i = 0
        n = len(data)
        while i < n:
            if data[i] == 0:
                j = i
                while j < n and data[j] == 0:
                    j += 1
                if j - i >= 0x340:
                    runs.append((va + i, va + j, s.name))
                i = j
            else:
                i += 1
        if vsize > fsize and vsize - fsize >= 0x340:
            runs.append((va + fsize, va + vsize, s.name + "[zf]"))
        for (a0, a1, seg) in runs:
            nruns += 1
            best = None
            for a in range(a0, a1 - 0x340 + 1):
                st = score(a + int(slide), ncol)
                if st is not None:
                    key = (st["min_ncol"], a)
                    if best is None or key < (best[1]["min_ncol"], best[0]):
                        best = (a, st)
                        if slide == 0:
                            # correct key comparison with runtime address
                            pass
            if best:
                hits.append((seg, a0, a1, best[0], best[1]))
    return b.imagebase, nruns, hits


def main():
    args = sys.argv[1:]
    ncol = 1993
    slide = 0
    max_report = 8
    files = []
    i = 0
    while i < len(args):
        if args[i] == "--ncol":
            ncol = int(args[i + 1]); i += 2
        elif args[i] == "--slide":
            slide = int(args[i + 1], 0); i += 2
        elif args[i] == "--max-report":
            max_report = int(args[i + 1]); i += 2
        else:
            files.append(args[i]); i += 1
    if not files:
        print("usage: scan_zero.py <dylib> [...] [--ncol 1993] [--slide S]")
        return 1
    total = 0
    for path in files:
        try:
            base, nruns, hits = scan_file(path, ncol, slide, max_report)
        except Exception as e:  # noqa: BLE001
            print("== %s: SKIP (%s)" % (os.path.basename(path), e))
            continue
        total += len(hits)
        print("== %s base=%#x zero_runs>=0x340=%d hits=%d (ncol=%d slide=%#x)"
              % (os.path.basename(path), base, nruns, len(hits), ncol, int(slide)))
        for seg, a0, a1, a, st in sorted(hits, key=lambda x: (x[4]["min_ncol"], x[3]))[:max_report]:
            print("   %s run %#x..%#x cand %#x bytes=%s min_ncol=%d dmax=%d v0=%d"
                  % (seg, a0, a1, a, st["bytes"], st["min_ncol"], st["dmax"], st["v0"]))
    print("TOTAL hits=%d" % total)
    return 0


if __name__ == "__main__":
    sys.exit(main())
