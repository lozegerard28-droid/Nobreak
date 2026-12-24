#!/usr/bin/env python3
"""analyze_trace.py - parse the sim_xz353 stderr trace (CVE-2026-119374 under
the XZone model) and print: per-delete-step table (leaf size, footer size,
aIdx size -> XZone bin, overflow beyond the block), the chunk-22 timeline and
the backtrace summary. Usage: analyze_trace.py <run2.err> [run3.err]"""
import re
import sys

BINS = [16, 32, 48, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448,
        512, 640, 768, 896, 1024, 1280, 1536, 1792, 2048, 2560, 3072, 3584,
        4096, 5120, 6144, 7168, 8192, 10240, 12288, 14336, 16384, 20480,
        24576, 28672, 32768]


def r8(n):
    return (n + 7) & ~7


def bin_of(n):
    if n > 32768:
        return ((n + 16383) // 16384) * 16384
    for b in BINS:
        if b >= n:
            return b
    return None


def parse_trace(path):
    steps = []
    cur = None
    for ln in open(path, errors="replace"):
        m = re.search(r"\[SEC\] #(\d+) p=(\S+) pLeaf=(\S+) aPg=(\S+) nn=(\d+) szLeaf=(\d+) "
                      r"nPg_in=(-?\d+) iPgIdx_in=(\d+) nIdx=(\d+) iOff=(-?\d+) iNextOff=(-?\d+) "
                      r"nShift=(-?\d+) iDelKeyOff=(-?\d+) bDel=(\d+)", ln)
        if m:
            cur = dict(no=int(m.group(1)), nn=int(m.group(5)), sz=int(m.group(6)),
                       nidx=int(m.group(9)), nShift=int(m.group(12)),
                       cross=None, after=None, mut=None)
            steps.append(cur)
            continue
        m = re.search(r"\[SEC\] CROSS nPg=(\d+) iIdx=(\d+) iKeyIn=(-?\d+) iPrevKeyOut=(-?\d+) aIdxOff=(\d+)", ln)
        if m and cur is not None:
            cur["cross"] = tuple(int(x) for x in m.groups())
            continue
        m = re.search(r"\[SEC\] after nPg=(-?\d+) over_block_end=(-?\d+) iIdx=(\d+) iKeyIn=(-?\d+) "
                      r"aIdx_mutated=(\d+) first_mut=(-?\d+) nIdx=(\d+)", ln)
        if m and cur is not None:
            cur["after"] = tuple(int(x) for x in m.groups())
    return steps


def main():
    steps = parse_trace(sys.argv[1])
    print("%3s %5s %5s %5s %6s %6s %6s %6s %7s %7s %6s %6s" %
          ("#", "nn", "szLf", "nIdx", "leafBk", "aIdxBk", "nPgIn", "nPgOut", "ovfBlk", "ovfAllc", "cross", "mut"))
    for s in steps:
        leaf_req = r8(16 + s["nn"] + 20)
        aidx_req = r8(s["nidx"] + 16)
        leafb = bin_of(leaf_req)
        aidxb = bin_of(aidx_req)
        after = s["after"]
        nout = after[0] if after else None
        ovf_blk = nout - (leafb - 16) if nout is not None else None
        ovf_alloc = nout - (16 + s["nn"] + 20) if nout is not None else None
        cross = s["cross"][1] if s["cross"] else "-"
        mut = after[4] if after else None
        print("%3d %5d %5d %5d %6d %6d %6d %6s %7s %7s %6s %6s" %
              (s["no"], s["nn"], s["sz"], s["nidx"], leafb, aidxb,
               s["sz"] - s["nShift"],
               nout, ovf_blk, ovf_alloc, cross, mut))
        if ovf_blk is not None and ovf_blk > 0:
            print("    >>> OVERFLOW beyond leaf block: %d bytes (leaf bin %d; aIdx bin %d%s)" %
                  (ovf_blk, leafb, aidxb,
                   " ; aIdx in SAME bin -> victim = aIdx block" if aidxb == leafb else
                   " ; aIdx in ANOTHER bin -> next block of the leaf chunk is targeted"))


if __name__ == "__main__":
    main()
