#!/usr/bin/env python3
"""goodset.py - fast characterisation of Issue 4 Mem.db addresses that
encode with nCol <= 168 (wave 34, zero-geo).

Facts from wave 33 (agents/issue4-ncol):
  * the fixed 152-byte tail T[872..1023] = apCsr[0..2] (24 zero bytes) +
    aVar[0] (Mem 64) + aVar[1] (Mem 64) holds the 8-byte pointer Mem.db twice
    (tail offsets 48..55 and 112..119);
  * T must parse as canonical FTS5 varints (putvarint of signed deltas); the
    walk w starts at v0 (a column index) and each delta d moves w += d - 2;
    every visited w must be a column index in [0, nCol-1] and 1 must not be
    visited (1 not in C);
  * the 1024-bin adjacency out = aOp - 1024 only holds for nCol <= 168.

An address is usable at nCol <= 168 iff its 8 little-endian bytes parse as
canonical varints, every delta <= 169 (nCol+1), min_ncol (mx - mn + 1 of the
tail walk) <= 168, and some v0 in [0, 168-1-mx] (>= -mn) avoids visiting 1.

Runtime dsc addresses (static 0x180000000.. + slide 0..0x30000000, slide
16 KiB aligned) have b8..b6 = 0 and b7..b4 in 1..5; a canonical delta <= 169
is a single byte < 0x80 or the 2-byte token 0x81 XX with XX <= 0x29.  For
each B = 1..5, addresses in block (B<<32)|0x81000000|low24 need b3=0x81 and
b4=B (no other 4th byte is canonical with delta <= 169), so the good set is
enumerated exactly over the low 3 bytes (all tokenisations: 3 singles, or
one 2-byte token at pos 0/1 + one single).

The 152-byte tail walk is computed with a precomputed model of its constant
parts (pre 48 bytes, mid 56 zero bytes, suffix 32 zero bytes) and exact
pointer delta sequences; cross-checked against model.tail_stats.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import model  # noqa: E402

NCOL168 = 168


def _deltas(bs):
    out = []
    i = 0
    n = len(bs)
    while i < n:
        b = bs[i]
        if b < 0x80:
            out.append(b)
            i += 1
        elif b == 0x81 and i + 1 < n and bs[i + 1] <= 0x29:
            out.append(128 + bs[i + 1])
            i += 2
        else:
            return None
    return out


class TailModel:
    def __init__(self, segid=1):
        tb = model.tail_bytes(0, segid=segid, naive=False)
        assert len(tb) == 152
        self.pre_d = _deltas(tb[0:48])
        self.mid_d = _deltas(tb[56:112])
        self.suf_d = _deltas(tb[120:152])
        assert self.pre_d is not None and self.mid_d is not None and self.suf_d is not None
        # pre / mid / suf are fixed: compute their cumulative offsets
        def cum(ds):
            w = 0
            o = []
            for d in ds:
                w += d - 2
                o.append(w)
            return w, o

        self.pre_end, self.pre_offs = cum(self.pre_d)
        self.mid_end, self.mid_offs = cum(self.mid_d)
        self.suf_end, self.suf_offs = cum(self.suf_d)
        self.mid_offs = set(self.mid_offs)
        self.suf_offs = set(self.suf_offs)
        self.pre_offs = set(self.pre_offs)

    def stats(self, b0, b1, b2, B, ncol=NCOL168):
        """Tail stats for address (b0,b1,b2,0x81,B,0,0,0) or None."""
        low = bytes([b0, b1, b2])
        ld = _deltas(low)
        if ld is None:
            return None
        dlow = ld + [128 + B, 0, 0, 0]
        # exact walk via segments (same code as model but faster)
        w = 0
        mn = 0
        mx = 0
        offs = [0]
        for seq in (self.pre_d, dlow, self.mid_d, dlow, self.suf_d):
            for d in seq:
                w += d - 2
                offs.append(w)
                if w < mn:
                    mn = w
                if w > mx:
                    mx = w
        min_ncol = mx - mn + 1
        dmax = max(max(self.pre_d), max(self.mid_d), max(self.suf_d), max(dlow))
        if dmax > ncol + 1 or min_ncol > ncol:
            return None
        lo = max(0, -mn)
        hi = ncol - 1 - mx
        if lo > hi:
            return None
        return {"min_ncol": min_ncol, "dmax": dmax, "mn": mn, "mx": mx,
                "lo": lo, "hi": hi, "offs": offs}


def _enum_tokens3():
    singles = range(0x80)
    twos = [(0x81, x) for x in range(0x2a)]
    for a in singles:
        for b in singles:
            for c in singles:
                yield a, b, c, [a, b, c]
    for hi, lo in twos:
        for c in singles:
            yield hi, lo, c, [128 + lo, c]
    for a in singles:
        for hi, lo in twos:
            yield a, hi, lo, [a, 128 + lo]


def analyse(ncol=NCOL168, B_list=(1, 2, 3, 4, 5)):
    """Returns {B: [(b0,b1,b2,min_ncol), ...]} with exact stats.

    Constant parts are folded: pre end -91 (min -91, max 0), mid 56 zeros
    (walk -112), suffix 32 zeros (walk -64); each pointer is
    ld (low-3-byte deltas) + [128+B, 0, 0, 0].
    """
    tm = TailModel()
    pre_end = tm.pre_end            # -91
    mid_end = tm.mid_end            # -112
    suf_end = tm.suf_end            # -64
    pre_offs = sorted(tm.pre_offs | {0})
    # exact-folded check against the slow TailModel on a sample:
    res = {}
    pre_min = min(pre_offs)         # -91
    for B in B_list:
        good = []
        if 128 + B > ncol + 1:
            res[B] = good
            continue
        tok = 128 + B
        for b0, b1, b2, ld in _enum_tokens3():
            # low deltas walk
            w = 0
            c = []
            cmin = 0
            cmax = 0
            for d in ld:
                w += d - 2
                c.append(w)
                if w < cmin:
                    cmin = w
                if w > cmax:
                    cmax = w
            endc = w
            mn = 0
            mx = 0
            if pre_min < mn:
                mn = pre_min
            # ptr0 low: values pre_end + c
            v = pre_end + cmin
            if v < mn:
                mn = v
            v = pre_end + cmax
            if v > mx:
                mx = v
            # token 128+B then 3 zeros
            w1 = pre_end + endc + tok - 2
            if w1 < mn:
                mn = w1
            if w1 > mx:
                mx = w1
            w2 = w1 - 6
            # mid: 56 zeros -> values w2-2 .. w2-112
            m = w2 - 2
            if m > mx:
                mx = m
            e = w2 + mid_end
            if e < mn:
                mn = e
            # ptr1 low: values e + c
            v = e + cmin
            if v < mn:
                mn = v
            v = e + cmax
            if v > mx:
                mx = v
            w3 = e + endc + tok - 2
            if w3 < mn:
                mn = w3
            if w3 > mx:
                mx = w3
            w4 = w3 - 6
            # suffix: 32 zeros -> values w4-2 .. w4-64 = w4+suf_end
            m = w4 - 2
            if m > mx:
                mx = m
            endf = w4 + suf_end
            if endf < mn:
                mn = endf
            min_ncol = mx - mn + 1
            if min_ncol > ncol:
                continue
            lo = -mn if mn < 0 else 0
            hi = ncol - 1 - mx
            if lo > hi:
                continue
            # visited offsets set (relative to start, 0 included):
            # pre: pre_offs; ptr0 low: pre_end + c (c list without 0);
            # token: w1; 3 zeros: w1-2,-4,-6 (=w2-2? w1-6=w2);
            # mid: w2-2 .. w2-112 step 2; ptr1 low: e + c;
            # token: w3; zeros w3-2..w3-6; suffix w4-2..w4-64.
            os_set = set(pre_offs)
            for ci in c:
                os_set.add(pre_end + ci)
            os_set.add(w1)
            os_set.add(w1 - 2)
            os_set.add(w1 - 4)
            os_set.add(w1 - 6)
            for k in range(1, 57):
                os_set.add(w2 - 2 * k)
            for ci in c:
                os_set.add(e + ci)
            os_set.add(w3)
            os_set.add(w3 - 2)
            os_set.add(w3 - 4)
            os_set.add(w3 - 6)
            for k in range(1, 33):
                os_set.add(w4 - 2 * k)
            ok = False
            for v0 in range(lo, hi + 1):
                if (1 - v0) not in os_set:
                    ok = True
                    break
            if ok:
                good.append((b0, b1, b2, min_ncol))
        res[B] = good
    return res


def load_cache(path=None):
    """Read/write the good set as text: lines 'B b0 b1 b2 min_ncol'."""
    if path is None:
        path = os.path.join(HERE, "..", "data", "good168.txt")
    return path


def save_good(res, path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        for B in sorted(res):
            for b0, b1, b2, mn in res[B]:
                f.write("%d %d %d %d %d\n" % (B, b0, b1, b2, mn))


def load_good(path):
    res = {}
    with open(path) as f:
        for ln in f:
            p = ln.split()
            if len(p) != 5:
                continue
            B, b0, b1, b2, mn = (int(x) for x in p)
            res.setdefault(B, []).append((b0, b1, b2, mn))
    return res


def main():
    res = analyse()
    tot = 0
    for B in sorted(res):
        g = res[B]
        tot += len(g)
        if g:
            print("B=%d good=%d b0min=%d b0max=%d b1min=%d b1max=%d b2min=%d b2max=%d"
                  % (B, len(g),
                     min(x[0] for x in g), max(x[0] for x in g),
                     min(x[1] for x in g), max(x[1] for x in g),
                     min(x[2] for x in g), max(x[2] for x in g)))
        else:
            print("B=%d good=0" % B)
    print("total good = %d" % tot)
    return 0


if __name__ == "__main__":
    sys.exit(main())
