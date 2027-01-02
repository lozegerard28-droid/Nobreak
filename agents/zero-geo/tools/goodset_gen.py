#!/usr/bin/env python3
"""goodset_gen.py - good Issue 4 Mem.db addresses for any nCol (wave 34).

Generalises goodset.py (nCol <= 168) to an arbitrary nCol <= 1993.

Address shape for dsc runtime addresses [0x180000000, 0x600000000):
8 LE bytes b0..b7 = (b0, b1, b2, b3, B, 0, 0, 0) with B = 1..5 (b4).
Bytes b5..b7 are 0 (single-byte deltas 0).  b3..b4 form the varint token
[ b3, B ] with delta d = ((b3 & 0x7f) << 7) | B, so b3 is 0x81..0x8f
(d = 128*k + B <= nCol+1) and the token is canonical (putvarint(d) = [b3,B]).
The low 3 bytes b0..b2 are any concatenation of canonical tokens whose delta
is <= nCol+1 and whose encoding covers exactly 3 bytes:
  * 1-byte token: 0x00..0x7f (delta = byte);
  * 2-byte token: first byte f = 0x80 | (v >> 7), second = v & 0x7f,
    v in [128, nCol+1] (f in 0x81..0x8f for nCol <= 1993).
Tokenisations of exactly 3 bytes: 3 singles, or 1 single + 1 two-byte token
(at pos 0 or pos 1).  Two 2-byte tokens do not fit.

Tail walk model: fixed pre 48 bytes (end -91, min -91), mid 56 zero bytes
(-112), suffix 32 zero bytes (-64); each pointer = low tokens + [b3, B] + 3
zeros.  A candidate is good iff all deltas <= nCol+1, min_ncol <= nCol, and
some v0 in [0, nCol-1-mx] (>= -mn) avoids visiting walk value 1.

Output file format (compatible with goodset.py / slide_scan.py):
  B b0 b1 b2 min_ncol      (here b3 is always 0x81 for nCol=168)
For general nCol the address is needed too, so a 6-column format is written:
  B b0 b1 b2 b3 min_ncol
and slide_scan_gen.py reads it.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import goodset as gs  # noqa: E402
import model  # noqa: E402


def tokens(ncol):
    """Canonical tokens (<= ncol+1) as (bytes tuple, delta)."""
    out = []
    lim = ncol + 1
    for b in range(0, 0x80):
        if b <= lim:
            out.append(((b,), b))
    for v in range(128, min(lim, 16383) + 1):
        f = 0x80 | (v >> 7)
        s = v & 0x7f
        out.append(((f, s), v))
    return out


def enum_low3(ncol):
    """Yield (b0,b1,b2, deltas) for all canonical tokenisations of 3 bytes."""
    singles = [(b,) for b in range(0x80) if b <= ncol + 1]
    twos = []
    for v in range(128, min(ncol + 1, 16383) + 1):
        twos.append((0x80 | (v >> 7), v & 0x7f, v))
    for a in singles:
        for b in singles:
            for c in singles:
                yield a[0], b[0], c[0], [a[0], b[0], c[0]]
    for f, s, v in twos:
        for c in singles:
            yield f, s, c[0], [v, c[0]]
    for a in singles:
        for f, s, v in twos:
            yield a[0], f, s, [a[0], v]


class Folder:
    """Folded tail walk (constant parts from goodset.TailModel)."""

    def __init__(self):
        tm = gs.TailModel()
        self.pre_end = tm.pre_end  # -91
        self.mid_end = tm.mid_end  # -112
        self.suf_end = tm.suf_end  # -64
        self.pre_offs = sorted(tm.pre_offs | {0})
        self.pre_min = min(self.pre_offs)

    def eval(self, ld, tok, ncol):
        """Return min_ncol or None if not good (deltas given)."""
        pre_end, mid_end, suf_end = self.pre_end, self.mid_end, self.suf_end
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
        mn = self.pre_min if self.pre_min < 0 else 0
        mx = 0
        v = pre_end + cmin
        if v < mn:
            mn = v
        v = pre_end + cmax
        if v > mx:
            mx = v
        w1 = pre_end + endc + tok - 2
        if w1 < mn:
            mn = w1
        if w1 > mx:
            mx = w1
        w2 = w1 - 6
        m = w2 - 2
        if m > mx:
            mx = m
        e = w2 + mid_end
        if e < mn:
            mn = e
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
        m = w4 - 2
        if m > mx:
            mx = m
        endf = w4 + suf_end
        if endf < mn:
            mn = endf
        min_ncol = mx - mn + 1
        if min_ncol > ncol:
            return None
        lo = -mn if mn < 0 else 0
        hi = ncol - 1 - mx
        if lo > hi:
            return None
        os_set = set(self.pre_offs)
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
        for v0 in range(lo, hi + 1):
            if (1 - v0) not in os_set:
                return min_ncol
        return None


def analyse(ncol, B_list=(1, 2, 3, 4, 5)):
    """Returns list of (B, b0, b1, b2, b3, min_ncol)."""
    fold = Folder()
    dmax = ncol + 1
    out = []
    lows = []
    for b0, b1, b2, ld in enum_low3(ncol):
        lows.append((b0, b1, b2, ld))
    for B in B_list:
        # token [b3, B]: canonical 2-byte token, value = ((b3&0x7f)<<7)|B
        for k in range(1, 16):
            b3 = 0x80 | k
            tok = (k << 7) | B
            if tok > dmax:
                continue
            for b0, b1, b2, ld in lows:
                mn = fold.eval(ld, tok, ncol)
                if mn is not None:
                    out.append((B, b0, b1, b2, b3, mn))
    return out


def save(res, path):
    with open(path, "w") as f:
        for B, b0, b1, b2, b3, mn in res:
            f.write("%d %d %d %d %d %d\n" % (B, b0, b1, b2, b3, mn))


def main():
    ncol = int(sys.argv[1]) if len(sys.argv) > 1 else 439
    out = os.path.join(HERE, "..", "data", "good_gen%d.txt" % ncol)
    res = analyse(ncol)
    save(res, out)
    cells = {}
    for B, b0, b1, b2, b3, mn in res:
        key = (B, b3)
        cells.setdefault(key, set())
    print("ncol=%d good=%d -> %s" % (ncol, len(res), out))
    # cluster summary: (B,b3) -> distinct b2 values
    per = {}
    for B, b0, b1, b2, b3, mn in res:
        per.setdefault((B, b3), set()).add(b2)
    print("clusters (B,b3): %d, total cluster count %d" %
          (len(per), sum(len(v) for v in per.values())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
