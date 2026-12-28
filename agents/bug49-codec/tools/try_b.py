#!/usr/bin/env python3
"""try_b.py - exploration interactive : A fixe (synth.build_A), B candidat.
Affiche sauvegardes de out1/out2, B_t, copies de colonnes."""
import sys

from model import get_varint, near_merge, s64, u64
from synth import build_A, encode_poslist, parse_target, doclist_from_positions


def parse_pos(b):
    out = []
    cur = 0
    for k, d in enumerate(b):
        cur = s64(d - 2) if k == 0 else s64(cur + d - 2)
        out.append(cur)
    return out


def run(Apos, Bpos, verbose=True):
    plA = encode_poslist(Apos)
    plB = encode_poslist(Bpos)
    nA, nB = len(plA), len(plB)
    aTmp_size = (nA + nB) * 2 + 10
    outB, res1, _, _, _ = near_merge(aTmp_size, 11, 11, plA, plB)
    nNew = len(outB) - 1
    plBt = outB[:nNew] + b"\x00"
    ev = []
    outA, res2, aTmp, cc, warn = near_merge(aTmp_size, 11, 11, plBt, plA, ev)
    o1 = [e for e in ev if e.kind == "PM1"]
    o2 = [e for e in ev if e.kind == "PM2"]
    s1 = [e.save for e in ev if e.kind == "SAVE" and e.sl == 0]
    s2 = [e.save for e in ev if e.kind == "SAVE" and e.sl == 1]
    if verbose:
        print("B_t len=%d vals=%s" % (nNew, [x for x in outB[:nNew].hex()]))
        bvals = []
        i = 0
        while i < nNew:
            v, i = get_varint(outB, i)
            bvals.append(s64(v))
        print("B_t positions:", parse_pos(bvals))
        print("out1 saves:", s1)
        print("out1 bytes:", (o1[0].out[:60].hex() if o1 else ""), "len", len(o1[0].out) if o1 else -1)
        print("out2 saves:", s2)
        print("out2 bytes:", (o2[0].out[:60].hex() if o2 else ""), "len", len(o2[0].out) if o2 else -1)
        print("colcopies:", cc, "outA len:", len(outA), "R:", nA + 12)
        print("outA hex:", outA[:120].hex())
    return dict(outB=outB, outA=outA, cc=cc, o1=o1, o2=o2, s1=s1, s2=s2, nA=nA, R=nA + 12)


if __name__ == "__main__":
    S = b"\x41" * 16
    vals = parse_target(S)
    Apos = build_A(102, 7, vals)
    print("A positions:", Apos)
    # candidat B : [90, 95, ...]
    Bpos = [90, 95, 105]
    run(Apos, Bpos)
