#!/usr/bin/env python3
"""analyze_stock.py - structure (positions) des listes du PoC amont 2.2."""
import re
import sys

from model import get_varint, s64, u64, near_merge


def parse_pos(buf):
    """Position-list simple colonne : suite de deltas jusqu'au 0x00.
    Renvoie (vals, positions)."""
    i = 0
    vals = []
    pos = []
    cur = 0
    while i < len(buf) and buf[i] != 0:
        v, np = get_varint(buf, i)
        i = np
        vals.append(s64(v))
        cur = s64(cur + s64(v) - 2)
        pos.append(cur)
    return vals, pos


def doc(doclist):
    assert doclist[0] == 1
    return doclist[1:]


if __name__ == "__main__":
    err = sys.argv[1] if len(sys.argv) > 1 else "/tmp/bug49-codec/stock.err"
    txt = open(err, errors="replace").read()
    docs = re.findall(r"\[T\] doclist n=(\d+) hex=([0-9a-f]+)", txt)
    d1 = bytes.fromhex(docs[0][1])
    d2 = bytes.fromhex(docs[1][1])
    vA, pA = parse_pos(doc(d1))
    vB, pB = parse_pos(doc(d2))
    print("A: %d valeurs ; positions[:14]=%s ... %s" % (len(vA), pA[:14], pA[-4:]))
    print("B: %d valeurs ; positions[:14]=%s ... %s" % (len(vB), pB[:14], pB[-4:]))
    outB, res1, aTmp, cc, warn = near_merge(len(pA) + len(pB), 11, 11, doc(d1), doc(d2))
    nNew = len(outB) - 1
    vBt, pBt = parse_pos(outB[:nNew] + b"\x00")
    print("B_t: %d valeurs ; positions[:14]=%s ... %s" % (len(vBt), pBt[:14], pBt[-4:]))
    for k in range(8):
        a = pA[k]
        near = [b for b in pBt if abs(b - a) <= 11]
        print("  A[%d]=%d  B_t nearby=%s" % (k, a, near[:6]))
