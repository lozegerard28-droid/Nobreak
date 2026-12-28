#!/usr/bin/env python3
"""synth.py - construction d'une racine forgee dont le flux copie (bug 49) est
une suite d'octets choisie.

Modele (trim 2, cf. model.py) :
  out1 = PM(B_t, A, sl=0)  -> sauve les positions de A "proches-apres" B_t
  out2 = PM(A, B_t, sl=1)  -> sauve les positions de A "proches-avant" B_t
  merge(out1, out2) : la partie col 0 est fusionnee ; quand out1 passe a la
  colonne c (octet 0x01 ecrit par un delta 1) et que out2 est a END (0x00),
  fts3ColumnlistCopy copie dans la sortie la liste de colonne de out1 (S).

Convention : A = suite de positions (i64) encodee en deltas FTS3 ;
  delta_0 = pos_0 + 2 ; delta_k = pos_k - pos_{k-1} + 2 (mod 2^64).
  Une "descente" de D (pos_k = pos_{k-1} - D) s'encode avec delta = 2^64-D+2.
"""
from model import (
    put_varint, get_varint, s64, u64, near_merge, phrase_merge, poslist_merge,
    POSLIST_END, skip_columnlist,
)


def encode_poslist(pos):
    out = bytearray()
    prev = 0
    for k, p in enumerate(pos):
        d = u64(p + 2) if k == 0 else u64(p - prev + 2)
        out += put_varint(d)
        prev = p
    return bytes(out)


def doclist_from_positions(pos):
    return b"\x01" + encode_poslist(pos) + b"\x00"


def parse_target(S):
    """S (bytes) -> liste de valeurs (u64) ; exige des varints canoniques >= 2."""
    vals = []
    i = 0
    while i < len(S):
        b = S[i]
        v, ni = get_varint(S, i)
        assert ni > i
        # canonique : re-encodage identique
        assert put_varint(v) == S[i:ni], (i, S[i:ni].hex(), put_varint(v).hex())
        assert v >= 2, ("valeur < 2", v, i)
        vals.append(v)
        i = ni
    return vals


def build_A(v0, c, target_vals, lead=None, drop_to=None):
    """Construit les positions de A :
       [lead...] T1, Td, T2, T3, T4, T5, ... ou T1 = last lead
       Td = T1 - 10 (sautee par out1, sauvee par out2)
       T2 = T1 - 7   (sauvee, ecriture refusee dans out1)
       T3 = T1 - 3   (ecrit 1 -> 0x01)
       T4 = T1 + c - 5 (ecrit c)
       T5.. = suite des valeurs cible (T_{k+1} = T_k + u_k - 2)
    """
    if lead is None:
        lead = [100]          # T1 = 100 -> v0 = 102
    T1 = lead[-1]
    assert v0 == T1 + 2, (v0, T1 + 2)
    Td = drop_to if drop_to is not None else T1 - 10
    T2 = T1 - 7
    T3 = T1 - 3
    T4 = T1 + c - 5
    pos = list(lead) + [Td, T2, T3, T4]
    cur = T4
    for u in target_vals:
        cur = s64(cur + u - 2)
        pos.append(cur)
    return pos


def sim(Apos, Bpos, verbose=False):
    plA = encode_poslist(Apos)
    plB = encode_poslist(Bpos)
    dA = b"\x01" + plA + b"\x00"
    dB = b"\x01" + plB + b"\x00"
    nA = len(plA)
    nB = len(plB)
    aTmp_size = (nA + nB) * 2 + 10
    # trim 1 : B trime par A
    outB, res1, _, _, _ = near_merge(aTmp_size, 11, 11, plA, plB)
    nNew = len(outB) - 1
    plBt = outB[:nNew] + b"\x00"
    # trim 2 : A trime par B_t
    ev = []
    outA, res2, aTmp, cc, warn = near_merge(aTmp_size, 11, 11, plBt, plA, ev)
    o1 = [e for e in ev if e.kind == "PM1"]
    o2 = [e for e in ev if e.kind == "PM2"]
    if verbose:
        print("nA=%d nB=%d R=%d" % (nA, nB, nA + 12))
        print("trim1 written=%d B_t bytes=%s..." % (len(outB), outB[:16].hex()))
        print("out1 len=%d hex=%s..." % (len(o1[0].out) if o1 else -1, (o1[0].out[:24].hex() if o1 else "")))
        print("out2 len=%d hex=%s..." % (len(o2[0].out) if o2 else -1, (o2[0].out[:24].hex() if o2 else "")))
        print("colcopies=%s outA len=%d" % (cc, len(outA)))
    return dict(outB=outB, outA=outA, colcopies=cc, out1=(o1[0].out if o1 else b""),
                out2=(o2[0].out if o2 else b""), nA=nA, R=nA + 12, warn=warn)


if __name__ == "__main__":
    # exemple : S = 16 x 0x41 (varints 65) ; v0=102 (0x66), c=7
    S = b"\x41" * 16
    vals = parse_target(S)
    Apos = build_A(102, 7, vals)
    print("A positions:", Apos[:10], "...", Apos[-2:])
    # B : essai heuristique (a affiner)
    Bpos = [90, 95, 105]
    r = sim(Apos, Bpos, verbose=True)
    print("out1 hex:", r["out1"][:40].hex())
    print("out2 hex:", r["out2"][:40].hex())
