#!/usr/bin/env python3
"""encode.py - encodeur bug 49 : suite d'octets cible -> racine forgee FTS3/FTS4.

Design (verifie sur model.py ET sqlite3_trace_asan 3.54.0) :
  A (terme "aa") positions : T1=v0-2, Td=T1-10, T2=T1-7, T3=T1-3, T4=T1+c-5,
      puis T5.. = T4 + cumul(u_i - 2) ou u_i sont les valeurs varint de S.
  B (terme "bb") positions : [T1-10, T1-5, T1+1, T1+5] + [T-5, T+5] pour T5..
  out1 = PM(B_t, A, sl=0) = varint(v0) || 0x01 || varint(c) || S   (colonne c)
  out2 = PM(A, B_t, sl=1) = varint(v0) || 0x03 || varint(c) || S   (colonne 0)
  merge(trim 2) : colonne 0 fusionnee (= out2), puis out1 passe en colonne c
  (iCol1=c < iCol2=END) -> fts3ColumnlistCopy copie S (src = aTmp + 2 + len(c))
  a dst = 1 + |out2| + 1 + len(varint(c)) = 2 + len(varint(v0)) + len(varint(c))*2 + |S| + ... (cf. dst_offset).

Contraintes :
  - S = suite de varints FTS3 canoniques de valeur >= 2 (cf. window.py).
  - v0 : 1 octet (v0 <= 127, ex. 102) -> dst-|S| pair (cible de longueur PAIRE) ;
          2 octets (v0 >= 128, ex. 150) -> dst-|S| impair (cible IMPAIRE).
  - Le voisin recoit S[m:] + 0x00, m = U(R) - dst (U = taille utilisable du
    bloc de l'allocateur pour la requete R = nDoclist+11).
"""
from model import put_varint, get_varint, s64, u64, near_merge
from synth import encode_poslist, parse_target, doclist_from_positions

V0_EVEN = 102     # varint 1 octet -> cible de longueur paire (arrondi 8)
V0_ODD = 150      # varint 2 octets -> cible de longueur impaire
COL = 7


def build_positions(v0, target_vals, col=COL):
    T1 = v0 - 2
    Td = T1 - 10
    T2 = T1 - 7
    T3 = T1 - 3
    T4 = T1 + col - 5
    Apos = [T1, Td, T2, T3, T4]
    cur = T4
    for u in target_vals:
        cur = s64(cur + u - 2)
        Apos.append(cur)
    Bpos = [T1 - 10, T1 - 5, T1 + 1, T1 + 5]
    for t in Apos[5:]:
        Bpos += [s64(t - 5), s64(t + 5)]
    return Apos, sorted(set(Bpos))


def geometry(S, v0, col=COL):
    """Tailles attendues : nDoclist, R (requete), dst (offset buffer), |W|."""
    lv0 = len(put_varint(v0))
    lc = len(put_varint(col))
    nA = lv0 + 10 + 1 + 1 + lc + len(S)       # deltas de A (sans 0x00)
    nDoclist = 1 + nA + 1                      # docid 0x01 + deltas + 0x00
    W = lv0 + 1 + lc + len(S)                  # out2 (sans 0x00) : v0, 3, c, S
    hdr = 1 + lc
    dst = 1 + W + hdr                          # offset du debut de S dans le buffer
    R = nDoclist + 11                          # taille demandee (FTS3_VARINT_MAX+1)
    return dict(lv0=lv0, lc=lc, nDoclist=nDoclist, R=R, dst=dst, W=W, hdr=hdr,
                dst_moins_S=dst - len(S))


def check(Apos, Bpos, S, v0, col=COL):
    plA = encode_poslist(Apos)
    plB = encode_poslist(Bpos)
    aT = (len(plA) + len(plB)) * 2 + 10
    outB, r1, _, _, _ = near_merge(aT, 11, 11, plA, plB)
    if r1 == 0 or outB[:-1] != plB:
        return dict(ok=False, why="trim1 B_t != B")
    plBt = outB[:-1] + b"\x00"
    ev = []
    outA, r2, _, cc, _ = near_merge(aT, 11, 11, plBt, plA, ev)
    pms = [e for e in ev if e.kind == "PM"]
    o1, o2 = pms[0].out, pms[1].out
    want1 = put_varint(v0) + b"\x01" + put_varint(col) + S
    want2 = put_varint(v0) + b"\x03" + put_varint(col) + S
    g = geometry(S, v0, col)
    ok = (o1 == want1 and o2 == want2 and len(cc) == 1
          and cc[0][0] == g["lv0"] + 1 + g["lc"] and cc[0][1] == len(S)
          and cc[0][2] == g["dst"] - 1 and len(outA) == g["dst"] + len(S)
          and len(plA) + 2 == g["nDoclist"])
    return dict(ok=ok, o1=o1, o2=o2, cc=cc, outA=outA, nA=len(plA),
                nDoclist=g["nDoclist"], R=g["R"], dst=g["dst"],
                why=("" if ok else "sortie inattendue"))


def encode_stream(S, v0, col=COL, verify=True):
    vals = parse_target(S)
    Apos, Bpos = build_positions(v0, vals, col)
    d1 = doclist_from_positions(Apos)
    d2 = doclist_from_positions(Bpos)
    g = geometry(S, v0, col)
    res = dict(d1=d1, d2=d2, S=S, Apos=Apos, Bpos=Bpos, v0=v0, col=col, **g)
    res["nDoclistA"] = len(d1)
    assert len(d1) == g["nDoclist"], (len(d1), g["nDoclist"])
    if verify:
        r = check(Apos, Bpos, S, v0, col)
        res.update(r)
        res["ok"] = r["ok"]
    return res


def round8(r):
    return (r + 7) // 8 * 8


def solve(S, U=round8, max_m=64):
    """Trouve (m, v0) tels que m = U(R) - dst, S = remplissage(m) || T deja
    construit par l'appelant. Renvoie (m, v0) ou None."""
    n = len(S)
    best = None
    for v0 in (V0_EVEN, V0_ODD):
        g0 = geometry(b"", v0)  # pour dst-|S|
        for m in range(0, max_m + 1):
            # |S| = n + m si S = T ; ici on suppose que S est deja le flux complet
            g = geometry(S, v0)
            m_act = U(g["R"]) - g["dst"]
            if m_act == 0 and best is None:
                best = (0, v0)
    return best


def encode_target(T, U=round8):
    """Encode la cible T (octets ecrits au debut du voisin, suivis de 0x00).
    Cherche (v0, m) tels que le flux S = remplissage(m) || T ait
    m = U(R) - dst (debut du voisin = exactement T[0])."""
    from window import parse_window, need_partial_start
    ok, why = parse_window(T)
    assert ok, ("cible hors langage", why, T.hex())
    part = need_partial_start(T)
    for v0 in (V0_EVEN, V0_ODD):
        for m in range(1, 96):
            if part:
                # 0x81 (continuation) juste avant T : T[0] termine ce varint
                S = b"\x41" * (m - 1) + b"\x81" + T
            else:
                S = b"\x41" * m + T
            g = geometry(S, v0)
            m_act = U(g["R"]) - g["dst"]
            if m_act == m:
                r = encode_stream(S, v0)
                if r["ok"]:
                    r.update(T=T, m=m, partial=part, encode_target=True)
                    return r
    raise RuntimeError("pas de placement pour T len=%d" % len(T))


if __name__ == "__main__":
    P = b"\x41" * 40
    r = encode_stream(P, V0_EVEN)
    print("stream ok=%s dst=%s R=%s nDoclist=%s cc=%s" % (r["ok"], r["dst"], r["R"], r["nDoclist"], r["cc"]))
    for T in (b"\x47", b"\xbd\x7f", b"\x47\x00"[:1] + b"", b"\x41" * 8):
        try:
            rt = encode_target(T)
            print("target %-14s m=%-3d v0=%d ok=%s" % (T.hex(), rt["m"], rt["v0"], rt["ok"]))
        except Exception as e:
            print("target %-14s -> %s" % (T.hex(), e))
