#!/usr/bin/env python3
"""window.py - langage des octets ecrits dans le voisin (bug 49, flux varints).

Le flux copie par fts3ColumnlistCopy est une suite de varints FTS3 canoniques
de valeur >= 2 (out1 de fts3PoslistPhraseMerge). L'ecriture hors bornes est :
   P + 0x00      (P = suffixe du flux a partir de l'offset m du voisin ;
                  le 0x00 final est *p++ = POS_END de fts3PoslistMerge)
Le voisin recoit donc un *suffixe* du flux (fenetre) suivi d'un octet 0x00.

Ce module caracterise les octets T qu'on peut faire atterrir au debut du
voisin (fenetre d'un flux varint valide, terminee par un varint complet) :
  - pas d'octet 0x00 ;
  - un octet < 0x80 termine toujours un varint ; un octet 0x80..0xff est une
    continuation (1 a 9 autorisees) ;
  - un varint d'un octet doit valoir 2..0x7f (0x01 seul interdit) ;
  - le dernier octet d'un varint multi-octets vaut 1..0x7f (0x00 interdit) ;
  - le premier octet de T peut etre la suite d'un varint commence avant T
    (dans le remplissage, dans le tampon) : 0x01 y est alors permis.
"""
from model import put_varint


def parse_window(T, allow_partial_start=True):
    """Verifie si T est une fenetre valide. Renvoie (ok, detail)."""
    n = len(T)
    if n == 0:
        return False, "vide"
    if 0x00 in T:
        return False, "octet 0x00 interdit"
    # essai 1 : T commence a une frontiere de varint
    ok, why = _scan(T, start_in_varint=False)
    if ok:
        return True, "frontiere"
    if allow_partial_start:
        ok2, why2 = _scan(T, start_in_varint=True)
        if ok2:
            return True, "suite de varint (commence avant T)"
        return False, "frontiere: %s ; suite: %s" % (why, why2)
    return False, why


def _scan(T, start_in_varint):
    n = len(T)
    i = 0
    if start_in_varint:
        # T[0] est soit une continuation, soit la fin d'un varint commence avant
        if T[0] >= 0x80:
            c = 1
            i = 1
            while i < n and T[i] >= 0x80:
                c += 1
                i += 1
            if i == n:
                return False, "T finit dans un varint"
            if c > 9:
                return False, "varint > 10 octets"
            if T[i] == 0x00:
                return False, "final 0x00"
            i += 1
        else:
            # T[0] final d'un varint multi-octets commence avant T
            if T[0] == 0x00:
                return False, "final 0x00"
            i = 1
    while i < n:
        b = T[i]
        if b == 0x00:
            return False, "0x00"
        if b < 0x80:
            if b == 0x01:
                return False, "varint 1 octet de valeur 1"
            i += 1
            continue
        # varint multi-octets
        c = 0
        while i < n and T[i] >= 0x80:
            c += 1
            i += 1
        if c > 9:
            return False, "varint > 10 octets"
        if i == n:
            return False, "T finit dans un varint (dernier octet continuation)"
        if T[i] == 0x00:
            return False, "final 0x00"
        i += 1
    return True, "ok"


def need_partial_start(T):
    """True si T n'est valide qu'en tant que suite d'un varint commence avant."""
    ok0, _ = _scan(T, False)
    if ok0:
        return False
    ok1, _ = _scan(T, True)
    assert ok1, T.hex()
    return True


def filler_for(m, partial):
    """Remplissage de m octets (dans le tampon) valide ; si partial, se termine
    par une continuation 0x81 pour que T[0] soit la fin du varint."""
    if m <= 0:
        assert not partial
        return b""
    if partial:
        assert T0_needs_final_byte()
        return b"\x41" * (m - 1) + b"\x81"
    return b"\x41" * m


def T0_needs_final_byte():
    return True


def build_stream(T, m):
    """Flux S = remplissage(m) || T ; leve AssertionError si S n'est pas un
    flux valide (parse_target le verifie aussi)."""
    ok, why = parse_window(T)
    assert ok, (why, T.hex())
    part = need_partial_start(T)
    if part:
        assert T[0] < 0x80, "T[0] final d'un varint multi-octets requis"
        S = b"\x41" * (m - 1) + b"\x81" + T if m >= 1 else None
    else:
        S = b"\x41" * m + T
    # verification : S doit etre un flux canonique de varints >= 2
    i = 0
    while i < len(S):
        b = S[i]
        j = i
        while j < len(S) and S[j] >= 0x80:
            j += 1
        assert j < len(S), "S finit dans un varint"
        chunk = S[i:j + 1]
        v = 0
        for k, c in enumerate(chunk):
            v |= (c & 0x7F) << (7 * k)
        assert put_varint(v) == chunk, ("varint non canonique", i, chunk.hex())
        assert v >= 2, ("valeur < 2", v, i)
        i = j + 1
    return S


if __name__ == "__main__":
    tests = [
        (b"\x47", True),
        (b"\xbd\x7f", True),
        (b"\x01", True),           # possible seulement en fin de varint commence avant
        (b"\x41\x01\x41", False),  # 0x01 seul au milieu
        (b"\x00", False),
        (b"\x41\x00", False),
        (b"\x81\x00", False),
        (b"\x81" * 9 + b"\x01", True),
        (b"\x81" * 10 + b"\x01", False),
        (b"\x81" * 9 + b"\x7f", True),
        (b"\x41\x81", False),      # finit dans un varint
        (b"\x47\x01", False),      # 0x01 seul (apres 0x47) interdit
    ]
    for T, want in tests:
        ok, why = parse_window(T)
        print("%-24s got=%-5s want=%-5s (%s)" % (T.hex(), ok, want, why))
