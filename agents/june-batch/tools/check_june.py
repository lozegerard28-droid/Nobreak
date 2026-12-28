#!/usr/bin/env python3
"""check_june.py - statique iOS 27.3 : correctifs SQLite de JUIN 2026 (branche 3.53)
echantillonnes dans libsqlite3.dylib 27.3 (sha256 9e269802...).

Lit /tmp/nb/ios/libsqlite3.dylib (ou $LIBSQLITE) avec capstone+LIEF
(/tmp/nb-ios-venv/bin/python) et verifie, adresse par adresse, la presence des
instructions qui caracterisent chaque correctif (comparaison 3.53.0 -> 3.54.0
+ patch GitHub du check-in).

Usage : LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python tools/check_june.py
Sortie : une ligne VERDICT par correctif ; exit 0 si toutes les verifications passent.
"""
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from lib import load                     # noqa: E402
from scan import Scan                    # noqa: E402

EXPECTED_SHA = "9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e"


class Checker:
    def __init__(self):
        self.img = load()
        self.sc = Scan(self.img)
        self.d = {a: (m, o) for a, m, o in self.sc.ins}
        self.ok = 0
        self.bad = 0

    def ins(self, va):
        return self.d.get(va, ("?", "?"))

    def expect(self, cond, label, detail=""):
        if cond:
            self.ok += 1
            print("  [OK]   %s%s" % (label, (" | " + detail) if detail else ""))
        else:
            self.bad += 1
            print("  [FAIL] %s%s" % (label, (" | " + detail) if detail else ""))

    def at(self, va, mn, op=None):
        m, o = self.ins(va)
        return m == mn and (op is None or o == op)


def main():
    c = Checker()
    img = c.img
    sha = hashlib.sha256(open(img.path, "rb").read()).hexdigest()
    print("dylib :", img.path)
    print("sha256:", sha)
    c.expect(sha == EXPECTED_SHA, "binaire 27.3 attendu (sha256)")
    ids = [s for _, s in img.find_strings("2026-04-09") if s.startswith("2026-04-09")]
    print("source-id:", ids[:1])
    c.expect(any("aapl" in s for s in ids), "source-id fork Apple (2026-04-09 ... aapl)")

    print()
    print("== A. 85afd8e291 (12/06) - fts3PutDeltaVarint : delta negatif refuse (garde, lot de juin)")
    c.expect(c.at(0x19e8d1e5c, "subs", "x12, x8, x11") and c.at(0x19e8d1e60, "b.mi", "#0x19e8d1ea0")
             and c.at(0x19e8d1ea0, "mov", "x8, x11"),
             "fts3PoslistMerge 0x19e8d1ba8 : subs/b.mi 0x19e8d1e5c -> 0x19e8d1ea0 (mov x8,x11)")
    c.expect(c.at(0x19e8d2400, "subs", "x9, x8, x21") and c.at(0x19e8d2404, "b.mi", "#0x19e8d242c"),
             "fts3PoslistPhraseMerge 0x19e8d2158 : subs/b.mi 0x19e8d2400 -> 0x19e8d242c")

    print()
    print("== B. bbaad09b3d (26/06) - fts3EvalDeferredPhrase : aOut = nPoslist*2 + 8")
    c.expect(c.at(0x19e8d4a1c, "sbfiz", "x22, x27, #1, #0x20") and c.at(0x19e8d4a20, "add", "x0, x22, #8")
             and c.at(0x19e8d4a2c, "bl", "#0x19e807130") and c.at(0x19e8d4a34, "add", "x1, x22, #8")
             and c.at(0x19e8d4a3c, "bl", "#0x1a00cf240"),
             "fts3EvalTestExpr 0x19e8d419c (fts3EvalDeferredPhrase inlina) : 2*nPoslist+8, malloc+memset",
             "0x19e8d4a1c sbfiz #1 (=x2), +8, memset")

    print()
    print("== C. 833d058ee3 (28/06) - fts5SegIterNextInit : iTermOff > szLeaf -> FTS5_CORRUPT")
    c.expect(c.at(0x19e8f81ec, "cmp", "w8, w20") and c.at(0x19e8f81f0, "b.le", "#0x19e8f8200")
             and c.at(0x19e8f81f4, "mov", "w8, #0x10b") and c.at(0x19e8f81f8, "str", "w8, [x28]")
             and c.at(0x19e8f8204, "str", "x8, [x21, #0x20]"),
             "fts5SetupPrefixIter 0x19e8f76d8 (fts5SegIterNextInit inlina) : cmp iTermOff,szLeaf ; b.le ; sinon rc=0x10b")

    print()
    print("== D. e583a723fa (03/06) - fts5PoslistFilterCallback : saut de varint borne a 9 octets")
    c.expect(c.at(0x19e90592c, "add", "w9, w9, #8") and c.at(0x19e905940, "cmp", "x8, x9")
             and c.at(0x19e905948, "b.lt", "#0x19e905934"),
             "fts5PoslistFilterCallback 0x19e9057c8 : iEnd=iOff+8 ; boucle cmp x8,x9 ; b.lt (borne 9 o)",
             "0x19e90592c add w9,w9,#8 ; 0x19e905940 cmp x8,x9 ; 0x19e905948 b.lt")

    print()
    print("== E. 8427cac764 (03/06) - fts5DoSecureDelete : iStart > nPg -> corruption")
    c.expect(c.at(0x19e8fd75c, "cmp", "w22, w27") and c.at(0x19e8fd760, "b.le", "#0x19e8fd78c")
             and c.at(0x19e8fd764, "mov", "w8, #0x10b") and c.at(0x19e8fd768, "str", "w8, [x19, #0x3c]"),
             "fts5FlushSecureDelete 0x19e8fd434 (fts5DoSecureDelete inlina) : cmp iStart,nPg ; b.le ; sinon rc=0x10b",
             "0x19e8fd75c cmp w22,w27 ; 0x19e8fd760 b.le ; 0x19e8fd764 mov w8,#0x10b")

    print()
    print("== F. a6eb055c35 (08/06, fusion 78a50f9e743a) - fts5SnippetFunction : nToken borne a [0,64]")
    c.expect(c.at(0x19e90f2d4, "cmp", "x0, #0x40") and c.at(0x19e90f2dc, "mov", "w8, #0x40"),
             "fts5SnippetFunction 0x19e90f050 : cmp valeur,#0x40 ; mov w8,#0x40 (clamp 64)",
             "0x19e90f2d4 cmp x0,#0x40 ; 0x19e90f2dc mov w8,#0x40")

    print()
    print("== G. 4e875ae5c3 (11/06) - RTree nodeAcquire : iNode <= 0 -> corruption")
    c.expect(c.at(0x19e91d288, "cmp", "x24, #1") and c.at(0x19e91d28c, "b.lt", "#0x19e91d2c8")
             and c.at(0x19e91d2d0, "mov", "w23, #0x10b"),
             "nodeAcquire 0x19e91d114 : apres blob_open OK, cmp iNode,#1 ; b.lt ; w23=0x10b",
             "0x19e91d288 cmp x24,#1 ; 0x19e91d28c b.lt ; 0x19e91d2d0 mov w23,#0x10b")

    print()
    print("== H. 27f80408b8 (26/06) - RTree : iDepth >= RTREE_MAX_DEPTH (40) refuse")
    c.expect(c.at(0x19e91d47c, "cmp", "w8, #0x27") and c.at(0x19e91d480, "b.hi", "#0x19e91d4c4"),
             "nodeAcquire 0x19e91d114 : cmp iDepth,#0x27 (39) ; b.hi -> corruption (= refus si >= 40)",
             "0x19e91d47c cmp w8,#0x27 ; 0x19e91d480 b.hi")

    print()
    print("== I. a9cea5b555 (24/06) - sqlite3ParseUri : longueur en 64 bits (strlen)")
    c.expect(c.at(0x19e8a0664, "bl", "#0x1a00d09e0") and c.at(0x19e8a06c0, "add", "x0, x26, #8"),
             "sqlite3ParseUri 0x19e8a0620 : bl strlen (0x1a00d09e0) ; nByte = x26+8 en 64 bits")
    mask = [a for a, (m, o) in c.d.items()
            if 0x19e8a0620 <= a < img.func_end(0x19e8a0620) and "#0x3fffffff" in o]
    c.expect(not mask, "sqlite3ParseUri : pas de masque sqlite3Strlen30 (#0x3fffffff) - longueur i64",
             "0x3fffffff trouve: %s" % [hex(a) for a in mask])

    print()
    print("== J. 38430aa5ed (16/06) + b22709dcb3 (15/06) - vues : profondeur limitee (message ajoute)")
    hits = img.find_strings("VIEWs and/or subqueries nested too deep")
    refs = c.sc.adrp_refs(hits[0][0]) if hits else []
    c.expect(bool(hits) and bool(refs), "chaine 'VIEWs and/or subqueries nested too deep' + reference",
             "chaine %s ; refs %s" % (hex(hits[0][0]) if hits else "absente",
                                      [hex(s) for s, _ in refs[:3]]))
    hits = img.find_strings("triggers nested too deep")
    refs = c.sc.adrp_refs(hits[0][0]) if hits else []
    c.expect(bool(hits) and bool(refs), "chaine 'triggers nested too deep' + reference",
             "chaine %s ; refs %s" % (hex(hits[0][0]) if hits else "absente",
                                      [hex(s) for s, _ in refs[:3]]))

    print()
    print("== K. 9d0e394080 / 62d17739bc27 (01/06, TRUNK seulement, jamais retropote sur 3.53) :")
    print("      fts5DlidxLvlPrev : while( a[ii]==0 ) SANS borne nn")
    # 0x19e8f474c = fts5DlidxLvlPrev (pData+0, iOff+8, bEof+0xc, iFirstOff+0x10, iLeafPgno+0x14, iRowid+0x18)
    seq = [(0x19e8f47ac, "ldr", "w26, [x19, #8]"),
           (0x19e8f47b8, "ldrb", "w9, [x9]"),
           (0x19e8f47bc, "cbz", "w9, #0x19e8f47c8"),
           (0x19e8f47cc, "add", "x8, x8, #1"),
           (0x19e8f47d0, "ldrb", "w9, [x25, x8]"),
           (0x19e8f47d4, "add", "w27, w27, #1"),
           (0x19e8f47d8, "cbz", "w9, #0x19e8f47cc")]
    ok_seq = all(c.at(va, mn, op) for va, mn, op in seq)
    body = [c.ins(a) for a in range(0x19e8f47cc, 0x19e8f47dc, 4)]
    no_cmp = not any(m == "cmp" for m, _ in body)
    # nn = pData->nn : x8 = pData (0x19e8f4798) puis seul [pData] (= p) est charge (0x19e8f479c) ;
    # aucun ldr w?, [x8, #8] avant la boucle (xF4798..xF47ac).
    head = [c.ins(a) for a in range(0x19e8f4798, 0x19e8f47ac, 4)]
    no_nn = not any((m == "ldr" and o.startswith("w") and "[x8, #8]" in o) for m, o in head)
    c.expect(ok_seq and no_cmp and no_nn,
             "fts5DlidxLvlPrev 0x19e8f474c : boucle 0x19e8f47cc-0x19e8f47d8 sans cmp (pas de borne nn) -> correctif ABSENT",
             "0x19e8f47d0 ldrb w9,[x25,x8] ; 0x19e8f47d8 cbz w9,0x19e8f47cc")

    print()
    print("RESUME june-batch : %d OK, %d FAIL" % (c.ok, c.bad))
    if c.bad == 0:
        print("VERDICT : 11 correctifs de juin 2026 (branche 3.53) verifies PRESENTS dans libsqlite3 27.3")
        print("          (lot 03/06 -> 28/06/2026 : 3.53.2, 3.53.3 et correctifs du 27-28/06 de 3.53.4) ;")
        print("          et 1 correctif de juin TRUNK-seul (9d0e394080, fts5DlidxLvlPrev) verifie ABSENT.")
    return 0 if c.bad == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
