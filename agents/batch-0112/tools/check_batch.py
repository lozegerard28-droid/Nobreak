#!/usr/bin/env python3
"""check_batch.py - controle statique du lot SQLite du 01/12/2026 dans iOS 27.3.

Rapport public : "Eight heap corruption issues on malformed databases under
DEFENSIVE=ON" (Dominik Maier, sqlite.org forum 2026-12-01T10:50:37Z) + note 7B.
Corrige sur trunk seulement (3.55.0, 2026-12-07) ; jamais retro-porte sur
branch-3.53 (HEAD 23/12/2026 : 0 occurrence des correctifs). Apple 27.3 suit la
branche 3.53 -> attendu ABSENT partout. Ce script le verifie par des motifs
d'instructions precis dans /tmp/nb/ios/libsqlite3.dylib (sha256 9e269802...).

Sortie : lignes "ok ..." / "FAIL ..." ; exit 0 si tout est conforme.
Usage : LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python check_batch.py
"""
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "ios-sqlite", "tools"))
from disasm_libsqlite import Image  # noqa: E402

LIB = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")
EXPECTED_SHA = "9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e"
DSC_PTR_ADJ = 0x180000000  # pointeurs de donnees du dsc extraits (cible = low48 + 0x180000000)

OK = 0
FAIL = 0


def check(cond, name, msg=""):
    global OK, FAIL
    if cond:
        OK += 1
        print("ok   %s%s" % (name, (" | " + msg) if msg else ""))
    else:
        FAIL += 1
        print("FAIL %s%s" % (name, (" | " + msg) if msg else ""))


def dis(img, s, e=None):
    if e is None:
        e = img.func_end(s)
    out = {}
    for va, mn, op in img.dis_stream(s, e):
        out[va] = (mn, " ".join(op.split()))
    return out


def at(d, va, mn, op):
    return d.get(va) == (mn, op)


def main():
    if not os.path.isfile(LIB):
        print("missing dylib:", LIB)
        return 2
    sha = hashlib.sha256(open(LIB, "rb").read()).hexdigest()
    print("dylib", LIB)
    print("sha256", sha)
    if sha != EXPECTED_SHA:
        print("WARNING: sha256 different de la 27.3 (24C69) attendue")
    img = Image(LIB)

    # ---------------------------------------------------------------- Issue 1
    # fts5MergePrefixLists (0x19e90345c). Correctif 1a6e282e6c (= GitHub 17ca62567f73) :
    #   if( nTail<0 || tmp.n+nTail > nTmp-FTS5_DATA_ZERO_PADDING ) -> corruption
    # 27.3 : sub w25,w8,w9 (nTail) ; add w8,w26,w25 ; sub w9,w20,#8 ; cmp w8,w9 ; b.gt
    # sans aucun test de signe de w25 avant.
    s = 0x19E90345C
    d = dis(img, s, 0x19E904204)
    base = (at(d, 0x19E903E30, "sub", "w25, w8, w9") and
            at(d, 0x19E903E34, "add", "w8, w26, w25") and
            at(d, 0x19E903E38, "sub", "w9, w20, #8") and
            at(d, 0x19E903E3C, "cmp", "w8, w9") and
            at(d, 0x19E903E40, "b.gt", "#0x19e9041d0") and
            at(d, 0x19E9041DC, "mov", "w8, #0x10b"))
    sign_test = False
    for va in range(0x19E903E28, 0x19E903E34, 4):
        mn, op = d.get(va, ("", ""))
        if "w25" in op and (mn in ("cmp", "cmn", "cbz", "cbnz", "tbz", "tbnz", "tst") or
                            mn.startswith("b.")):
            sign_test = True
    check(base and not sign_test, "Issue 1 fts5MergePrefixLists nTail<0 (1a6e282e6c)",
          "bloc 0x19e903e30..0x19e903e40 sans test de signe de nTail -> ABSENT")
    check(at(d, 0x19E90390C, "bl", "#0x1a00cf690"),
          "contexte CVE-2026-154740 (memcpy non borne 0x19e90390c)",
          "present (fix 89c3edfb3a absent, deja connu)")

    # ---------------------------------------------------------------- Issue 2
    # fts5IterSetOutputs_Full 0x19e905174 (fts5IndexExtractColset inlinee).
    # Correctif eba1538fb9 : nByte = nPos + FTS5_DATA_ZERO_PADDING(8) + memset 8 zeros.
    # 27.3 : la taille de croissance est nPos (w24) : cmp w9,w24 ; mov w8,w24.
    s = 0x19E905174
    d = dis(img, s, 0x19E905484)
    pre = (at(d, 0x19E9051A8, "ldrsw", "x24, [x1, #0x78]") and
           at(d, 0x19E9051D4, "bl", "#0x19e9055d4") and
           at(d, 0x19E905218, "cmp", "w9, w24") and
           at(d, 0x19E905224, "mov", "w8, w24"))
    pad8 = any(("w24, #8" in op) or (mn == "str" and op.startswith("xzr")) or
               ("#0x1a00cf240" in op) for mn, op in d.values())
    check(pre and not pad8, "Issue 2 fts5IndexExtractColset (eba1538fb9)",
          "croissance = nPos sans +8 ni memset -> ABSENT")

    # ---------------------------------------------------------------- Issue 3
    # fts5PoslistFilterCallback 0x19e9057c8. Correctif 9241f6f281 : apres le decodage
    # de iCol, if( i>nChunk ){ FTS5_CORRUPT_IDX(p); break; }.
    s = 0x19E9057C8
    d = dis(img, s, 0x19E905ABC)
    no10b = not any("#0x10b" in op for _, op in d.values())
    # FTS5_CORRUPT_IDX appelle le helper de log 0x19e8eaeb0 (cf. fts5MergePrefixLists) : absent ici
    no_log = not any(op == "#0x19e8eaeb0" for mn, op in d.values() if mn == "bl")
    check(at(d, 0x19E90592C, "add", "w9, w9, #8") and
          at(d, 0x19E905A20, "add", "w25, w0, w25") and
          at(d, 0x19E905A24, "ldr", "x9, [x21, #8]") and no10b and no_log,
          "Issue 3 fts5PoslistFilterCallback (9241f6f281)",
          "garde 06/2026 (e583a723fa) presente ; pas de test i>nChunk apres iCol -> ABSENT")

    # ---------------------------------------------------------------- Issue 4
    # fts5PoslistOffsetsCallback 0x19e905abc. Correctif 6ed662e2d3 : i64 iRead/iWrite,
    # nCol lu dans p->pConfig, rejet i>nChunk || iVal<2 || iRead>=nCol.
    # 27.3 : ldr w9,[x21,#0x10] ; add w8,w9,w8 (32 bits) ; sub w24,w8,#2 ; str ; aucun 0x10b.
    s = 0x19E905ABC
    d = dis(img, s, 0x19E905C2C)
    seq = (at(d, 0x19E905B80, "ldr", "w9, [x21, #0x10]") and
           at(d, 0x19E905B84, "add", "w8, w9, w8") and
           at(d, 0x19E905B88, "sub", "w24, w8, #2") and
           at(d, 0x19E905B8C, "str", "w24, [x21, #0x10]"))
    no10b = not any("#0x10b" in op for _, op in d.values())
    check(seq and no10b, "Issue 4 fts5PoslistOffsetsCallback (6ed662e2d3)",
          "arithmetique 32 bits, aucun controle iVal<2 / iRead>=nCol -> ABSENT")

    # ---------------------------------------------------------------- Issue 5
    # fts3EvalDeferredPhrase (inline dans fts3EvalTestExpr 0x19e8d419c).
    # Correctif ae0ebc20d2 : nAlloc = (nMaxUndeferred>iPrev ? doclist.nList : nPoslist)*2 + 8.
    # 27.3 : sbfiz x22,x27,#1,#0x20 ; add x0,x22,#8 ; bl sqlite3Fts3MallocZero -> nPoslist*2+8.
    s = 0x19E8D419C
    d = dis(img, s, 0x19E8D4D80)
    seq = (at(d, 0x19E8D4A1C, "sbfiz", "x22, x27, #1, #0x20") and
           at(d, 0x19E8D4A20, "add", "x0, x22, #8") and
           at(d, 0x19E8D4A2C, "bl", "#0x19e807130"))
    check(seq, "Issue 5 fts3EvalDeferredPhrase (ae0ebc20d2)",
          "allocation nPoslist*2+8 (w27) independante de doclist.nList -> ABSENT")

    # ---------------------------------------------------------------- Issue 6
    # fts3PoslistMerge 0x19e8d1ba8 : correctif 46a9868f78 = iPrevCol1/2 + rejet
    # iCol<=iPrevCol / iCol==0x7fffffff + monotonie des positions.
    # 27.3 : apres decodage de iCol1 : cbz w9 (test ==0 seulement, ancien code).
    s = 0x19E8D1BA8
    d = dis(img, s, 0x19E8D2158)
    old_col = (at(d, 0x19E8D1C58, "ldrsb", "w10, [x25, #1]") and
               at(d, 0x19E8D1CA0, "cbz", "w9, #0x19e8d2114"))
    cmp_max = any(mn == "cmp" and "0x7fffffff" in op for mn, op in d.values())
    check(old_col and not cmp_max, "Issue 6A fts3PoslistMerge (46a9868f78)",
          "test iCol==0 seul (cbz), aucun rejet iCol<=iPrevCol / 0x7fffffff -> ABSENT")
    # fts3PoslistPhraseMerge 0x19e8d2158 : FTS3_POSVAL_OK (>=2 et <= 0x80000001) + add non signe.
    s = 0x19E8D2158
    d = dis(img, s, 0x19E8D2798)
    has_max = any("0x7fffffff" in op or "0x80000001" in op for _, op in d.values())
    check(at(d, 0x19E8D2400, "subs", "x9, x8, x21") and not has_max,
          "Issue 6B/7B fts3PoslistPhraseMerge (FTS3_POSVAL_OK)",
          "garde 12/06 (85afd8e291) presente ; aucun controle de borne >=2 / <=0x80000001 -> ABSENT")

    # ---------------------------------------------------------------- Issue 7
    # rtreeInsertCell = 0x19e91ebdc (SplitNode inlinee). Correctif ec7b6a713d hunk 1 :
    #   for(p=pNode; p; p=p->pParent){ if( p==pChild ) return SQLITE_CORRUPT_VTAB; }
    # dans le bloc de mapping initial. 27.3 : hash -> pChild -> nodeRelease direct, pas de boucle.
    s = 0x19E91EBDC
    d = dis(img, s, img.func_end(s))
    insert_old = (at(d, 0x19E91EC78, "ldr", "x1, [x20]") and
                  at(d, 0x19E91EC80, "bl", "#0x19e91ca64") and
                  not any(d.get(va, ("", ""))[0] == "mov" and d[va][1] == "w0, #0x10b"
                          for va in range(0x19E91EC20, 0x19E91EC98, 4)))
    check(insert_old, "Issue 7A rtreeInsertCell (ec7b6a713d hunk 1)",
          "bloc mapping 0x19e91ec20..0x19e91ec98 : pas de boucle pParent, pas de 0x10b -> ABSENT")
    # Piege : la boucle pParent visible a 0x19e91fe2c appartient a updateMapping
    # (0x19e920e54, deja hors-ligne en 3.54.0), pas au correctif.
    check(at(d, 0x19E91FE2C, "mov", "x8, x26") and at(d, 0x19E91FE34, "b.eq", "#0x19e91febc") and
          at(d, 0x19E91FEC0, "mov", "w21, #0x10b") and
          at(d, 0x19E91EC30, "mov", "w10, #0x7eaf"),
          "Issue 7A piege updateMapping inline (0x19e91fde8)",
          "boucle pParent preexistante (updateMapping) ; ne pas confondre avec le correctif")
    # rtreeUpdate = 0x19e91ab18 (xUpdate de rtreeModule 0x1ef3aaf10). Hunk 2 :
    #   if( rc==SQLITE_OK && sqlite3_value_type(aData[0])!=SQLITE_NULL )
    # 27.3 : mov w24,#0 puis ldr x8,[x20] (aData[0]) sans test de w0 (rc).
    s = 0x19E91AB18
    d = dis(img, s, 0x19E91B3A0)
    check(at(d, 0x19E91B074, "mov", "w24, #0") and at(d, 0x19E91B078, "ldr", "x8, [x20]"),
          "Issue 7B rtreeUpdate rc==SQLITE_OK (ec7b6a713d hunk 2)",
          "aucun test de rc avant sqlite3_value_type(aData[0]) -> ABSENT")

    # ---------------------------------------------------------------- Issue 8
    # Correctif 95d8187ca8 : INTERNAL_FUNCTION ajoute SQLITE_FUNC_DIRECT (0x00080000)
    # et resolveExprStep marque EP_FromDDL tot. FuncDef sqlite_drop_column a 0x1edec4778.
    raw = img.read(0x1EDEC4778, 72)
    narg = struct.unpack_from("<h", raw, 0)[0]
    flags = struct.unpack_from("<I", raw, 4)[0]
    zname = struct.unpack_from("<Q", raw, 56)[0]
    zva = (zname & ((1 << 48) - 1)) + DSC_PTR_ADJ
    name_ok = img.read(zva, 19) == b"sqlite_drop_column\x00"
    check(narg == 3 and name_ok and flags == 0x00840801 and (flags & 0x00080000) == 0,
          "Issue 8 sqlite_drop_column FuncDef (95d8187ca8)",
          "nArg=%d flags=%#010x (BUILTIN|INTERNAL|CONSTANT|UTF8, sans DIRECT 0x80000) -> ABSENT" % (narg, flags))

    print("== %d ok, %d FAIL" % (OK, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
