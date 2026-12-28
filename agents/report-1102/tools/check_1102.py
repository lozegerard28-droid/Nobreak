#!/usr/bin/env python3
"""check_1102.py - controle statique des 6 correctifs du second rapport SQLite
du 01/12/2026 (11:02:31 UTC, « Six memory-safety issues under DEFENSIVE=ON »,
Dominik Maier) dans iOS 27.3 libsqlite3.dylib (sha256 9e269802...).

Correctifs upstream (trunk, 2026-12-02 ; jamais retro-portes sur branch-3.53) :
  Issue 1  dc06bbfff869d601 / GitHub 915a0dbc03f3564b  fts5CursorParseRank : copie
           possedee de pConfig->zRank / zRankArgs (sqlite3Fts5Strndup x2 +
           FTS5CSR_FREE_ZRANK) au lieu des pointeurs nus.
  Issue 2  f2e67e70c1e0f7c2 / 985af5eeda7660bd  fts5StorageStepContent :
           pConfig->bLock++ / sqlite3_step / pConfig->bLock-- autour des lookups
           de contenu (fts5StorageDeleteFromIndex, sqlite3Fts5StorageFindDeleteRow).
  Issue 3  f39db0687e78bd8b / 5af112c82714899a  dbstat : StatTable.zDb (copie du
           nom de schema, strlen+1 + memcpy) au lieu de l'entier iDb ; statFilter
           resout par sqlite3FindDbName(pTab->db, pTab->zDb).
  Issue 4  21cb1f9f9895670f / 617b87343334a032  bytecodevtabColumn : plus de cache
           pCur->zP4 ; sqlite3_result_text(..., sqlite3_free) au lieu de SQLITE_STATIC ;
           colonnes tables_used (type/schema/name) en SQLITE_TRANSIENT (-2).
  Issue 5  idem : test ((Vdbe*)pCur->pStmt)->expired==1 en tete de bytecodevtabColumn
           (resultat "schema change" + SQLITE_SCHEMA).
  Issue 6  5c25524df0e232aa / eca6b005729662f6  fts5StructureMakeWritable :
           if( nByte==0 ) continue ; *pp = pNew deplace dans if( pNew ).

Sortie : lignes "ok ..." / "FAIL ..." ; exit 0 si tout est conforme.
Usage : LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python check_1102.py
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
DSC_PTR_ADJ = 0x180000000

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


def calls(d):
    return {op: va for va, (mn, op) in d.items() if mn == "bl"}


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

    # ================================================================ Issue 4/5
    # Module bytecode/tables_used : sqlite3_create_module(db, "bytecode", 0x1ef3ab0a0)
    # dans sqlite3VdbeBytecodeVtabInit 0x19e8be3a4 ("bytecode" a 0x19e944ebc, "tables_used" 0x19e944ec7).
    mod = 0x1EF3AB0A0
    q = struct.unpack_from("<12Q", img.read(mod, 0x60), 0)
    ptr = lambda x: (x & ((1 << 48) - 1)) + DSC_PTR_ADJ if x > 0x100000000 else x
    xConnect, xOpen, xClose, xFilter, xNext, xEof, xColumn = (ptr(q[i]) for i in (2, 6, 7, 8, 9, 10, 11))
    check((xConnect, xOpen, xClose, xFilter, xNext, xEof, xColumn) ==
          (0x19E923490, 0x19E9236C0, 0x19E92374C, 0x19E9238F0, 0x19E923BA8,
           0x19E923CD8, 0x19E923CE8),
          "module bytecode/tables_used 0x1ef3ab0a0 -> xColumn 0x19e923ce8",
          "xConnect %#x xFilter %#x xColumn %#x" % (xConnect, xFilter, xColumn))

    # xColumn 0x19e923ce8..0x19e923fb0 : ancien code 3.54.0.
    d = dis(img, 0x19E923CE8, 0x19E923FB0)
    # (a) cache pCur->zP4 : ldr x9,[x0,#0x28] ; cbnz x9 ; ... bl sqlite3VdbeDisplayP4 ; str x0,[x21,#0x28]
    # (b) sqlite3VdbeDisplayP4 = 0x19e846a44, appele a 0x19e923e14.
    display = at(d, 0x19E923E14, "bl", "#0x19e846a44")
    zP4_cache = (at(d, 0x19E923DF4, "ldr", "x9, [x0, #0x28]") and
                 at(d, 0x19E923DF8, "cbnz", "x9, #0x19e923e28") and
                 at(d, 0x19E923E24, "str", "x0, [x21, #0x28]") and
                 at(d, 0x19E923E34, "mov", "x0, x1") and
                 at(d, 0x19E923E38, "mov", "x1, x9") and
                 at(d, 0x19E923E3C, "b", "#0x19e923ed8") and
                 at(d, 0x19E923ED8, "mov", "w2, #-1") and
                 at(d, 0x19E923EDC, "mov", "w3, #1") and
                 at(d, 0x19E923EE0, "mov", "x4, #0") and
                 at(d, 0x19E923EE4, "bl", "#0x19e80fb74"))
    check(display and zP4_cache, "Issue 4 bytecodevtabColumn : cache zP4 + SQLITE_STATIC (0x19e923df4..0x19e923ee4)",
          "ldr [x0,#0x28]/cbnz/cache -> sqlite3VdbeDisplayP4 0x19e846a44 ; result_text x4=0 (SQLITE_STATIC) -> ABSENT")
    # (c) corollaire : aucune copie transitoire (x4 = sqlite3_free n'existe pas ; seul x4=0 ou x4=1 vus)
    x4vals = sorted(set(op.split(",")[-1].strip() for va, (mn, op) in d.items()
                        if mn == "mov" and op.startswith("x4, ")))
    check(x4vals == ["#0"], "Issue 4 : aucun sqlite3_free comme destructeur dans xColumn",
          "x4 prend seulement %s" % (x4vals,))
    # (d) colonnes tables_used type/schema/name : SQLITE_STATIC (-1) au lieu de SQLITE_TRANSIENT (-2).
    #     Les 3 branches (cases 20-22) passent par 0x19e923ed0/0x19e923ed8 avec w2=-1, w3=1, x4=0 :
    #     case 20 -> 0x19e923e8c (ldr x8,[x0,#0x30] zType -> ed0) ; case 21 -> 0x19e923e74 (ldr x8,[x0,#0x38]);
    #     case 22 -> 0x19e923e5c/0x19e923e60 (ldr x8,[x0,#0x40] zName -> ed0).
    tbl_static = (at(d, 0x19E923E8C, "cbz", "x1, #0x19e923f58") and
                  at(d, 0x19E923E90, "ldr", "x8, [x0, #0x30]") and
                  at(d, 0x19E923E94, "b", "#0x19e923ed0") and
                  at(d, 0x19E923E74, "cbz", "x1, #0x19e923f58") and
                  at(d, 0x19E923E78, "ldr", "x8, [x0, #0x38]") and
                  at(d, 0x19E923E7C, "b", "#0x19e923ed0") and
                  at(d, 0x19E923E5C, "cbz", "x1, #0x19e923f58") and
                  at(d, 0x19E923E60, "ldr", "x8, [x0, #0x40]") and
                  at(d, 0x19E923E64, "b", "#0x19e923ed0") and
                  at(d, 0x19E923ED0, "mov", "x0, x1") and
                  at(d, 0x19E923ED4, "mov", "x1, x8") and
                  at(d, 0x19E923ED8, "mov", "w2, #-1") and
                  at(d, 0x19E923EDC, "mov", "w3, #1") and
                  at(d, 0x19E923EE0, "mov", "x4, #0") and
                  at(d, 0x19E923EE4, "bl", "#0x19e80fb74"))
    check(tbl_static, "Issue 4 tables_used type/schema/name : SQLITE_STATIC (cases 20-22)",
          "0x19e923e5c/e74/e8c -> 0x19e923ed0 (w2=-1, x4=0) -> TXT statique -> ABSENT")
    # (e) Issue 5 : pas de test Vdbe.expired en tete ni de chaine "schema change".
    head = [d.get(va, ("", "")) for va in range(0x19E923CE8, 0x19E923D14, 4)]
    check(all("expired" not in op for mn, op in head) and not img.find_strings("schema change"),
          "Issue 5 bytecodevtabColumn : pas de test Vdbe.expired / retour SQLITE_SCHEMA",
          "en-tete 0x19e923ce8..0x19e923d10 sans test ; chaine 'schema change' absente -> ABSENT")
    # (f) xNext 0x19e923ba8 : l'ancien code libere pCur->zP4 (ldr [xCur,#0x28] + bl sqlite3_free 0x19e792424).
    dn = dis(img, 0x19E923BA8, 0x19E923CD8)
    # xNext : ldr x20,[x0,#0x28] (pCur->zP4) ; cbz ; ... blraaz x8 (sqlite3Config.xFree, [0x1edec2218+0x10]) ;
    # str xzr,[x19,#0x28] a 0x19e923c58.
    check(at(dn, 0x19E923BC8, "ldr", "x20, [x0, #0x28]") and
          at(dn, 0x19E923BCC, "cbz", "x20, #0x19e923c5c") and
          at(dn, 0x19E923C58, "str", "xzr, [x19, #0x28]") and
          at(dn, 0x19E923BFC, "ldr", "x8, [x23, #0x10]") and
          at(dn, 0x19E923C04, "blraaz", "x8"),
          "xNext 0x19e923ba8 : liberation de zP4 (curseur +0x28) via sqlite3Config.xFree",
          "ancien layout du curseur (champ zP4) confirme")
    # (g) sqlite3VdbeDisplayP4 (0x19e846a44) : format "vtab:%p" toujours la.
    vtab_str = img.find_strings("vtab:%p")
    s_va = vtab_str[0][0] if vtab_str else 0
    check(any(st == 0x19E846A44 for st, iva, txt in img.xrefs(s_va)) if s_va else False,
          "sqlite3VdbeDisplayP4 0x19e846a44 : chaine 'vtab:%p' toujours referencee",
          "notre fuite vtab:%p via bytecode() reste valide (le durcissement ne change pas le texte)")
    # (h) tables_used/vtab: le vtab bytecode() est toujours enregistre par sqlite3VdbeBytecodeVtabInit
    #     (inchange) ; rien dans le correctif n'enleve vtab:%p.

    # ================================================================ Issue 1
    # fts5CursorParseRank inline dans le gros fonction 0x19e8e366c..0x19e8e44f0
    # (chaine "parse error in rank function: %s" 0x19e943d08 ref a 0x19e8e42c0).
    d1 = dis(img, 0x19E8E366C, 0x19E8E44F0)
    old_copy = (at(d1, 0x19E8E4268, "ldr", "x8, [x9, #0xd8]") and
                at(d1, 0x19E8E426C, "cbz", "x8, #0x19e8e44b4") and
                at(d1, 0x19E8E4270, "str", "x8, [x21, #0x60]") and
                at(d1, 0x19E8E4274, "ldr", "x8, [x9, #0xe0]") and
                at(d1, 0x19E8E4278, "str", "x8, [x21, #0x68]") and
                at(d1, 0x19E8E427C, "b", "#0x19e8e44c0"))
    # le correctif appelle sqlite3Fts5Strndup 2x dans cette branche : aucun appel entre 0x19e8e4268 et 0x19e8e427c
    no_call = all(d1.get(va, ("", ""))[0] != "bl" for va in range(0x19E8E4268, 0x19E8E4280, 4))
    check(old_copy and no_call, "Issue 1 fts5CursorParseRank : copie nue pConfig->zRank/zRankArgs (0x19e8e4268..0x19e8e427c)",
          "ldr [pConfig,#0xd8] -> str [pCsr,#0x60] ; ldr [pConfig,#0xe0] -> str [pCsr,#0x68] ; aucun strndup -> ABSENT")
    # fts5FindRankFunction : "no such function: %s" 0x19e943d65 ref a 0x19e8e527c (fonction 0x19e8e4840)
    d1b = dis(img, 0x19E8E4840, 0x19E8E52A0)
    check(at(d1b, 0x19E8E527C, "add", "x0, x0, #0xd65"),
          "fts5FindRankFunction (inline 0x19e8e4840) : reference 'no such function: %s' inchangee",
          "contexte identifie")

    # ================================================================ Issue 3
    # dbstat module 0x1ef3aafd8 (sqlite3DbstatRegister 0x19e8be2d8, chaine "dbstat" 0x19e944dca).
    q3 = struct.unpack_from("<12Q", img.read(0x1EF3AAFD8, 0x60), 0)
    xConn3, xOpen3, xClose3, xFilt3, xNext3, xEof3, xCol3 = (ptr(q3[i]) for i in (2, 6, 7, 8, 9, 10, 11))
    check((xConn3, xFilt3) == (0x19E9210EC, 0x19E921868),
          "module dbstat 0x1ef3aafd8 -> statConnect 0x19e9210ec, statFilter 0x19e921868",
          "xOpen %#x xNext %#x" % (xOpen3, xNext3))
    dc = dis(img, 0x19E9210EC, 0x19E921208)
    # code 3.54.0 : sqlite3FindDbName (0x19e87026c) -> iDb (w21) ; malloc 0x28 ; str w21,[x8,#0x20]
    old_conn = (any(mn == "bl" and op == "#0x19e87026c" for mn, op in dc.values()) and
                at(dc, 0x19E9211C8, "mov", "w0, #0x28") and
                at(dc, 0x19E9211CC, "bl", "#0x19e807130") and
                at(dc, 0x19E9211E4, "stp", "x20, xzr, [x8, #0x18]") and
                at(dc, 0x19E9211E8, "str", "w21, [x8, #0x20]"))
    # correctif : strlen(zDb)+1, malloc(sizeof+nDb), memcpy -> ici aucun memcpy (0x1a00cf690) ni taille variable
    no_memcpy = not any(mn == "bl" and "0x1a00cf690" in op for mn, op in dc.values())
    check(old_conn and no_memcpy, "Issue 3 statConnect : StatTable.iDb entier a +0x20, malloc(0x28), pas de copie de zDb",
          "bl sqlite3FindDbName 0x19e87026c ; malloc 0x28 ; str w21,[x8,#0x20] ; pas de memcpy -> ABSENT")
    df = dis(img, 0x19E921868, 0x19E921F98)
    old_filt = (at(df, 0x19E921BA8, "mov", "w8, #0") and
                at(df, 0x19E921BAC, "ldr", "x9, [sp, #0x28]") and
                at(df, 0x19E921BB0, "ldr", "w9, [x9, #0x20]") and
                at(df, 0x19E921BB4, "str", "w9, [x24, #0x14]"))
    no_finddb = not any(mn == "bl" and op == "#0x19e87026c" for mn, op in df.values())
    check(old_filt and no_finddb, "Issue 3 statFilter : pCsr->iDb = pTab->iDb (ldr w9,[pTab,#0x20] ; str [pCsr,#0x14])",
          "0x19e921bac..0x19e921bb4 ; pas d'appel sqlite3FindDbName -> ABSENT")

    # ================================================================ Issue 2 / Issue 6
    # Non localises dans le binaire strippe a ce stade (fonctions static inlines dans de gros
    # fonctions FTS5) : on verifie ici la seule signature accessible, l'absence de la copie
    # possedee de pConfig->zRank n'est pas liee.  Voir RAPPORT.md : "non tranche statiquement",
    # reproduit en labo 3.54.0 (voir logs/lab_matrix.txt).
    print("note Issue 2/6 : non tranches statiquement (fonctions FTS5 static non localisees) - labo 3.54.0")

    print("== %d ok, %d FAIL" % (OK, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
