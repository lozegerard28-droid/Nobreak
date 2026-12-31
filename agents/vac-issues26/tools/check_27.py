#!/usr/bin/env python3
"""check_27.py - controle statique des correctifs des Issues 2 et 6 du second
rapport SQLite du 01/12/2026 (11:02:31 UTC) dans iOS 27.3 libsqlite3.dylib
(sha256 9e269802...).

Correctifs upstream (trunk 01-02/12/2026, jamais retro-portes sur branch-3.53) :
  Issue 2  f2e67e70c1e0f7c2 / 985af5eeda7660bd  fts5StorageStepContent :
           pConfig->bLock++ avant sqlite3_step, bLock-- apres, dans
           fts5StorageDeleteFromIndex et sqlite3Fts5StorageFindDeleteRow.
  Issue 6  5c25524df0e232aa / eca6b005729662f6  fts5StructureMakeWritable :
           if( nByte==0 ) continue; pour un niveau vide (nSeg==0) ; *pp = pNew
           deplace dans if( pNew ).

Adresses 27.3 (base 0x19e790000) :
  module fts5       0x1e41548f8 : xBestIndex 0x19e8e2c40, xFilter 0x19e8e366c,
                                  xUpdate 0x19e8e5318
  module fts5vocab  0x1e4154b00 : xClose 0x19e9169c0
  fts5VocabResetCursor 0x19e917cac (appele par xClose)
  fts5StructureRelease 0x19e8ec59c (bl depuis 0x19e917cec)
  MakeWritable+AddLevel 0x19e8ff410 (inline ; appel de fts5StructureRelease
                       dans xUpdate / xFilter / xClose)
  fts5StorageGetStmt 0x19e8ecaa8 (table azStmt a 0x1e0d45560)
  sqlite3Fts5StorageFindDeleteRow 0x19e90a694
  sqlite3Fts5StorageDelete (inline fts5StorageDeleteFromIndex) 0x19e9093a8
  sqlite3_step 0x19e7be468 ; sqlite3_bind_int64 0x19e7e3854 ;
  sqlite3_prepare_v3 0x19e79847c ; sqlite3_free 0x19e792424 ;
  alloc FTS5 (malloc_type) 0x19e807130 ; realloc64 0x19e807528

Usage : LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib \\
        /tmp/nb-ios-venv/bin/python check_27.py
Sortie : lignes "ok ..." / "FAIL ..." ; exit 0 si tout est conforme.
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


def dis(img, s, e):
    return {va: (mn, " ".join(op.split())) for va, mn, op in img.dis_stream(s, e)}


def at(d, va, mn, op):
    return d.get(va) == (mn, op)


def count_b8(d):
    return sum(1 for mn, op in d.values() if "#0xb8" in op)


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

    def ptr(x):
        return (x & ((1 << 48) - 1)) + DSC_PTR_ADJ if x > 0x100000000 else x

    # ---- modules fts5 / fts5vocab -----------------------------------------
    mod = struct.unpack_from("<26Q", img.read(0x1E41548F8, 26 * 8), 0)
    f = {n: ptr(mod[i]) for i, n in enumerate(
        ["ver", "xCreate", "xConnect", "xBestIndex", "xDisconnect", "xDestroy",
         "xOpen", "xClose", "xFilter", "xNext", "xEof", "xColumn", "xRowid",
         "xUpdate"])}
    check((f["xBestIndex"], f["xFilter"], f["xUpdate"]) ==
          (0x19E8E2C40, 0x19E8E366C, 0x19E8E5318),
          "module fts5 0x1e41548f8 : xBestIndex/xFilter/xUpdate",
          "%#x %#x %#x" % (f["xBestIndex"], f["xFilter"], f["xUpdate"]))
    vmod = struct.unpack_from("<26Q", img.read(0x1E4154B00, 26 * 8), 0)
    xClose = ptr(vmod[7])
    check(xClose == 0x19E9169C0, "module fts5vocab 0x1e4154b00 : xClose 0x19e9169c0",
          "%#x" % xClose)

    # ================================================================ Issue 6
    # xClose appelle fts5VocabResetCursor 0x19e917cac qui appelle
    # fts5StructureRelease 0x19e8ec59c (bl a 0x19e917cec).
    dc = dis(img, 0x19E9169C0, 0x19E916A00)
    dr = dis(img, 0x19E917CAC, 0x19E917D00)
    check(at(dc, 0x19E9169E0, "bl", "#0x19e917cac") and
          at(dr, 0x19E917CE4, "ldr", "x0, [x23, #8]") and
          at(dr, 0x19E917CEC, "bl", "#0x19e8ec59c"),
          "Issue 6 chaine xClose -> fts5VocabResetCursor 0x19e917cac -> "
          "fts5StructureRelease 0x19e8ec59c",
          "bl a 0x19e9169e0 et 0x19e917cec")
    rel = dis(img, 0x19E8EC59C, img.func_end(0x19E8EC59C))
    rel_ok = (at(rel, 0x19E8EC5B8, "ldr", "w8, [x0]") and
              at(rel, 0x19E8EC5BC, "subs", "w8, w8, #1") and
              at(rel, 0x19E8EC5C0, "str", "w8, [x0]") and
              at(rel, 0x19E8EC5C8, "ldr", "w8, [x19, #0x1c]") and
              at(rel, 0x19E8EC5D8, "add", "x21, x19, #0x20") and
              at(rel, 0x19E8EC5E8, "bl", "#0x19e792424"))
    check(rel_ok, "Issue 6 fts5StructureRelease : nRef a +0, nLevel a +0x1c, "
          "aLevel a +0x20 (pas 16), free sqlite3_free",
          "layout Fts5Structure 27.3 = 3.54.0")

    mw = dis(img, 0x19E8FF410, img.func_end(0x19E8FF410))
    # Copie-sur-ecriture : *pp a +0, p->nRef>1, pNew = MallocZero(0x20+16*nLevel)
    cow = (at(mw, 0x19E8FF444, "ldr", "x22, [x1]") and
           at(mw, 0x19E8FF448, "ldr", "w8, [x22]") and
           at(mw, 0x19E8FF44C, "cmp", "w8, #2") and
           at(mw, 0x19E8FF450, "b.lt", "#0x19e8ff5c0") and
           at(mw, 0x19E8FF454, "ldrsw", "x24, [x22, #0x1c]") and
           at(mw, 0x19E8FF480, "lsl", "x23, x24, #4") and
           at(mw, 0x19E8FF484, "add", "x0, x23, #0x20") and
           at(mw, 0x19E8FF490, "bl", "#0x19e807130"))
    check(cow, "Issue 6 fts5StructureMakeWritable (inline dans 0x19e8ff410) : "
          "*pp, nRef>1, nByte=0x20+16*nLevel, alloc FTS5",
          "SZ_FTS5STRUCTURE(nLevel) identique a 3.54.0")
    # Boucle par niveau : nSeg = pNew->aLevel[i].nSeg ; nByte = 56*nSeg ; alloc
    # INCONDITIONNELLE (pas de if(nByte==0) continue).
    loop_head = (at(mw, 0x19E8FF530, "add", "x28, x25, x26, lsl #4") and
                 at(mw, 0x19E8FF53C, "ldrsw", "x24, [x28, #4]") and
                 at(mw, 0x19E8FF548, "lsl", "x8, x24, #6") and
                 at(mw, 0x19E8FF54C, "sub", "x23, x8, x24, lsl #3") and
                 at(mw, 0x19E8FF550, "mov", "x0, x23") and
                 at(mw, 0x19E8FF55C, "bl", "#0x19e807130"))
    check(loop_head, "Issue 6 boucle des niveaux : nByte = 56*nSeg (0x38*nSeg), "
          "alloc FTS5 inconditionnelle",
          "0x19e8ff53c..0x19e8ff55c : ldrsw nSeg puis lsl #6/sub lsl #3 puis bl")
    # Instructions entre le calcul de nByte (0x19e8ff54c) et l'appel d'alloc :
    seq = [(va, mw.get(va)) for va in range(0x19E8FF54C, 0x19E8FF560, 4)]
    no_zero_guard = all(mn not in ("cbz", "cbnz", "cmp", "b.eq", "b.ne", "b.lt", "b.le")
                        for va, (mn, op) in seq if (mn, op) != (None, None))
    check(no_zero_guard, "Issue 6 : AUCUN test nByte==0 / nSeg==0 avant l'alloc "
          "(le correctif 3.55 ajoute `if(nByte==0) continue`) -> fix ABSENT",
          "0x19e8ff54c..0x19e8ff55c = mov/movk/bl seulement")
    # Chemin d'echec quand nSeg==0 : *pRc non modifie (cmp w24,#1 ; b.lt), puis
    # la fonction retombe dans AddLevel (realloc de *pp = structure partagee).
    errp = (at(mw, 0x19E8FF560, "cbz", "x0, #0x19e8ff634") and
            at(mw, 0x19E8FF634, "cmp", "w24, #1") and
            at(mw, 0x19E8FF638, "b.lt", "#0x19e8ff644") and
            at(mw, 0x19E8FF644, "str", "xzr, [x28, #8]") and
            at(mw, 0x19E8FF5B4, "ldr", "w8, [x20]") and
            at(mw, 0x19E8FF5B8, "cbnz", "w8, #0x19e8ff614") and
            at(mw, 0x19E8FF5BC, "ldr", "x22, [x19]") and
            at(mw, 0x19E8FF5E4, "bl", "#0x19e807528"))
    check(errp, "Issue 6 : echec alloc avec nSeg==0 laisse *pRc==0 puis realloc "
          "de *pp (structure partagee) -> bug 3.54 present",
          "cmp w24,#1/b.lt ; retombe sur 0x19e8ff5bc (realloc64 0x19e807528)")
    # addendum : *pp = pNew est apres le if(pNew) (0x19e8ff5b0), comme en 3.54
    check(at(mw, 0x19E8FF5B0, "str", "x21, [x19]"),
          "Issue 6 : *pp = pNew hors du bloc if(pNew) (0x19e8ff5b0), comme 3.54",
          "le correctif 3.55 le deplace dans if(pNew)")

    # ================================================================ Issue 2
    # bLock = Fts5Config+0xb8 (xBestIndex : pVtab->pConfig a +0x18).
    bi = dis(img, 0x19E8E2C40, 0x19E8E2C90)
    s_lock = img.find_strings("recursively defined fts5 content table")
    s_va = s_lock[0][0] if s_lock else 0
    check(at(bi, 0x19E8E2C64, "ldr", "x24, [x0, #0x18]") and
          at(bi, 0x19E8E2C68, "ldr", "w8, [x24, #0xb8]") and
          at(bi, 0x19E8E2C6C, "cbz", "w8, #0x19e8e2c8c") and
          s_va == 0x19E943846 and
          any(st == 0x19E8E2C40 for st, iva, txt in img.xrefs(s_va)),
          "Issue 2 : bLock = Fts5Config+0xb8 (xBestIndex 0x19e8e2c40, chaine "
          "'recursively defined fts5 content table' 0x19e943846)",
          "pConfig a [pVtab+0x18], bLock a +0xb8")
    # fts5StorageGetStmt 0x19e8ecaa8 : bLock++ / prepare_v3 / bLock--
    gs = dis(img, 0x19E8ECAA8, img.func_end(0x19E8ECAA8))
    gs_ok = (at(gs, 0x19E8ECC5C, "ldr", "x8, [x23]") and
             at(gs, 0x19E8ECC60, "ldr", "w9, [x8, #0xb8]") and
             at(gs, 0x19E8ECC64, "add", "w9, w9, #1") and
             at(gs, 0x19E8ECC68, "str", "w9, [x8, #0xb8]") and
             at(gs, 0x19E8ECC94, "bl", "#0x19e79847c") and
             at(gs, 0x19E8ECC9C, "ldr", "x8, [x23]") and
             at(gs, 0x19E8ECCA0, "ldr", "w9, [x8, #0xb8]") and
             at(gs, 0x19E8ECCA4, "sub", "w9, w9, #1") and
             at(gs, 0x19E8ECCA8, "str", "w9, [x8, #0xb8]"))
    check(gs_ok, "Issue 2 : fts5StorageGetStmt 0x19e8ecaa8 verrouille bLock "
          "autour de sqlite3_prepare_v3 (0x19e8ecc94)",
          "ldr/add #1/str bLock ; bl 0x19e79847c ; ldr/sub #1/str")
    # Temoin : le pas de contenu d'un curseur (0x19e905f68) a bien le verrou.
    cu = dis(img, 0x19E905F68, img.func_end(0x19E905F68))
    cu_ok = (at(cu, 0x19E90609C, "ldr", "x8, [x20, #0x18]") and
             at(cu, 0x19E9060A0, "ldr", "w9, [x8, #0xb8]") and
             at(cu, 0x19E9060A4, "add", "w9, w9, #1") and
             at(cu, 0x19E9060A8, "str", "w9, [x8, #0xb8]") and
             at(cu, 0x19E9060B0, "bl", "#0x19e7be468") and
             at(cu, 0x19E9060B4, "ldr", "x8, [x20, #0x18]") and
             at(cu, 0x19E9060B8, "ldr", "w9, [x8, #0xb8]") and
             at(cu, 0x19E9060BC, "sub", "w9, w9, #1") and
             at(cu, 0x19E9060C0, "str", "w9, [x8, #0xb8]"))
    check(cu_ok, "Issue 2 temoin : pas de contenu de curseur 0x19e905f68 "
          "verrouille bLock autour de sqlite3_step 0x19e7be468",
          "meme forme compilee que fts5StorageStepContent")
    # sqlite3Fts5StorageFindDeleteRow 0x19e90a694 : getStmt(3=LOOKUP2), bind,
    # step SANS bLock (aucun acces #0xb8 dans la fonction).
    fd = dis(img, 0x19E90A694, img.func_end(0x19E90A694))
    fd_ok = (at(fd, 0x19E90A6BC, "mov", "w1, #3") and
             at(fd, 0x19E90A6C4, "bl", "#0x19e8ecaa8") and
             at(fd, 0x19E90A6D8, "bl", "#0x19e7e3854") and
             at(fd, 0x19E90A724, "mov", "x0, x20") and
             at(fd, 0x19E90A728, "bl", "#0x19e7be468") and
             at(fd, 0x19E90A72C, "cmp", "w0, #0x64"))
    check(fd_ok and count_b8(fd) == 0,
          "Issue 2 : sqlite3Fts5StorageFindDeleteRow 0x19e90a694 -> sqlite3_step "
          "0x19e90a728 SANS bLock (0 acces 0xb8) -> fix ABSENT",
          "getStmt(LOOKUP2=3), bind_int64, step direct")
    # fts5StorageDeleteFromIndex inline dans sqlite3Fts5StorageDelete 0x19e9093a8 :
    # getStmt(2+bSaveRow) a 0x19e909960, bind a 0x19e909974, step a 0x19e9099cc.
    sd = dis(img, 0x19E9093A8, img.func_end(0x19E9093A8))
    sd_ok = (at(sd, 0x19E909950, "orr", "w1, w9, #2") and
             at(sd, 0x19E909960, "bl", "#0x19e8ecaa8") and
             at(sd, 0x19E909974, "bl", "#0x19e7e3854") and
             at(sd, 0x19E9099CC, "bl", "#0x19e7be468"))
    check(sd_ok and count_b8(sd) == 0,
          "Issue 2 : fts5StorageDeleteFromIndex (inline dans sqlite3Fts5StorageDelete "
          "0x19e9093a8) -> sqlite3_step 0x19e9099cc SANS bLock (0 acces 0xb8) -> "
          "fix ABSENT",
          "getStmt(2+bSaveRow), bind_int64, step direct ; 4748 o sans 0xb8")
    # xUpdate 0x19e8e5318 appelle bien FindDeleteRow et le delete inline.
    xup = dis(img, 0x19E8E5318, img.func_end(0x19E8E5318))
    calls = [op for mn, op in xup.values() if mn == "bl"]
    check(calls.count("#0x19e90a694") >= 2 and calls.count("#0x19e9093a8") >= 1,
          "Issue 2 : fts5UpdateMethod (xUpdate 0x19e8e5318) appelle FindDeleteRow "
          "et sqlite3Fts5StorageDelete",
          "bl 0x19e90a694 x%d, bl 0x19e9093a8 x%d" %
          (calls.count("#0x19e90a694"), calls.count("#0x19e9093a8")))

    print("static: %d ok, %d FAIL" % (OK, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
