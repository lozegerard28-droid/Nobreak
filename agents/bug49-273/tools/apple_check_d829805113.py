#!/usr/bin/env python3
"""apple_check_d829805113.py - statique iOS 27.3 : le garde du 12/06/2026
(85afd8e291, delta negatif refuse dans fts3PutDeltaVarint) est-il dans
libsqlite3 27.3 ? Le correctif du 18/12/2026 (d829805113, bug 49) y est-il ?

Methode (sans symboles) :
  1. chaine "fts3" -> fonction d'init (enregistre le module fts3/fts4 par
     sqlite3_create_module_v2) -> adresse du sqlite3_module dans __AUTH_CONST.
  2. vtable du module : xNext (+0x48) = fts3NextMethod.
  3. graphe d'appels : xNext -> fts3EvalNextRow (recursive) et
     sqlite3Fts3EvalTestDeferred -> fts3EvalTestExpr (recursive) ->
     fts3EvalNearTrim (appele 2 fois, appelle fts3PoslistPhraseMerge 2 fois) ->
     fts3PoslistPhraseMerge ; fts3PoslistMerge = callee de fts3EvalNearTrim.
  4. Garde 85afd8e291 : dans fts3PutDeltaVarint inlina, le motif
         subs xA, xVal, xPrev ; b.mi <skip> ; ... varint ... ; <skip>: mov xVal, xPrev ; ... sub xPrev, xVal, #2
     (3.54.0 l'a, 3.53.0 ne l'a pas). On cherche le motif autour de la boucle
     d'ecriture de varint (orr wN, wM, #0x80 ; strb wN, [xK], #1 ; cmp xM, #0x7f ;
     lsr xM, xM, #7 ; b.hi).
  5. Correctif d829805113 absent : fts3PoslistMerge garde 3 arguments
     (&pOut, &aTmp, &aTmp2) au site d'appel (pas de pEnd), et pas de comparaison
     de fin de tampon avant l'ecriture du varint.

Usage : LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python tools/apple_check_d829805113.py
"""
import hashlib
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "ios-sqlite", "tools"))
from disasm_libsqlite import Image  # noqa: E402

LIB = os.environ.get("LIBSQLITE", "/tmp/nb/ios/libsqlite3.dylib")
CACHE_BASE = 0x180000000


def decode_fixup(q):
    return dict(auth=(q >> 63) & 1, bind=(q >> 62) & 1, key=(q >> 49) & 3,
                div=(q >> 48) & 1, target=CACHE_BASE + (q & 0xFFFFFFFF))


def callees(img, st, keep_all=False):
    """bl directs + branches de queue hors fonction : {target: [va...]}"""
    out = {}
    lo, hi = st, img.func_end(st)
    for va, mn, op in img.dis_stream(lo, hi):
        if not op.startswith("#"):
            continue
        t = int(op[1:], 16)
        if mn == "bl":
            out.setdefault(t, []).append(va)
        elif mn.startswith("b") and mn not in ("bl", "blr", "blraaz") and not (lo <= t < hi):
            out.setdefault(t, []).append(va)
    if keep_all:
        return out
    return {t: v for t, v in out.items() if lo <= 0x19e790000 <= t < 0x19e950000 or True}


def internal(img, targets):
    return {t: v for t, v in targets.items()
            if 0x19e790000 <= t < 0x19e950000 and t not in img.exports}


def self_recursive(img, t):
    return any(t == k for k in callees(img, t))


def module_from_fts3_string(img):
    hits = [va for s, va in img.strings.items() if s == "fts3"]
    assert len(hits) == 1, hits
    s_fts3 = hits[0]
    refs = img.xrefs(s_fts3)
    assert refs, "no xref to 'fts3'"
    init = refs[0][0]
    # dans la fonction d'init : adrp x1 + add x1 -> adresse de "fts3" ; puis
    # adrp x2 + add x2 -> adresse du sqlite3_module passe a create_module_v2.
    page = {}
    val = {}
    ins = list(img.dis_stream(init, img.func_end(init)))
    for i, (va, mn, op) in enumerate(ins):
        if mn == "adrp" and ", #" in op:
            reg, imm = [x.strip() for x in op.split(",", 1)]
            page[reg] = int(imm[1:], 16)
        elif mn == "add" and op.count(",") == 2 and "#" in op:
            a, b, imm = [x.strip() for x in op.split(",")]
            if b in page:
                v = page[b] + int(imm[1:], 16)
                val[a] = v
                if a == "x1" and v == s_fts3:
                    for va2, mn2, op2 in ins[i + 1:i + 12]:
                        if mn2 == "add" and op2.count(",") == 2 and "#" in op2:
                            a2, b2, imm2 = [x.strip() for x in op2.split(",")]
                            if a2 == "x2" and b2 in page:
                                return init, page[b2] + int(imm2[1:], 16)
    raise AssertionError("fts3 module struct not found")


def find_varint_write_loops(img, st):
    """Retourne [(va_debut_boucle, [va...])] des boucles d'ecriture de varint."""
    ins = list(img.dis_stream(st, img.func_end(st)))
    out = []
    for i in range(len(ins) - 4):
        va, mn, op = ins[i]
        if mn == "orr" and op.endswith("#0x80") and op.startswith("w"):
            if ins[i + 1][1] == "strb" and ins[i + 1][2].endswith("], #1"):
                if ins[i + 2][1] == "cmp" and ins[i + 2][2].endswith("#0x7f") and ins[i + 3][1] == "lsr" and ins[i + 3][2].endswith("#7") and ins[i + 4][1] == "b.hi":
                    out.append((va, [x[0] for x in ins[i:i + 5]]))
    return out


def guard_before(img, st, loop_va, nback=14):
    """Cherche un 'subs xA, xB, xC ; b.mi <cible>' juste avant la boucle."""
    ins = list(img.dis_stream(st, img.func_end(st)))
    idx = next(i for i, x in enumerate(ins) if x[0] == loop_va)
    for j in range(max(0, idx - nback), idx):
        va, mn, op = ins[j]
        if mn == "subs" and ins[j + 1][1] == "b.mi" and ins[j + 1][2].startswith("#"):
            tgt = int(ins[j + 1][2][1:], 16)
            # la cible du saut doit etre un 'mov xVal, xPrev' (on garde le pointeur)
            skip = [x for x in ins if x[0] == tgt]
            return dict(va=va, text="%s %s" % (mn, op), next="%s %s" % (ins[j + 1][1], ins[j + 1][2]),
                        target=tgt, target_ins=("%s %s" % (skip[0][1], skip[0][2])) if skip else "?")
    return None


def main():
    img = Image(LIB)
    sha = hashlib.sha256(open(LIB, "rb").read()).hexdigest()
    print("dylib:", LIB)
    print("sha256:", sha)
    for va, s in img.find_strings("2026-04-09"):
        if s.startswith("2026-04-09"):
            print("source-id at %#x: %r" % (va, s[:60]))
    init, mod = module_from_fts3_string(img)
    print("fts3 init: %#x (calls sqlite3_create_module_v2); module struct: %#x" % (init, mod))
    raw = img.read(mod, 0xC8)
    fns = {}
    names = ["xCreate", "xConnect", "xBestIndex", "xDisconnect", "xDestroy", "xOpen", "xClose", "xFilter",
             "xNext", "xEof", "xColumn", "xRowid", "xUpdate", "xBegin", "xSync", "xCommit", "xRollback",
             "xFindFunction", "xRename", "xSavepoint", "xRelease", "xRollbackTo", "xShadowName", "xIntegrity"]
    print("iVersion:", struct.unpack_from("<I", raw, 0)[0])
    for k, nm in enumerate(names):
        q = struct.unpack_from("<Q", raw, 8 + 8 * k)[0]
        f = decode_fixup(q)
        fns[nm] = f["target"]
        if nm in ("xOpen", "xClose", "xFilter", "xNext", "xEof", "xColumn", "xRowid", "xUpdate"):
            print("  %-8s %#x" % (nm, f["target"]))
    x_next = fns["xNext"]

    # ---- graphe d'appels (sans symboles)
    nx = internal(img, callees(img, x_next))
    rec = [t for t in nx if self_recursive(img, t)]
    assert len(rec) == 1, [hex(t) for t in nx]
    eval_next_row = rec[0]
    td = [t for t in nx if t != eval_next_row and not self_recursive(img, t)]
    assert td, [hex(t) for t in nx]
    # sqlite3Fts3EvalTestDeferred = celui qui appelle un gros recursive
    test_deferred = None
    for t in td:
        c = internal(img, callees(img, t))
        if any(self_recursive(img, x) and img.func_end(x) - x > 1500 for x in c):
            test_deferred = t
            break
    assert test_deferred is not None, [hex(t) for t in td]
    c_td = internal(img, callees(img, test_deferred))
    te = [x for x in c_td if self_recursive(img, x) and img.func_end(x) - x > 1500]
    assert len(te) == 1, [hex(x) for x in c_td]
    eval_test_expr = te[0]
    print("xNext=%#x fts3EvalNextRow=%#x sqlite3Fts3EvalTestDeferred=%#x fts3EvalTestExpr=%#x"
          % (x_next, eval_next_row, test_deferred, eval_test_expr))

    # fts3EvalNearTrim : callee appele 2 fois par fts3EvalTestExpr qui appelle lui-meme un callee 2 fois
    c_te = internal(img, callees(img, eval_test_expr))
    twice = [t for t, v in c_te.items() if len(v) >= 2 and t != eval_test_expr]
    # fts3EvalNearTrim = celui des deux qui appelle l'autre 2 fois ; fts3PoslistPhraseMerge = l'autre
    near_trim = None
    phrase_merge = None
    for t in twice:
        cc = internal(img, callees(img, t))
        for t2 in twice:
            if t2 != t and len(cc.get(t2, [])) >= 2:
                near_trim, phrase_merge = t, t2
    assert near_trim is not None, [hex(t) for t in twice]
    c_nt = internal(img, callees(img, near_trim))
    others = [t for t in c_nt if t != phrase_merge and len(c_nt[t]) == 1]
    # fts3PoslistMerge = le callee appele une fois, de taille > 500 o, avec une boucle d'ecriture de varint
    poslist_merge = None
    for t in others:
        if img.func_end(t) - t > 500 and find_varint_write_loops(img, t):
            poslist_merge = t
    assert poslist_merge is not None, [hex(t) for t in others]
    print("fts3EvalNearTrim=%#x fts3PoslistPhraseMerge=%#x fts3PoslistMerge=%#x"
          % (near_trim, phrase_merge, poslist_merge))

    # ---- garde 85afd8e291 (12/06/2026) dans les deux sites inlines
    ok_guard = True
    for label, fn in (("fts3PoslistMerge", poslist_merge), ("fts3PoslistPhraseMerge", phrase_merge)):
        loops = find_varint_write_loops(img, fn)
        print("%s (%#x..%#x): %d boucle(s) d'ecriture de varint" % (label, fn, img.func_end(fn), len(loops)))
        nguarded = 0
        for lva, lvas in loops:
            g = guard_before(img, fn, lva)
            if g:
                nguarded += 1
                print("  boucle %#x: GARDE PRESENTE: %#x %s ; %#x %s -> cible %#x (%s)"
                      % (lva, g["va"], g["text"], g["va"] + 4, g["next"], g["target"], g["target_ins"]))
            else:
                print("  boucle %#x: pas de garde (subs/b.mi) avant la boucle (ecriture de numero de colonne / sans delta)" % lva)
        if nguarded == 0:
            ok_guard = False
    print("VERDICT garde 85afd8e291 (12/06/2026, delta negatif refuse): %s"
          % ("PRESENTE" if ok_guard else "ABSENTE"))

    # ---- correctif d829805113 (18/12/2026) absent : fts3PoslistMerge a 3 arguments
    ins = list(img.dis_stream(near_trim, img.func_end(near_trim)))
    call_sites = [i for i, x in enumerate(ins) if x[1] == "bl" and x[2] == "#%#x" % poslist_merge]
    three_args = True
    for i in call_sites:
        prev = ins[max(0, i - 5):i]
        sets = [x[1] + " " + x[2] for x in prev if x[2].startswith(("x0,", "x1,", "x2,", "x3,")) or "x0," in x[2] or "x1," in x[2] or "x2," in x[2] or "x3," in x[2]]
        print("appel fts3PoslistMerge a %#x ; 5 instructions avant : %s" % (ins[i][0], " | ".join(sets)))
        if any(s.startswith(("x3,", "mov x3", "add x3")) for s in sets):
            three_args = False
    print("VERDICT correctif d829805113 (18/12/2026, pEnd/pRc) : %s"
          % ("ABSENT (appel a 3 arguments, pas de pEnd)" if three_args else "PRESENT/INCONNU"))

    # resume
    print()
    print("3.53.0 (avril 2026) : pas de garde, pas de pEnd -> PoC bug 49 inerte (mesure labo).")
    print("3.54.0 / 3.55.0    : garde presente, pas de pEnd -> PoC bug 49 deborde (mesure labo).")
    print("27.3               : garde %s, pEnd %s -> bug 49 OUVERT"
          % ("PRESENTE" if ok_guard else "ABSENTE", "ABSENT" if three_args else "?"))
    if not ok_guard:
        print("VERDICT GLOBAL: bug 49 non applicable en 27.3 (comme 3.53.0)")
    else:
        print("VERDICT GLOBAL: bug 49 APPLICABLE en 27.3 (comme 3.54.0/3.55.0 avant d829805113)")


if __name__ == "__main__":
    main()
