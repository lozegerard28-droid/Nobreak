#!/usr/bin/env python3
"""CVE-2026-119375 — statut du correctif dans Apple libsqlite3 27.3 (arm64e).

Le correctif upstream (fossil f9b4ee3695 / commit e5bf119821, 2026-08-16) ajoute dans
sqlite3WalReadFrame :
    if( nOut>sz ){ memset(pOut+sz, 0, nOut-sz); nOut = sz; }
Apple 27.3 compile wal.c sans symboles : sqlite3WalReadFrame (statique, un seul appelant)
est INLINEE dans readDbPage(). Ce script retrouve la fonction par motif et imprime les
instructions decisives :
  - decodage de pWal->hdr.szPage (ldrh [x,#0x56] ; orr lsl#16 ; and #0x1fe00)
  - comparaison pageSize > sz (subs / b.le)
  - zeroage de la queue (bzero = stub 0x1a00cf240) + clamp nOut = sz
  - offset walFrameOffset + 0x38 et appel xRead signe (blraaz)

Usage : /tmp/nb-ios-venv/bin/python scripts/find_wal_readframe_273.py
        [--dylib /tmp/nb-ios-sqlite/out/libsqlite3.dylib] [--dump N]
Sortie : fonction(s) candidate(s), instructions, appelants.
"""
import os
import sys
import argparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "ios-sqlite", "tools"))

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dylib", default="/tmp/nb-ios-sqlite/out/libsqlite3.dylib")
    ap.add_argument("--dump", type=int, default=1, help="dump complet des N premieres fonctions candidates")
    a = ap.parse_args()
    os.environ["LIBSQLITE"] = a.dylib
    import disasm_libsqlite as D
    img = D.Image(a.dylib)

    cands = []
    for i, st in enumerate(img.starts):
        end = img.starts[i + 1] if i + 1 < len(img.starts) else img.text_va + img.text_size
        txt = list(img.dis_stream(st, end))
        ops = [mn + " " + op for _, mn, op in txt]
        hits_ldrh = [j for j, s in enumerate(ops) if s.startswith(("ldrh ", "ldurh ")) and "#0x56]" in s]
        for j in hits_ldrh:
            win = ops[j:j + 10]
            if not (any("lsl #16" in s for s in win) and any("#0x1fe00" in s for s in win)):
                continue
            # motif complet de sqlite3WalReadFrame inlinee : zeroage (stub bzero) + lecture signee + offset
            if any("0x1a00cf240" in s for s in ops) and any(s.startswith("blraaz ") for s in ops) and len(txt) <= 140:
                cands.append((st, txt, j))

    print("dylib: %s (%d octets, %d fonctions)" % (a.dylib, len(img.data), len(img.starts)))
    print("candidats (ldrh [x,#0x56] + decode szPage) :", len(cands))
    for st, txt, j in cands:
        ops = [mn + " " + op for _, mn, op in txt]
        zero = [s for s in ops if "0x1a00cf240" in s]
        callers = img.callers(st)
        print("=" * 78)
        print("FUNC 0x%x  (%d insns)  callers: %s" % (st, len(txt), ", ".join("0x%x@0x%x" % c for c in callers) or "-"))
        print("  ldrh szPage a 0x%x ; appels au stub 0x1a00cf240 (bzero) : %d" % (txt[j][0], len(zero)))
        for a_, mn, op in txt:
            print("  %x: %-8s %s" % (a_, mn, op))
        # verdict
        has_sub = any(s.startswith("subs ") for s in ops)
        has_ble_le = any(s.startswith("b.le ") for s in ops)
        has_clamp = any(s.startswith("mov ") and ("x2, x24" in s or "x2, w24" in s) for s in ops)
        has_xread = any(s.startswith("blraaz ") for s in ops)
        print("  -> subs(nOut-sz)=%s, b.le=%s, zeroage queue=%s, clamp nOut=%s, appel xRead signe=%s"
              % (has_sub, has_ble_le, bool(zero), has_clamp, has_xread))
        if zero and has_ble_le and has_clamp and has_xread:
            print("  VERDICT : logique du correctif CVE-2026-119375 PRESENTE (queue zeroee, lecture bornee a sz).")
        else:
            print("  VERDICT : correctif ABSENT ? (pas de zeroage conditionnel trouve)")
    if not cands:
        print("aucun candidat (motif modifie ?)")

if __name__ == "__main__":
    main()
