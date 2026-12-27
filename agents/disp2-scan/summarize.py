#!/usr/bin/env python3
"""summarize.py - lit out/dispatchers.tsv et ecrit out/summary.txt + out/new_dispatchers.txt.

Analyse statique seule (aucun test iPhone). A lancer avec /tmp/nb-ios-venv/bin/python
(ou python3 : pas de dependance externe).
"""
import csv
import os
from collections import Counter, defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out")

# Semantique verifiee a la main dans le desassemblage (adresse -> (forme, note)).
CURATED = [
    ("0x19e7f6570", "libsqlite3", "fn=[[A0+0x40]+0x28] ; fn([A0+0x40], [A0+0x48], A0, w:[A0+0x38]&0x01787f7f, 0)",
     "2 args 64 bits choisis (a0=p, a1=q) + A0 en x2 + drapeau masque ; zere [A0..A0+0x4f] avant l'appel (sauve/restaure si w0!=0) ; gardes [A0+0xc], [A0+0x18], chaine [A0+0x10] (site 0x19e7f66fc)"),
    ("0x19e912f98", "libsqlite3", "fn=[A0+0x10] ; fn([A0+0x20], x1, x2, x3) si [A0+0x20]!=0",
     "a0=[A0+0x20] (champ du fd) et x1,x2,x3 passes tels quels ; puis nettoyage sqlite3Config ; appelable comme hook xSqllog (x1=db,x2=zSql,x3=zExp) ou xLog (x1=rc,x2=zMsg)"),
    ("0x180632984", "CoreFoundation", "fn=[[A0+0x30]+0x10] ; fn(A0, [A0+0x28])",
     "a0=A0, a1=[A0+0x28] choisi ; gardes : x1 entree==0, [A0+0x30]!=0, [[A0+0x30]]!=0, [[A0+0x30]+0x10]!=0 (site 0x1806329d4)"),
    ("0x18075f404", "CoreFoundation", "fn=[[A0+0x30]+0x18] ; fn(A0, [A0+0x28], x2, x3)",
     "a1=[A0+0x28] choisi, x2/x3 passes ; gardes : [A0+0x30]!=0, [[A0+0x30]]!=0, [[A0+0x30]+0x18]!=0 (site 0x18075f43c)"),
    ("0x1806a3b98", "CoreFoundation", "fn=[A0+0x20] ; fn(A0, [A0+0x40])",
     "a1=[A0+0x40] choisi ; [A0+0x40] sauve puis mis a zero avant l'appel ; garde [A0+0x20]!=0 ; puis [A0+0x70]([A0+0x40]) si non nuls (site 0x1806a3c88)"),
    ("0x1895e28d0", "Security", "fn=[A0+0x208] ; fn(A0, [A0+0x210], q[1], q[0])",
     "a1=[A0+0x210] choisi, x2/x3 lus dans q (retour d'un bl) ; garde : w1 entree==0x43 (site 0x1895e29d0)"),
    ("0x1895e4404", "Security", "fn=[[A0+0x28]+0x28] ; fn([A0+0x30], fn, x2, x3)",
     "a0=[A0+0x30] choisi, a1=fn (pas libre) ; thunk terminal braaz"),
    ("0x1895e455c", "Security", "fn=[[A0+0x28]+0x48] ; fn([A0+0x30], 0, w2, x3)",
     "a0=[A0+0x30], a1=0, x2=w2 calcule"),
    ("0x18968a70c", "Security", "fn=[[A0+0x28]+0x20] ; fn([A0+0x30], fn, x2, x3)",
     "a0=[A0+0x30] choisi, a1=fn (pas libre) ; thunk terminal braaz"),
    ("0x1895b04f0", "Security", "fn=[[A0+0x10]+0x20] ; fn(A0, fn, x2, x3)",
     "a1=fn (pas libre)"),
    ("0x1896b70c4", "Security", "fn=[[A0+0x10]+0x60] ; fn(A0, fn, x2, x3)",
     "a1=fn (pas libre)"),
    ("0x1d5352c8c", "libcorecrypto", "fn=[[A0+8]] ; fn([A0+8], x1, x2, fn)",
     "fn et a0 depuis [A0+8] ; x1/x2 passes (seed RNG)"),
    ("0x19e835bb4", "libsqlite3", "fn=[[A0]+8] ; fn(A0, fn, x2, x3)",
     "a1=fn (pas libre)"),
    ("0x19e8e267c", "libsqlite3", "fn=[[[A0]+0x18]+0x18] ; fn([[A0]+0x20], [A0+8], x4, x3)",
     "chaîne a 3 niveaux ; a1=[A0+8] choisi mais fn depend de [A0] ; autres sites dans la meme fonction"),
    ("0x19e8e44f0", "libsqlite3", "fn=[[[A0+0x40]+0x10]+0x10] ; fn([A0+0x40], [[A0+0x40]+0x10], 0, 0)",
     "3 niveaux, x2=x3=0 ; site 0x19e8e472c"),
    ("0x187e20248", "ImageIO", "fn=[[A0+0x18]+0x60] ; fn(([A0+0x18]+0x40), [[A0+0xa0]+0x18], ...)",
     "a1=[[A0+0xa0]+0x18] (2 niveaux) ; ktxTexture2_LoadImageData"),
]

FAMILIES = [
    ("CoreFoundation / CFNetwork / SystemConfiguration / libsqlite3 deallocate-like",
     "fn=[A0+X] ; fn([A0+Y], x1, x2, x3)  (a0 lu dans un champ, x1..x3 passes)"),
]


def main():
    rows = list(csv.DictReader(open(os.path.join(OUT, "dispatchers.tsv")), delimiter="\t"))
    new = [r for r in rows if r["new"] == "NEW"]
    tgt = defaultdict(list)
    for r in new:
        tgt[r["target"]].append(r)
    lines = []
    lines.append("disp2-scan - resume (statique, iOS 27.3 24C69, 43 images, univers auth_div0.tsv)")
    lines.append("")
    lines.append("lignes indirect_sites.tsv : %d" % (sum(1 for _ in open(os.path.join(OUT, "indirect_sites.tsv"))) - 1))
    lines.append("lignes dispatchers.tsv    : %d  (connus %d, nouveaux %d)" %
                 (len(rows), len(rows) - len(new), len(new)))
    lines.append("cibles uniques (nouveaux): %d" % len(tgt))
    lines.append("cibles uniques (connus)  : %d" % len(set(r["target"] for r in rows if r["new"] != "NEW")))
    lines.append("")
    lines.append("== nouveaux dispatcheurs par image ==")
    for k, v in Counter(rs[0]["img"] for rs in tgt.values()).most_common():
        lines.append("  %-32s %d" % (k, v))
    lines.append("")
    lines.append("== nouveaux dispatcheurs avec un argument (x1/x2/x3) lu dans un champ de A0 ==")
    f1 = [(t, rs) for t, rs in tgt.items() if any(r["a1f"] or r["a2f"] or r["a3f"] for r in rs)]
    for t, rs in sorted(f1, key=lambda x: int(x[0], 16)):
        seen = set()
        for r in rs:
            if not (r["a1f"] or r["a2f"] or r["a3f"]):
                continue
            key = (r["fn"], r["x0"], r["x1"], r["x2"], r["x3"])
            if key in seen:
                continue
            seen.add(key)
            lines.append("  %s %-11s %-30s fn=%s x0=%s x1=%s x2=%s x3=%s" %
                         (r["target"], r["img"], r["sym"][:30], r["fn"], r["x0"], r["x1"], r["x2"], r["x3"]))
    lines.append("  -> %d cibles" % len(f1))
    lines.append("")
    lines.append("== nouveaux dispatcheurs a fn=[A0+X] (1 niveau) avec x0 = champ de A0 ==")
    fam = [(t, rs) for t, rs in tgt.items() if any(r["fn_root"] == "arg0" and r["fn"].count("[") == 1 and r["a0f"] for r in rs)]
    for t, rs in sorted(fam, key=lambda x: int(x[0], 16)):
        r = rs[0]
        lines.append("  %s %-16s %-34s fn=%s x0=%s x1=%s x2=%s x3=%s" %
                     (r["target"], r["img"], r["sym"][:34], r["fn"], r["x0"], r["x1"], r["x2"], r["x3"]))
    lines.append("  -> %d cibles" % len(fam))
    lines.append("")
    lines.append("== dispatcheurs a 3 arguments choisis (x1, x2, x3 tous champs de A0) ==")
    f3 = [t for t, rs in tgt.items() if any(r["a1f"] and (r["a2f"] or r["a3f"]) for r in rs)]
    lines.append("  -> %d cible(s)" % len(f3))
    open(os.path.join(OUT, "summary.txt"), "w").write("\n".join(lines) + "\n")

    # new_dispatchers.txt : liste curee
    nd = []
    nd.append("disp2-scan - nouveaux dispatcheurs utiles (cures, verifies dans le desassemblage)")
    nd.append("Univers : agents/universe2/out/auth_div0.tsv (4 361 cibles portables, 43 images 27.3)")
    nd.append("Format : cible | image | forme (appel) | note")
    nd.append("")
    for t, img, form, note in CURATED:
        nd.append("%s | %s | %s | %s" % (t, img, form, note))
    nd.append("")
    nd.append("Total : 0 nouveau dispatcheur a 3 arguments choisis ; 1 nouveau a 2 args 64 bits choisis (0x19e7f6570, avec gardes) ;")
    nd.append("1 a a0=[A0+0x20] + x1..x3 passes (0x19e912f98) ; 4 a a1=[A0+Y] choisi (0x180632984, 0x18075f404, 0x1806a3b98, 0x1895e28d0) ;")
    nd.append("le reste : thunks fn(x0=[A0+Y], x1=fn) ou chaines a 2-3 niveaux.")
    open(os.path.join(OUT, "new_dispatchers.txt"), "w").write("\n".join(nd) + "\n")
    print("\n".join(lines[:12]))
    print("...")
    print("new_dispatchers.txt: %d entrees curees" % len(CURATED))


if __name__ == "__main__":
    main()
