#!/usr/bin/env python3
"""classify.py: build out/formc_class.tsv (38 rows of agents/x2-sites-scan/out/x2_formc.tsv +
the 8 x3-stubs of the same libsqlite3 tables that x2_formc.tsv did not list) and
out/stubs_class.tsv (the 17 libsqlite3 stubs, decoded). Read-only inputs:
agents/x2-sites-scan/out/x2_formc.tsv, agents/universe2/out/auth_div0.tsv, libsqlite3.dylib."""
import os, sys, re
HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
REPO = os.path.abspath(os.path.join(AGENT, "..", ".."))
sys.path.insert(0, os.path.join(REPO, "agents", "x2-sites-scan", "scripts"))
from lookup import Lookup
L = Lookup()
OUT = os.path.join(AGENT, "out")

# target -> (classe, fn, args, commentaire)
CL = {
 "0x180549490": ("NON", "table globale (zone malloc)", "A0, ...", "pas un dispatcheur : fn lue dans [*(G+0x750)] ; A0 = 1er argument de free"),
 "0x1806b1048": ("NON", "inconnue (tc=U)", "L([A0+0x70]), ...", "cible non issue de A0 ; ce n'est pas un appel par champ"),
 "0x18072d8e0": ("D1-COND", "[A0+0xc0]", "fn(db, [A0+0x90], fn, 1)", "conditionnel : [A0] doit passer un controle PAC/global (0x1ede46fa0) avant cbz x1 ; x0=db (subi), x1 choisi, x2=fn"),
 "0x1895e40c4": ("DEUX-NIVEAUX", "[[A0+8]+0x18]", "fn([[A0+8]+0x20], ptr de [A0+0x28], &pile, 1)", "x2 = &pile ; x1 = ptr calcule dans le bloc pointe par [A0+0x28] ; pas plus fort"),
 "0x1895f4acc": ("D1+ECRITURE", "[[A0+0x28]+0x30]", "fn([A0+0x30], db, fn, 1)", "effet avant l'appel : str w1,[A0+0x58] = ecrit low32(db) a [A0+0x58] (4 o) ; x0 choisi, x1=db, x2=fn"),
 "0x1896b6fbc": ("NON", "champ de SecKey ([x0+0x10]...)", "objet, ...", "contrat SecKey (classe, methodes) ; pas un dispatcheur depuis une structure A0"),
 "0x18f39a10c": ("D2", "[A0+0x30]", "fn([A0+0x38], [A0+0x40], A0, 1)", "2 arguments 64 bits choisis ; x2=A0 ; aucun stockage de w0 ; suite : __IOHIDObjectInternalRetain(A0) puis _IOHIDNotificationInvalidate(A0,..)"),
 "0x18f3b81c8": ("D2", "[A0+0x28]", "fn([A0+0x20], [A0+0x30], fn, 1)", "2 arguments 64 bits choisis ; x2=fn ; branche terminale (tail)"),
 "0x19e77f9f8": ("NON", "autres registres", "...", "gros client RPC ; fn pas issue de A0"),
 "0x1d53b34d8": ("NON", "x22/autres registres", "fn(x22, A0+0x10, &pile, ...)", "fn lue dans [x22+0x38] ; A0 = contexte/donnee"),
 "0x1d53d0a84": ("NON", "x1 (structure appelant)", "fn(x1, 0x20, &pile, ...)", "fn = [x1] ; A0 = sortie"),
 "0x1d53d0b70": ("NON", "x1/autres registres", "...", "fn lue hors A0"),
 "0x1d53d3f6c": ("NON", "autre registre", "...", "fn lue hors A0"),
}
CFNET = "passerelle de methode ObjC/CoreStream : lit [x1] (x1=db a l'entree) comme objet, autda cle 0xfb44, fn=[objet+0x10/0x30] ; pas issue de A0"
COREC = "fn lue dans un autre registre (x22, x1, x21...) ; A0 n'est qu'une donnee"
for row in open(os.path.join(OUT, "stubs_tables.tsv")).read().splitlines()[1:]:
    g, slot, word, key, tgt, nearest, ins = row.split("\t")
    m = re.match(r"ldr x0, \[x0, #0x20\] ; ldr (x[23]), \[x0, #(0x[0-9a-f]+)\] ; braaz", ins)
    if m:
        reg, off = m.group(1), m.group(2)
        if reg == "x2":
            CL[tgt] = ("D1 (stub)", "[p+%s] ou p=[A0+0x20]" % off, "fn(p, db, fn, 1)", "stub 12 o de table de methodes (groupe %s, slot %s) ; x0=p choisi, x1=db, x2=fn, x3=1" % (g, slot))
        else:
            CL[tgt] = ("D1 (stub)", "[p+%s] ou p=[A0+0x20]" % off, "fn(p, db, zExpanded, fn)", "stub 12 o (groupe %s, slot %s) ; x0=p choisi, x1=db, x2=zExpanded intact, x3=fn" % (g, slot))

# 1) formc_class.tsv : 38 lignes de x2_formc.tsv + 8 stubs x3 ajoutes
rows = []
seen = set()
for i, line in enumerate(open(os.path.join(REPO, "agents", "x2-sites-scan", "out", "x2_formc.tsv")).read().splitlines()[1:]):
    p = line.split("\t")
    tgt = p[0]
    seen.add(tgt)
    if tgt in CL: c = CL[tgt]
    elif "CFNetwork" in p[1]: c = ("NON", "via [db] (objet)", "fn(db, A0, fn, 1)", CFNET)
    else: c = ("?", "?", "?", "?")
    rows.append((tgt, p[1], p[2], c[0], c[1], c[2], c[3], "x2_formc.tsv"))
extra = 0
for row in open(os.path.join(OUT, "stubs_tables.tsv")).read().splitlines()[1:]:
    g, slot, word, key, tgt, nearest, ins = row.split("\t")
    if tgt in seen: continue
    m = re.match(r"ldr x0, \[x0, #0x20\] ; ldr (x[23]), \[x0, #(0x[0-9a-f]+)\] ; braaz", ins)
    if not m or m.group(1) != "x3": continue
    seen.add(tgt)
    c = CL[tgt]
    rows.append((tgt, "libsqlite3.dylib", nearest, c[0], c[1], c[2], c[3], "ajoute (stub x3, absent de x2_formc.tsv)"))
    extra += 1
with open(os.path.join(OUT, "formc_class.tsv"), "w") as f:
    f.write("target\timg\tsym\tclasse\tfn\targs\tcommentaire\tsource\n")
    for r in rows: f.write("\t".join(r) + "\n")

# 2) stubs_class.tsv
with open(os.path.join(OUT, "stubs_class.tsv"), "w") as f:
    f.write("groupe\tslot\ttarget\treg\tchamp\toffset\tappel\tx2\tx4\tstub_octets\n")
    for row in open(os.path.join(OUT, "stubs_tables.tsv")).read().splitlines()[1:]:
        g, slot, word, key, tgt, nearest, ins = row.split("\t")
        m = re.match(r"ldr x0, \[x0, #0x20\] ; ldr (x[23]), \[x0, #(0x[0-9a-f]+)\] ; braaz", ins)
        if not m: continue
        reg, off = m.group(1), m.group(2)
        if reg == "x2":
            f.write("%s\t%s\t%s\tx2\t[p+%s]\t%s\tfn(p, db, fn, 1)\tfn\t1\t12\n" % (g, slot, tgt, off, off))
        else:
            f.write("%s\t%s\t%s\tx3\t[p+%s]\t%s\tfn(p, db, zExpanded, fn)\tzExpanded\tfn\t12\n" % (g, slot, tgt, off, off))
print("formc rows=%d (dont %d stubs x3 ajoutes)" % (len(rows), extra))
from collections import Counter
print("classes:", dict(Counter(r[3] for r in rows)))
