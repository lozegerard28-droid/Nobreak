#!/usr/bin/env python3
"""check_all.py - assertions on the generated tables (vtabwrappers-static, static only)."""
import os, sys, collections
HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.dirname(HERE)
REPO = os.path.abspath(os.path.join(AGENT, "..", ".."))
OUT = os.path.join(AGENT, "out")
sys.path.insert(0, os.path.join(REPO, "agents", "x2-sites-scan", "scripts"))
from lookup import Lookup
L = Lookup()
im = L.imgs["libsqlite3.dylib"]
def dis(va, n):
    for nm, x in L.imgs.items():
        if x.text_va is not None and x.text_va <= va < x.text_hi:
            return ["%s %s" % (m, o) for _, m, o in x.dis_stream(va, va + n)]
    raise SystemExit("no image for 0x%x" % va)

ok = 0
def chk(cond, msg):
    global ok
    if not cond:
        print("FAIL:", msg); sys.exit(1)
    ok += 1
    print("PASS:", msg)

# 1) 17 stubs : 9 (A, memvfs) + 8 (B, memdb), 12 octets chacun, motif exact
rows = [l.split("\t") for l in open(os.path.join(OUT, "stubs_class.tsv")).read().splitlines()[1:]]
A = [r for r in rows if r[0] == "A"]; B = [r for r in rows if r[0] == "B"]
chk(len(rows) == 17 and len(A) == 9 and len(B) == 8, "17 stubs (9 en A, 8 en B)")
chk(sum(1 for r in rows if r[3] == "x2") == 9 and sum(1 for r in rows if r[3] == "x3") == 8, "9 stubs par x2, 8 stubs par x3")
for r in rows:
    tgt = int(r[2], 16)
    fs, fe = im.func_start(tgt), im.func_end(tgt)
    chk(fe - fs == 12, "stub 0x%x : 12 octets" % tgt)
    ins = ["%s %s" % (m, o) for _, m, o in im.dis_stream(tgt, tgt + 12)]
    want = ["ldr x0, [x0, #0x20]", "ldr %s, [x0, #%s]" % (r[3], r[5]), "braaz %s" % r[3]]
    chk(ins == want, "stub 0x%x : %s" % (tgt, " ; ".join(ins)))

# 2) tables memvfs / memdb : noms de modules
def cstr(va):
    b = im.read(va, 32)
    return b.split(b"\0")[0].decode("latin1")
chk(cstr(L.imgs["libsqlite3.dylib"].u64(0x1edec1b18) & 0xffffffff | 0x180000000) == "memvfs", "groupe A : table du module 'memvfs' (0x1edec1b00)")
chk(cstr((L.imgs["libsqlite3.dylib"].u64(0x1edec27f8) & 0xffffffff) | 0x180000000) == "memdb", "groupe B : table du module 'memdb' (0x1edec27e0)")

# 3) univers portable : les 17 stubs + les 7 autres entrees des tables y sont (1 slot chacun)
U = collections.defaultdict(list)
for i, line in enumerate(open(os.path.join(REPO, "agents", "universe2", "out", "auth_div0.tsv"))):
    if i == 0: continue
    p = line.rstrip("\n").split("\t")
    U[int(p[3], 16)].append(p[0])
chk(len(U) == 4361, "univers auth_div0 : 4361 cibles")
for r in rows:
    t = int(r[2], 16)
    chk(len(U.get(t, [])) == 1 and U[t][0] == r[1], "0x%x dans l'univers, slot %s" % (t, r[1]))
for t in (0x19e803cfc, 0x19e803dcc, 0x19e803dd4, 0x19e803de0, 0x19e83e8bc, 0x19e83ec08, 0x19e83ec14):
    chk(len(U.get(t, [])) == 1, "entree non-stub 0x%x dans l'univers" % t)

# 4) formc_class.tsv : 46 lignes (38 de x2_formc + 8 stubs x3)
fc = [l.split("\t") for l in open(os.path.join(OUT, "formc_class.tsv")).read().splitlines()[1:]]
cls = collections.Counter(r[3] for r in fc)
chk(len(fc) == 46, "formc_class.tsv : 46 lignes (38 + 8 stubs x3)")
chk(cls["D2"] == 2 and cls["D1 (stub)"] == 17 and cls["D1+ECRITURE"] == 1 and cls["D1-COND"] == 1 and cls["DEUX-NIVEAUX"] == 1 and cls["NON"] == 24, "classes : %s" % dict(cls))

# 5) IOKit ___IOHIDNotificationExtFinalize : fn=[A0+0x30] ; fn([A0+0x38],[A0+0x40],A0,1)
ins = dis(0x18f39a10c, 0x38)
chk("ldr x8, [x0, #0x30]" in ins and "ldp x0, x1, [x19, #0x38]" in ins and "mov x2, x19" in ins and "blraaz x8" in ins, "IOKit Finalize : fn([A0+0x38],[A0+0x40],A0,1)")

# 6) Security _tls_handshake_set_protocol_version_callback : str w1,[x0,#0x58] puis fn([A0+0x30],db,fn,1)
ins = dis(0x1895f4acc, 0x10)
chk(ins[:4] == ["str w1, [x0, #0x58]", "ldp x8, x0, [x0, #0x28]", "ldr x2, [x8, #0x30]", "braaz x2"], "Security TLS callback : %s" % " ; ".join(ins[:4]))

# 7) ImageIO _Launch (reference) : fn=[p+0x10] ; fn([p+0x18],[p+0x20],zExpanded,1) ; bit de succes [p+0x28]
ins = dis(0x187e00ca8, 0x4c)
chk("ldr x8, [x0, #0x10]" in ins and "ldr x0, [x0, #0x18]" in ins and "ldr x1, [x19, #0x20]" in ins and "blraaz x8" in ins and "str w8, [x19, #0x28]" in ins, "ImageIO _Launch : reference 2 args + zExpanded")

print("%d PASS, 0 FAIL" % ok)
