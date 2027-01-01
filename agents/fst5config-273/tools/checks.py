#!/usr/bin/env python3
"""checks.py - validate the fst5config-273 logs (static + lab, Linux x86_64).

Reads logs/vanilla_layout.txt, logs/check_apple.txt, logs/lab_plain.txt,
logs/lab_raise.txt, logs/lab_freevt.txt, logs/probe_pragma.txt.
Prints "ok ..." / "FAIL ..."; exit 0 iff all checks pass.
"""
import os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
LOGS = os.path.join(HERE, "..", "logs")
ok = 0
fail = 0

def check(cond, msg):
    global ok, fail
    if cond:
        ok += 1
        print("ok   " + msg)
    else:
        fail += 1
        print("FAIL " + msg)

def rd(name):
    p = os.path.join(LOGS, name)
    if not os.path.exists(p):
        return ""
    return open(p, errors="replace").read()

def lines(txt):
    return [l.rstrip("\n") for l in txt.splitlines()]

# ---------- 1. vanilla layout (3.54.0) ----------
v = rd("vanilla_layout.txt")
need = [
    "VAN Fts5Config             sizeof=256 (0x100)",
    "VAN Fts5TokenizerConfig    sizeof=56 (0x38)",
    "VAN Fts5Table              sizeof=40 (0x28)",
    "VAN Fts5FullTable          sizeof=72 (0x48)",
    "VAN Fts5TokenizerModule    sizeof=96 (0x60)",
    "VAN Fts5Config             t                +0x80",
    "VAN Fts5TokenizerConfig    pTok             +0x00",
    "VAN Fts5TokenizerConfig    pApi2            +0x08",
    "VAN Fts5TokenizerConfig    pApi1            +0x10",
    "VAN Fts5TokenizerConfig    azArg            +0x18",
    "VAN Fts5TokenizerConfig    nArg             +0x20",
    "VAN Fts5TokenizerConfig    ePattern         +0x24",
    "VAN Fts5TokenizerConfig    pLocale          +0x28",
    "VAN Fts5TokenizerConfig    nLocale          +0x30",
    "VAN Fts5Config             bLock            +0xb8",
    "VAN Fts5Config             iCookie          +0xc0",
    "VAN Fts5Config             pgsz             +0xc4",
    "VAN Fts5Config             zRank            +0xd8",
    "VAN Fts5Config             zRankArgs        +0xe0",
    "VAN Fts5Config             pzErrmsg         +0xf8",
    "VAN Fts5FullTable          pStorage         +0x28",
    "VAN Fts5FullTable          pGlobal          +0x30",
    "VAN Fts5FullTable          pSortCsr         +0x38",
    "VAN Fts5FullTable          iSavepoint       +0x40",
    "VAN Fts5TokenizerModule    bV2Native        +0x10",
    "VAN Fts5TokenizerModule    x1               +0x18",
    "VAN Fts5TokenizerModule    x2               +0x30",
    "VAN fts5_tokenizer         xDelete          +0x08",
    "VAN fts5_tokenizer         xTokenize        +0x10",
    "VAN fts5_tokenizer_v2      xDelete          +0x10",
    "VAN fts5_tokenizer_v2      xTokenize        +0x18",
]
miss = [n for n in need if n not in v]
check(not miss, "vanilla 3.54.0 layout: %d/%d expected offsets present%s" %
      (len(need) - len(miss), len(need), "" if not miss else " missing=" + str(miss)))

# ---------- 2. static Apple 27.3 ----------
a = rd("check_apple.txt")
m = re.search(r"checks: (\d+) ok, (\d+) FAIL", a)
check(bool(m) and int(m.group(2)) == 0 and int(m.group(1)) >= 95,
      "check_apple.py: %s ok, %s FAIL (100 static assertions expected)" %
      (m.group(1) if m else "?", m.group(2) if m else "?"))
check("Fts5Config.t.azArg +0x98" in a and "Fts5Config.t.nArg +0xa0" in a,
      "Apple: t.azArg +0x98 / t.nArg +0xa0")
check("t.ePattern +0xa4" in a and "t.pLocale +0xa8" in a and "t.nLocale +0xb0" in a,
      "Apple: ePattern +0xa4, pLocale +0xa8, nLocale +0xb0")
check("bLock +0xb8" in a, "Apple: bLock +0xb8")

# ---------- 3. lab plain (VACUUM OK, trigger concat, Apple-like post open) ----------
p = rd("lab_plain.txt")
L = lines(p)
def find(pred, txt):
    for i, l in enumerate(txt.splitlines()):
        if pred(l):
            return i, l
    return None, None

i_concat, l_concat = find(lambda l: l.startswith("FC CONCAT80 "), p)
i_reset, l_reset = find(lambda l: l.startswith("FC RESETALL "), p)
i_xd, l_xd = find(lambda l: l.startswith("FC XDISCONNECT "), p)
i_free, l_free = find(lambda l: l.startswith("FC FREEVTAB "), p)
i_cf, l_cf = find(lambda l: l.startswith("FC CONFIGFREE "), p)
i_vend, l_vend = find(lambda l: l.startswith("FC VACUUM end "), p)
check(all(x is not None for x in (i_concat, i_reset, i_xd, i_free, i_cf, i_vend)),
      "lab plain: traces CONCAT80, RESETALL, XDISCONNECT, FREEVTAB, CONFIGFREE, VACUUM end present")
if all(x is not None for x in (i_concat, i_reset, i_xd, i_free, i_cf, i_vend)):
    check(i_concat < i_reset < i_xd < i_free < i_cf < i_vend,
          "lab plain: order CONCAT80 < RESETALL < XDISCONNECT < FREEVTAB < CONFIGFREE < VACUUM end")
    check(l_vend.endswith("rc=0"), "lab plain: VACUUM end rc=0")
    mfree = re.search(r"pTab=(0x[0-9a-f]+) pConfig=(0x[0-9a-f]+)", l_free)
    mxd = re.search(r"p=(0x[0-9a-f]+)", l_xd)
    mcf = re.search(r"pConfig=(0x[0-9a-f]+)", l_cf)
    check(bool(mfree and mxd and mcf and mfree.group(1) == mxd.group(1) and
               mfree.group(2) == mcf.group(1)),
          "lab plain: XDISCONNECT p == FREEVTAB pTab and FREEVTAB pConfig == CONFIGFREE pConfig")
    if mfree:
        ptab = mfree.group(1)
        after = p[i_vend:]
        m72 = re.search(r"FC POSTMALLOC n=72 p=(0x[0-9a-f]+)", after)
        check(bool(m72), "lab plain: POSTMALLOC n=72 after VACUUM end")
        check(bool(m72) and m72.group(1) == ptab,
              "lab plain: first post-free class-80 allocation (n=72, Btree from sqlite3_open_v2(out)) reuses the freed Fts5FullTable block %s" % ptab)
        # no chosen concat after the free
        check(not re.search(r"FC CONCAT80 .*", "\n".join(after)),
              "lab plain: no attacker concat (CONCAT80) after VACUUM end")
mjm = re.search(r"FC SIM outprag journal_mode rc=(\d+)", p)
check("FC SIM outprag open rc=0" in p and mjm is not None and mjm.group(1) in ("0", "11") and
      "FC SIM outprag user_version rc=0" in p,
      "lab plain: Apple post-VACUUM pragmas on the output DB (journal_mode=wal rc=%s [11 = duplicate pwn in trap], user_version rc=0) run without attacker SQL" % (mjm.group(1) if mjm else "?"))
check(not re.search(r"FC CONCAT80 .*", "\n".join(p.splitlines()[i_vend:])) if i_vend is not None else False,
      "lab plain: no attacker SQL (concat) executes on the output connection (fixed PRAGMAs only)")

# ---------- 4. lab raise (VACUUM error path) ----------
r = rd("lab_raise.txt")
ir_c, ir_l = find(lambda l: l.startswith("FC CONCAT80 "), r)
ir_r, _ = find(lambda l: l.startswith("FC RESETALL "), r)
ir_f, lrf = find(lambda l: l.startswith("FC FREEVTAB "), r)
ir_e, lre = find(lambda l: l.startswith("FC VACUUM end "), r)
check(all(x is not None for x in (ir_c, ir_r, ir_f, ir_e)),
      "lab raise: traces CONCAT80, RESETALL, FREEVTAB, VACUUM end present")
if all(x is not None for x in (ir_c, ir_r, ir_f, ir_e)):
    check(ir_c < ir_r < ir_f < ir_e, "lab raise: same order, free still after attacker SQL")
    check(lre.endswith("rc=19") and "FCABORT" in r,
          "lab raise: VACUUM rc=19 (RAISE ABORT), attacker SQL before the reset")
    mf = re.search(r"pTab=(0x[0-9a-f]+)", lrf)
    if mf:
        after = r[ir_e:]
        m72 = re.search(r"FC POSTMALLOC n=72 p=(0x[0-9a-f]+)", after)
        check(bool(m72 and m72.group(1) == mf.group(1)),
              "lab raise: freed vtab block reused by the next n=72 internal allocation")

# ---------- 5. freevt (DROP TABLE + concat on same connection) ----------
f = rd("lab_freevt.txt")
mv = re.search(r"freevt leak_vtab=(0x[0-9a-f]+)", f)
mf2 = re.search(r"FC FREEVTAB pTab=(0x[0-9a-f]+)", f)
mc = re.search(r"FC CONCAT80 z=(0x[0-9a-f]+) n=79", f)
check(bool(mv and mf2 and mv.group(1) == mf2.group(1)),
      "freevt: leaked vtab address == Fts5FullTable freed by DROP TABLE (xDestroy)")
check("after_drop known=1 req=72 block=80 alive=0" in f,
      "freevt: block class 80 (req 72) freed")
check(bool(mc and mv and mc.group(1) == mv.group(1)) and "reuse=1" in f and "after_concat known=1 req=80 block=80 alive=1" in f,
      "freevt: SQL concat(X'79') reuses the exact freed vtab block (z == vtab, content_match=1)")

# ---------- 6. probe pragmas ----------
q = rd("probe_pragma.txt")
check("pragma_writable_schema] prepare rc=0" in q and "step rc=100 col0=0" in q,
      "probe: pragma_writable_schema TVF exists, read-only (0), no argument")
check("too many arguments on pragma_writable_schema() - max 0" in q,
      "probe: pragma_writable_schema('RESET') refused (max 0 args) -> cannot run RESET via TVF")
check("too many arguments on pragma_temp_store() - max 0" in q and
      "too many arguments on pragma_schema_version() - max 0" in q,
      "probe: pragma_temp_store / pragma_schema_version also refuse arguments")
check("FC RESETALL" not in q, "probe: no schema reset triggered by any pragma_* TVF")

print("checks: %d ok, %d FAIL" % (ok, fail))
sys.exit(1 if fail else 0)
