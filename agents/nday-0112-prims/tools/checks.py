#!/usr/bin/env python3
"""checks.py - rejeu des experiences du sous-agent nday-0112-prims.

Labo Linux x86_64 seulement (directive d367d03 : aucun test iPhone).
Sortie : lignes « ok ... » / « FAIL ... », exit 0 si tout passe.

Usage : python3 tools/checks.py   (WORK=/tmp/nday-0112-prims par defaut)
"""
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
W = os.environ.get("WORK", "/tmp/nday-0112-prims")
POCS = os.path.join(HERE, "pocs")
LOGS = os.path.join(HERE, "logs")
RUN = os.path.join(W, "run_all")
TOOLS = os.path.join(HERE, "tools")
os.makedirs(LOGS, exist_ok=True)

fails = 0


def ok(cond, msg):
    global fails
    print(("ok   " + msg) if cond else ("FAIL " + msg))
    if not cond:
        fails += 1


ENV = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1")


def run(cmd, stdin=None, timeout=120, cwd=None):
    try:
        r = subprocess.run(cmd, input=stdin, text=True, capture_output=True,
                           timeout=timeout, env=ENV, cwd=cwd or RUN)
        out = (r.stdout or "") + (r.stderr or "")
        return r.returncode, out
    except subprocess.TimeoutExpired as e:
        return -999, (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")


def sz(rel):
    for d in (RUN, os.path.join(RUN, "trig"), os.path.join(RUN, "xz")):
        p = os.path.join(d, rel)
        if os.path.exists(p):
            return p
    return os.path.join(RUN, rel)


def main():
    if os.path.isdir(RUN):
        shutil.rmtree(RUN)
    os.makedirs(os.path.join(RUN, "trig"))
    os.makedirs(os.path.join(RUN, "xz"))
    for d in (RUN, os.path.join(RUN, "trig"), os.path.join(RUN, "xz")):
        for f in os.listdir(POCS):
            if f.endswith(".sql"):
                shutil.copyfile(os.path.join(POCS, f), os.path.join(d, f))
    # regenerer pocs et pocs de trigger (deterministe)
    subprocess.run([sys.executable, os.path.join(TOOLS, "gen_steer.py"), POCS],
                   capture_output=True)
    subprocess.run([sys.executable, os.path.join(TOOLS, "gen_trig.py"),
                    os.path.join(RUN, "trig")], capture_output=True)
    for d in (RUN, os.path.join(RUN, "xz")):
        for f in os.listdir(POCS):
            if f.endswith(".sql"):
                shutil.copyfile(os.path.join(POCS, f), os.path.join(d, f))
    SQ = os.path.join(W, "sq354")
    SQAS = os.path.join(W, "sq354_trace_asan")
    SQTR = os.path.join(W, "sq354_trace")
    ROVAS = os.path.join(W, "ro_vac_trace_asan")
    SIM = os.path.join(W, "sim_vac")

    # ---- A. PoC de base (ASan) -------------------------------------------
    exp = [
        ("issue2.sql", ["WRITE of size 2", "fts5IndexExtractColset"]),
        ("issue3.sql", ["WRITE of size 6", "fts5PoslistFilterCallback"]),
        ("issue4.sql", ["WRITE of size 1", "fts5PoslistOffsetsCallback"]),
        ("issue5.sql", ["WRITE of size 1", "fts3EvalDeferredPhrase"]),
        ("issue6a.sql", ["WRITE of size 1", "fts3PoslistMerge"]),
        ("issue7.sql", ["heap-use-after-free", "nodeRelease"]),
        ("issue8.sql", ["READ of size 8", "dropColumnFunc"]),
    ]
    for f, pats in exp:
        rc, out = run([SQAS, os.path.join(RUN, f)])
        open(os.path.join(LOGS, "asan_" + f.replace(".sql", ".txt")), "w").write(out[-4000:])
        ok(rc != 0 and all(p in out for p in pats),
           "ASan %-12s rc=%s %s" % (f, rc, " + ".join(pats)))

    # ---- B. Traces : tailles reelles (binaire non-ASan) ------------------
    def trace(f, pattern, label):
        rc, out = run([SQTR, os.path.join(RUN, f)])
        m = re.search(pattern, out)
        ok(m is not None, "trace %-14s %s" % (f, m.group(0) if m else "ABSENT: " + label))
        return out

    out = trace("issue2.sql", r"\[T2\] out nPos=64 nData=65 cap=64", "(attend nPos=64 nData=65)")
    trace("issue3_60.sql", r"\[T34\] segiter detail=0 nPos=248 n=484 cap=256", "")
    trace("issue3_252.sql", r"\[T34\] segiter detail=0 nPos=1016 n=2020 cap=1024", "")
    trace("issue4_60.sql", r"\[T34\] segiter detail=2 nPos=180 n=600 cap=256", "")
    trace("issue4_338.sql", r"\[T34\] segiter detail=2 nPos=1014 n=3380 cap=1024", "")
    trace("issue5_100.sql", r"\[T5\] out=102 cap=12", "")
    trace("issue5_126.sql", r"\[T5\] out=128 cap=12", "")
    trace("issue6a_16.sql", r"\[T6\] nearTrim res=1 out=142 nList=112 nNear=5", "")
    # issue5 : au-dela de k=126 (nList=128) la requete echoue avant la fusion
    rc, out = run([SQTR, os.path.join(RUN, "issue5_127.sql")])
    ok("malformed" in out and "[T5] out=" not in out,
       "issue5 k=127 : 'malformed' avant [T5] out (limite nList=128)")
    # issue6a : m=18 -> requete en erreur (apres le debordement, hors ASan)
    rc, out = run([SQTR, os.path.join(RUN, "issue6a_18.sql")])
    ok("malformed" in out or "Error" in out, "issue6a m=18 : erreur SQL (corruption)")

    # ---- C. VACUUM READONLY (chemin backupd), ASan -----------------------
    for kind, param, name, pat in (
        ("3", 252, "i3_252", ["WRITE of size 6", "fts5PoslistFilterCallback"]),
        ("4", 340, "i4_340", ["WRITE of size 1", "fts5PoslistOffsetsCallback"]),
        ("3", 1020, "i3_1020", ["WRITE of size 6", "fts5PoslistFilterCallback"]),
        ("4", 1360, "i4_1360", ["WRITE of size 1", "fts5PoslistOffsetsCallback"]),
    ):
        db = os.path.join(RUN, "xz", name + ".db")
        rc, out = run([sys.executable, os.path.join(TOOLS, "mkdb.py"), kind, str(param), db, SQ])
        ok(os.path.exists(db + "_vac.db"), "mkdb %s (%s)" % (name, out.strip().splitlines()[-1] if out.strip() else ""))
        rc, out = run([ROVAS, db + "_vac.db", os.path.join(RUN, "xz", "o_" + name + ".db")])
        open(os.path.join(LOGS, "rovac_%s.txt" % name), "w").write(out[-4000:])
        ok(("AddressSanitizer" in out) and all(p in out for p in pat) and "sqlite3RunVacuum" in out,
           "VACUUM READONLY ASan %-8s %s (sqlite3RunVacuum)" % (name, " + ".join(pat[1:])))

    # ---- D. XZone simule (sim_vac + NB_REPORT) ---------------------------
    env = dict(os.environ, NB_REPORT="1")
    for name, block, beyond, live_aop, crash in (
        ("i3_252", 1024, 996, True, True),
        ("i4_338", 1024, 2356, True, True),
        ("i3_1020", 4096, 4068, False, False),
        ("i4_1360", 4096, 9504, False, False),
    ):
        db = os.path.join(RUN, "xz", name + ".db_vac.db")
        if not os.path.exists(db):
            kind, param = ("3", name.split("_")[1]) if name.startswith("i3") else ("4", name.split("_")[1])
            run([sys.executable, os.path.join(TOOLS, "mkdb.py"), kind, param,
                 os.path.join(RUN, "xz", name + ".db"), SQ])
        outdb = os.path.join(RUN, "xz", "x_" + name + ".db")
        r = subprocess.run([SIM, "run", db, outdb], text=True, capture_output=True,
                           env=env, timeout=120)
        out = (r.stdout or "") + (r.stderr or "")
        open(os.path.join(LOGS, "xz_%s.txt" % name), "w").write(out[-6000:])
        m = re.search(r"XZOVERFLOW rowid=1 out\.p=\S+ out\.n=(\d+) nSpace=(\d+) block=(\d+).*beyond_block=(\d+)", out)
        ok(m is not None and int(m.group(1)) == block and int(m.group(3)) == block
           and int(m.group(4)) == beyond,
           "XZone %-8s out.n=%s block=%s beyond_block=%s" % (
               name, m.group(1) if m else "?", m.group(3) if m else "?", m.group(4) if m else "?"))
        if live_aop:
            ok("req=1000 block=1024" in out and "alive=1" in out and r.returncode != 0,
               "XZone %-8s voisin vivant req=1000 (aOp) + crash rc=%s" % (name, r.returncode))
        else:
            ok("fresh (never used)" in out and r.returncode == 0,
               "XZone %-8s voisin frais + VACUUM rc=0" % name)

    # ---- E. Issues 7/8 : reachabilite via VACUUM + trigger smuggling -----
    trig = os.path.join(RUN, "trig")
    for f in ("t7_trigger", "t7b_mainrt", "t7c_rootpage1", "t8_plain",
              "t8_drop_row", "t8_drop_trig", "t8_idx", "t8_idx2"):
        run([SQ, os.path.join(trig, f + ".sql")])  # construit trig/<f>.db
    cases = [
        ("t7_trigger", "no such table: vacuum_", False),
        ("t7b_mainrt", "malformed", False),
        ("t7c_rootpage1", "malformed", False),
        ("t8_plain", "table sqlite_stat1 may not be indexed", False),
        ("t8_drop_row", "malformed", False),
        ("t8_drop_trig", "malformed", False),
        ("t8_idx", "no such function: sqlite_drop_column", False),
        ("t8_idx2", "vacuum rc=0", False),
    ]
    for f, pat, want_asan in cases:
        rc, out = run([ROVAS, os.path.join(trig, f + ".db"), os.path.join(trig, "o_" + f + ".db")])
        open(os.path.join(LOGS, "trig_%s.txt" % f), "w").write(out[-2000:])
        has_asan = "AddressSanitizer" in out
        ok(pat in out and (has_asan == want_asan),
           "trigger %-14s '%s' ASan=%s" % (f, pat, has_asan))
    # temoin Issue 8 : DROP TABLE sur t8_plain.db (chemin normal) -> ASan READ 8
    rc, out = run([SQAS, os.path.join(trig, "t8_plain.db")], stdin="DROP TABLE t_drop;\n")
    ok("READ of size 8" in out and "dropColumnFunc" in out,
       "temoin Issue 8 hors VACUUM : DROP TABLE -> ASan READ 8 dropColumnFunc")

    print()
    if fails:
        print("== %d FAIL" % fails)
        return 1
    print("== ALL OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
