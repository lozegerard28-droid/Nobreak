#!/usr/bin/env python3
"""checks.py - rejeu labo du sous-agent vac-issues26 (x86_64, SQLite 3.54.0
source du fork Apple / 3.55.0 corrige, ASan et non-ASan, pilote ro_vac =
open READONLY + `VACUUM main INTO`, aucun PRAGMA).

Produit des lignes "ok ..." / "FAIL ..." ; copie les sorties cles dans
agents/vac-issues26/logs/. Exit 0 si tout est conforme.
"""
import os
import stat
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, HERE)
import mktrap as M  # noqa: E402

W = os.environ.get("WORK", "/tmp/vac-issues26")
TRAPS = os.path.join(W, "traps")
LOGS = os.path.join(AGENT, "logs")
ENV_ASAN = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:abort_on_error=1")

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


def build(name, body):
    db = os.path.join(TRAPS, name + ".db")
    scr = M.HDR.format(db=db) + M.PAD + body
    p = os.path.join(TRAPS, name + ".sql")
    with open(p, "w", encoding="utf-8") as f:
        f.write(scr)
    if os.path.exists(db):
        os.remove(db)
    r = subprocess.run([os.path.join(W, "sq354"), p], text=True,
                       capture_output=True, timeout=120)
    return db, r.returncode, (r.stderr or "")


def run(ver, asan, db, tag, save=None):
    exe = os.path.join(W, "ro_vac_%s%s" % (ver, "_asan" if asan else ""))
    out = os.path.join(TRAPS, "%s_%s%s.out" % (tag, ver, "a" if asan else ""))
    if os.path.exists(out):
        os.remove(out)
    r = subprocess.run([exe, db, out], text=True, capture_output=True,
                       timeout=90, env=ENV_ASAN if asan else None)
    txt = r.stdout + r.stderr
    if save:
        os.makedirs(LOGS, exist_ok=True)
        with open(os.path.join(LOGS, save), "w", encoding="utf-8") as f:
            f.write(txt)
    return r.returncode, txt


def main():
    os.makedirs(TRAPS, exist_ok=True)
    # ---- fabrication des bases piegees (shell 3.54.0, defensive off) ------
    traps = {
        "i6_vac": M.issue6("i6_vac", with_sk_trigger=True)[1],
        "i6_ctrl": M.issue6("i6_ctrl", with_sk_trigger=False)[1],
        "i2a_vac": M.issue2a("i2a_vac", trigger=True, view_content=True)[1],
        "i2a_ctrl_nodel": M.issue2a("i2a_ctrl_nodel", trigger=False, view_content=True)[1],
        "i2a_ctrl_nortree": M.issue2a("i2a_ctrl_nortree", trigger=True, view_content=False)[1],
        "i2b_vac": M.issue2b("i2b_vac")[1],
        "i3_pwn": M.issue3("i3_pwn")[1],
        "i3_trig": M.issue3_trig("i3_trig")[1],
    }
    dbs = {}
    bad = []
    for name, body in traps.items():
        db, rc, err = build(name, body)
        dbs[name] = db
        if rc != 0:
            bad.append("%s rc=%d %s" % (name, rc, err[:80]))
    check(not bad, "fabrication des 8 bases piegees (shell 3.54.0)", "; ".join(bad))

    # ================================================================ Issue 6
    rc, t = run("354", True, dbs["i6_vac"], "i6_vac", "vac_i6_vac_354_asan.txt")
    ok = (rc != 0 and "heap-use-after-free" in t and
          "fts5StructureRelease" in t and "sqlite3Fts5StructureRelease" in t and
          "fts5VocabResetCursor" in t and "fts5VocabCloseMethod" in t and
          "execSql" in t and "sqlite3RunVacuum" in t)
    check(ok, "Issue 6 3.54.0 ASan : VACUUM READONLY -> heap-use-after-free "
          "(fts5StructureRelease <- fts5VocabResetCursor <- xClose <- execSql)",
          "rc=%d" % rc)
    rc, t = run("355", True, dbs["i6_vac"], "i6_vac", "vac_i6_vac_355_asan.txt")
    ok = ("AddressSanitizer" not in t and "vacuum rc=1" in t and
          "no such table: main.td1_data" in t)
    check(ok, "Issue 6 3.55.0 ASan (controle) : aucune erreur ASan, "
          "rc=1 main.td1_data (copie des tables d'ombre du vtab)",
          "rc=%d" % rc)
    rc34p, t34p = run("354", False, dbs["i6_vac"], "i6_vac")
    rc35p, t35p = run("355", False, dbs["i6_vac"], "i6_vac")
    ok = (rc34p == 3 and "vacuum rc=1" in t34p and
          "no such table: main.td1_data" in t34p and
          rc35p == 3 and "no such table: main.td1_data" in t35p)
    check(ok, "Issue 6 hors ASan : 3.54.0 et 3.55.0 finissent pareil "
          "(rc=1 main.td1_data) -> corruption silencieuse, pas de crash",
          "354 rc=%d, 355 rc=%d" % (rc34p, rc35p))
    rc, t = run("354", True, dbs["i6_ctrl"], "i6_ctrl", "vac_i6_ctrl_354_asan.txt")
    check("AddressSanitizer" not in t and "vacuum rc=1" in t and
          "no such table: main.td1_data" in t,
          "Issue 6 controle (sans trigger tr_sk sur sk) : 3.54.0 ASan propre",
          "rc=%d" % rc)

    # ================================================================ Issue 2A
    rc, t = run("354", True, dbs["i2a_vac"], "i2a_vac", "vac_i2a_vac_354_asan.txt")
    ok = (rc != 0 and "heap-use-after-free" in t and
          "rtreecheck" in t and "rtreeCheckPrepare" in t and
          "fts5StorageDeleteFromIndex" in t and "sqlite3Fts5StorageDelete" in t and
          "fts5UpdateMethod" in t and "sqlite3RunVacuum" in t and
          "freed by thread" in t and "sqlite3_finalize" in t and
          "sqlite3Fts5StorageStmtRelease" in t and
          "fts5FreeCursorComponents" in t and "rtreeCheckReset" in t)
    check(ok, "Issue 2A 3.54.0 ASan : VACUUM READONLY -> heap-use-after-free "
          "(rtreecheck <- fts5StorageDeleteFromIndex <- fts5UpdateMethod ; "
          "bloc libere par sqlite3_finalize <- StmtRelease <- fts5CloseMethod)",
          "rc=%d" % rc)
    rc, t = run("355", True, dbs["i2a_vac"], "i2a_vac", "vac_i2a_vac_355_asan.txt")
    ok = ("AddressSanitizer" not in t and "vacuum rc=1" in t and
          "SQL logic error" in t)
    check(ok, "Issue 2A 3.55.0 ASan (controle) : aucune erreur ASan, "
          "rc=1 SQL logic error (verrou bLock)", "rc=%d" % rc)
    rc34p, t34p = run("354", False, dbs["i2a_vac"], "i2a_vac")
    rc35p, t35p = run("355", False, dbs["i2a_vac"], "i2a_vac")
    ok = (rc34p == -11 and rc35p == 3 and "vacuum rc=1" in t35p and
          "SQL logic error" in t35p)
    check(ok, "Issue 2A hors ASan : 3.54.0 SIGSEGV (rc=-11) ; 3.55.0 rc=1 "
          "SQL logic error", "354 rc=%d, 355 rc=%d" % (rc34p, rc35p))
    rc, t = run("354", True, dbs["i2a_ctrl_nodel"], "i2a_ctrl_nodel",
                "vac_i2a_ctrl_nodel_354_asan.txt")
    check("AddressSanitizer" not in t and "no such table: main.ft_data" in t,
          "Issue 2A controle (sans trigger tr_t1 DELETE MATCH) : 3.54.0 ASan propre",
          "rc=%d" % rc)
    rc, t = run("354", True, dbs["i2a_ctrl_nortree"], "i2a_ctrl_nortree",
                "vac_i2a_ctrl_nortree_354_asan.txt")
    check("AddressSanitizer" not in t and "no such table: main.ft_data" in t,
          "Issue 2A controle (vue t_src sans rtreecheck) : 3.54.0 ASan propre",
          "rc=%d" % rc)

    # ================================================================ Issue 2B
    rc, t = run("354", True, dbs["i2b_vac"], "i2b_vac", "vac_i2b_vac_354_asan.txt")
    rc2, t2 = run("355", True, dbs["i2b_vac"], "i2b_vac", "vac_i2b_vac_355_asan.txt")
    ok = (rc == 3 and rc2 == 3 and "AddressSanitizer" not in t and
          "recursively defined fts5 content table" in t and
          "recursively defined fts5 content table" in t2)
    check(ok, "Issue 2B (sonde) : non atteinte en VACUUM -> rc=1 "
          "'recursively defined fts5 content table' (3.54.0 et 3.55.0)",
          "le cache FTS5_STMT_LOOKUP est prepare sous bLock")

    # ================================================================ Issue 3
    rc, t = run("354", True, dbs["i3_pwn"], "i3_pwn", "vac_i3_pwn_354_asan.txt")
    rc2, t2 = run("355", True, dbs["i3_pwn"], "i3_pwn")
    ok = (rc == 0 and rc2 == 0 and "AddressSanitizer" not in t and
          "vacuum rc=0" in t and "vacuum rc=0" in t2)
    check(ok, "Issue 3 (sonde DBSTAT) : vtab dbstat('main') dans vacuum_db "
          "interroge par CREATE TABLE AS SELECT -> VACUUM rc=0, aucune erreur "
          "ASan (3.54.0 et 3.55.0)", "le DETACH necessaire au bug est impossible")
    rc, t = run("354", True, dbs["i3_trig"], "i3_trig", "vac_i3_trig_354_asan.txt")
    check(rc == 3 and "AddressSanitizer" not in t and
          "unsafe use of virtual table" in t,
          "Issue 3 : dbstat dans un trigger -> refuse (DIRECTONLY), pas d'UAF",
          "rc=%d" % rc)

    print("labo: %d ok, %d FAIL" % (OK, FAIL))
    if FAIL == 0:
        print("ALL OK")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
