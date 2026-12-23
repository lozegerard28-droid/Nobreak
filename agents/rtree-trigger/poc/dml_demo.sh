#!/bin/bash
# Demontre la DML et l'ecriture dans sqlite_schema depuis un trigger execute par VACUUM.
# Usage : SQLITE353=/chemin/sqlite3_353 ./dml_demo.sh
set -e
SQLITE353=${SQLITE353:-/tmp/rtree-trigger/sqlite3_353}
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/rtree-trigger/poc}
mkdir -p "$W"
cd "$W"

mk() { # mk <fichier> <corps du trigger> [sql supplementaire...]
  local out=$1 trig=$2; shift 2
  python3 "$HERE/mkdb.py" "$out" "$trig" "$@"
}
run() { rm -f "$2"; "$SQLITE353" "file:$1?mode=ro" "VACUUM main INTO '$2';"; echo "VACUUM rc=$?"; }

echo "== T1 : INSERT + UPDATE + DELETE dans x"
mk t1.db "INSERT INTO x VALUES(1); UPDATE x SET b=99; DELETE FROM x WHERE b=1;"
run t1.db t1_out.db
"$SQLITE353" t1_out.db "SELECT 't',* FROM t; SELECT 'x',* FROM x;"

echo "== T2 : UPDATE de la ligne copiee de t"
mk t2.db "UPDATE t SET a=99;"
run t2.db t2_out.db
"$SQLITE353" t2_out.db "SELECT 't',* FROM t;"

echo "== T3 : DELETE de la ligne copiee de t"
mk t3.db "DELETE FROM t;"
run t3.db t3_out.db
"$SQLITE353" t3_out.db "SELECT 't',* FROM t;"

echo "== T4 : UPDATE sqlite_schema (sql de x) dans vacuum_db"
mk t4.db "UPDATE sqlite_schema SET sql='CREATE TABLE x(b,c)' WHERE name='x';"
run t4.db t4_out.db
"$SQLITE353" t4_out.db "SELECT type,name,sql FROM sqlite_schema;"

echo "== T5 : INSERT dans sqlite_schema d'une table y (rootpage=0)"
mk t5.db "INSERT INTO sqlite_schema VALUES('table','y','y',0,'CREATE TABLE y(z)');"
run t5.db t5_out.db
"$SQLITE353" t5_out.db "SELECT type,name,sql FROM sqlite_schema;"
"$SQLITE353" t5_out.db "SELECT * FROM y;" 2>&1 | head -2 || true

echo "== T7 : tentative d'ecriture dans main.sqlite_schema (source READONLY)"
mk t7.db "UPDATE main.sqlite_schema SET sql='CREATE TABLE t(a,b)' WHERE name='t';"
run t7.db t7_out.db || true

echo "== T8 : le trigger survit dans la base de sortie (T1)"
"$SQLITE353" t1_out.db "SELECT type,name,tbl_name,sql FROM sqlite_schema WHERE type='trigger';"
