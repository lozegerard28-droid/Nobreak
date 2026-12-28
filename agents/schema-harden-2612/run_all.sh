#!/bin/sh
# schema-harden-2612 (wave 26) - replay of the key results.
# Lab Linux x86_64 + static iOS 27.3 only: no device test (COM.md d367d03).
# exit 0 = every expected result matched.
#   Part 1 : static 27.3 - prepFlags of the 2026-12-22 fixes (ABSENT)
#   Part 2 : item 4 (5f020403f0) - FTS4 content=<virtual table>
#   Part 3 : item 2 (b44d57ea37) - R-Tree shadow tables as virtual tables
#   Part 4 : 029446353f - 0xFFFFFFFE page number (journal / wal / 2 TB sparse)
#   Part 5 : reachability in the BackupAgent2 path (READONLY VACUUM, counts)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/schema-harden-2612}
BIN=$W/bin
PY=${PY:-/tmp/nb-ios-venv/bin/python}
LIB=${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib}
LOGS=$HERE/logs
mkdir -p "$LOGS" "$W/work"
if [ ! -x "$BIN/t_edge353" ] || [ ! -x "$BIN/t_edge353_fix" ] || [ ! -x "$BIN/t_pages353" ]; then
  WORK="$W" sh "$HERE/build.sh" > "$LOGS/build.txt" 2>&1 || { echo "build.sh failed (see $LOGS/build.txt)"; exit 1; }
fi
fail=0
check()  { if grep -q -- "$2" "$1"; then echo "  ok   $3"; else echo "  FAIL $3"; fail=1; fi; }
nocheck(){ if grep -q -- "$2" "$1"; then echo "  FAIL $3"; fail=1; else echo "  ok   $3"; fi; }

echo "== 1. static 27.3 libsqlite3: prepFlags of the 2026-12-22 fixes"
if [ -x "$PY" ] && [ -f "$LIB" ]; then
  LIBSQLITE="$LIB" "$PY" "$HERE/tools/apple_check_edge.py" > "$LOGS/apple_check_edge.txt" 2>&1
  check "$LOGS/apple_check_edge.txt" 'sha256: 9e269802' "27.3 dylib sha256 9e269802"
  check "$LOGS/apple_check_edge.txt" 'prepare call at 0x19e8cb548 : w3=0x0' "fts3ContentColumns: prepFlags=0 -> 5f020403f0 ABSENT"
  check "$LOGS/apple_check_edge.txt" 'prepare call at 0x19e918b68 : w3=0x80' "rtreeCheckPrepare: v2 -> b44d57ea37 ABSENT"
  check "$LOGS/apple_check_edge.txt" 'prepare call at 0x19e91bcfc : w3=0x80' "getIntFromStmt: v2 (no NO_VTAB)"
  check "$LOGS/apple_check_edge.txt" 'prepare call at 0x19e91c0c8 : w3=0x80' "rtreeQueryStat1: v2 (no FROM_DDL)"
  check "$LOGS/apple_check_edge.txt" 'prepare call at 0x19e91c230 : w3=0x85' "control: rtree aux statements 0x85 = SAVESQL|NO_VTAB|PERSISTENT"
else
  echo "  skip (no $PY or $LIB)"
fi

echo "== 2. item 4: FTS4 content=<virtual table> (3.53.0 vanilla vs +fix)"
"$BIN/t_edge353" edge4 "$W/work" > "$LOGS/edge4_353.txt" 2>&1
"$BIN/t_edge353_fix" edge4 "$W/work" > "$LOGS/edge4_353_fix.txt" 2>&1
check "$LOGS/edge4_353.txt" 'Q t4.v1 WHERE 0 *rc=0 .*xConnectlg xBestIndex' "vanilla trusted=0: content=lg connected + xBestIndex (bypass)"
check "$LOGS/edge4_353.txt" 'Q t4.v2 WHERE 0 *rc=0' "vanilla trusted=0: content=dbstat accepted"
check "$LOGS/edge4_353.txt" 'Q t4.table_info(f2) *rc=0 .*rows=10' "vanilla: table_info(f2) exposes the 10 dbstat columns"
check "$LOGS/edge4_353_fix.txt" 'Q t4.v1 WHERE 0 *rc=1 msg=unsafe use of virtual table "lg"' "fixed trusted=0: v1 refused (lg)"
check "$LOGS/edge4_353_fix.txt" 'Q t4.v2 WHERE 0 *rc=1 msg=unsafe use of virtual table "dbstat"' "fixed: content=dbstat refused"
check "$LOGS/edge4_353_fix.txt" 'Q t4.table_info(f2) *rc=1 msg=unsafe use of virtual table "dbstat"' "fixed: table_info(f2) refused"

echo "== 3. item 2: R-Tree shadow tables / sqlite_stat1 as virtual tables"
"$BIN/t_edge353" edge2 "$W/work" > "$LOGS/edge2_353.txt" 2>&1
"$BIN/t_edge353_fix" edge2 "$W/work" > "$LOGS/edge2_353_fix.txt" 2>&1
check "$LOGS/edge2_353.txt" 'Q t2.1 SELECT \* FROM v1r .*rc=11 msg=undersize RTree blobs .*xConnectr1_node xBestIndex xFilter xColumn' "vanilla: SELECT FROM v1r runs the fake r1_node vtab (iNodeSize=1)"
check "$LOGS/edge2_353.txt" 'Q t2.2 rtreecheck.*rc=11 .*xFilter xColumn' "vanilla: rtreecheck runs the fake vtab"
check "$LOGS/edge2_353.txt" 'Q t2.4 SELECT \* FROM v2r .*rc=0 .*xConnectsqlite_stat1 xBestIndex xFilter' "vanilla trusted=0: sqlite_stat1 vtab queried"
check "$LOGS/edge2_353_fix.txt" 'Q t2.1 SELECT \* FROM v1r .*rc=1 msg=no such table: main.r1_node' "fixed: v1r -> no such table main.r1_node"
check "$LOGS/edge2_353_fix.txt" 'Q t2.2 rtreecheck.*rc=1 msg=SQL logic error' "fixed: rtreecheck refused"
check "$LOGS/edge2_353_fix.txt" 'Q t2.4 SELECT \* FROM v2r .*rc=1 msg=unsafe use of virtual table "sqlite_stat1"' "fixed trusted=0: sqlite_stat1 refused"
"$BIN/t_edge353" inode "$W/work" 1000 > "$LOGS/inode_1000_353.txt" 2>&1
"$BIN/t_edge353_fix" inode "$W/work" 1000 > "$LOGS/inode_1000_353_fix.txt" 2>&1
check "$LOGS/inode_1000_353.txt" 'Q inode SELECT \* FROM v1r .*xConnectr1_node xBestIndex xFilter xColumn xColumn' "vanilla trusted=1: fake r1_node vtab used (datalen=1000)"
nocheck "$LOGS/inode_1000_353_fix.txt" 'xFilter' "fixed trusted=1: fake r1_node vtab not used (only xConnect attempted)"
check "$LOGS/inode_1000_353_fix.txt" 'Q inode SELECT \* FROM v1r .*rc=1 msg=no such table: main.r1_node' "fixed trusted=1: no such table r1_node"

echo "== 4. 029446353f: page number 0xFFFFFFFE (3.53.0 / 3.55.0 vanilla vs 3.53.0+pgfix)"
mkdir -p "$W/work/j" "$W/work/jf" "$W/work/w" "$W/work/s1" "$W/work/s2" "$W/work/s3" "$W/work/s4"
ASAN="detect_leaks=0"
"$BIN/t_pages353" journal "$W/work/j" > "$LOGS/journal_353.txt" 2>&1
"$BIN/t_pages353_pgfix" journal "$W/work/jf" > "$LOGS/journal_353_pgfix.txt" 2>&1
"$BIN/t_pages355" journal "$W/work/w" > "$LOGS/journal_355.txt" 2>&1
check "$LOGS/journal_353.txt" 'journal(0xFFFFFFFF): scan rc=0 finalize=0 nBad=135 nRow=137' "3.53.0 hot journal: scan of p returns rows of t (nBad=135 nRow=137)"
check "$LOGS/journal_353_pgfix.txt" 'journal(0xFFFFFFFF): scan rc=0 finalize=0 nBad=0 nRow=10' "3.53.0+pgfix: clean scan (nBad=0 nRow=10)"
check "$LOGS/journal_355.txt" 'journal(0xFFFFFFFF): scan rc=0 finalize=0 nBad=135 nRow=137' "3.55.0 hot journal: same bug"
ASAN_OPTIONS=$ASAN "$BIN/t_pages353_asan" journal "$W/work/j" > "$LOGS/journal_353_asan.txt" 2>&1
check "$LOGS/journal_353_asan.txt" 'nBad=135 nRow=137' "ASan journal: same wrong rows"
nocheck "$LOGS/journal_353_asan.txt" 'AddressSanitizer' "ASan journal: no memory error reported"

"$BIN/t_pages353" wal "$W/work/j" > "$LOGS/wal_353.txt" 2>&1
"$BIN/t_pages353_pgfix" wal "$W/work/jf" > "$LOGS/wal_353_pgfix.txt" 2>&1
"$BIN/t_pages355" wal "$W/work/w" > "$LOGS/wal_355.txt" 2>&1
check "$LOGS/wal_353.txt" 'wal(0xFFFFFFFF): scan rc=0 finalize=0 nBad=135 nRow=137' "3.53.0 forged wal: scan of p returns rows of t"
check "$LOGS/wal_353_pgfix.txt" 'wal(0xFFFFFFFF): scan rc=0 finalize=0 nBad=0 nRow=10' "3.53.0+pgfix: clean scan"
check "$LOGS/wal_355.txt" 'wal(0xFFFFFFFF): scan rc=0 finalize=0 nBad=135 nRow=137' "3.55.0 forged wal: same bug"
ASAN_OPTIONS=$ASAN "$BIN/t_pages353_asan" wal "$W/work/j" > "$LOGS/wal_353_asan.txt" 2>&1
nocheck "$LOGS/wal_353_asan.txt" 'AddressSanitizer' "ASan wal: no memory error reported"

"$BIN/t_pages353" sparse "$W/work/s1" 4294967294 > "$LOGS/sparse_fe_353.txt" 2>&1; rm -f "$W/work/s1/s.db"*
"$BIN/t_pages353_pgfix" sparse "$W/work/s2" 4294967294 > "$LOGS/sparse_fe_353_pgfix.txt" 2>&1; rm -f "$W/work/s2/s.db"*
"$BIN/t_pages353" sparse "$W/work/s3" 4294967295 > "$LOGS/sparse_ff_353.txt" 2>&1; rm -f "$W/work/s3/s.db"*
"$BIN/t_pages353_pgfix" sparse "$W/work/s4" 4294967295 > "$LOGS/sparse_ff_353_pgfix.txt" 2>&1; rm -f "$W/work/s4/s.db"*
check "$LOGS/sparse_fe_353.txt" 'sparse(0xFFFFFFFE): scan rc=0 finalize=0 nBad=0 nRow=10' "0xFFFFFFFE (3.53.0): clean (nBad=0 nRow=10)"
check "$LOGS/sparse_fe_353_pgfix.txt" 'sparse(0xFFFFFFFE): scan rc=0 finalize=0 nBad=0 nRow=10' "0xFFFFFFFE (+pgfix): clean"
check "$LOGS/sparse_ff_353.txt" 'sparse(0xFFFFFFFF): scan rc=0 finalize=0 nBad=135 nRow=137' "0xFFFFFFFF (3.53.0, 2 TB sparse): wrong rows"
check "$LOGS/sparse_ff_353_pgfix.txt" 'prepare rc=11 err=database disk image is malformed' "0xFFFFFFFF (+pgfix): malformed at prepare"
mkdir -p "$W/work/as"
ASAN_OPTIONS=$ASAN "$BIN/t_pages353_asan" sparse "$W/work/as" 4294967295 > "$LOGS/sparse_ff_353_asan.txt" 2>&1
rm -f "$W/work/as/s.db"*
check "$LOGS/sparse_ff_353_asan.txt" 'nBad=135 nRow=137' "ASan sparse 0xFFFFFFFF: same wrong rows"
nocheck "$LOGS/sparse_ff_353_asan.txt" 'AddressSanitizer' "ASan sparse: no memory error reported"

echo "== 5. reachability in the BackupAgent2 path"
"$PY" "$HERE/tools/mk_vac_variants.py" "$BIN/cli353" "$W/work/v" > /dev/null
: > "$LOGS/vac_path.txt"
{
  echo "# hot journal (hj.db + hj.db-journal), READONLY SELECT / VACUUM main INTO"
  "$BIN/t_pages353" count "$W/work/v/hj.db"
  "$BIN/t_pages353" vac "$W/work/v/hj.db" "$W/work/v/hj.out"
  echo "# forged -wal (hj2.db + hj2.db-wal), READONLY SELECT / VACUUM main INTO"
  "$BIN/t_pages353" count "$W/work/v/hj2.db"
  "$BIN/t_pages353" vac "$W/work/v/hj2.db" "$W/work/v/hj2.out"
} >> "$LOGS/vac_path.txt" 2>&1
check "$LOGS/vac_path.txt" 'count: prepare rc=8 err=attempt to write a readonly database' "hot journal + READONLY: rc=8 readonly (no commit -> no bug)"
check "$LOGS/vac_path.txt" 'vac: rc=8 err=attempt to write a readonly database' "hot journal + VACUUM: rc=8 readonly"
mkdir -p "$W/work/vs1" "$W/work/vs2"
"$BIN/t_pages353" sparse "$W/work/vs1" 4294967295 > /dev/null 2>&1
"$BIN/t_pages353" count "$W/work/vs1/s.db" >> "$LOGS/vac_path.txt" 2>&1
"$BIN/t_pages353" vac "$W/work/vs1/s.db" "$W/work/vs1/out.db" >> "$LOGS/vac_path.txt" 2>&1
rm -rf "$W/work/vs1"
"$BIN/t_pages353_pgfix" sparse "$W/work/vs2" 4294967295 > /dev/null 2>&1
"$BIN/t_pages353_pgfix" count "$W/work/vs2/s.db" >> "$LOGS/vac_path.txt" 2>&1
"$BIN/t_pages353_pgfix" vac "$W/work/vs2/s.db" "$W/work/vs2/out.db" >> "$LOGS/vac_path.txt" 2>&1
rm -rf "$W/work/vs2"
check "$LOGS/vac_path.txt" 'count: prepare rc=0 step rc=100 n=10' "2 TB sparse DB + READONLY count: works (3.53.0)"
check "$LOGS/vac_path.txt" 'vac: rc=0 err=not an error' "2 TB sparse DB + VACUUM INTO: works (3.53.0), no commit on main"
check "$LOGS/vac_path.txt" 'count: prepare rc=11 err=database disk image is malformed' "2 TB sparse DB + pgfix: malformed"

echo
if [ "$fail" = 0 ]; then echo "run_all: ALL OK"; else echo "run_all: FAILURES"; exit 1; fi
