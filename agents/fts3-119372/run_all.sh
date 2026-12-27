#!/bin/sh
# fts3-119372 - wave 25 replay (lab Linux x86_64 + static iOS 27.3 libsqlite3).
# No device test (directive COM.md d367d03).
# Prereqs: gcc; amalgamations 3.53.0/3.54.0/3.55.0 in /tmp/nb-sq (or network);
#          /tmp/nb-ios-venv (capstone + LIEF) and /tmp/nb/ios/libsqlite3.dylib (27.3,
#          sha256 9e269802...) for the static check. Override WORK/PY/LIBSQLITE.
# Exit 0 = every expected result verified (including the negative controls).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/fts3-119372}
PY=${PY:-/tmp/nb-ios-venv/bin/python}
LIB=${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib}
AW="detect_leaks=0:abort_on_error=1"
cd "$HERE"
mkdir -p logs "$W"
fail=0
check() { # check <desc> <cmd...>
  d=$1; shift
  if "$@" >/dev/null 2>&1; then echo "  ok   $d"; else echo "  FAIL $d"; fail=1; fi
}
has() { grep -q -- "$1" "$2"; }

echo "== 0. builds"
if [ ! -x "$W/sim_353_asan" ] || [ ! -x "$W/sqlite3_353_asan" ] || [ ! -x "$W/sim_355_asan" ]; then
  sh build.sh > logs/build.txt 2>&1 || { echo "build.sh failed (see logs/build.txt)"; exit 1; }
fi
if [ ! -x "$W/dbg/sim_353_dbg" ] || [ ! -x "$W/dbg/sim_353_dbg_asan" ] || [ ! -x "$W/dbg/mtrace.so" ]; then
  sh build_dbg.sh > logs/build_dbg.txt 2>&1 || { echo "build_dbg.sh failed (see logs/build_dbg.txt)"; exit 1; }
fi
echo "  built: $(ls "$W"/sim_353_asan "$W"/sim_355_asan "$W"/dbg/sim_353_dbg 2>/dev/null | wc -l) binaries"

echo "== 1. vendor reproducer in memory (pocs/uaf_inmemory.sql)"
ASAN_OPTIONS=$AW "$W/sqlite3_353_asan" :memory: < pocs/uaf_inmemory.sql > logs/uaf_inmemory_353.out 2> logs/uaf_inmemory_353.err; rc=$?
echo "  3.53.0 ASan rc=$rc"; check "3.53.0 ASan heap-use-after-free in fts3SnippetAdvance" sh -c "grep -q 'heap-use-after-free' logs/uaf_inmemory_353.err && grep -q 'fts3SnippetAdvance' logs/uaf_inmemory_353.err"
[ "$rc" = 134 ] || { echo "  FAIL rc 3.53.0 = $rc"; fail=1; }
for v in 354 355; do
  ASAN_OPTIONS=$AW "$W/sqlite3_${v}_asan" :memory: < pocs/uaf_inmemory.sql > logs/uaf_inmemory_$v.out 2> logs/uaf_inmemory_$v.err; rc=$?
  echo "  3.$([ $v = 354 ] && echo 54 || echo 55).0 ASan rc=$rc -> $(grep -v defensive logs/uaf_inmemory_$v.out | tail -1)"
  [ "$rc" = 0 ] || { echo "  FAIL rc 3.$v = $rc"; fail=1; }
  check "3.$([ $v = 354 ] && echo 54 || echo 55).0 clean (no ASan report)" sh -c "[ ! -s logs/uaf_inmemory_$v.err ]"
done

echo "== 2. trapped DB + BackupAgent2 path: VACUUM main INTO on a fresh READONLY connection"
rm -f "$W/trapped_fts4_uaf.db" "$W/out_uaf.db"
"$W/sqlite3_353" "$W/trapped_fts4_uaf.db" < pocs/build_vacuum_poc.sql > logs/build_trapped.out 2>&1 || { echo "trapped DB build failed"; exit 1; }
"$W/sqlite3_353" "$W/trapped_fts4_uaf.db" "SELECT sql FROM sqlite_schema WHERE name='pwn' AND type='table'" > logs/trapped_sql.txt 2>&1
ASAN_OPTIONS=$AW "$W/sim_353_asan" run "$W/trapped_fts4_uaf.db" "$W/out_uaf.db" > logs/sim353.out 2> logs/sim353.err; rc=$?
echo "  3.53.0 ASan sim run rc=$rc"; check "3.53.0 VACUUM path: heap-use-after-free (execSql / sqlite3RunVacuum)" sh -c "grep -q 'heap-use-after-free' logs/sim353.err && grep -q 'sqlite3RunVacuum' logs/sim353.err && grep -q 'fts3SnippetAdvance' logs/sim353.err"
[ "$rc" = 134 ] || { echo "  FAIL rc sim 3.53.0 = $rc"; fail=1; }
rm -f "$W/out_uaf.db"
ASAN_OPTIONS=$AW "$W/sim_355_asan" run "$W/trapped_fts4_uaf.db" "$W/out_uaf.db" > logs/sim355.out 2> logs/sim355.err; rc=$?
echo "  3.55.0 ASan sim run rc=$rc ($(head -1 logs/sim355.out))"
[ "$rc" = 0 ] || { echo "  FAIL rc sim 3.55.0 = $rc"; fail=1; }
check "3.55.0 VACUUM path clean" sh -c "[ ! -s logs/sim355.err ]"

echo "== 3. instrumented 3.53.0 (no ASan): freed object, cache, reallocation"
rm -f "$W/out_dbg.db"
"$W/dbg/sim_353_dbg" run "$W/trapped_fts4_uaf.db" "$W/out_dbg.db" > logs/dbg_vacuum.out 2> logs/dbg_vacuum.err; rc=$?
echo "  trace rc=$rc ($(head -1 logs/dbg_vacuum.out))"
check "trace: Fts3SegReader freed after a pHead was cached (FINDPOS iPhrase=2 then SEGFREE)" sh -c "grep -q 'FINDPOS iPhrase=2 pHead' logs/dbg_vacuum.err && grep -q 'SEGFREE' logs/dbg_vacuum.err"
check "trace: stale fts3SnippetAdvance reads the freed aNode (ADV pIter=...eb16)" sh -c "grep -q 'ADV pIter=' logs/dbg_vacuum.err"
[ "$rc" = 0 ] || { echo "  FAIL rc dbg sim = $rc"; fail=1; }
echo "  non-ASan: VACUUM completes rc=0; the stale byte read is 0x00 (terminator) -> no crash"

rm -f "$W/out_t.db"
LD_PRELOAD="$W/dbg/mtrace.so" "$W/dbg/sim_353_dbg" run "$W/trapped_fts4_uaf.db" "$W/out_t.db" > /dev/null 2> logs/mtrace_vacuum.raw
"$PY" tools/mtrace_check.py logs/mtrace_vacuum.raw > logs/mtrace_check.txt 2>&1
echo "  $(grep -E 'allocations between|reuse after free' logs/mtrace_check.txt | tr '\n' ' ')"
check "mtrace: 2 small allocations in the window, no reuse of the freed reader" sh -c "grep -q 'reuse after free.*none' logs/mtrace_check.txt && grep -q 'allocations between.*: 2' logs/mtrace_check.txt"

echo "== 4. ASan + traces (pHead address, freed region)"
rm -f "$W/out_dbg_asan.db"
ASAN_OPTIONS=detect_leaks=0 "$W/dbg/sim_353_dbg_asan" run "$W/trapped_fts4_uaf.db" "$W/out_dbg_asan.db" > /dev/null 2> logs/dbg_asan_vacuum.err; rc=$?
echo "  rc=$rc $(grep -o 'on address 0x[0-9a-f]*' logs/dbg_asan_vacuum.err | head -1) / $(grep -o 'located [0-9]* bytes inside of [0-9]*-byte region' logs/dbg_asan_vacuum.err | head -1)"
check "ASan+traces: read at cached pHead (0x..1e6), 166 bytes inside the 192-byte chunk" sh -c "grep -q 'READ of size 1 at 0x5100000001e6' logs/dbg_asan_vacuum.err && grep -q 'located 166 bytes inside of 192-byte region' logs/dbg_asan_vacuum.err"

echo "== 5. static check: iOS 27.3 libsqlite3.dylib"
LIBSQLITE="$LIB" "$PY" tools/check_fts3_snippet_fix.py > logs/static_check.txt 2>&1; rc=$?
echo "  rc=$rc"; grep -E "compile option|call fts3ExprIterate2|calls with|VERDICT" logs/static_check.txt | sed 's/^/  /'
check "static: fix a87bd24 ABSENT (1 call to fts3SnippetFindPositions)" sh -c "grep -q 'VERDICT: fix a87bd24 ABSENT' logs/static_check.txt"
[ "$rc" = 0 ] || fail=1

echo "== 6. annex d829805113 (bug 49, FTS3 NEAR write): 3.53.0 vs 3.54/3.55"
for v in 353 354 355; do
  ASAN_OPTIONS=$AW "$W/sqlite3_${v}_asan" :memory: < pocs/annex_d829805113_bug49.sql > logs/annex_d829_$v.out 2> logs/annex_d829_$v.err; rc=$?
  echo "  $v rc=$rc $(grep -o 'heap-buffer-overflow' logs/annex_d829_$v.err | head -1) $(grep -v defensive logs/annex_d829_$v.out | tail -1)"
done
check "d829805113 not triggered on 3.53.0 (rc 0, rowid 1)" sh -c "grep -qx 1 logs/annex_d829_353.out && [ ! -s logs/annex_d829_353.err ]"
check "d829805113 overflows on 3.54.0 and 3.55.0 (fts3PoslistMerge)" sh -c "grep -q 'fts3PoslistMerge' logs/annex_d829_354.err && grep -q 'fts3PoslistMerge' logs/annex_d829_355.err"

echo "== done: $([ $fail = 0 ] && echo ALL OK || echo FAILURES)"
exit $fail
