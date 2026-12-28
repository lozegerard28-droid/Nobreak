#!/bin/sh
# run_all.sh - rejoue les experiences clefs de pub145459-lab (exit 0).
# Usage : sh run_all.sh      (sorties : logs/ ; binaires : $WORK=/tmp/pub145459-lab/work)
# Labo Linux x86_64 seulement ; aucun test iPhone (directive d367d03).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/pub145459-lab/work}
LOG="$HERE/logs"
mkdir -p "$LOG"
# re-exec child with output captured into logs/run_all.txt ; parent prints it
if [ -z "${NB_RUN_ALL_CHILD:-}" ]; then
  NB_RUN_ALL_CHILD=1 sh "$0" "$@" > "$LOG/run_all.txt" 2>&1
  rc=$?
  cat "$LOG/run_all.txt"
  exit $rc
fi
PY=${PY:-/tmp/nb-ios-venv/bin/python}
LIBSQLITE=${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib}
AW="abort_on_error=0:detect_leaks=0"
ok=0; bad=0
check() { d="$1"; shift; if "$@" >/dev/null 2>&1; then echo "  ok   $d"; ok=$((ok+1)); else echo "  FAIL $d"; bad=$((bad+1)); fi; }
grepq() { grep -qF -- "$1" "$2"; }
notgrepq() { ! grep -qF -- "$1" "$2"; }

echo "== 0. build (WORK=$WORK)"
( cd "$HERE" && WORK="$WORK" sh build.sh ) > "$WORK/build_runall.log" 2>&1
rc=$?
echo "  build rc=$rc : $(tail -1 "$WORK/build_runall.log")"
[ "$rc" = 0 ] || { echo "BUILD FAILED"; exit 1; }
PUB="$WORK/acheong08/repo/artifacts/db_final_dlopen.db"

echo "== 1. statique 27.3 : correctif 17ca6256 (nTail<0) dans fts5MergePrefixLists"
if [ -f "$LIBSQLITE" ]; then
  LIBSQLITE="$LIBSQLITE" "$PY" "$HERE/tools/check_fix_273.py" > "$LOG/check_fix_273.txt" 2>&1
  check "27.3 : correctif 17ca6256 ABSENT (pas de test de signe sur nTail)" \
        grepq "17ca6256 FIX ABSENT" "$LOG/check_fix_273.txt"
  check "27.3 : sequence nTail = nPoslist - iOff, tmp.n+nTail > nTmp-8, b.gt" \
        sh -c "grep -q 'w25, w8, w9' '$LOG/check_fix_273.txt' && grep -q 'cmp *w8, w9' '$LOG/check_fix_273.txt' && grep -q 'b.gt' '$LOG/check_fix_273.txt'"
else
  echo "  SKIP statique (libsqlite3 absent : $LIBSQLITE)"
fi

echo "== 2. test amont minimal (17ca6256 test 10.0) : 3.54.0 ASan"
printf '.dbconfig defensive off\nPRAGMA trusted_schema=ON;\nSELECT rowid FROM ft_prefix WHERE ft_prefix MATCH '\''tok*'\'';\n' \
  | ASAN_OPTIONS=$AW timeout 60 "$WORK/sqlite3_354_asan" "$WORK/min10.db" \
      > "$LOG/min10_354.out" 2> "$LOG/min10_354.err"
echo "  rc=$? : $(grep -m1 'WRITE of size' "$LOG/min10_354.err")"
check "min10 3.54 ASan : WRITE of size 4 (heap-buffer-overflow)" grepq "WRITE of size 4" "$LOG/min10_354.err"
check "min10 3.54 ASan : pile fts5MergePrefixLists (258509) + region 1032 o (1024+8)" \
      sh -c "grep -q 'fts5MergePrefixLists' '$LOG/min10_354.err' && grep -q '1032-byte region' '$LOG/min10_354.err'"

echo "== 3. test amont minimal : 3.55.0 ASan (correctif present)"
printf '.dbconfig defensive off\nPRAGMA trusted_schema=ON;\nSELECT rowid FROM ft_prefix WHERE ft_prefix MATCH '\''tok*'\'';\n' \
  | ASAN_OPTIONS=$AW timeout 60 "$WORK/sqlite3_355_asan" "$WORK/min10.db" \
      > "$LOG/min10_355.out" 2> "$LOG/min10_355.err"
check "min10 3.55 : fts5: corruption in table, aucun rapport ASan" \
      sh -c "grep -q 'fts5: corruption in table' '$LOG/min10_355.err' && ! grep -q 'AddressSanitizer' '$LOG/min10_355.err'"

if [ -f "$PUB" ]; then
  echo "== 4. base publique db_final_dlopen.db : schema (rows type='index' / CREATE TRIGGER)"
  printf '.dbconfig defensive off\nPRAGMA writable_schema=ON;\nSELECT rowid,type,name,tbl_name,rootpage,length(sql),substr(sql,1,60) FROM sqlite_schema ORDER BY rowid;\n' \
    | "$WORK/sqlite3_354" "file:$PUB?mode=ro" > "$LOG/pub_schema_dump.txt" 2>&1
  check "base publique : 68 lignes, p1/p2 = type index, rootpage 0, SQL CREATE TRIGGER" \
        sh -c "grep -q '|index|p1|t1|0|3400|CREATE TRIGGER p1' '$LOG/pub_schema_dump.txt' && grep -q '|index|p2|t2|0|7331|CREATE TRIGGER p2' '$LOG/pub_schema_dump.txt'"
  "$WORK/sqlite3_354" "file:$PUB?mode=ro" "SELECT 1;" > "$LOG/schema_open.txt" 2>&1
  echo "  ouverture normale : $(head -1 "$LOG/schema_open.txt")"
  check "ouverture normale refuse la base : malformed database schema (p1)" grepq "malformed database schema (p1)" "$LOG/schema_open.txt"

  echo "== 5. base publique, flux backupd (open READONLY + VACUUM main INTO, sans PRAGMA) : 3.54.0 ASan"
  ASAN_OPTIONS=$AW timeout 120 "$WORK/ro_vac_asan" "$PUB" "$WORK/out_pub_a.db" \
      > "$LOG/pub_354.out" 2> "$LOG/pub_354.err"
  echo "  rc=$? : $(grep -m1 'WRITE of size' "$LOG/pub_354.err")"
  check "pub 3.54 ASan : WRITE of size 4 apres une region de 520 o (512+8)" \
        sh -c "grep -q 'WRITE of size 4' '$LOG/pub_354.err' && grep -q '520-byte region' '$LOG/pub_354.err'"
  check "pub 3.54 ASan : pile fts5MergePrefixLists <- ... <- execSql <- sqlite3RunVacuum" \
        sh -c "grep -q 'fts5MergePrefixLists' '$LOG/pub_354.err' && grep -q 'execSql' '$LOG/pub_354.err' && grep -q 'sqlite3RunVacuum' '$LOG/pub_354.err'"

  echo "== 6. base publique, flux backupd : 3.54.0 non-ASan"
  timeout 120 "$WORK/ro_vac" "$PUB" "$WORK/out_pub.db" > "$LOG/pub_nonasan.out" 2> "$LOG/pub_nonasan.err"
  rc=$?; echo "  rc=$rc : $(head -1 "$LOG/pub_nonasan.err")"
  check "pub 3.54 non-ASan : arret glibc (corrupted size / munmap_chunk), rc 134" \
        sh -c "[ $rc = 134 ] && (grep -q 'corrupted size vs. prev_size' '$LOG/pub_nonasan.err' || grep -q 'munmap_chunk' '$LOG/pub_nonasan.err')"

  echo "== 7. base publique, flux backupd : 3.55.0 ASan (correctif 17ca6256 present)"
  ASAN_OPTIONS=$AW timeout 120 "$WORK/ro_vac_355_asan" "$PUB" "$WORK/out_pub_355.db" \
      > "$LOG/pub_355.out" 2> "$LOG/pub_355.err"
  echo "  rc=$? : $(cat "$LOG/pub_355.out" | tail -1)"
  check "pub 3.55 : fts5: corruption in table ft_prefix, aucun rapport ASan" \
        sh -c "grep -q 'fts5: corruption in table' '$LOG/pub_355.out' && ! grep -q 'AddressSanitizer' '$LOG/pub_355.err'"

  echo "== 8. variante type='trigger' (au lieu de type='index') : le trigger ne part plus avant la copie"
  cp "$PUB" "$WORK/db_type_trigger.db"; chmod u+w "$WORK/db_type_trigger.db"
  printf '.dbconfig defensive off\nPRAGMA writable_schema=ON;\nUPDATE sqlite_schema SET type='\''trigger'\'' WHERE name IN ('\''p1'\'','\''p2'\'');\nSELECT changes();\n' \
    | "$WORK/sqlite3_354" "$WORK/db_type_trigger.db" > "$LOG/type_trigger.txt" 2>&1
  echo "  update changes=$(tail -1 "$LOG/type_trigger.txt")"
  ASAN_OPTIONS=$AW timeout 120 "$WORK/ro_vac_asan" "$WORK/db_type_trigger.db" "$WORK/out_tt.db" \
      >> "$LOG/type_trigger.txt" 2>&1
  check "variante type='trigger' : 2 lignes modifiees, pas de debordement (no such table: main.warm0_data)" \
        sh -c "grep -q 'no such table: main.warm0_data' '$LOG/type_trigger.txt' && ! grep -q 'AddressSanitizer' '$LOG/type_trigger.txt'"

  echo "== 9. XZone sim sur la base publique (VACUUM main INTO, flux backupd)"
  rm -f "$WORK/out_pub_sim.db"
  NB_LOG=1 NB_REPORT=1 NB_LOG_MIN=480 timeout 150 "$WORK/sim_pub" run "$PUB" "$WORK/out_pub_sim.db" \
      > "$LOG/sim_pub.out" 2> "$WORK/sim_pub.err"
  echo "  rc=$? : $(cat "$LOG/sim_pub.out")"
  grep -E "NBMERGE (start|tailNEG|merge OVERFLOW|copy OVERFLOW|end)|XZOVERFLOW|XZAFTER|XZREPORT tag=|XZREPORT next=|XZREPORT next " \
      "$WORK/sim_pub.err" | head -200 > "$LOG/sim_pub_extract.txt"
  check "sim pub : out nSpace=512, nTail negatifs (27), 3 copies en debordement, fin out.n=569 (57 o hors bloc)" \
        sh -c "grep -q 'NBMERGE start nBuf=15 nOut=512 .*nSpace=512' '$LOG/sim_pub_extract.txt' && grep -q 'NBMERGE tailNEG' '$LOG/sim_pub_extract.txt' && grep -q 'NBMERGE end out.n=569 nSpace=512' '$LOG/sim_pub_extract.txt' && grep -q 'over=57' '$LOG/sim_pub_extract.txt'"
  check "sim pub : les 57 o ecrits contiennent z=0x180A6CFDA (dacfa68001) et xDel=0x69600001804602ac (ac02468001006069)" \
        sh -c "grep -q 'dacfa68001' '$LOG/sim_pub_extract.txt' && grep -q 'ac02468001006069' '$LOG/sim_pub_extract.txt'"
  check "sim pub : voisin out+512 = bloc frais du meme chunk 512 (pas l'aColName 640, hors BackupAgent2)" \
        grepq "state=fresh (never used)" "$LOG/sim_pub_extract.txt"
  check "sim pub : apres debordement, le trigger leve FTS_SURVIVED (rc=19) sans crash" \
        grepq "FTS_SURVIVED" "$LOG/sim_pub.out"

  echo "== 10. XZone sim sur le test amont minimal (MATCH direct READONLY)"
  NB_LOG=1 NB_REPORT=1 NB_LOG_MIN=400 timeout 60 "$WORK/sim_pub" query "$WORK/min10.db" \
      "SELECT rowid FROM ft_prefix WHERE ft_prefix MATCH 'tok*'" > "$LOG/sim_min10.out" 2> "$WORK/sim_min10.err"
  echo "  rc=$? : $(cat "$LOG/sim_min10.out")"
  grep -E "NBMERGE (start|tailNEG|merge OVERFLOW|copy OVERFLOW|end)|XZOVERFLOW|XZAFTER|XZREPORT tag=" \
      "$WORK/sim_min10.err" > "$LOG/sim_min10_extract.txt"
  check "sim min10 : out nSpace=1024, nTail=-5 (75), fin out.n=1425 (401 o hors bloc)" \
        sh -c "grep -q 'NBMERGE start nBuf=15 nOut=984 .*nSpace=1024' '$LOG/sim_min10_extract.txt' && grep -q 'nTail=-5' '$LOG/sim_min10_extract.txt' && grep -q 'NBMERGE end out.n=1425 nSpace=1024' '$LOG/sim_min10_extract.txt' && grep -q 'over=401' '$LOG/sim_min10_extract.txt'"
else
  echo "== 4-10. SKIP : base publique absente ($PUB)"
fi

echo "== done: $ok ok, $bad FAIL"
[ "$bad" = 0 ]
