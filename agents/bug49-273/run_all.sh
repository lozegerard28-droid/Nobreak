#!/bin/sh
# run_all.sh - bug49-273 (vague 26) : rejeu complet ; exit 0 = tout verifie.
# Labo Linux x86_64 (SQLite 3.53.0/3.54.0/3.55.0) + statique libsqlite3 27.3.
# Aucun test iPhone (directive d367d03). Prerequis : gcc, python3,
# /tmp/nb-ios-venv (capstone+LIEF) et /tmp/nb/ios/libsqlite3.dylib (sha256 9e269802...).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/bug49-273}
PY=${PY:-/tmp/nb-ios-venv/bin/python}
LIB=${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib}
AW="detect_leaks=0:abort_on_error=1"
cd "$HERE"
mkdir -p logs "$W"
fail=0
check() { d=$1; shift; if "$@" >/dev/null 2>&1; then echo "  ok   $d"; else echo "  FAIL $d"; fail=1; fi; }
rc() { echo "rc=$1"; }

echo "== 0. builds + pocs"
missing=0
for b in sqlite3_353_asan sqlite3_354_asan sqlite3_355_asan sqlite3_354 sqlite3_355 sqlite3_354_dbg_asan sqlite3_354_noguard_asan; do
  [ -x "$W/$b" ] || missing=1
done
if [ "$missing" = 1 ]; then
  WORK="$W" sh build.sh > logs/build.txt 2>&1 || { echo "build.sh failed (logs/build.txt)"; exit 1; }
fi
python3 tools/build_pocs.py pocs 1000 8000 > logs/build_pocs.txt

echo "== 1. statique 27.3 : garde 85afd8e291 (12/06) presente, correctif d829805113 (18/12) absent"
LIBSQLITE="$LIB" "$PY" tools/apple_check_d829805113.py > logs/apple_check.txt 2>&1; r=$?
grep -E "fts3EvalNearTrim=|GARDE PRESENTE|VERDICT|appel fts3PoslistMerge" logs/apple_check.txt | sed 's/^/  /'
[ "$r" = 0 ] || { echo "  FAIL static rc=$r"; fail=1; }
check "garde presente dans fts3PoslistMerge (b.mi -> mov x8, x11)" grep -q "boucle 0x19e8d1e6c: GARDE PRESENTE: 0x19e8d1e5c subs x12, x8, x11 ; 0x19e8d1e60 b.mi #0x19e8d1ea0 -> cible 0x19e8d1ea0 (mov x8, x11)" logs/apple_check.txt
check "garde presente dans fts3PoslistPhraseMerge (b.mi -> mov x8, x21)" grep -q "boucle 0x19e8d2410: GARDE PRESENTE: 0x19e8d2400 subs x9, x8, x21 ; 0x19e8d2404 b.mi #0x19e8d242c -> cible 0x19e8d242c (mov x8, x21)" logs/apple_check.txt
check "VERDICT garde : PRESENTE" grep -q "VERDICT garde 85afd8e291 (12/06/2026, delta negatif refuse): PRESENTE" logs/apple_check.txt
check "correctif 18/12 absent (appel fts3PoslistMerge a 3 arguments, pas de pEnd)" sh -c "grep -q 'appel fts3PoslistMerge a 0x19e8d510c ; 5 instructions avant : mov x0, sp | add x1, sp, #0x28 | add x2, sp, #0x10' logs/apple_check.txt && grep -q 'pEnd/pRc) : ABSENT' logs/apple_check.txt"
check "VERDICT GLOBAL : bug 49 APPLICABLE en 27.3" grep -q "VERDICT GLOBAL: bug 49 APPLICABLE en 27.3" logs/apple_check.txt

echo "== 2. Labo A - test amont 2.1 (racine 99 o, debordement 1 o)"
for v in 354 355; do
  if [ "$v" = 354 ]; then lbl=3.54.0; else lbl=3.55.0; fi
  ASAN_OPTIONS=$AW timeout 60 "$W/sqlite3_${v}_asan" :memory: < pocs/t21.sql > logs/lab21_$v.out 2> logs/lab21_$v.err; r=$?
  echo "  $lbl ASan rc=$r : $(grep -m1 'WRITE of size' logs/lab21_$v.err)"
  [ "$r" = 134 ] || { echo "  FAIL rc=$r"; fail=1; }
  check "$lbl WRITE of size 1 apres une region de 64 o (fts3PoslistMerge)" sh -c "grep -q 'WRITE of size 1 at' logs/lab21_$v.err && grep -q '0 bytes after 64-byte region' logs/lab21_$v.err && grep -q 'fts3PoslistMerge' logs/lab21_$v.err"
done
ASAN_OPTIONS=$AW timeout 60 "$W/sqlite3_353_asan" :memory: < pocs/t21.sql > logs/lab21_353.out 2> logs/lab21_353.err; r=$?
echo "  3.53.0 ASan rc=$r (temoin sans garde) -> $(grep -v defensive logs/lab21_353.out | tail -1)"
check "3.53.0 : inerte (rc 0, aucun rapport ASan, 1 ligne rendue)" sh -c "[ $r = 0 ] && [ ! -s logs/lab21_353.err ] && grep -qx 1 logs/lab21_353.out"

echo "== 3. Labo B - test amont 2.2 (racine 701 o, WRITE 323 o)"
for v in 354 355; do
  if [ "$v" = 354 ]; then lbl=3.54.0; else lbl=3.55.0; fi
  ASAN_OPTIONS=$AW timeout 60 "$W/sqlite3_${v}_asan" :memory: < pocs/t22.sql > logs/lab22_$v.out 2> logs/lab22_$v.err; r=$?
  echo "  $lbl ASan rc=$r : $(grep -m1 'WRITE of size' logs/lab22_$v.err) / $(grep -m1 'is located' logs/lab22_$v.err)"
  [ "$r" = 134 ] || { echo "  FAIL rc=$r"; fail=1; }
  check "$lbl WRITE of size 323 apres une region de 368 o (fts3ColumnlistCopy <- fts3PoslistMerge)" sh -c "grep -q 'WRITE of size 323 at' logs/lab22_$v.err && grep -q '0 bytes after 368-byte region' logs/lab22_$v.err && grep -q 'fts3ColumnlistCopy' logs/lab22_$v.err && grep -q 'fts3PoslistMerge' logs/lab22_$v.err"
done
ASAN_OPTIONS=$AW timeout 60 "$W/sqlite3_353_asan" :memory: < pocs/t22.sql > logs/lab22_353.out 2> logs/lab22_353.err; r=$?
echo "  3.53.0 ASan rc=$r -> $(grep -v defensive logs/lab22_353.out | tail -1)"
check "3.53.0 : inerte (rc 0, aucun rapport ASan)" sh -c "[ $r = 0 ] && [ ! -s logs/lab22_353.err ] && grep -qx 1 logs/lab22_353.out"
ASAN_OPTIONS=$AW timeout 60 "$W/sqlite3_354_noguard_asan" :memory: < pocs/t22.sql > logs/lab22_noguard.out 2> logs/lab22_noguard.err; r=$?
echo "  3.54.0 sans le garde (controle negatif) rc=$r -> $(grep -v defensive logs/lab22_noguard.out | tail -1)"
check "controle : 3.54.0 sans garde = inerte (le garde est le declencheur)" sh -c "[ $r = 0 ] && [ ! -s logs/lab22_noguard.err ]"

echo "== 4. Labo C - taille du debordement pilotee par la racine (N=1000, N=8000)"
for n in 1000 8000; do
  ASAN_OPTIONS=$AW timeout 60 "$W/sqlite3_354_asan" :memory: < "pocs/t22_scale_$n.sql" > "logs/lab_scale_$n.out" 2> "logs/lab_scale_$n.err"; r=$?
  echo "  N=$n rc=$r : $(grep -m1 'WRITE of size' logs/lab_scale_$n.err) / $(grep -m1 'is located' logs/lab_scale_$n.err)"
  [ "$r" = 134 ] || { echo "  FAIL rc=$r"; fail=1; }
done
check "N=1000 : WRITE of size 1023 apres 1064 o" sh -c "grep -q 'WRITE of size 1023 at' logs/lab_scale_1000.err && grep -q '0 bytes after 1064-byte region' logs/lab_scale_1000.err"
check "N=8000 : WRITE of size 8023 apres 8064 o" sh -c "grep -q 'WRITE of size 8023 at' logs/lab_scale_8000.err && grep -q '0 bytes after 8064-byte region' logs/lab_scale_8000.err"
ASAN_OPTIONS=$AW timeout 60 "$W/sqlite3_355_asan" :memory: < pocs/t22_scale_1000.sql > logs/lab_scale_1000_355.out 2> logs/lab_scale_1000_355.err
check "3.55.0 ASan N=1000 : meme WRITE 1023 (1064 o)" sh -c "grep -q 'WRITE of size 1023 at' logs/lab_scale_1000_355.err && grep -q '0 bytes after 1064-byte region' logs/lab_scale_1000_355.err"
ASAN_OPTIONS=$AW timeout 60 "$W/sqlite3_354_asan" :memory: < pocs/t22_fts3.sql > logs/lab22_fts3.out 2> logs/lab22_fts3.err
check "table fts3 (pas fts4) : meme WRITE 323" sh -c "grep -q 'WRITE of size 323 at' logs/lab22_fts3.err"

echo "== 5. Labo D - traces 3.54.0 (tampon, VACUUM, memcpy)"
ASAN_OPTIONS=$AW timeout 60 "$W/sqlite3_354_dbg_asan" :memory: < pocs/t22.sql > logs/dbg22.out 2> logs/dbg22.err
grep "\[T\]" logs/dbg22.err | sed 's/^/  /' | head -8
check "trace : aaOutput[0] = malloc(nDoclist+11) = 354 o (nDoclist=343)" grep -q "TermSelectMerge alloc nDoclist=343 size=354" logs/dbg22.err
check "trace : colcopy n=323 (memcpy du debordement)" grep -q "colcopy n=323 " logs/dbg22.err
check "trace : deux passes fts3EvalNearTrim (nNear=10)" sh -c "[ \$(grep -c 'nearTrim IN' logs/dbg22.err) = 2 ]"

echo "== 6. Labo E - sans ASan (connexion READONLY fraiche) : corruption du tas"
head -4 pocs/t22.sql > "$W/mk22.sql"
rm -f "$W/db22.db"
"$W/sqlite3_354" "$W/db22.db" < "$W/mk22.sql" > logs/build_db22.out 2>&1 || { echo "  build db22 failed"; fail=1; }
for v in 354 355; do
  if [ "$v" = 354 ]; then lbl=3.54.0; else lbl=3.55.0; fi
  timeout 60 "$W/sqlite3_$v" "file:$W/db22.db?mode=ro" "SELECT rowid FROM t2 WHERE t2 MATCH 'aa* NEAR bb*';" > logs/ro22_$v.out 2> logs/ro22_$v.err; r=$?
  echo "  $lbl non-ASan rc=$r : $(head -1 logs/ro22_$v.err)"
  check "$lbl non-ASan : arret allocateur (munmap_chunk / invalid pointer)" grep -q "munmap_chunk(): invalid pointer" logs/ro22_$v.err
done

echo "== 7. Labo F - chemin chaine : VACUUM main INTO READONLY + ligne sqlite_schema forgee"
rm -f "$W/vac22.db" "$W/out22.db" "$W/out22.db-journal"
"$W/sqlite3_354" "$W/vac22.db" < pocs/mkvac22.sql > logs/build_vac22.out 2>&1 || { echo "  build vac22 failed"; fail=1; }
ASAN_OPTIONS=$AW timeout 60 "$W/sqlite3_354_asan" "file:$W/vac22.db?mode=ro" "PRAGMA trusted_schema=ON; VACUUM main INTO '$W/out22.db';" > logs/vac22_354.out 2> logs/vac22_354.err; r=$?
echo "  3.54.0 ASan VACUUM rc=$r : $(grep -m1 'WRITE of size' logs/vac22_354.err)"
[ "$r" = 134 ] || { echo "  FAIL rc=$r"; fail=1; }
check "VACUUM READONLY : WRITE of size 323 (fts3ColumnlistCopy, sqlite3RunVacuum)" sh -c "grep -q 'WRITE of size 323 at' logs/vac22_354.err && grep -q 'fts3ColumnlistCopy' logs/vac22_354.err && grep -q 'sqlite3RunVacuum' logs/vac22_354.err"
rm -f "$W/out22.db" "$W/out22.db-journal"
ASAN_OPTIONS=$AW timeout 60 "$W/sqlite3_353_asan" "file:$W/vac22.db?mode=ro" "PRAGMA trusted_schema=ON; VACUUM main INTO '$W/out22.db';" > logs/vac22_353.out 2> logs/vac22_353.err; r=$?
echo "  3.53.0 ASan VACUUM rc=$r -> $(grep -v defensive logs/vac22_353.out | tail -1)"
check "3.53.0 VACUUM : rc 0, aucun rapport ASan, base de sortie creee" sh -c "[ $r = 0 ] && [ ! -s logs/vac22_353.err ] && [ -s '$W/out22.db' ]"

echo "== done: $([ $fail = 0 ] && echo 'ALL OK' || echo FAILURES)"
exit $fail
