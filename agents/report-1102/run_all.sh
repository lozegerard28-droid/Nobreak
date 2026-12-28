#!/bin/sh
# run_all.sh - rejeu complet du sous-agent report-1102 (vague 29).
#   1. pocs : regenere les 8 PoC (tools/mk_pocs.py)
#   2. statique 27.3 : tools/check_1102.py sur /tmp/nb/ios/libsqlite3.dylib
#   3. labo : build.sh (3.54.0/3.55.0 ASan) + tools/run_lab.sh -> logs/lab_matrix.txt
# Verifie : 12 ok / 0 FAIL en statique ; 8/8 PoC en erreur ASan sur 3.54.0 ;
#           0/8 erreur ASan sur 3.55.0 (controle corrige).
# Prerequis : /tmp/nb-ios-venv/bin/python, /tmp/nb/ios/libsqlite3.dylib,
#             /tmp/nb-sq/sqlite-amalgamation-{3540000,3550000}, gcc.
# Aucun test iPhone (directive d367d03).  Sortie : logs/run_all.txt ; exit 0 si OK.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PY:-/tmp/nb-ios-venv/bin/python}
LIB=${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib}
SQ=${NB_SQ:-/tmp/nb-sq}
LOG="$HERE/logs"
mkdir -p "$LOG"
exec > "$LOG/run_all.txt" 2>&1

ok=0; fail=0
say() { if [ "$1" = ok ]; then ok=$((ok+1)); echo "ok   $2"; else fail=$((fail+1)); echo "FAIL $2"; fi; }

for f in "$PY" "$LIB" "$SQ/sqlite-amalgamation-3540000/sqlite3.c" "$SQ/sqlite-amalgamation-3550000/sqlite3.c"; do
  [ -e "$f" ] || { echo "missing prerequisite: $f"; exit 2; }
done

echo "== 1. pocs"
"$PY" "$HERE/tools/mk_pocs.py" "$HERE/pocs"
[ -s "$HERE/pocs/issue6.sql" ] && say ok "8 PoC generes" || say fail "pocs"

echo "== 2. statique 27.3 (check_1102.py)"
LIBSQLITE="$LIB" "$PY" "$HERE/tools/check_1102.py" > "$LOG/check_1102.txt" 2>&1 || true
tail -1 "$LOG/check_1102.txt"
grep -q "^== 12 ok, 0 FAIL" "$LOG/check_1102.txt" && say ok "statique 27.3 : 12 ok / 0 FAIL (issues 1,3,4,5 ABSENTES)" || say fail "statique 27.3"
for k in "Issue 1 fts5CursorParseRank : copie nue" \
         "Issue 3 statConnect : StatTable.iDb" \
         "Issue 3 statFilter : pCsr->iDb = pTab->iDb" \
         "Issue 4 bytecodevtabColumn : cache zP4 + SQLITE_STATIC" \
         "Issue 5 bytecodevtabColumn : pas de test Vdbe.expired" \
         "notre fuite vtab:%p via bytecode() reste valide"; do
  grep -q "^ok .*$k" "$LOG/check_1102.txt" && say ok "statique : $k" || say fail "statique : $k"
done

echo "== 3. labo (3.54.0 ASan vs 3.55.0 ASan)"
sh "$HERE/build.sh" > "$LOG/build.txt" 2>&1 || { say fail "build"; exit 1; }
sh "$HERE/tools/run_lab.sh" "$LOG" > /dev/null 2>&1 || { say fail "run_lab"; exit 1; }
cat "$LOG/lab_matrix.txt"
for p in issue1 issue2a issue2b issue3 issue4 issue5a issue5b issue6; do
  grep -q "^$p *354 rc=[0-9]* *.*AddressSanitizer" "$LOG/lab_matrix.txt" && say ok "$p : 3.54.0 ASan en erreur (vulnerable)" || say fail "$p : 3.54.0 sans erreur ASan"
  if grep -q "^$p *355 rc=[0-9]* *.*AddressSanitizer" "$LOG/lab_matrix.txt"; then say fail "$p : 3.55.0 encore en erreur ASan"; else say ok "$p : 3.55.0 sans erreur ASan (corrige)"; fi
done

echo "== $ok ok, $fail FAIL"
[ "$fail" = 0 ] && echo "== done: ALL OK" || { echo "== done: FAIL"; exit 1; }
