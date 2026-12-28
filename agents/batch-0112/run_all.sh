#!/bin/sh
# run_all.sh - batch-0112 (vague 28) : statique 27.3 + labo 3.54.0 (ASan) / 3.55.0 (controle).
# Usage : sh run_all.sh   -> logs dans logs/run_all.txt, logs/check_batch.txt, logs/lab_matrix.txt ; exit 0 = conforme
# Prerequis : /tmp/nb-ios-venv (capstone+LIEF), /tmp/nb/ios/libsqlite3.dylib (27.3, sha256 9e269802...),
#             /tmp/nb-sq/sqlite-amalgamation-{3540000,3550000}, gcc. Aucun test iPhone (d367d03).
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PY:-/tmp/nb-ios-venv/bin/python}
LIB=${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib}
WORK=${WORK:-/tmp/batch-0112}
LOGS="$HERE/logs"
mkdir -p "$LOGS" "$WORK/run"
: > "$LOGS/run_all.txt"
: > "$LOGS/lab_matrix.txt"
ALL_OK=1
say() { echo "$*" | tee -a "$LOGS/run_all.txt"; }
fail() { say "FAIL: $*"; ALL_OK=0; }

say "== 1. statique 27.3 (tools/check_batch.py)"
if LIBSQLITE="$LIB" "$PY" "$HERE/tools/check_batch.py" > "$LOGS/check_batch.txt" 2>&1; then
  say "   check_batch.py exit 0 ($(grep -c '^ok' "$LOGS/check_batch.txt") ok, $(grep -c '^FAIL' "$LOGS/check_batch.txt") FAIL)"
else
  fail "check_batch.py"
fi
cat "$LOGS/check_batch.txt" >> "$LOGS/run_all.txt"

say "== 2. binaires labo ASan (3.54.0 / 3.55.0)"
if sh "$HERE/build.sh" >> "$LOGS/run_all.txt" 2>&1; then
  say "   build ok"
else
  fail "build.sh"
fi

say "== 3. PoC du rapport 01/12/2026 : 3.54.0 ASan (vulnerable) vs 3.55.0 ASan (corrige)"
# run_poc <version 354|355> <nom pocs/issue$n.sql> <attendu: asan|clean> <fonction attendue>
run_poc() {
  v=$1; n=$2; exp=$3; fn=$4
  d="$WORK/run/$v/$n"
  rm -rf "$d"; mkdir -p "$d"
  cp "$HERE/pocs/issue$n.sql" "$d/"
  ( cd "$d" && ASAN_OPTIONS=detect_leaks=0:abort_on_error=0 timeout 60 \
      "$WORK/sq${v}_asan" :memory: < "issue$n.sql" > out.txt 2> err.txt; echo $? > rc.txt ) || true
  asan=0; grep -q "ERROR: AddressSanitizer" "$d/err.txt" && asan=1
  fnok=1; [ -n "$fn" ] && ! grep -q "$fn" "$d/err.txt" && fnok=0
  got=clean; [ "$asan" = 1 ] && got=asan
  first=$(grep -m1 -E '(WRITE|READ) of size' "$d/err.txt" | sed 's/^ *//' | cut -c1-56)
  line="v$v $n attendu=$exp obtenu=$got rc=$(cat "$d/rc.txt") $first"
  if [ "$got" = "$exp" ] && [ "$fnok" = 1 ]; then
    echo "ok   $line" | tee -a "$LOGS/lab_matrix.txt" >> "$LOGS/run_all.txt"
  else
    echo "FAIL $line (fonction '$fn' trouvee=$fnok)" | tee -a "$LOGS/lab_matrix.txt" >> "$LOGS/run_all.txt"
    ALL_OK=0
  fi
}
# 3.54.0 : les 8 problemes reproduisent sous ASan (Issue 6A ; 6B = UBSan seulement, non teste ici)
run_poc 354 1 asan fts5MergePrefixLists
run_poc 354 2 asan fts5IndexExtractColset
run_poc 354 3 asan fts5PoslistFilterCallback
run_poc 354 4 asan fts5PoslistOffsetsCallback
run_poc 354 5 asan fts3EvalDeferredPhrase
run_poc 354 6a asan fts3PoslistMerge
run_poc 354 7 asan nodeRelease
run_poc 354 8 asan dropColumnFunc
# 3.55.0 : corrige -> aucune erreur ASan
run_poc 355 1 clean ""
run_poc 355 2 clean ""
run_poc 355 3 clean ""
run_poc 355 4 clean ""
run_poc 355 5 clean ""
run_poc 355 6a clean ""
run_poc 355 7 clean ""
run_poc 355 8 clean ""

if [ "$ALL_OK" = 1 ]; then
  say "== done: ALL OK"
  exit 0
else
  say "== done: ECHEC"
  exit 1
fi
