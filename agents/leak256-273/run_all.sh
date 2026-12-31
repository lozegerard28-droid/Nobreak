#!/bin/sh
# run_all.sh - rejoue leak256-273 (statique 27.3 + labo Linux x86_64 ; aucun test iPhone,
# directive COM.md d367d03).  Prereqs : gcc, python3, /tmp/nb-ios-venv (capstone 5.0.7 + LIEF),
# /tmp/nb/ios/libsqlite3.dylib (27.3, sha256 9e269802...), /tmp/nb-sq/sqlite-amalgamation-3540000
# (ou telechargement par build.sh).  Exit 0 attendu.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PY:-/tmp/nb-ios-venv/bin/python}
LIB=${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib}
W=${WORK:-/tmp/leak256-273/work}
mkdir -p "$HERE/logs" "$W"
LOG="$HERE/logs/run_all.txt"
: > "$LOG"
say() { echo "$@"; echo "$@" >> "$LOG"; }

if [ ! -f "$LIB" ]; then
  echo "FAIL libsqlite3 manquant: $LIB" | tee -a "$LOG"; exit 1
fi
say "== 1. statique libsqlite3 27.3 (tools/static_check.py)"
if LIBSQLITE="$LIB" "$PY" "$HERE/tools/static_check.py" > "$W/static.out" 2>&1; then
  cat "$W/static.out" >> "$LOG"
  grep -E '^checks:' "$W/static.out"
else
  cat "$W/static.out"; cat "$W/static.out" >> "$LOG"; exit 1
fi

say "== 2. build labo (build.sh)"
sh "$HERE/build.sh" >> "$LOG" 2>&1

say "== 3. labo : provenance / classe 256 / reutilisation / Fts5Config (sim_l256)"
"$W/sim_l256" > "$HERE/logs/sim_main.txt" 2> "$W/sim_main.err" || {
  echo "sim_l256 failed"; cat "$W/sim_main.err"; exit 1; }
cat "$HERE/logs/sim_main.txt" >> "$LOG"

say "== 4. labo : vtab (Fts5FullTable) (sim_l256 vtab-overlap)"
"$W/sim_l256" vtab-overlap > "$HERE/logs/sim_vtab.txt" 2> "$W/sim_vtab.err" || {
  echo "sim_l256 vtab-overlap failed"; cat "$W/sim_vtab.err"; exit 1; }
cat "$HERE/logs/sim_vtab.txt" >> "$LOG"

say "== 5. verifications (tools/checks.py)"
if python3 "$HERE/tools/checks.py" > "$W/checks.out" 2>&1; then
  cat "$W/checks.out"; cat "$W/checks.out" >> "$LOG"
else
  cat "$W/checks.out"; cat "$W/checks.out" >> "$LOG"; exit 1
fi
echo "run_all exit=0"
