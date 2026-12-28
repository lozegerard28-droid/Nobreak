#!/bin/sh
# run_all.sh - rejoue la verification statique du sous-agent june-batch (vague 27).
# Prerequis : /tmp/nb-ios-venv (capstone 5.0.7 + LIEF 1.0.0) et
# /tmp/nb/ios/libsqlite3.dylib (27.3, sha256 9e269802...).
# Usage : sh run_all.sh     (exit 0 si tout passe ; log dans logs/run_all.txt)
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PY:-/tmp/nb-ios-venv/bin/python}
LIB=${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib}
LOG="$HERE/logs/run_all.txt"
mkdir -p "$HERE/logs"

if [ ! -x "$PY" ]; then
  echo "ERREUR : python capstone+LIEF introuvable ($PY)."
  echo "  python3 -m venv /tmp/nb-ios-venv && /tmp/nb-ios-venv/bin/pip install -q capstone==5.0.7 lief==1.0.0"
  exit 2
fi
if [ ! -f "$LIB" ]; then
  echo "ERREUR : libsqlite3.dylib 27.3 introuvable ($LIB)."
  echo "  bash Nobreak/agents/ios-sqlite/extract_libsqlite3.sh /tmp/nb/ios"
  exit 2
fi
if [ ! -f "$HERE/data/june_branch.tsv" ] || [ "$(wc -l < "$HERE/data/june_branch.tsv")" -ne 78 ]; then
  echo "ERREUR : data/june_branch.tsv manquant ou incomplet (attendu : 78 lignes = en-tete + 77 check-ins)."
  exit 2
fi

{
  echo "== june-batch run_all : $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "== 1. verification statique (tools/check_june.py)"
  LIBSQLITE="$LIB" "$PY" "$HERE/tools/check_june.py"
  rc=$?
  echo "== rc check_june = $rc"
  echo
  echo "== 2. preuve fts5DlidxLvlPrev (tools/dump_dlidx.py)"
  LIBSQLITE="$LIB" "$PY" "$HERE/tools/dump_dlidx.py"
  rc2=$?
  echo "== rc dump_dlidx = $rc2"
} > "$LOG" 2>&1
rc=$?
cat "$LOG"
if [ "$rc" -ne 0 ] || ! grep -q "RESUME june-batch : 16 OK, 0 FAIL" "$LOG" \
   || ! grep -q "9d0e394080" "$LOG" || ! grep -q "sans borne nn" "$LOG"; then
  echo "ECHEC : voir $LOG"
  exit 1
fi
echo "june-batch run_all : OK (exit 0)"
exit 0
