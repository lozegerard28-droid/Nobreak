#!/bin/sh
# run_all.sh - rejeu complet du sous-agent vac-issues26 (labo Linux x86_64 + statique 27.3).
# Directive d367d03 : aucun test iPhone. Usage : sh run_all.sh   (exit 0 attendu)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/vac-issues26}
export WORK="$W"
mkdir -p "$W" "$HERE/logs"
sh "$HERE/build.sh" > "$W/run_all_build.log" 2>&1 || {
  echo "build FAILED"; tail -20 "$W/run_all_build.log"; exit 1; }
rc=0
python3 "$HERE/tools/checks.py" > "$W/run_all.txt" 2>&1 || rc=$?
cp "$W/run_all.txt" "$HERE/logs/run_all.txt"
cat "$W/run_all.txt"
PY=/tmp/nb-ios-venv/bin/python
[ -x "$PY" ] || PY=python3
LIBSQLITE=${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib} "$PY" "$HERE/tools/check_27.py" \
  > "$HERE/logs/check_27.txt" 2>&1 || rc=$?
cat "$HERE/logs/check_27.txt"
echo "run_all exit=$rc"
exit $rc
