#!/bin/sh
# run_all.sh - rejeu complet du sous-agent nday-0112-prims (labo Linux x86_64).
# Directive d367d03 : aucun test iPhone. Usage : sh run_all.sh   (exit 0 attendu)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/nday-0112-prims}
export WORK="$W"
mkdir -p "$W" "$HERE/logs"
sh "$HERE/build.sh" > "$W/run_all_build.log" 2>&1 || {
  echo "build FAILED"; tail -20 "$W/run_all_build.log"; exit 1; }
rc=0
python3 "$HERE/tools/checks.py" > "$W/run_all.txt" 2>&1 || rc=$?
cp "$W/run_all.txt" "$HERE/logs/run_all.txt"
cat "$W/run_all.txt"
echo "run_all exit=$rc"
exit $rc
