#!/bin/sh
# run_all.sh - full replay of the db-free-frame sub-agent (Linux x86_64 lab).
# Directive d367d03: no iPhone test.  Usage: sh run_all.sh  (exit 0 expected)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/db-free-frame}
export WORK="$W"
mkdir -p "$W" "$HERE/logs"
sh "$HERE/build.sh" > "$W/run_all_build.log" 2>&1 || {
  echo "build FAILED"; tail -20 "$W/run_all_build.log"; exit 1; }

PY=/tmp/nb-ios-venv/bin/python
[ -x "$PY" ] || PY=python3
"$PY" "$HERE/tools/analyze.py" > "$W/run_all.txt" 2>&1 || rc=$?
cp "$W/run_all.txt" "$HERE/logs/run_all.txt"
cat "$W/run_all.txt"
echo "run_all exit=${rc:-0}"
exit ${rc:-0}
