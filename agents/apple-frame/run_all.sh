#!/bin/sh
# run_all.sh - full replay of the apple-frame sub-agent (Linux x86_64 lab).
# Directive d367d03: no iPhone test.  Usage: sh run_all.sh  (exit 0 expected)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/apple-frame}
export WORK="$W"
mkdir -p "$W" "$HERE/logs"
sh "$HERE/build.sh" > "$W/run_all_build.log" 2>&1 || {
  echo "build FAILED"; tail -20 "$W/run_all_build.log"; exit 1; }

rc=0
# capstone + LIEF live in the lab venv (agents/ios-sqlite tooling)
PY=/tmp/nb-ios-venv/bin/python
[ -x "$PY" ] || PY=python3
"$PY" "$HERE/tools/static_check.py" > "$W/static_check.txt" 2>&1 || rc=$?
cp "$W/static_check.txt" "$HERE/logs/static_check.txt"
cat "$W/static_check.txt"
[ "$rc" -eq 0 ] || { echo "static_check FAIL"; exit "$rc"; }

python3 "$HERE/tools/analyze.py" > "$W/run_all.txt" 2>&1 || rc=$?
cp "$W/run_all.txt" "$HERE/logs/run_all.txt"
cat "$W/run_all.txt"
echo "run_all exit=$rc"
exit $rc
