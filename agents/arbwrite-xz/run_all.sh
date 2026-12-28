#!/bin/sh
# run_all.sh - arbwrite-xz full replay (lab only: Linux x86_64, SQLite 3.54.0,
# XZone arena model; no iPhone test, directive COM.md d367d03).  Exit 0 expected.
# Usage : sh run_all.sh     (binaires : $WORK=/tmp/arbwrite-xz/work ; logs : logs/)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/arbwrite-xz/work}
LOG="$HERE/logs"
mkdir -p "$LOG" "$WORK"
if [ -z "${ARB_RUN_ALL_CHILD:-}" ]; then
  ARB_RUN_ALL_CHILD=1 WORK="$WORK" sh "$0" "$@" > "$LOG/run_all.txt" 2>&1
  rc=$?
  cat "$LOG/run_all.txt"
  exit $rc
fi
echo "== 0. build (WORK=$WORK)"
( cd "$HERE" && WORK="$WORK" sh build.sh ) > "$WORK/build_runall.log" 2>&1
rc=$?
echo "  build rc=$rc : $(tail -1 "$WORK/build_runall.log")"
[ "$rc" = 0 ] || { echo "BUILD FAILED"; tail -20 "$WORK/build_runall.log"; exit 1; }

echo "== 1. replay (tools/check.py)"
WORK="$WORK" python3 "$HERE/tools/check.py" > "$LOG/check.txt" 2>&1
rc=$?
cat "$LOG/check.txt"
[ "$rc" = 0 ] || { echo "CHECK FAILED (rc=$rc)"; exit 1; }

echo "== done: ALL OK"
exit 0
