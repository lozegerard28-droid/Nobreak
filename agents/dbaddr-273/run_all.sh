#!/bin/sh
# run_all.sh - full replay of the dbaddr-273 sub-agent (static 27.3 + Linux lab).
# Directive d367d03: no iPhone test.  Usage: sh run_all.sh  (exit 0 expected)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/dbaddr-273}
export WORK="$W"
mkdir -p "$W" "$HERE/logs"
sh "$HERE/build.sh" > "$W/run_all_build.log" 2>&1 || {
  echo "build FAILED"; tail -20 "$W/run_all_build.log"; exit 1; }
rc=0
if [ -x /tmp/nb-ios-venv/bin/python ] && [ -f "${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib}" ]; then
  /tmp/nb-ios-venv/bin/python "$HERE/tools/check_static.py" > "$W/check_static.txt" 2>&1 || rc=$?
else
  echo "static checks SKIPPED (missing /tmp/nb-ios-venv or LIBSQLITE)" > "$W/check_static.txt"
fi
rc2=0
python3 "$HERE/tools/check_lab.py" > "$W/check_lab.txt" 2>&1 || rc2=$?
{
  echo "== static (Apple libsqlite3 27.3) =="
  cat "$W/check_static.txt"
  echo
  echo "== lab (SQLite 3.54.0, XZone simulé) =="
  cat "$W/check_lab.txt"
  echo
  echo "run_all exit=$((rc + rc2))"
} > "$HERE/logs/run_all.txt"
cp "$W/check_static.txt" "$HERE/logs/check_static.txt" 2>/dev/null || true
cp "$W/check_lab.txt" "$HERE/logs/check_lab.txt"
tail -5 "$HERE/logs/run_all.txt"
[ "$rc" = 0 ] && [ "$rc2" = 0 ]
