#!/bin/sh
# Replay the Nobreak SQLite lab tests on Linux with SQLite 3.54.0.
# Downloads the SQLite 3.54.0 amalgamation into /tmp/nobreak if needed.
# Usage: sh tests/run_local_smuggling.sh
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
BASE=${NOBREAK_TMP:-/tmp/nobreak}
AMAL=${AMAL:-$BASE/sqlite-amalgamation-3540000}

if [ ! -f "$AMAL/sqlite3.c" ] || [ ! -f "$AMAL/shell.c" ]; then
  mkdir -p "$BASE"
  ZIP="$BASE/sqlite-amalgamation-3540000.zip"
  if [ ! -f "$ZIP" ]; then
    echo "Downloading SQLite 3.54.0 amalgamation..."
    curl -fL --retry 3 -o "$ZIP" "https://www.sqlite.org/2026/sqlite-amalgamation-3540000.zip"
  fi
  (cd "$BASE" && unzip -oq "$ZIP")
  AMAL="$BASE/sqlite-amalgamation-3540000"
fi

if [ ! -f "$AMAL/sqlite3.c" ]; then
  echo "SQLite amalgamation not found in $AMAL" >&2
  exit 1
fi

OUT=${OUT:-$BASE/out}
AMAL="$AMAL" OUT="$OUT" sh "$ROOT/lab/sqlite/run_tests.sh"
