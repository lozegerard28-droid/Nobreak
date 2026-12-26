#!/bin/sh
# activate-ext-static : régénère out/, vérifie les faits statiques et rejoue le test labo memdb.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
cd "$HERE"
PY=/tmp/nb-ios-venv/bin/python
AMAL=${AMAL:-/tmp/nb-sq/sqlite-amalgamation-3540000}
WORK=${WORK:-/tmp/activate-ext-static}
mkdir -p out "$WORK"

"$PY" scripts/dump_all.py
"$PY" scripts/check_all.py

if [ -f "$AMAL/sqlite3.c" ]; then
  gcc -O0 -I"$AMAL" scripts/lab_memdb.c "$AMAL/sqlite3.c" -o "$WORK/lab_memdb" -lpthread -ldl -lm 2>/dev/null
  "$WORK/lab_memdb" > out/lab_memdb_attach.txt 2>&1 || true
  "$PY" scripts/check_all.py >/dev/null
  echo "run_all OK"
else
  echo "amalgame introuvable : $AMAL/sqlite3.c (vérifs statiques seulement)"
fi
