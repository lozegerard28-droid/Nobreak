#!/bin/sh
# build.sh - binaires du sous-agent report-1102 (labo Linux x86_64, ASan).
#   $WORK/sq354_asan : SQLite 3.54.0 (source du fork Apple 27.3) + shell, -fsanitize=address
#   $WORK/sq355_asan : SQLite 3.55.0 (corrige : 07/12/2026) + shell, -fsanitize=address
# Usage : sh build.sh     (WORK=/tmp/report-1102 par defaut ; NB_SQ=/tmp/nb-sq)
# Aucun test iPhone (directive d367d03).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/report-1102}
SQ=${NB_SQ:-/tmp/nb-sq}
mkdir -p "$W"
for v in 3540000 3550000; do
  d="$SQ/sqlite-amalgamation-$v"
  if [ ! -f "$d/sqlite3.c" ]; then
    mkdir -p "$SQ"
    ( cd "$SQ" && curl -sSL --max-time 240 -o "a$v.zip" \
        "https://www.sqlite.org/2026/sqlite-amalgamation-$v.zip" && unzip -q -o "a$v.zip" )
  fi
done
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_DQS=3 -DSQLITE_THREADSAFE=0"
need() { [ ! -x "$1" ] || [ "$1" -ot "$HERE/build.sh" ] || [ "$1" -ot "$HERE/tools/mk_pocs.py" ]; }
if need "$W/sq354_asan" || need "$W/sq355_asan"; then
  gcc -O1 -g -fsanitize=address -fno-omit-frame-pointer $FLAGS \
      -o "$W/sq354_asan" "$SQ/sqlite-amalgamation-3540000/sqlite3.c" \
      "$SQ/sqlite-amalgamation-3540000/shell.c" -lm &
  gcc -O1 -g -fsanitize=address -fno-omit-frame-pointer $FLAGS \
      -o "$W/sq355_asan" "$SQ/sqlite-amalgamation-3550000/sqlite3.c" \
      "$SQ/sqlite-amalgamation-3550000/shell.c" -lm &
  wait
fi
echo "built: $W/sq354_asan $W/sq355_asan"
