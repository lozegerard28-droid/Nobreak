#!/bin/sh
# Build the neighbour-object lab binary (Linux x86_64, SQLite 3.54.0).
# Prerequisites: SQLite 3.54.0 amalgamation in /tmp/neighbor-target/amal
#   https://www.sqlite.org/2026/sqlite-amalgamation-3540040.zip -> 3540000.zip
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/neighbor-target}
AMAL=${AMAL:-$WORK/amal}
mkdir -p "$WORK" "$AMAL"
if [ ! -f "$AMAL/sqlite3.c" ]; then
  cp /tmp/heap-prim/sqlite-amalgamation-3540000/sqlite3.c "$AMAL/" 2>/dev/null || {
    curl -sS -o "$WORK/amal.zip" https://www.sqlite.org/2026/sqlite-amalgamation-3540000.zip
    (cd "$WORK" && unzip -q -o amal.zip && cp sqlite-amalgamation-3540000/sqlite3.c sqlite-amalgamation-3540000/sqlite3.h "$AMAL/")
  }
fi
python3 "$HERE/patch_sim.py" "$AMAL/sqlite3.c" "$WORK/sqlite3_nb.c"
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0"
gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic \
    -I"$HERE" -I"$AMAL" $FLAGS \
    -o "$WORK/sim_nb" "$HERE/sim_nb.c" "$WORK/sqlite3_nb.c" "$HERE/nb_sim.c" \
    -lpthread -ldl -lm
echo "built $WORK/sim_nb"
