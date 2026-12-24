#!/bin/sh
# build_353.sh - build the SQLite 3.53.0 + XZone-model lab binary (Linux x86_64).
# Scratch: /tmp/secdel-xzone. Sources: SQLite amalgamation 3.53.0 (sqlite.org),
# allocator model copied from agents/xzone-exploit (xz_sim.c/xz_sim.h).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/secdel-xzone}
SRC=${SRC:-$WORK/sqlite-amalgamation-3530000}
mkdir -p "$WORK"
cp "$HERE/xz_sim.c" "$HERE/xz_sim.h" "$WORK/" 2>/dev/null || cp "$HERE/../../agents/xzone-exploit/xz_sim.c" "$HERE/../../agents/xzone-exploit/xz_sim.h" "$WORK/"
cp "$SRC/sqlite3.h" "$SRC/sqlite3ext.h" "$WORK/" 2>/dev/null || true
python3 "$HERE/patch_sim_353.py" "$SRC/sqlite3.c" "$WORK/sqlite3_xz353.c"
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0"
gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic \
    -I"$WORK" -I"$SRC" $FLAGS \
    -o "$WORK/sim_xz353" "$HERE/sim_driver.c" "$WORK/sqlite3_xz353.c" "$WORK/xz_sim.c" \
    -lpthread -ldl -lm
echo "built $WORK/sim_xz353"
