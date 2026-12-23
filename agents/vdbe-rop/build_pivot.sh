#!/bin/sh
# Build sim_pivot (two-step OP_SetCookie pivot driver) reusing the sqlite3_xz.c
# and xz_sim.c already produced by build.sh in $WORK (default /tmp/vdbe-rop).
# Lab only (Linux x86_64). Run build.sh first.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/vdbe-rop}
AMAL=${AMAL:-$WORK/amal}
[ -f "$WORK/sqlite3_xz.c" ] || { echo "run build.sh first ($WORK/sqlite3_xz.c missing)"; exit 1; }
FLAGS="-D_GNU_SOURCE -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0"
INC="-I$HERE/../xzone-exploit"
[ -d "$AMAL" ] && INC="$INC -I$AMAL" || INC="$INC -I$WORK"
gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic $INC $FLAGS \
    -o "$WORK/sim_pivot" "$HERE/sim_pivot.c" "$WORK/sqlite3_xz.c" "$WORK/xz_sim.c" -lpthread -ldl -lm
echo "built $WORK/sim_pivot"
