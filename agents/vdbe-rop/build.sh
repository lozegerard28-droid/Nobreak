#!/bin/sh
# Build sim_rop: SQLite 3.54.0 + XZone model (agents/xzone-exploit) + vdbe-rop
# instrumentation. Linux x86_64 only; lab use.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/vdbe-rop}
AMAL=${AMAL:-$WORK/amal}
mkdir -p "$WORK" "$AMAL"
if [ ! -f "$AMAL/sqlite3.c" ]; then
  if [ -f /tmp/heap-prim/sqlite-amalgamation-3540000/sqlite3.c ]; then
    cp /tmp/heap-prim/sqlite-amalgamation-3540000/sqlite3.c /tmp/heap-prim/sqlite-amalgamation-3540000/sqlite3.h "$AMAL/"
  else
    curl -sS -o "$WORK/amal.zip" https://www.sqlite.org/2026/sqlite-amalgamation-3540000.zip
    (cd "$WORK" && unzip -q -o amal.zip && cp sqlite-amalgamation-3540000/sqlite3.c sqlite-amalgamation-3540000/sqlite3.h "$AMAL/")
  fi
fi
python3 "$HERE/../xzone-exploit/patch_sim_xz.py" "$AMAL/sqlite3.c" "$WORK/sqlite3_xz.c"
python3 "$HERE/patch_rop.py" "$WORK/sqlite3_xz.c"
cp "$HERE/../xzone-exploit/xz_sim.c" "$HERE/../xzone-exploit/xz_sim.h" "$WORK/"
FLAGS="-D_GNU_SOURCE -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0"
gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic -I"$HERE/../xzone-exploit" -I"$AMAL" $FLAGS \
    -o "$WORK/sim_rop" "$HERE/sim_rop.c" "$WORK/sqlite3_xz.c" "$WORK/xz_sim.c" -lpthread -ldl -lm
echo "built $WORK/sim_rop"
