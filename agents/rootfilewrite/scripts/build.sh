#!/bin/sh
# Build sim_rfw (rootfilewrite lab harness): SQLite 3.54.0 + XZone sim + the
# same patch chain as agents/xlog-lab (sim_xz -> fts5-filter -> dbg -> arb-write
# -> jop-lab -> xlog-lab) + agents/rootfilewrite/scripts/patch_rfw.py.
# Lab only (Linux x86_64, -no-pie, no PAC).  Nothing here is an iOS exploit.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
WORK=${WORK:-/tmp/rootfilewrite}
AMAL=${AMAL:-/tmp/nb-sq/sqlite-amalgamation-3540000}
FT="$REPO/agents/fts5-filter"
XZ="$REPO/agents/xzone-exploit"
F5="$REPO/agents/fce5-aop"
ARB="$REPO/agents/arb-write"
JOP="$REPO/agents/jop-lab"
XL="$REPO/agents/xlog-lab"
mkdir -p "$WORK"
python3 "$XZ/patch_sim_xz.py" "$AMAL/sqlite3.c" "$WORK/sqlite3_xz.c" >/dev/null
python3 "$FT/patch_f.py" "$WORK/sqlite3_xz.c" "$WORK/sqlite3_f.c" >/dev/null
python3 "$F5/dbg_patch.py" "$WORK/sqlite3_f.c" "$WORK/sqlite3_dbg.c" >/dev/null
python3 "$ARB/patch_arb.py" "$WORK/sqlite3_dbg.c" "$WORK/sqlite3_arb.c" >/dev/null
python3 "$JOP/patch_jop.py" "$WORK/sqlite3_arb.c" "$WORK/sqlite3_jop.c" >/dev/null
python3 "$XL/patch_xlog.py" "$WORK/sqlite3_jop.c" "$WORK/sqlite3_xlog.c" >/dev/null
python3 "$HERE/patch_rfw.py" "$WORK/sqlite3_xlog.c" "$WORK/sqlite3_rfw.c"
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0"
gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic -I"$FT" -I"$AMAL" $FLAGS \
    -o "$WORK/sim_rfw" "$HERE/sim_rfw.c" "$WORK/sqlite3_rfw.c" "$HERE/xz_sim_brk.c" -lpthread -ldl -lm
gcc -shared -fPIC -O1 -o "$WORK/trace_fs.so" "$HERE/trace_fs.c" -ldl
gcc -O1 -g -I"$AMAL" $FLAGS -o "$WORK/vacflow" "$REPO/src/probe/vacuum_probe.c" "$AMAL/sqlite3.c" -lpthread -ldl -lm
echo "built $WORK/sim_rfw $WORK/trace_fs.so $WORK/vacflow"
