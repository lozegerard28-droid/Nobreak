#!/bin/sh
# Build the sqlexec-surface-lab binary (Linux x86_64, SQLite 3.54.0, XZone sim).
# Same patch chain as agents/sqllog-lab/build.sh (-DSQLITE_ENABLE_SQLLOG) plus
# agents/sqlexec-surface-lab/patch_sqlx_trace.py, which only adds a trace
# (env NB_SQLEXEC=1) around the sqlite3_exec() call of OP_SqlExec.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
WORK=${WORK:-/tmp/sqlexec-surface-lab}
AMAL=${AMAL:-$WORK/amal}
FT="$REPO/agents/fts5-filter"
XZ="$REPO/agents/xzone-exploit"
F5="$REPO/agents/fce5-aop"
ARB="$REPO/agents/arb-write"
JOP="$REPO/agents/jop-lab"
mkdir -p "$WORK" "$AMAL"
if [ ! -f "$AMAL/sqlite3.c" ]; then
  cp /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.h "$AMAL/"
fi
python3 "$XZ/patch_sim_xz.py" "$AMAL/sqlite3.c" "$WORK/sqlite3_xz.c" >/dev/null
python3 "$FT/patch_f.py" "$WORK/sqlite3_xz.c" "$WORK/sqlite3_f.c" >/dev/null
python3 "$F5/dbg_patch.py" "$WORK/sqlite3_f.c" "$WORK/sqlite3_dbg.c" >/dev/null
python3 "$ARB/patch_arb.py" "$WORK/sqlite3_dbg.c" "$WORK/sqlite3_arb.c" >/dev/null
python3 "$JOP/patch_jop.py" "$WORK/sqlite3_arb.c" "$WORK/sqlite3_jop.c" >/dev/null
python3 "$HERE/patch_sqllog.py" "$WORK/sqlite3_jop.c" "$WORK/sqlite3_sqllog.c"
python3 "$HERE/patch_sqlx_trace.py" "$WORK/sqlite3_sqllog.c" "$WORK/sqlite3_sqlx.c"
FLAGS="-DSQLITE_ENABLE_SQLLOG -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0"
gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic -I"$FT" -I"$AMAL" $FLAGS \
    -o "$WORK/sim_sqllog" "$HERE/sim_sqllog.c" "$WORK/sqlite3_sqlx.c" "$HERE/xz_sim_brk.c" -lpthread -ldl -lm
echo "built $WORK/sim_sqllog"
