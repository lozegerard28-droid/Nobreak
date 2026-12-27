#!/bin/sh
# Instrumented SQLite 3.53.0 builds for the CVE-2026-119372 lab study (stderr traces
# from tools/patch_dbg.py): sqlite3_353_dbg (CLI), sim_353_dbg (VACUUM harness, no ASan),
# sim_353_dbg_asan (VACUUM harness, ASan). Outputs in $WORK/dbg (default /tmp/fts3-119372/dbg).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
W=${WORK:-/tmp/fts3-119372}/dbg
AMAL=${AMAL:-/tmp/nb-sq/sqlite-amalgamation-3530000}
mkdir -p "$W" && cd "$W"
[ -f sqlite3.c ] || cp "$AMAL/sqlite3.c" "$AMAL/sqlite3.h" .
PY=${PY:-/tmp/nb-ios-venv/bin/python}
COMMON="-O1 -g -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0"
unset PY
"${PY:-/tmp/nb-ios-venv/bin/python}" "$HERE/tools/patch_dbg.py" "$AMAL/sqlite3.c" "$W/sqlite3_dbg.c"
gcc $COMMON -o sqlite3_353_dbg "$AMAL/shell.c" sqlite3_dbg.c -lm
gcc $COMMON -I. -o sim_353_dbg "$REPO/src/probe/vacuum_probe.c" sqlite3_dbg.c -lm
gcc $COMMON -fsanitize=address -fno-omit-frame-pointer -I. -o sim_353_dbg_asan "$REPO/src/probe/vacuum_probe.c" sqlite3_dbg.c -lm
gcc -shared -fPIC -O1 -o mtrace.so "$HERE/tools/mtrace.c" -ldl
echo "built in $W: sqlite3_353_dbg sim_353_dbg sim_353_dbg_asan mtrace.so"
