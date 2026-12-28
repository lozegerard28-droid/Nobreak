#!/bin/sh
# build_fix.sh - control build: SQLite 3.55.0 + upstream fix 7386ba0af6949
# (git 624cd843d5, 2026-12-27) -> $WORK/bin/sqlite3_355_fix and oracle_355_fix.
# Lab only (no device test).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/docsize-2712}
B=$W/bin
D=${AMAL_DIR:-/tmp/nb-sq}/sqlite-amalgamation-3550000
COMMON="-O1 -g -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0"
mkdir -p "$B"
python3 "$HERE/tools/patch_fix.py" "$D/sqlite3.c" "$W/sqlite3_355_fix.c"
gcc $COMMON -o "$B/sqlite3_355_fix" "$W/sqlite3_355_fix.c" "$D/shell.c" -lm
gcc $COMMON -I"$D" -o "$B/oracle_355_fix" "$HERE/tools/oracle.c" "$W/sqlite3_355_fix.c" -lm -lpthread -ldl
echo "built $B/sqlite3_355_fix $B/oracle_355_fix"
gcc $COMMON -fsanitize=address -fno-omit-frame-pointer -o "$B/sqlite3_355_fix_asan" "$W/sqlite3_355_fix.c" "$D/shell.c" -lm
