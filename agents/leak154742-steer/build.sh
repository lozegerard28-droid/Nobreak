#!/bin/sh
# Build the leak154742-steer harness: SQLite 3.55.0 instrumentalise (patch_trace.py)
# lie a harness.c (allocateurs journalises log / xz / xzk).  Labo seul (d367d03).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/leak154742-steer}
AMAL=${AMAL:-/tmp/nb-sq/sqlite-amalgamation-3550000}
mkdir -p "$W"
[ -f "$AMAL/sqlite3.c" ] || { echo "missing $AMAL/sqlite3.c"; exit 2; }
python3 "$HERE/tools/patch_trace.py" "$AMAL/sqlite3.c" "$W/sqlite3_dbg.c"
FLAGS="-O1 -g -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0"
gcc $FLAGS -I"$AMAL" -o "$W/harness_dbg" "$HERE/harness.c" "$W/sqlite3_dbg.c" -lm -lpthread -ldl
# control: same harness, unpatched 3.55.0
gcc $FLAGS -I"$AMAL" -o "$W/harness_plain" "$HERE/harness.c" "$AMAL/sqlite3.c" -lm -lpthread -ldl
# small CLI (plain 3.55.0, no DBPAGE needed) to read exfil / forge the variant DBs
gcc $FLAGS -I"$AMAL" -o "$W/sqlite3_cli" "$AMAL/shell.c" "$AMAL/sqlite3.c" -lm -lpthread -ldl
echo "built $W/harness_dbg, $W/harness_plain and $W/sqlite3_cli"
