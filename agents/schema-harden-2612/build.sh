#!/bin/sh
# schema-harden-2612 (wave 26) - lab builds (Linux x86_64, gcc).
# Output: $WORK/bin (default /tmp/schema-harden-2612/bin).  Lab/static only:
# no device test (COM.md d367d03).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/schema-harden-2612}
AMAL=${AMAL_DIR:-/tmp/nb-sq}
BIN=$W/bin
mkdir -p "$BIN" "$W"
D353=$AMAL/sqlite-amalgamation-3530000
D355=$AMAL/sqlite-amalgamation-3550000
[ -f "$D353/sqlite3.c" ] || { echo "missing $D353 (see agents/apple-353/build.sh)"; exit 2; }
[ -f "$D355/sqlite3.c" ] || { echo "missing $D355"; exit 2; }
COMMON="-O1 -g -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0 -DSQLITE_ENABLE_DBPAGE_VTAB"
ASAN="-fsanitize=address -fno-omit-frame-pointer"
python3 "$HERE/tools/patch_edge.py" "$D353/sqlite3.c" "$W/sqlite3_353_edge.c" >/dev/null
python3 "$HERE/tools/patch_pgno.py" "$D353/sqlite3.c" "$W/sqlite3_353_pgfix.c" >/dev/null

# batch 1: CLIs
gcc $COMMON -o "$BIN/cli353" "$D353/sqlite3.c" "$D353/shell.c" -lm &
gcc $COMMON -o "$BIN/cli355" "$D355/sqlite3.c" "$D355/shell.c" -lm &
gcc $COMMON -o "$BIN/cli355_asan" $ASAN "$D355/sqlite3.c" "$D355/shell.c" -lm &
wait
# batch 2: edge harnesses (vanilla 3.53.0 and 3.53.0 + the 2026-12-22 fixes)
gcc $COMMON -I"$D353" -o "$BIN/t_edge353"     "$HERE/tools/t_edge.c" "$HERE/tools/vtlog.c" "$D353/sqlite3.c" -lm &
gcc $COMMON -I"$D353" -o "$BIN/t_edge353_fix" "$HERE/tools/t_edge.c" "$HERE/tools/vtlog.c" "$W/sqlite3_353_edge.c" -lm &
gcc $COMMON -I"$D353" -o "$BIN/t_pages353"     "$HERE/tools/t_pages.c" "$D353/sqlite3.c" -lm &
gcc $COMMON -I"$D353" -o "$BIN/t_pages353_pgfix" "$HERE/tools/t_pages.c" "$W/sqlite3_353_pgfix.c" -lm &
wait
# batch 3: pages harness on 3.55.0 and ASan
gcc $COMMON -I"$D355" -o "$BIN/t_pages355"     "$HERE/tools/t_pages.c" "$D355/sqlite3.c" -lm &
gcc $COMMON -I"$D353" -o "$BIN/t_pages353_asan" $ASAN "$HERE/tools/t_pages.c" "$D353/sqlite3.c" -lm &
gcc $COMMON -I"$D353" -o "$BIN/t_edge353_asan" $ASAN "$HERE/tools/t_edge.c" "$HERE/tools/vtlog.c" "$D353/sqlite3.c" -lm &
wait
ls -l "$BIN"
echo BUILDDONE
