#!/bin/sh
# build.sh -- construit le labo uaf-reuse-lab dans $WORK (defaut /tmp/uaf-reuse-lab).
# Prerequis : amalgames 3.53.0 / 3.54.0 / 3.55.0 dans $AMAL (defaut /tmp/nb-sq,
# telecharges par /tmp/nb-setup.sh ou https://www.sqlite.org/2026/sqlite-amalgamation-*.zip).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/uaf-reuse-lab}
AM=${AMAL:-/tmp/nb-sq}
mkdir -p "$W"
D353="$AM/sqlite-amalgamation-3530000"
D354="$AM/sqlite-amalgamation-3540000"
D355="$AM/sqlite-amalgamation-3550000"
for d in "$D353" "$D354" "$D355"; do
  [ -f "$d/sqlite3.c" ] || { echo "missing $d/sqlite3.c (AMAL=$AM)"; exit 2; }
done
FLAGS="-O1 -g -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=1"
if [ ! -f "$W/sqlite3_marks.c" ] || [ "$HERE/patch_marks.py" -nt "$W/sqlite3_marks.c" ]; then
  python3 "$HERE/patch_marks.py" "$D353/sqlite3.c" "$W/sqlite3_marks.c"
fi
J=""
if [ ! -x "$W/sqlite3_353_cli" ]; then
  gcc $FLAGS -DSQLITE_ENABLE_DBPAGE_VTAB -o "$W/sqlite3_353_cli" "$D353/sqlite3.c" "$D353/shell.c" -lm & J="$J $!"
fi
if [ ! -x "$W/sqlite3_354_cli" ]; then
  gcc $FLAGS -DSQLITE_ENABLE_DBPAGE_VTAB -o "$W/sqlite3_354_cli" "$D354/sqlite3.c" "$D354/shell.c" -lm & J="$J $!"
fi
if [ ! -x "$W/sqlite3_355_cli" ]; then
  gcc $FLAGS -DSQLITE_ENABLE_DBPAGE_VTAB -o "$W/sqlite3_355_cli" "$D355/sqlite3.c" "$D355/shell.c" -lm & J="$J $!"
fi
if [ ! -x "$W/harness_log" ] || [ "$HERE/harness.c" -nt "$W/harness_log" ] || [ "$W/sqlite3_marks.c" -nt "$W/harness_log" ]; then
  gcc $FLAGS -I"$D353" -o "$W/harness_log" "$HERE/harness.c" "$W/sqlite3_marks.c" -lpthread -ldl -lm & J="$J $!"
fi
if [ ! -x "$W/harness_asan" ] || [ "$HERE/harness.c" -nt "$W/harness_asan" ] || [ "$W/sqlite3_marks.c" -nt "$W/harness_asan" ]; then
  gcc $FLAGS -fsanitize=address -fno-omit-frame-pointer -I"$D353" -o "$W/harness_asan" "$HERE/harness.c" "$W/sqlite3_marks.c" -lpthread -ldl -lm & J="$J $!"
fi
if [ ! -x "$W/probe_layout" ] || [ "$HERE/probe_layout.c" -nt "$W/probe_layout" ]; then
  ( cd "$W" && gcc $FLAGS -I"$D353" -o "$W/probe_layout" "$HERE/probe_layout.c" -lpthread -ldl -lm ) & J="$J $!"
fi
FAIL=0
for p in $J; do wait "$p" || FAIL=1; done
[ "$FAIL" = 0 ] || { echo "BUILD FAILED"; exit 1; }
echo "built in $W:"
ls -l "$W"/sqlite3_*_cli "$W"/harness_log "$W"/harness_asan "$W"/probe_layout | awk '{print $5, $9}'
