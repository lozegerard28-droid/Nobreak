#!/bin/sh
# rtree-119378 (wave 25): build the lab CLIs (gcc, Linux x86_64).
#   3.53.0 plain + ASan, 3.54.0, 3.55.0, same Apple-like options as agents/apple-353.
# Amalgamations: $AMAL_DIR/sqlite-amalgamation-{3530000,3540000,3550000}
# (default /tmp/nb-sq; downloaded from sqlite.org if missing).
# Lab/static only: no device test (COM.md d367d03).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/rtree-119378}
AMAL=${AMAL_DIR:-/tmp/nb-sq}
mkdir -p "$W" "$AMAL"
for v in 3530000 3540000 3550000; do
  if [ ! -f "$AMAL/sqlite-amalgamation-$v/sqlite3.c" ]; then
    (cd "$AMAL" && curl -sSL --max-time 200 -o "sq-$v.zip" "https://www.sqlite.org/2026/sqlite-amalgamation-$v.zip" \
      && unzip -q -o "sq-$v.zip" && rm -f "sq-$v.zip")
  fi
done
cd "$W"
COMMON="-O1 -g -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0"
D353="$AMAL/sqlite-amalgamation-3530000"
D354="$AMAL/sqlite-amalgamation-3540000"
D355="$AMAL/sqlite-amalgamation-3550000"
gcc $COMMON -fsanitize=address -fno-omit-frame-pointer -o sqlite3_353_asan "$D353/sqlite3.c" "$D353/shell.c" -lm &
gcc $COMMON -o sqlite3_353 "$D353/sqlite3.c" "$D353/shell.c" -lm &
gcc $COMMON -o sqlite3_354 "$D354/sqlite3.c" "$D354/shell.c" -lm &
gcc $COMMON -o sqlite3_355 "$D355/sqlite3.c" "$D355/shell.c" -lm &
wait
echo "built in $W: sqlite3_353 sqlite3_353_asan sqlite3_354 sqlite3_355"
