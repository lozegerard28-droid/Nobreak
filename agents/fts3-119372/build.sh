#!/bin/sh
# Build the SQLite 3.53.0 / 3.54.0 / 3.55.0 binaries used by fts3-119372 (gcc, Linux x86_64).
# Usage: ./build.sh   (outputs in $WORK, default /tmp/fts3-119372)
# Amalgamations are taken from /tmp/nb-sq if present, else downloaded from sqlite.org.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
W=${WORK:-/tmp/fts3-119372}
mkdir -p "$W" && cd "$W"
for v in 3530000 3540000 3550000; do
  if [ ! -d "sqlite-amalgamation-$v" ]; then
    if [ -d "/tmp/nb-sq/sqlite-amalgamation-$v" ]; then
      cp -r "/tmp/nb-sq/sqlite-amalgamation-$v" .
    else
      curl -sS --max-time 120 -o "amal-$v.zip" "https://www.sqlite.org/2026/sqlite-amalgamation-$v.zip"
      unzip -q -o "amal-$v.zip"
    fi
  fi
done
COMMON="-O1 -g -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0"
ASAN="-fsanitize=address -fno-omit-frame-pointer"
D353=sqlite-amalgamation-3530000
D354=sqlite-amalgamation-3540000
D355=sqlite-amalgamation-3550000
gcc $COMMON -o sqlite3_353 $D353/sqlite3.c $D353/shell.c -lm &
gcc $COMMON $ASAN -o sqlite3_353_asan $D353/sqlite3.c $D353/shell.c -lm &
gcc $COMMON $ASAN -o sqlite3_354_asan $D354/sqlite3.c $D354/shell.c -lm &
gcc $COMMON $ASAN -o sqlite3_355_asan $D355/sqlite3.c $D355/shell.c -lm &
gcc $COMMON $ASAN -I"$D353" -o sim_353_asan "$REPO/src/probe/vacuum_probe.c" $D353/sqlite3.c -lm &
gcc $COMMON $ASAN -I"$D355" -o sim_355_asan "$REPO/src/probe/vacuum_probe.c" $D355/sqlite3.c -lm &
wait
echo "built in $W: $(ls sqlite3_353 sqlite3_353_asan sqlite3_354_asan sqlite3_355_asan sim_353_asan sim_355_asan | tr '\n' ' ')"
