#!/bin/sh
# Build SQLite 3.53.0 / 3.54.0 / 3.55.0 CLI variants used by apple-353 (gcc, Linux x86_64).
# Usage: ./build.sh   (run inside /tmp/apple-353; downloads amalgamations if missing)
set -e
BASE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/apple-353}
mkdir -p "$W" && cd "$W"
for v in 3530000 3540000 3550000; do
  if [ ! -d "sqlite-amalgamation-$v" ]; then
    curl -sS --max-time 120 -o "amal-$v.zip" "https://www.sqlite.org/2026/sqlite-amalgamation-$v.zip"
    unzip -q -o "amal-$v.zip"
  fi
done
printf '#include <stddef.h>\nextern size_t malloc_usable_size(void *);\n' > decl.h
COMMON="-O1 -g -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0"
PG="-DSQLITE_ENABLE_DBPAGE_VTAB"
EXACT="-include $W/decl.h -DSQLITE_SYSTEM_MALLOC -DSQLITE_MALLOCSIZE=malloc_usable_size"

D353=sqlite-amalgamation-3530000
gcc $COMMON $PG -o sqlite3_353_pg $D353/sqlite3.c $D353/shell.c -lm
gcc $COMMON -fsanitize=address -fno-omit-frame-pointer -o sqlite3_353_asan $D353/sqlite3.c $D353/shell.c -lm
gcc $COMMON $PG -fsanitize=address -fno-omit-frame-pointer -o sqlite3_353_pg_asan $D353/sqlite3.c $D353/shell.c -lm
gcc $COMMON $PG $EXACT -fsanitize=address -fno-omit-frame-pointer -o sqlite3_353_exact_asan $D353/sqlite3.c $D353/shell.c -lm
gcc $COMMON -o sqlite3_354 sqlite-amalgamation-3540000/sqlite3.c sqlite-amalgamation-3540000/shell.c -lm
gcc $COMMON -o sqlite3_355 sqlite-amalgamation-3550000/sqlite3.c sqlite-amalgamation-3550000/shell.c -lm
echo "built in $W"
