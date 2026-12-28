#!/bin/sh
# build.sh - construit les binaires du sous-agent bug49-273 (labo Linux x86_64).
# Usage : sh build.sh     (sorties dans $WORK, defaut /tmp/bug49-273)
# Amalgames : /tmp/nb-sq/sqlite-amalgamation-{3530000,3540000,3550000} (ou telecharges).
# Aucun test iPhone (directive d367d03).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/bug49-273}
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
COMMON="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0"
ASAN="-fsanitize=address -fno-omit-frame-pointer"
D353=sqlite-amalgamation-3530000
D354=sqlite-amalgamation-3540000
D355=sqlite-amalgamation-3550000
python3 "$HERE/tools/patch_dbg.py" $D354/sqlite3.c sqlite3_354_dbg.c
python3 "$HERE/tools/patch_noguard.py" $D354/sqlite3.c sqlite3_354_noguard.c
gcc -O1 -g $COMMON $ASAN -o sqlite3_353_asan $D353/sqlite3.c $D353/shell.c -lm &
gcc -O1 -g $COMMON $ASAN -o sqlite3_354_asan $D354/sqlite3.c $D354/shell.c -lm &
gcc -O1 -g $COMMON $ASAN -o sqlite3_355_asan $D355/sqlite3.c $D355/shell.c -lm &
gcc -O1 -g $COMMON -o sqlite3_354 $D354/sqlite3.c $D354/shell.c -lm &
gcc -O1 -g $COMMON -o sqlite3_355 $D355/sqlite3.c $D355/shell.c -lm &
gcc -O1 -g $COMMON $ASAN -o sqlite3_354_dbg_asan sqlite3_354_dbg.c $D354/shell.c -lm &
gcc -O1 -g $COMMON $ASAN -o sqlite3_354_noguard_asan sqlite3_354_noguard.c $D354/shell.c -lm &
wait
echo "built in $W: $(ls sqlite3_353_asan sqlite3_354_asan sqlite3_355_asan sqlite3_354 sqlite3_355 sqlite3_354_dbg_asan sqlite3_354_noguard_asan | tr '\n' ' ')"
