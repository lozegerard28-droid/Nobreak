#!/bin/sh
# build.sh - sous-agent bug49-codec (vague 27) : binaire SQLite 3.54.0 instrumente
# (traces [T]/[P]/[N]/[M]/[C]/[E]) pour le bug 49 (d829805113, FTS3 NEAR).
# Usage : sh build.sh   (sortie dans $WORK, defaut /tmp/bug49-codec)
# Amalgame : /tmp/nb-sq/sqlite-amalgamation-3540000 (ou telecharge).
# Aucun test iPhone (directive d367d03).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/bug49-codec}
mkdir -p "$W"
cd "$W"
if [ ! -f sqlite3.c ]; then
  if [ -f /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c ]; then
    cp /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.h \
       /tmp/nb-sq/sqlite-amalgamation-3540000/shell.c .
  else
    curl -sS --max-time 180 -o amal354.zip https://www.sqlite.org/2026/sqlite-amalgamation-3540000.zip
    unzip -q -o amal354.zip
    cp sqlite-amalgamation-3540000/sqlite3.c sqlite-amalgamation-3540000/sqlite3.h \
       sqlite-amalgamation-3540000/shell.c .
  fi
fi
python3 "$HERE/tools/patch_trace.py" sqlite3.c sqlite3_trace.c
COMMON="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0"
gcc -O1 -g -fno-omit-frame-pointer -fsanitize=address $COMMON -o sqlite3_trace_asan sqlite3_trace.c shell.c -lm
gcc -O1 -g $COMMON -o sqlite3_plain sqlite3.c shell.c -lm
echo "built $W/sqlite3_trace_asan $W/sqlite3_plain"
