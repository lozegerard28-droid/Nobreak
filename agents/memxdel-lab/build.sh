#!/bin/sh
# build.sh - construit le harnais memtest (SQLite 3.54.0 vanilla, internes visibles)
# Labo Linux x86_64 seulement ; aucun test iPhone (directive d367d03).
#   sh build.sh        -> $WORK/memtest   (defaut /tmp/memxdel-lab)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/memxdel-lab}
AMAL=${AMAL:-/tmp/nb-sq/sqlite-amalgamation-3540000}
mkdir -p "$W"
if [ ! -f "$AMAL/sqlite3.c" ]; then
  echo "amalgame absent: $AMAL/sqlite3.c" >&2
  echo "  (curl -sSL -o /tmp/nb-sq/a354.zip https://www.sqlite.org/2026/sqlite-amalgamation-3540000.zip && unzip -q -o /tmp/nb-sq/a354.zip)" >&2
  exit 1
fi
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_THREADSAFE=0 -DNDEBUG"
# -O0 -g : rapide a compiler ; NDEBUG = pas d'assert (comme le binaire Apple)
gcc -O0 -g -D_GNU_SOURCE -I"$AMAL" $FLAGS -o "$W/memtest" "$HERE/tools/memtest.c" -lm 2>"$W/build.log"
echo "built $W/memtest"
