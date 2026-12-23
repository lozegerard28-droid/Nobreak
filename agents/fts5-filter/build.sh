#!/bin/sh
# Build the fts5-filter XZone lab binary (Linux x86_64, SQLite 3.54.0 base).
# Reuses the XZone allocator model from agents/xzone-exploit/ and adds the
# fts5PoslistFilterCallback instrumentation (patch_f.py).
# Needs: gcc, python3, SQLite 3.54.0 amalgamation (sqlite3.c / sqlite3.h).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/fts5-filter}
AMAL=${AMAL:-$WORK/amal}
mkdir -p "$WORK" "$AMAL"
if [ ! -f "$AMAL/sqlite3.c" ]; then
  if [ -f /tmp/apple-353/sqlite-amalgamation-3540000/sqlite3.c ]; then
    cp /tmp/apple-353/sqlite-amalgamation-3540000/sqlite3.c \
       /tmp/apple-353/sqlite-amalgamation-3540000/sqlite3.h "$AMAL/"
  elif [ -f /tmp/heap-prim/sqlite-amalgamation-3540000/sqlite3.c ]; then
    cp /tmp/heap-prim/sqlite-amalgamation-3540000/sqlite3.c \
       /tmp/heap-prim/sqlite-amalgamation-3540000/sqlite3.h "$AMAL/"
  else
    curl -sS -o "$WORK/amal354.zip" https://www.sqlite.org/2026/sqlite-amalgamation-3540000.zip
    (cd "$WORK" && python3 -c "import zipfile; zipfile.ZipFile('amal354.zip').extractall('.')" \
      && cp sqlite-amalgamation-3540000/sqlite3.c sqlite-amalgamation-3540000/sqlite3.h "$AMAL/")
  fi
fi
python3 "$HERE/patch_sim_xz.py" "$AMAL/sqlite3.c" "$WORK/sqlite3_xz.c" >/dev/null
python3 "$HERE/patch_f.py" "$WORK/sqlite3_xz.c" "$WORK/sqlite3_f.c" >/dev/null
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0"
gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic \
    -I"$HERE" -I"$AMAL" $FLAGS \
    -o "$WORK/sim_f" "$HERE/sim_xz.c" "$WORK/sqlite3_f.c" "$HERE/xz_sim.c" \
    -lpthread -ldl -lm
echo "built $WORK/sim_f"
