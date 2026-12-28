#!/bin/sh
# build.sh - bug49-xzone lab binaries (Linux x86_64 only; no device).
#   $WORK/sim49          : XZone-sim driver (READONLY open + VACUUM main INTO)
#                          + SQLite 3.54.0 patched (nb_* allocator, bug 49
#                          markers, NB_DBG Vdbe dump)
#   $WORK/sqlite3_354    : vanilla 3.54.0 CLI (builds the forged DBs)
#   $WORK/sqlite3_354_asan : vanilla 3.54.0 CLI with ASan (reference WRITE)
# Harness base: agents/fts5-filter (sim_xz.c, xz_sim.c/h) + agents/fce5-aop
# (dbg_patch.py -> tools/patch_dbg_vdbe.py).  See patch_xz.py.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/bug49-xzone}
AMAL=${AMAL:-$WORK/amal}
mkdir -p "$WORK" "$AMAL"
if [ ! -f "$AMAL/sqlite3.c" ]; then
  if [ -f /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c ]; then
    cp /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c \
       /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.h \
       /tmp/nb-sq/sqlite-amalgamation-3540000/shell.c "$AMAL/"
  else
    curl -sS --max-time 240 -o "$WORK/amal354.zip" \
      https://www.sqlite.org/2026/sqlite-amalgamation-3540000.zip
    (cd "$WORK" && python3 -c "import zipfile; zipfile.ZipFile('amal354.zip').extractall('.')" \
       && cp sqlite-amalgamation-3540000/sqlite3.c sqlite-amalgamation-3540000/sqlite3.h \
             sqlite-amalgamation-3540000/shell.c "$AMAL/")
  fi
fi
python3 "$HERE/patch_xz.py" "$AMAL/sqlite3.c" "$WORK/sqlite3_xz.c" >/dev/null
python3 "$HERE/tools/patch_dbg_vdbe.py" "$WORK/sqlite3_xz.c" "$WORK/sqlite3_xzd.c" >/dev/null
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0"
FLAGS_CLI="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0"
gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic -I"$HERE" -I"$AMAL" $FLAGS \
    -o "$WORK/sim49" "$HERE/sim49.c" "$WORK/sqlite3_xzd.c" "$HERE/xz_sim.c" \
    -lpthread -ldl -lm &
gcc -O1 -g $FLAGS_CLI -o "$WORK/sqlite3_354" "$AMAL/sqlite3.c" "$AMAL/shell.c" -lm &
gcc -O1 -g -fsanitize=address -fno-omit-frame-pointer $FLAGS_CLI \
    -o "$WORK/sqlite3_354_asan" "$AMAL/sqlite3.c" "$AMAL/shell.c" -lm &
wait
echo "built in $WORK: sim49 sqlite3_354 sqlite3_354_asan"
