#!/bin/sh
# build.sh - binaries for the issue4-gen sub-agent (Linux x86_64 lab, SQLite 3.54.0).
#   $WORK/sq354    : SQLite 3.54.0 CLI (forge the databases)
#   $WORK/sq355    : SQLite 3.55.0 CLI (fixed upstream, control)
#   $WORK/sim_i4   : READONLY VACUUM INTO driver + simulated XZone + [T3]/[T34]
#                    traces + NB_DBG (NBREADY/NBEXEC/NBWATCH/NBOP/NBCLEAR/
#                    NBSEEK/NBBIND/NBVAR/NBEXP) + SIMSEGV, built with
#                    -DNDEBUG (release build, as Apple's libsqlite3).
#   $WORK/sim_i4_assert : same source without -DNDEBUG (assert() active).
# Usage: sh build.sh   (WORK=/tmp/issue4-gen, NB_SQ=/tmp/nb-sq)
# No iPhone test (directive d367d03).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/issue4-gen}
SQ=${NB_SQ:-/tmp/nb-sq}
V=3540000
D="$SQ/sqlite-amalgamation-$V"
D5="$SQ/sqlite-amalgamation-3550000"
mkdir -p "$W"
if [ ! -f "$D/sqlite3.c" ]; then
  mkdir -p "$SQ"
  ( cd "$SQ" && curl -sSL --max-time 240 -o "a$V.zip" \
      "https://www.sqlite.org/2026/sqlite-amalgamation-$V.zip" && unzip -q -o "a$V.zip" )
fi
if [ ! -f "$D5/sqlite3.c" ]; then
  mkdir -p "$SQ"
  ( cd "$SQ" && curl -sSL --max-time 240 -o "a3550000.zip" \
      "https://www.sqlite.org/2026/sqlite-amalgamation-3550000.zip" && unzip -q -o "a3550000.zip" )
fi
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0"
need=0
[ -x "$W/sq354" ] || need=1
[ -x "$W/sq355" ] || need=1
[ -x "$W/sim_i4" ] || need=1
[ -x "$W/sim_i4_assert" ] || need=1
[ "$HERE/dbg_patch.py" -nt "$W/sim_i4" ] && need=1
[ "$HERE/tools/sim_i4.c" -nt "$W/sim_i4" ] && need=1
[ "$HERE/tools/xz_sim.c" -nt "$W/sim_i4" ] && need=1
if [ "${REBUILD:-0}" = 1 ] || [ "$need" = 1 ]; then
  python3 "$HERE/tools/patch_trace.py" "$D/sqlite3.c" "$W/sqlite3_trace.c"
  python3 "$HERE/tools/patch_sim_xz.py" "$W/sqlite3_trace.c" "$W/sqlite3_xz_trace.c" > /dev/null
  python3 "$HERE/tools/patch_xz_extra.py" "$W/sqlite3_xz_trace.c" "$W/sqlite3_xz2.c" > /dev/null
  python3 "$HERE/dbg_patch.py" "$W/sqlite3_xz2.c" "$W/sqlite3_dbg.c" > /dev/null
  ( gcc -O1 -g $FLAGS -o "$W/sq354" "$D/sqlite3.c" "$D/shell.c" -lm ) &
  ( gcc -O1 $FLAGS -o "$W/sq355" "$D5/sqlite3.c" "$D5/shell.c" -lm ) &
  ( gcc -O1 -g -DNDEBUG -fno-omit-frame-pointer -no-pie -rdynamic -I"$HERE/tools" -I "$D" $FLAGS \
        -o "$W/sim_i4" "$HERE/tools/sim_i4.c" "$W/sqlite3_dbg.c" "$HERE/tools/xz_sim.c" -lpthread -ldl -lm ) &
  ( gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic -I"$HERE/tools" -I "$D" $FLAGS \
        -o "$W/sim_i4_assert" "$HERE/tools/sim_i4.c" "$W/sqlite3_dbg.c" "$HERE/tools/xz_sim.c" -lpthread -ldl -lm ) &
  wait
  [ -x "$W/sq354" ] || { echo "FAILED: sq354"; exit 1; }
  [ -x "$W/sq355" ] || { echo "FAILED: sq355"; exit 1; }
  [ -x "$W/sim_i4" ] || { echo "FAILED: sim_i4"; exit 1; }
  [ -x "$W/sim_i4_assert" ] || { echo "FAILED: sim_i4_assert"; exit 1; }
fi
echo "built: $W/sq354 $W/sq355 $W/sim_i4 $W/sim_i4_assert"
