#!/bin/sh
# build.sh - binaires du sous-agent aop-0112 (labo Linux x86_64, SQLite 3.54.0).
#   $WORK/sq354    : CLI SQLite 3.54.0 (construction des bases forgees)
#   $WORK/sim_dbg  : VACUUM READONLY + XZone simule + traces [T3]/[T34] +
#                    NB_DBG (NBREADY/NBEXEC/NBCLEAR) + NB_WATCH + SIMSEGV
# Usage : sh build.sh   (WORK=/tmp/aop-0112, NB_SQ=/tmp/nb-sq)
# Aucun test iPhone (directive d367d03).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/aop-0112}
SQ=${NB_SQ:-/tmp/nb-sq}
V=3540000
D="$SQ/sqlite-amalgamation-$V"
mkdir -p "$W"
if [ ! -f "$D/sqlite3.c" ]; then
  mkdir -p "$SQ"
  ( cd "$SQ" && curl -sSL --max-time 240 -o "a$V.zip" \
      "https://www.sqlite.org/2026/sqlite-amalgamation-$V.zip" && unzip -q -o "a$V.zip" )
fi
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0"
D5="$SQ/sqlite-amalgamation-3550000"
if [ ! -f "$D5/sqlite3.c" ]; then
  mkdir -p "$SQ"
  ( cd "$SQ" && curl -sSL --max-time 240 -o "a3550000.zip" \
      "https://www.sqlite.org/2026/sqlite-amalgamation-3550000.zip" && unzip -q -o "a3550000.zip" )
fi
need=0
[ -x "$W/sq354" ] || need=1
[ -x "$W/sq355" ] || need=1
[ -x "$W/sim_dbg" ] || need=1
[ "$HERE/dbg_patch.py" -nt "$W/sim_dbg" ] && need=1
[ "$HERE/tools/sim_vac.c" -nt "$W/sim_dbg" ] && need=1
[ "$HERE/tools/xz_sim.c" -nt "$W/sim_dbg" ] && need=1
if [ "${REBUILD:-0}" = 1 ] || [ "$need" = 1 ]; then
  python3 "$HERE/tools/patch_trace.py" "$D/sqlite3.c" "$W/sqlite3_trace.c"
  python3 "$HERE/tools/patch_sim_xz.py" "$W/sqlite3_trace.c" "$W/sqlite3_xz_trace.c" > /dev/null
  python3 "$HERE/tools/patch_xz_extra.py" "$W/sqlite3_xz_trace.c" "$W/sqlite3_xz2.c" > /dev/null
  python3 "$HERE/dbg_patch.py" "$W/sqlite3_xz2.c" "$W/sqlite3_dbg.c" > /dev/null
  ( gcc -O1 -g $FLAGS -o "$W/sq354" "$D/sqlite3.c" "$D/shell.c" -lm ) &
  ( gcc -O1 $FLAGS -o "$W/sq355" "$D5/sqlite3.c" "$D5/shell.c" -lm ) &
  ( gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic -I"$HERE/tools" -I "$D" $FLAGS \
        -o "$W/sim_dbg" "$HERE/tools/sim_vac.c" "$W/sqlite3_dbg.c" "$HERE/tools/xz_sim.c" -lpthread -ldl -lm ) &
  wait
  [ -x "$W/sq354" ] || { echo "FAILED: sq354"; exit 1; }
  [ -x "$W/sq355" ] || { echo "FAILED: sq355"; exit 1; }
  [ -x "$W/sim_dbg" ] || { echo "FAILED: sim_dbg"; exit 1; }
fi
echo "built: $W/sq354 $W/sq355 $W/sim_dbg"
