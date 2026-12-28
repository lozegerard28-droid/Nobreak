#!/bin/sh
# build.sh - binaires du sous-agent nday-0112-prims (labo Linux x86_64).
#   $W/sq354_asan       : SQLite 3.54.0 + shell, -fsanitize=address
#   $W/sq355_asan       : SQLite 3.55.0 + shell, -fsanitize=address (controle : corrige)
#   $W/sq354            : SQLite 3.54.0 + shell, sans ASan
#   $W/sq354_trace_asan : 3.54.0 + traces [T2]..[T6] (tools/patch_trace.py), ASan
#   $W/sq354_trace      : 3.54.0 + traces, sans ASan
#   $W/ro_vac_trace_asan / ro_vac_trace : pilote READONLY + VACUUM INTO (traces, ASan / non)
#   $W/ro_vac           : pilote READONLY + VACUUM INTO (3.54.0 nu)
#   $W/sim_vac          : 3.54.0 + traces + XZone simule (xz_sim.c de pub145459-lab),
#                         -no-pie ; nb_report_overflow a la fin de fts5SegiterPoslist
# Usage : sh build.sh     (WORK=/tmp/nday-0112-prims par defaut ; NB_SQ=/tmp/nb-sq)
# Aucun test iPhone (directive d367d03).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/nday-0112-prims}
SQ=${NB_SQ:-/tmp/nb-sq}
mkdir -p "$W"
for v in 3540000 3550000; do
  d="$SQ/sqlite-amalgamation-$v"
  if [ ! -f "$d/sqlite3.c" ]; then
    mkdir -p "$SQ"
    ( cd "$SQ" && curl -sSL --max-time 240 -o "a$v.zip" \
        "https://www.sqlite.org/2026/sqlite-amalgamation-$v.zip" && unzip -q -o "a$v.zip" )
  fi
done
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0"
ASAN="-fsanitize=address -fno-omit-frame-pointer"
A354="$SQ/sqlite-amalgamation-3540000"
A355="$SQ/sqlite-amalgamation-3550000"
ALL="$W/sq354 $W/sq354_asan $W/sq355_asan $W/sq354_trace $W/sq354_trace_asan $W/ro_vac $W/ro_vac_trace $W/ro_vac_trace_asan $W/sim_vac"
need=0
for b in $ALL; do [ -x "$b" ] || need=1; done
if [ "${REBUILD:-0}" = 1 ] || [ "$need" = 1 ]; then
  python3 "$HERE/tools/patch_trace.py" "$A354/sqlite3.c" "$W/sqlite3_trace.c"
  python3 "$HERE/tools/patch_sim_xz.py" "$W/sqlite3_trace.c" "$W/sqlite3_xz_trace.c" > /dev/null
  python3 "$HERE/tools/patch_xz_extra.py" "$W/sqlite3_xz_trace.c" "$W/sqlite3_xz2.c"
  ( gcc -O1 -g $FLAGS -o "$W/sq354" "$A354/sqlite3.c" "$A354/shell.c" -lm ) &
  ( gcc -O1 -g $ASAN $FLAGS -o "$W/sq354_asan" "$A354/sqlite3.c" "$A354/shell.c" -lm ) &
  ( gcc -O1 -g $ASAN $FLAGS -o "$W/sq355_asan" "$A355/sqlite3.c" "$A355/shell.c" -lm ) &
  ( gcc -O1 -g $FLAGS -o "$W/sq354_trace" "$W/sqlite3_trace.c" "$A354/shell.c" -lm ) &
  ( gcc -O1 -g $ASAN $FLAGS -o "$W/sq354_trace_asan" "$W/sqlite3_trace.c" "$A354/shell.c" -lm ) &
  ( gcc -O1 -g $FLAGS -I "$A354" -o "$W/ro_vac" "$HERE/tools/ro_vac.c" "$A354/sqlite3.c" -lm ) &
  ( gcc -O1 -g $FLAGS -I "$A354" -o "$W/ro_vac_trace" "$HERE/tools/ro_vac.c" "$W/sqlite3_trace.c" -lm ) &
  ( gcc -O1 -g $ASAN $FLAGS -I "$A354" -o "$W/ro_vac_trace_asan" "$HERE/tools/ro_vac.c" "$W/sqlite3_trace.c" -lm ) &
  ( gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic -I"$HERE/tools" -I "$A354" $FLAGS \
      -o "$W/sim_vac" "$HERE/tools/sim_vac.c" "$W/sqlite3_xz2.c" "$HERE/tools/xz_sim.c" \
      -lpthread -ldl -lm ) &
  wait
fi
echo "built: sq354 sq354_asan sq355_asan sq354_trace sq354_trace_asan ro_vac ro_vac_trace ro_vac_trace_asan sim_vac"
