#!/bin/sh
# build.sh - binaires du sous-agent vac-prims-1102 (labo Linux x86_64).
#   $WORK/sq354_asan, sq355_asan     : SQLite 3.54.0 (source du fork Apple 27.3) / 3.55.0 (corrige) + shell, ASan
#   $WORK/sq354, sq355               : idem sans ASan (observation des octets lus hors bornes)
#   $WORK/ro_vac_354_asan, _355_asan : pilote READONLY + VACUUM main INTO <out> (chemin backupd), ASan
#   $WORK/ro_vac_354, ro_vac_355     : idem sans ASan
# Usage : sh build.sh     (WORK=/tmp/vac-prims-1102 par defaut ; NB_SQ=/tmp/nb-sq)
# Compiles 2 par 2 (VM 2 coeurs / 3 Go). Aucun test iPhone (directive d367d03).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/vac-prims-1102}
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
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_DQS=3 -DSQLITE_THREADSAFE=0"
ASAN="-fsanitize=address -fno-omit-frame-pointer"
A354="$SQ/sqlite-amalgamation-3540000"
A355="$SQ/sqlite-amalgamation-3550000"
need() { [ ! -x "$1" ] || [ "$1" -ot "$HERE/build.sh" ] || [ "$1" -ot "$HERE/tools/ro_vac.c" ]; }
if need "$W/sq354_asan" || need "$W/sq355_asan" || need "$W/sq354" || need "$W/sq355" \
   || need "$W/ro_vac_354_asan" || need "$W/ro_vac_355_asan" || need "$W/ro_vac_354" || need "$W/ro_vac_355"; then
  ( gcc -O1 -g $ASAN $FLAGS -o "$W/sq354_asan" "$A354/sqlite3.c" "$A354/shell.c" -lm ) &
  ( gcc -O1 -g $FLAGS -o "$W/sq354" "$A354/sqlite3.c" "$A354/shell.c" -lm ) &
  wait
  ( gcc -O1 -g $ASAN $FLAGS -o "$W/sq355_asan" "$A355/sqlite3.c" "$A355/shell.c" -lm ) &
  ( gcc -O1 -g $FLAGS -o "$W/sq355" "$A355/sqlite3.c" "$A355/shell.c" -lm ) &
  wait
  ( gcc -O1 -g $ASAN $FLAGS -I "$A354" -o "$W/ro_vac_354_asan" "$HERE/tools/ro_vac.c" "$A354/sqlite3.c" -lm ) &
  ( gcc -O1 -g $FLAGS -I "$A354" -o "$W/ro_vac_354" "$HERE/tools/ro_vac.c" "$A354/sqlite3.c" -lm ) &
  wait
  ( gcc -O1 -g $ASAN $FLAGS -I "$A355" -o "$W/ro_vac_355_asan" "$HERE/tools/ro_vac.c" "$A355/sqlite3.c" -lm ) &
  ( gcc -O1 -g $FLAGS -I "$A355" -o "$W/ro_vac_355" "$HERE/tools/ro_vac.c" "$A355/sqlite3.c" -lm ) &
  wait
fi
echo "built: $W/sq354_asan $W/sq355_asan $W/sq354 $W/sq355 $W/ro_vac_354_asan $W/ro_vac_355_asan $W/ro_vac_354 $W/ro_vac_355"
