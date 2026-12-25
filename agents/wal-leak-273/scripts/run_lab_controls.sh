#!/bin/sh
# Controles labo CVE-2026-119375 : 3.53.0 (vulnerable) vs 3.54.0 (corrige).
# Prerequis : amalgames sqlite-amalgamation-3530000 et -3540000 dans $SQ, pocs de
# agents/sqlite-ndays-2612 (walpoc.db + walpoc.db-wal) ; gcc.
# Usage : SQ=/tmp/wal-leak-273/sq sh scripts/run_lab_controls.sh
set -e
SQ=${SQ:-/tmp/wal-leak-273/sq}
WORK=${WORK:-/tmp/wal-leak-273/work}
NB=$(cd "$(dirname "$0")/../.." && pwd)
W=$WORK; mkdir -p "$W" "$W/../build"
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0"
for V in 3530000 3540000; do
  A="$SQ/sqlite-amalgamation-$V"; SH=${V%0000}
  gcc -O1 -g -DNDEBUG $FLAGS -I"$A" -c "$SQ/sqlite-amalgamation-$V/sqlite3.c" -o "$W/../build/sqlite3_$SH.o"
  gcc -O1 -g -DNDEBUG $FLAGS -I"$A" -o "$W/../build/wal_probe_$SH" "$NB/sqlite-ndays-2612/tools/wal_probe.c" "$W/../build/sqlite3_$SH.o" -lpthread -ldl -lm
  gcc -O1 -g -DNDEBUG $FLAGS -I"$A" -o "$W/../build/cli_$SH" "$A/shell.c" "$W/../build/sqlite3_$SH.o" -lpthread -ldl -lm
done
for SH in 353 354; do
  cp "$NB/sqlite-ndays-2612/pocs/walpoc.db" "$W/walpoc$SH.db"
  cp "$NB/sqlite-ndays-2612/pocs/walpoc.db-wal" "$W/walpoc$SH.db-wal"
  echo "== $SH leak"; "$W/../build/wal_probe_$SH" leak "$W/walpoc$SH.db" | cut -c1-120
  python3 "$NB/sqlite-ndays-2612/tools/build_wal_poc.py" "$W/../build/cli_$SH" "$W/walpoc2_$SH.db" --prime-first --rows=600 >/dev/null
  echo "== $SH vac"; "$W/../build/wal_probe_$SH" vac "$W/walpoc2_$SH.db" "$W/out$SH.db" | cut -c1-120 | head -5
done
