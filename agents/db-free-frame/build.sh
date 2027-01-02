#!/bin/sh
# build.sh - binaries for the db-free-frame sub-agent (Linux x86_64 lab,
# SQLite 3.53.0 = same source generation as Apple libsqlite3 27.3).
#   $WORK/sq353        : SQLite 3.53.0 CLI (forges the databases, max-col test)
#   $WORK/sq355        : SQLite 3.55.0 CLI (fixed upstream, control)
#   $WORK/sim_enc      : READONLY VACUUM INTO driver + simulated XZone,
#                        patched 3.53.0 (copy of apple-frame patch_ap.py:
#                        Mem 64, growOpArray block-size, Apple opcodes,
#                        NB_DBG traces, overflow report), -DNDEBUG
#   $WORK/varint_probe : calls the real 3.53.0 static fts5 varint helpers
#                        (sqlite3Fts5GetVarint32 / sqlite3Fts5PutVarint)
# Usage: sh build.sh   (WORK=/tmp/db-free-frame, NB_SQ=/tmp/nb-sq)
# No iPhone test (directive d367d03).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/db-free-frame}
SQ=${NB_SQ:-/tmp/nb-sq}
DYL=${NB_DYLIB:-/tmp/nb/ios/libsqlite3.dylib}
mkdir -p "$W" "$SQ"

for V in 3530000 3550000; do
  D="$SQ/sqlite-amalgamation-$V"
  if [ ! -f "$D/sqlite3.c" ]; then
    ( cd "$SQ" && curl -sSL --max-time 240 -o "a$V.zip" \
        "https://www.sqlite.org/2026/sqlite-amalgamation-$V.zip" && unzip -q -o "a$V.zip" )
  fi
done

if [ ! -f "$DYL" ]; then
  for sh in "$HERE/../ios-sqlite/extract_libsqlite3.sh" \
            "$HERE/../../agents/ios-sqlite/extract_libsqlite3.sh"; do
    [ -f "$sh" ] && { bash "$sh" /tmp/nb/ios; break; }
  done
fi

D3="$SQ/sqlite-amalgamation-3530000"
D5="$SQ/sqlite-amalgamation-3550000"
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10 -DSQLITE_THREADSAFE=0"
EXFLAGS="-D_GNU_SOURCE -DSQLITE_ENABLE_FTS5 -DSQLITE_THREADSAFE=0 -DSQLITE_DQS=3 -DSQLITE_MAX_PAGE_SIZE=65536 -DSQLITE_MAX_EXPR_DEPTH=1000 -DSQLITE_MAX_ATTACHED=10"

python3 "$HERE/tools/patch_ap.py" "$D3/sqlite3.c" "$W/sqlite3_ap.c" > "$W/patch_ap.log"
python3 "$HERE/tools/patch_dbg.py" "$W/sqlite3_ap.c" "$W/sqlite3_dbg.c" > "$W/patch_dbg.log"

( gcc -O1 $FLAGS -o "$W/sq353" "$D3/sqlite3.c" "$D3/shell.c" -lm ) > "$W/cc_sq353.log" 2>&1 &
p1=$!
( gcc -O1 $FLAGS -o "$W/sq355" "$D5/sqlite3.c" "$D5/shell.c" -lm ) > "$W/cc_sq355.log" 2>&1 &
p2=$!
( gcc -O1 -g -DNDEBUG -fno-omit-frame-pointer -no-pie -rdynamic -I"$HERE/tools" -I"$D3" $FLAGS \
    -o "$W/sim_enc" "$HERE/tools/sim_enc.c" "$W/sqlite3_ap.c" "$HERE/tools/xz_sim.c" \
    -lpthread -ldl -lm ) > "$W/cc_sim.log" 2>&1 &
p3=$!
( gcc -O0 -w $EXFLAGS -I"$D3" -o "$W/varint_probe" "$HERE/tools/varint_probe.c" \
    -lpthread -ldl -lm ) > "$W/cc_probe.log" 2>&1 &
p4=$!
( gcc -O1 -g -DNDEBUG -fno-omit-frame-pointer -no-pie -rdynamic -I"$HERE/tools" -I"$D3" $FLAGS \
    -o "$W/sim_dbg" "$HERE/tools/sim_enc.c" "$W/sqlite3_dbg.c" "$HERE/tools/xz_sim.c" \
    -lpthread -ldl -lm ) > "$W/cc_simdbg.log" 2>&1 &
p5=$!
wait $p1; r1=$?
wait $p2; r2=$?
wait $p3; r3=$?
wait $p4; r4=$?
wait $p5; r5=$?
if [ $r1 -ne 0 ] || [ $r2 -ne 0 ] || [ $r3 -ne 0 ] || [ $r4 -ne 0 ] || [ $r5 -ne 0 ]; then
  echo "build FAILED (r1=$r1 r2=$r2 r3=$r3 r4=$r4 r5=$r5)"
  for f in cc_sq353 cc_sq355 cc_sim cc_probe cc_simdbg; do
    [ -s "$W/$f.log" ] && { echo "--- $f.log"; tail -8 "$W/$f.log"; }
  done
  exit 1
fi
echo "built: $W/sq353 $W/sq355 $W/sim_enc $W/sim_dbg $W/varint_probe"
