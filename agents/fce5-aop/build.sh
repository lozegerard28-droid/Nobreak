#!/bin/sh
# Build the fce5-aop lab binaries (Linux x86_64, SQLite 3.54.0 base, XZone sim
# from agents/fts5-filter).  Lab only; no device.
#   $WORK/sim_f   : fts5-filter harness (NBFILT trace only)
#   $WORK/sim_dbg : + NB_DBG instrumentation (NBREADY/NBEXEC + xop dump)
#   $WORK/sim_fc  : + lab native probe nb_native_probe (OP_Function target)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/fce5-aop}
AMAL=${AMAL:-$WORK/amal}
FT="$HERE/../fts5-filter"
mkdir -p "$WORK" "$AMAL"
if [ ! -f "$AMAL/sqlite3.c" ]; then
  if [ -f /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c ]; then
    cp /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.h "$AMAL/"
  else
    curl -sS -o "$WORK/amal354.zip" https://www.sqlite.org/2026/sqlite-amalgamation-3540000.zip
    (cd "$WORK" && python3 -c "import zipfile; zipfile.ZipFile('amal354.zip').extractall('.')" \
      && cp sqlite-amalgamation-3540000/sqlite3.c sqlite-amalgamation-3540000/sqlite3.h "$AMAL/")
  fi
fi
WORK="$WORK" AMAL="$AMAL" sh "$FT/build.sh" >/dev/null
python3 "$HERE/dbg_patch.py" "$WORK/sqlite3_f.c" "$WORK/sqlite3_dbg.c" >/dev/null
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0"
gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic -I"$FT" -I"$AMAL" $FLAGS \
    -o "$WORK/sim_dbg" "$FT/sim_xz.c" "$WORK/sqlite3_dbg.c" "$FT/xz_sim.c" -lpthread -ldl -lm
gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic -I"$FT" -I"$AMAL" $FLAGS \
    -o "$WORK/sim_fc" "$HERE/sim_fc.c" "$WORK/sqlite3_dbg.c" "$FT/xz_sim.c" -lpthread -ldl -lm
echo "built $WORK/sim_f (fts5-filter), $WORK/sim_dbg, $WORK/sim_fc"
