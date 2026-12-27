#!/bin/sh
# Build the trig2-lab XZone lab binary (Linux x86_64, SQLite 3.54.0 base).
# Reuses agents/fts5-filter patch chain (patch_sim_xz + patch_f, XZone sim),
# adds local dbg_patch.py (NBREADY/NBEXEC) and trig_patch.py (NB_SETCOOKIE /
# NB_SQLEXEC / NB_SQLLOG traces + sqlite3Config accessors), compiled with
# -DSQLITE_ENABLE_SQLLOG (same field layout as Apple 27.3: xLog, pLogArg,
# xSqllog, pSqllogArg), then links sim_trig.c.
#   WORK=/tmp/trig2-lab sh build.sh
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
WORK=${WORK:-/tmp/ro-trig2-lab}
AMAL=${AMAL:-$WORK/amal}
FT="$REPO/agents/fts5-filter"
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
python3 "$FT/patch_sim_xz.py" "$AMAL/sqlite3.c" "$WORK/sqlite3_xz.c" >/dev/null
python3 "$FT/patch_f.py" "$WORK/sqlite3_xz.c" "$WORK/sqlite3_f.c" >/dev/null
python3 "$HERE/dbg_patch.py" "$WORK/sqlite3_f.c" "$WORK/sqlite3_dbg.c" >/dev/null
python3 "$HERE/trig_patch.py" "$WORK/sqlite3_dbg.c" "$WORK/sqlite3_trig.c"
FLAGS="-DSQLITE_ENABLE_SQLLOG -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0"
gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic -I"$FT" -I"$AMAL" $FLAGS \
    -o "$WORK/sim_rotrig" "$HERE/sim_trig.c" "$WORK/sqlite3_trig.c" "$FT/xz_sim.c" -lpthread -ldl -lm
# Simulated XZone "brk" variant (tiny/small chunks from calloc): heap high32 ==
# binary high32, so the MemPage.aData low32 pivot can reach the REAL
# sqlite3Config of the lab binary (needed by the part 5 real-R chain, like
# agents/realr-chain-lab).  Same source as fts5-filter/xz_sim.c, only the chunk
# allocation differs (copy in this folder).
gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic -I"$FT" -I"$AMAL" $FLAGS \
    -o "$WORK/sim_rotrig_brk" "$HERE/sim_trig.c" "$WORK/sqlite3_trig.c" "$HERE/xz_sim_brk.c" -lpthread -ldl -lm
echo "built $WORK/sim_rotrig and $WORK/sim_rotrig_brk"
