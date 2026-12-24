#!/bin/sh
# Build the jop-lab lab binary (Linux x86_64, SQLite 3.54.0 base, XZone sim).
# Reuses agents/xzone-exploit/patch_sim_xz.py + agents/fts5-filter/{patch_f.py,
# xz_sim.c,xz_sim.h} + agents/fce5-aop/dbg_patch.py + agents/arb-write/patch_arb.py
# + agents/jop-lab/patch_jop.py.  Lab only; no device.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
WORK=${WORK:-/tmp/jop-lab}
AMAL=${AMAL:-$WORK/amal}
FT="$REPO/agents/fts5-filter"
XZ="$REPO/agents/xzone-exploit"
F5="$REPO/agents/fce5-aop"
ARB="$REPO/agents/arb-write"
mkdir -p "$WORK" "$AMAL"
if [ ! -f "$AMAL/sqlite3.c" ]; then
  if [ -f /tmp/nb-sq/sqlite-amalgamation-3540040/sqlite3.c ]; then
    cp /tmp/nb-sq/sqlite-amalgamation-3540040/sqlite3.c "$AMAL/" 2>/dev/null || true
  fi
  if [ ! -f "$AMAL/sqlite3.c" ]; then
    if [ -f /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c ]; then
      cp /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.h "$AMAL/"
    else
      curl -sS -o "$WORK/amal354.zip" https://www.sqlite.org/2026/sqlite-amalgamation-3540000.zip
      (cd "$WORK" && python3 -c "import zipfile; zipfile.ZipFile('amal354.zip').extractall('.'); import shutil; [shutil.copy('sqlite-amalgamation-3540000/'+f, 'amal/'+f) for f in ('sqlite3.c','sqlite3.h')]")
    fi
  fi
fi
python3 "$XZ/patch_sim_xz.py" "$AMAL/sqlite3.c" "$WORK/sqlite3_xz.c" >/dev/null
python3 "$FT/patch_f.py" "$WORK/sqlite3_xz.c" "$WORK/sqlite3_f.c" >/dev/null
python3 "$F5/dbg_patch.py" "$WORK/sqlite3_f.c" "$WORK/sqlite3_dbg.c" >/dev/null
python3 "$ARB/patch_arb.py" "$WORK/sqlite3_dbg.c" "$WORK/sqlite3_arb.c" >/dev/null
python3 "$HERE/patch_jop.py" "$WORK/sqlite3_arb.c" "$WORK/sqlite3_jop.c"
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0"
gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic -I"$FT" -I"$AMAL" $FLAGS \
    -o "$WORK/sim_jop" "$HERE/sim_jop.c" "$WORK/sqlite3_jop.c" "$FT/xz_sim.c" -lpthread -ldl -lm
echo "built $WORK/sim_jop"
