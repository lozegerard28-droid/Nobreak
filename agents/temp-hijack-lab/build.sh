#!/bin/sh
# Build the temp-hijack-lab binaries (Linux x86_64, SQLite 3.54.0, XZone sim).
#  - sim_temp : same patch chain as agents/sqllog-lab (+ patch_temp.py),
#               compiled with -DNB_NO_TMPFILE so that SQLite uses NAMED
#               temp files "<dir>/etilqs_<hex>" (Darwin/iOS parity; no
#               O_TMPFILE on Darwin).
#  - tprobe   : plain probe (pristine amalgamation, O_TMPFILE branch optional
#               via -DNB_NO_TMPFILE) for the "which SQL creates a temp file"
#               and "unlink blocked -> file stays" experiments.
#  - preload_trace.so / preload_block_unlink.so : LD_PRELOAD helpers.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
WORK=${WORK:-/tmp/temp-hijack-lab}
AMAL=${AMAL:-$WORK/amal}
SRC=${SRC:-/tmp/nb-sq/sqlite-amalgamation-3540040}
[ -d "$SRC" ] || SRC=/tmp/nb-sq/sqlite-amalgamation-3540000
FT="$REPO/agents/fts5-filter"
XZ="$REPO/agents/xzone-exploit"
F5="$REPO/agents/fce5-aop"
ARB="$REPO/agents/arb-write"
JOP="$REPO/agents/jop-lab"
mkdir -p "$WORK" "$AMAL" "$WORK/plain"
if [ ! -f "$AMAL/sqlite3.c" ]; then
  cp "$SRC/sqlite3.c" "$SRC/sqlite3.h" "$AMAL/"
fi
python3 "$XZ/patch_sim_xz.py" "$AMAL/sqlite3.c" "$WORK/sqlite3_xz.c" >/dev/null
python3 "$FT/patch_f.py" "$WORK/sqlite3_xz.c" "$WORK/sqlite3_f.c" >/dev/null
python3 "$F5/dbg_patch.py" "$WORK/sqlite3_f.c" "$WORK/sqlite3_dbg.c" >/dev/null
python3 "$ARB/patch_arb.py" "$WORK/sqlite3_dbg.c" "$WORK/sqlite3_arb.c" >/dev/null
python3 "$JOP/patch_jop.py" "$WORK/sqlite3_arb.c" "$WORK/sqlite3_jop.c" >/dev/null
python3 "$HERE/patch_sqllog.py" "$WORK/sqlite3_jop.c" "$WORK/sqlite3_sqllog.c" >/dev/null
python3 "$HERE/patch_temp.py" "$WORK/sqlite3_sqllog.c" "$WORK/sqlite3_temp.c"
FLAGS="-DSQLITE_ENABLE_SQLLOG -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0"
gcc -O1 -g -fno-omit-frame-pointer -no-pie -rdynamic -DNB_NO_TMPFILE -I"$FT" -I"$AMAL" $FLAGS \
    -o "$WORK/sim_temp" "$HERE/sim_temp.c" "$WORK/sqlite3_temp.c" "$HERE/xz_sim_brk.c" -lpthread -ldl -lm
echo "built $WORK/sim_temp"
gcc -shared -fPIC -O1 "$HERE/preload_trace.c" -o "$WORK/preload_trace.so" -ldl
gcc -shared -fPIC -O1 "$HERE/preload_block_unlink.c" -o "$WORK/preload_block_unlink.so" -ldl
python3 - "$AMAL/sqlite3.c" "$WORK/plain/sqlite3_notmp.c" <<'PY'
import sys
s=open(sys.argv[1]).read()
old="#if defined(__linux__) && defined(O_TMPFILE)"
assert s.count(old)==1, s.count(old)
s=s.replace(old,"#if defined(__linux__) && defined(O_TMPFILE) && !defined(NB_NO_TMPFILE)")
open(sys.argv[2],'w').write(s)
PY
gcc -O1 -g -DNB_NO_TMPFILE -I"$AMAL" -o "$WORK/tprobe" "$HERE/tprobe.c" "$WORK/plain/sqlite3_notmp.c" -lpthread -ldl -lm
# tprobe128 : same with -DSQLITE_DEFAULT_CACHE_SIZE=128 (Apple 27.3 compile option)
gcc -O1 -g -DNB_NO_TMPFILE -DSQLITE_DEFAULT_CACHE_SIZE=128 -I"$AMAL" -o "$WORK/tprobe128" "$HERE/tprobe.c" "$WORK/plain/sqlite3_notmp.c" -lpthread -ldl -lm
echo "built $WORK/tprobe, $WORK/tprobe128 (+ LD_PRELOAD helpers)"
