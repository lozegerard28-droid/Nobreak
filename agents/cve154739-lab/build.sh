#!/bin/sh
# Build the CVE-2026-154739 lab binaries (Linux x86_64, gcc + ASan).
#
#   WORK=/tmp/cve154739-lab sh build.sh
#
# Uses the official SQLite amalgamations:
#   AMAL354=/tmp/nb-sq/sqlite-amalgamation-3540000  (base of Apple libsqlite3 27.3 upstream)
#   AMAL355=/tmp/nb-sq/sqlite-amalgamation-3550000  (3.55.0: still vulnerable per the CVE)
# They are downloaded to /tmp/nb-sq if missing.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
WORK=${WORK:-/tmp/cve154739-lab}
AMAL354=${AMAL354:-/tmp/nb-sq/sqlite-amalgamation-3540000}
AMAL355=${AMAL355:-/tmp/nb-sq/sqlite-amalgamation-3550000}
PYPATCH=${PYPATCH:-python3}

if [ ! -f "$AMAL354/sqlite3.c" ] || [ ! -f "$AMAL355/sqlite3.c" ]; then
  mkdir -p /tmp/nb-sq && cd /tmp/nb-sq
  [ -f sqlite-amalgamation-3540000/sqlite3.c ] || {
    curl -sSL --max-time 240 -o a354.zip https://www.sqlite.org/2026/sqlite-amalgamation-3540000.zip && unzip -q -o a354.zip; }
  [ -f sqlite-amalgamation-3550000/sqlite3.c ] || {
    curl -sSL --max-time 240 -o a355.zip https://www.sqlite.org/2026/sqlite-amalgamation-3550000.zip && unzip -q -o a355.zip; }
  AMAL354=/tmp/nb-sq/sqlite-amalgamation-3540000
  AMAL355=/tmp/nb-sq/sqlite-amalgamation-3550000
fi

FLAGS="-O1 -g -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS \
 -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE \
 -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA \
 -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS \
 -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY \
 -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0"
VP="$ROOT/src/probe/vacuum_probe.c"      # READONLY + VACUUM main INTO driver (BackupAgent2-like path)

mkdir -p "$WORK/bin" "$WORK/a354" "$WORK/a354w" "$WORK/a354fix" "$WORK/a355" "$WORK/a354t"
for d in a354 a354w a354fix a355 a354t; do
  cp "$AMAL354/sqlite3.h" "$WORK/$d/sqlite3.h"
done
cp "$AMAL354/sqlite3.c" "$WORK/a354/sqlite3.c"
cp "$AMAL354/sqlite3.c" "$WORK/a354w/sqlite3.c"
cp "$AMAL354/sqlite3.c" "$WORK/a354fix/sqlite3.c"
cp "$AMAL354/sqlite3.c" "$WORK/a354t/sqlite3.c"
cp "$AMAL355/sqlite3.c" "$WORK/a355/sqlite3.c"
$PYPATCH "$HERE/scripts/patch_write_asan.py" "$WORK/a354w/sqlite3.c"
$PYPATCH "$HERE/scripts/patch_fix_clamp.py" "$WORK/a354fix/sqlite3.c"
$PYPATCH "$HERE/scripts/patch_trace.py" "$WORK/a354t/sqlite3.c"

echo "[*] vp354_read_asan (3.54.0, ASan)"
gcc $FLAGS -fsanitize=address -fno-omit-frame-pointer -I"$WORK/a354" -o "$WORK/bin/vp354_read_asan" "$VP" "$WORK/a354/sqlite3.c" -lpthread -ldl -lm
echo "[*] vp354_write_asan (3.54.0, read checks off -> write ASan report)"
gcc $FLAGS -fsanitize=address -fno-omit-frame-pointer -I"$WORK/a354w" -o "$WORK/bin/vp354_write_asan" "$VP" "$WORK/a354w/sqlite3.c" -lpthread -ldl -lm
echo "[*] vp354fix_asan (3.54.0 + pgsz clamp counter-test)"
gcc $FLAGS -fsanitize=address -fno-omit-frame-pointer -I"$WORK/a354fix" -o "$WORK/bin/vp354fix_asan" "$VP" "$WORK/a354fix/sqlite3.c" -lpthread -ldl -lm
echo "[*] vp355_read_asan (3.55.0, still vulnerable)"
gcc $FLAGS -fsanitize=address -fno-omit-frame-pointer -I"$WORK/a355" -o "$WORK/bin/vp355_read_asan" "$VP" "$WORK/a355/sqlite3.c" -lpthread -ldl -lm
echo "[*] direct PoC drivers (ASan read / ASan write)"
gcc $FLAGS -fsanitize=address -fno-omit-frame-pointer -I"$WORK/a354" -o "$WORK/bin/poc354_read_asan" "$HERE/src/poc_run.c" "$WORK/a354/sqlite3.c" -lpthread -ldl -lm
gcc $FLAGS -fsanitize=address -fno-omit-frame-pointer -I"$WORK/a354w" -o "$WORK/bin/poc354_write_asan" "$HERE/src/poc_run.c" "$WORK/a354w/sqlite3.c" -lpthread -ldl -lm
echo "[*] traced builds (no ASan, SQLITE_DEBUG header as in the ASan builds)"
gcc $FLAGS -DSQLITE_DEBUG -I"$WORK/a354t" -o "$WORK/bin/vp354_trace" "$VP" "$WORK/a354t/sqlite3.c" "$HERE/src/trace_hook.c" -lpthread -ldl -lm
gcc $FLAGS -DSQLITE_DEBUG -I"$WORK/a354t" -o "$WORK/bin/poc_trace" "$HERE/src/poc_run.c" "$WORK/a354t/sqlite3.c" "$HERE/src/trace_hook.c" -lpthread -ldl -lm
echo "[+] build OK: $WORK/bin"
