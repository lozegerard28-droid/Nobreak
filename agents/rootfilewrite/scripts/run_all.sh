#!/bin/sh
# run_all.sh - rebuild + replay the rootfilewrite lab (Linux x86_64, SQLite 3.54.0, lab only).
# Usage: WORK=/tmp/rootfilewrite sh run_all.sh
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/rootfilewrite}
WORK=$WORK sh "$HERE/build.sh"
cd "$HERE"
echo "### 1) plain flow (no corruption): files opened during VACUUM main INTO"
python3 exp_plain.py
echo "### 2) corrupted Vdbe program sets sqlite3_temp_directory (SetCookie writes)"
python3 exp_rfw.py --tag rw1 | grep -v NBSETCOOKIE
python3 exp_rfw.py --tag rwctl --control | grep -v NBSETCOOKIE
echo "### 3) effect of the pointer state (same pointer set without the crash): sorter temp file"
mkdir -p /tmp/rfw_chosen
rm -f "$WORK/fs_sim.log" "$WORK/osort120.db" "$WORK/osortdef.db"
NBRFW_TRACE=1 NBRFW_LOG="$WORK/fs_sim.log" LD_PRELOAD="$WORK/trace_fs.so" \
  NBRFW_SET_TMPDIR=/tmp/rfw_chosen "$WORK/sim_rfw" run "$WORK/sortdb.db" "$WORK/osort120.db" \
  > "$HERE/../logs/simulated_tmpdir.out" 2> "$HERE/../logs/simulated_tmpdir.err"
cp "$WORK/fs_sim.log" "$HERE/../logs/simulated_tmpdir.fs.log"
grep -E "NBRFW_SET_TMPDIR|NBRFW_TEMPNAME|NBRFW_TEMPDIR_AFTER" "$HERE/../logs/simulated_tmpdir.err"
cat "$HERE/../logs/simulated_tmpdir.out"
NBRFW_TRACE=1 NBRFW_LOG="$WORK/fs_def.log" LD_PRELOAD="$WORK/trace_fs.so" \
  "$WORK/sim_rfw" run "$WORK/sortdb.db" "$WORK/osortdef.db" \
  > "$HERE/../logs/default_dir.out" 2> "$HERE/../logs/default_dir.err"
cp "$WORK/fs_def.log" "$HERE/../logs/default_dir.fs.log"
grep -E "NBRFW_TEMPNAME|NBRFW_TEMPDIR_AFTER" "$HERE/../logs/default_dir.err"
echo "### 4) static (Apple 27.3 dylib)"
if [ -x /tmp/nb-ios-venv/bin/python ]; then
  /tmp/nb-ios-venv/bin/python static_apple.py > "$HERE/../logs/static_apple.txt"
  echo "static_apple.txt written ($(wc -l < "$HERE/../logs/static_apple.txt") lines)"
fi
echo "ALL DONE"
