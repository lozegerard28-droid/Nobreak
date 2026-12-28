#!/bin/sh
# leak154742-steer (wave 26) - replay of the key results (lab Linux x86_64, SQLite 3.55.0).
# Lab only: no device test (directive COM.md d367d03).  Exit 0 = everything matched.
# Prereqs: gcc, python3, SQLite 3.55.0 amalgamation in /tmp/nb-sq (AMAL overrides).
#   sh run_all.sh          (WORK overrides /tmp/leak154742-steer)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/leak154742-steer}
mkdir -p "$W" "$HERE/logs"
WORK="$W" sh "$HERE/build.sh" > "$HERE/logs/build.txt" 2>&1
tail -1 "$HERE/logs/build.txt"
rm -f "$W/ra_log.db" "$W/ra_log.db-journal" "$W/ra_xz.db" "$W/ra_xz.db-journal"
echo "== glibc heap trace (alloc=log)"
NB_TRACE=1 NB_LOGALL=1 "$W/harness_dbg" vac log "$HERE/pocs/trig154742.db" "$W/ra_log.db" \
  > "$W/ra_log.stdout" 2> "$W/ra_log.trace"
cat "$W/ra_log.stdout"
echo "== XZone model trace (alloc=xz)"
NB_TRACE=1 NB_LOGALL=0 "$W/harness_dbg" vac xz "$HERE/pocs/trig154742.db" "$W/ra_xz.db" \
  > "$W/ra_xz.stdout" 2> "$W/ra_xz.trace"
cat "$W/ra_xz.stdout"
cp "$W/ra_log.trace" "$HERE/logs/run_glibc_trace.txt"
cp "$W/ra_xz.trace" "$HERE/logs/run_xz_trace.txt"
python3 "$HERE/tools/verify.py" "$W" | tee "$HERE/logs/run_all_verify.txt"
echo "run_all OK"
