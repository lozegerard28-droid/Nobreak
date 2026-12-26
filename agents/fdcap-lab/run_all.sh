#!/bin/sh
# fdcap-lab: replay the whole lab experiment (Linux x86_64 only).
#   WORK=/tmp/fdcap-lab sh build.sh   # first time (~1 min)
#   sh run_all.sh                     # ~2 min: wtest microbenchmark, MA_*,
#       MB_*, D1mkdir/D1unlink/D1fdguess, 5 x 12 repeats
set -e
cd "$(dirname "$0")"
export WORK=${WORK:-/tmp/fdcap-lab}
mkdir -p logs
if [ ! -x "$WORK/sim_fdcap" ]; then
  sh build.sh
fi
gcc -O1 -w -o "$WORK/wtest" wtest.c
"$WORK/wtest" | tee logs/wtest.txt
python3 exp_fdcap.py all 2>&1 | tee logs/run_all.txt | grep -E "PASS|FAIL|ALL|REPEAT|^(MA_|MB_|D1)|^   file|^# "
echo "run_all: done"
