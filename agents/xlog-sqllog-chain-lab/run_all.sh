#!/bin/sh
# xlog-sqllog-chain-lab: replay the whole lab experiment (Linux x86_64 only).
#   WORK=/tmp/xlog-sqllog-chain-lab sh build.sh   # first time (~1 min)
#   sh run_all.sh                                 # ~1 min: X1, X1f, X1ctrl, D1,
#       X2, M1, N-statement table (c1..c4), 12 repeats x 4 variants
set -e
cd "$(dirname "$0")"
export WORK=${WORK:-/tmp/xlog-sqllog-chain-lab}
mkdir -p logs
if [ ! -x "$WORK/sim_xsc" ]; then
  sh build.sh
fi
python3 exp_xsc.py all 2>&1 | tee logs/run_all.txt | grep -E "PASS|FAIL|REPEAT|ALL|^N=|^# "
echo "run_all: done"
