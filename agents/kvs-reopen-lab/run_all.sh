#!/bin/sh
# kvs-reopen-lab: replay the whole lab experiment (Linux x86_64 only).
#   WORK=/tmp/kvs-reopen-lab sh build.sh    # first time (~1 min)
#   sh run_all.sh                           # ~2 min: trap / none / trigger cases + repeats
set -e
cd "$(dirname "$0")"
export WORK=${WORK:-/tmp/kvs-reopen-lab}
mkdir -p logs
if [ ! -x "$WORK/sim_kvs" ]; then
  sh build.sh
fi
python3 exp_kvs.py all 2>&1 | tee "$WORK/run_all.txt" | grep -E "^==|^   check|^   traces|^   reopen|^REPEAT|^ALL"
echo "run_all: done"
