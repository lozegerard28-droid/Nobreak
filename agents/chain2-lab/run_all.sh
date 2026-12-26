#!/bin/sh
# chain2-lab: replay the whole experiment (lab only, Linux x86_64, ~1 min once built).
#   WORK=/tmp/chain2-lab sh build.sh   # first time
#   sh run_all.sh
# Builds the binary if missing, then runs: route A, A64, Actrl, route B, Bctrl, B64,
# the Halt p1/p2 matrix (30 runs), and 12 repeats of each route.
set -e
cd "$(dirname "$0")"
export WORK=${WORK:-/tmp/chain2-lab}
if [ ! -x "$WORK/sim_chain2" ]; then
  sh build.sh
fi
python3 exp_chain2.py all
echo "run_all: done"
