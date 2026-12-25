#!/bin/sh
# Reproduce the jop-firstfree results (Linux x86_64 lab only).
#   WORK=/tmp/jop-firstfree sh agents/jop-firstfree/build.sh   (~1 min: 3... gcc SQLite)
#   sh agents/jop-firstfree/run_all.sh                          (~5 s)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
export WORK=${WORK:-/tmp/jop-firstfree}
cd "$HERE"
[ -x "$WORK/sim_ff" ] || sh "$HERE/build.sh"
python3 exp_ff.py ffv2 --target-off 0x18 --blob-off 0x0 | grep -E "NBJOP_TARGET|NBJOP_SUMMARY|NBFF_OP Move"
python3 exp_ff.py ff3 | grep -E "NBJOP_TARGET|NBJOP_SUMMARY|NBFF_OP Move"
python3 exp_ff.py fft --call 0 | grep -E "NBJOP_FREE n=1 |NBJOP_SUMMARY"
python3 exp_v3ff.py v3ff | grep -E "NBJOP_FREE n=1 |NBJOP_BT n=1" | head -6
