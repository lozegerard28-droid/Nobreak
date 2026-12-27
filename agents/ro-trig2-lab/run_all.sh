#!/bin/sh
# ro-trig2-lab: replay the whole lab experiment (Linux x86_64 only).
#   WORK=/tmp/ro-trig2-lab sh build.sh   # ~1 min (sim_rotrig + sim_rotrig_brk)
#   sh run_all.sh                        # ~30 s : 12 catalogue cases + 7 chains
set -e
cd "$(dirname "$0")"
export WORK=${WORK:-/tmp/ro-trig2-lab}
mkdir -p logs
if [ ! -x "$WORK/sim_rotrig" ] || [ ! -x "$WORK/sim_rotrig_brk" ]; then
  sh build.sh
fi
rm -f "$WORK"/*.reopen.err "$WORK"/*.run.err 2>/dev/null || true
set +e
python3 exp_ro.py all > logs/run_all.txt 2>&1
rc=$?
set -e
grep -E "^==|chain:|VERDICTS|DONE|CAT" logs/run_all.txt | cut -c1-220 || true
echo "run_all: done (exp_ro exit $rc)"
exit $rc
