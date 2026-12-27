#!/bin/sh
# trig2-lab: replay the whole lab experiment (Linux x86_64 only).
#   WORK=/tmp/trig2-lab sh build.sh   # ~1 min (sim_trig + sim_trig_brk)
#   sh run_all.sh                     # ~40 s : 44 cases, exit 0 -> logs/run_all.txt
# Parts: sql (19 OP_SqlExec cases on the RW copy, in the DELETE trigger),
#        sc (8 OP_SetCookie cases), hook (5 xSqllog/xLog hook cases),
#        end (5+5 Halt p1=0 vs p1=11), chain (2 full real-R fd-chain cases
#        with sim_trig_brk).
set -e
cd "$(dirname "$0")"
export WORK=${WORK:-/tmp/trig2-lab}
mkdir -p logs
if [ ! -x "$WORK/sim_trig" ] || [ ! -x "$WORK/sim_trig_brk" ]; then
  sh build.sh
fi
rm -f "$WORK"/*.reopen.err "$WORK"/*.run.err 2>/dev/null || true
set +e
python3 exp_trig2.py all > logs/run_all.txt 2>&1
rc=$?
set -e
grep -E "^==|chain:|hooks:|file \"SELECT 1\"|VERDICTS|DONE" logs/run_all.txt | cut -c1-200 || true
echo "run_all: done (exp_trig2 exit $rc)"
exit $rc
