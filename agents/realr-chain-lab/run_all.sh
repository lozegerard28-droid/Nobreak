#!/bin/sh
# realr-chain-lab : rejoue toute l'expérience (laboratoire Linux x86_64 seulement).
#   WORK=/tmp/realr-chain-lab sh build.sh   # ~1 min
#   sh run_all.sh                           # ~3 min
#       SQL probes, RC_T (x4), RC_A (x4), RA_capture, P2_real, contrôles (x3),
#       P2 négatif, 6 x 12 répétitions, énumération symbolique des montages.
set -e
cd "$(dirname "$0")"
export WORK=${WORK:-/tmp/realr-chain-lab}
mkdir -p logs out
if [ ! -x "$WORK/sim_realr" ]; then
  sh build.sh
fi
python3 exp_realr.py all > logs/run_all.txt 2>&1
grep -E "^(SQL_|RC_|RA_|P2|REPEAT|ALL)|PASS|FAIL" logs/run_all.txt | grep -v "^#" || true
python3 enum_montages.py > logs/enum_montages.txt 2>&1
tail -8 logs/enum_montages.txt
echo "run_all: done"
