#!/bin/sh
# temp-hijack-lab : rejoue toutes les experiences (labo Linux seulement).
#   WORK=/tmp/temp-hijack-lab sh build.sh   # ~3 min : sim_temp, tprobe, LD_PRELOAD
#   sh run_all.sh                           # ~40 s : 30 verifications
set -e
cd "$(dirname "$0")"
mkdir -p logs
python3 check_all.py > /tmp/temp-hijack-lab/check_all.out 2>&1 || { cat /tmp/temp-hijack-lab/check_all.out; exit 1; }
grep -v '^built ' /tmp/temp-hijack-lab/check_all.out
echo "run_all: done"
