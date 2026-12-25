#!/bin/sh
# write80-lab: rebuild the lab harness and replay all experiments; outputs in logs/.
# Lab only (Linux x86_64, SQLite 3.54.0 base, simulated XZone, -no-pie). No device.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
export WORK=${WORK:-/tmp/write80-lab}
mkdir -p "$HERE/logs" "$WORK"
sh "$HERE/build.sh" >/dev/null
cd "$HERE"
python3 exp_max.py     2>&1 | tee logs/exp_max.txt
python3 exp_dynmax.py all 2>&1 | tee logs/exp_dynmax.txt
python3 exp_general.py 2>&1 | tee logs/exp_general.txt
python3 exp_framing.py all 2>&1 | tee logs/exp_framing.txt
python3 exp_demo.py    2>&1 | tee logs/exp_demo.txt
echo "logs written in $HERE/logs"
