#!/bin/sh
# xlog-lab: replay the whole experiment (lab only, Linux x86_64, ~1 min once built).
#   WORK=/tmp/xlog-lab sh build.sh   # first time
#   sh run_all.sh
set -e
cd "$(dirname "$0")"
python3 exp_xlog.py x1                              # 1 run, traces NBXLOG_* (short variant)
python3 exp_xlog.py xf0 --full                      # 1 run, full 10-dword variant
python3 exp_xlog.py xr --repeat 12                  # 12 runs, short variant (17 slots)
python3 exp_xlog.py xf --full --repeat 12           # 12 runs, full variant (20 slots)
python3 exp_xlog.py xc1 --arg 0xcafebabe12345678    # 64-bit arg chosen (high != 0)
python3 exp_xlog.py xc2 --arg 0x0000000100000002    # 64-bit arg, high32 = 1
python3 exp_xlog.py xc3 --arg 0xfffffffffffffff0    # 64-bit arg, all high bits set
python3 exp_xlog.py ctrl --control                  # negative control: Halt(11) alone, no write
echo "run_all: done"
