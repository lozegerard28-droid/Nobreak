#!/bin/sh
# stage2lab: replay the whole step-2 lab demo (lab only, Linux x86_64).
#   WORK=/tmp/stage2lab sh build.sh   # first time (~1 min)
#   sh run_all.sh
set -e
cd "$(dirname "$0")"
python3 exp_stage2.py s2                                  # 1 run, traces NBX2_*/NBXLOG_*
python3 exp_stage2.py s2r --repeat 12                     # 12 runs, marker 0x1122334455667788
python3 exp_stage2.py s2c1 --marker 0xdeadbeefcafebabe    # 64-bit marker, high != 0
python3 exp_stage2.py s2c2 --marker 0x0000000100000002    # high32 = 1, low32 = 2
python3 exp_stage2.py s2c3 --marker 0xfffffffffffffff0    # all high bits set
python3 exp_stage2.py s2n --noslot                        # negative control: munmap slot NOT swapped
python3 exp_stage2.py s2x --control                       # negative control: Halt(11) alone, no write
echo "run_all: done"
