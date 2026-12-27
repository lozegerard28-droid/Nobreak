#!/bin/sh
# ro-sql-lab : rejoue toute l'experience (laboratoire Linux x86_64 seulement).
#   WORK=/tmp/ro-sql-lab sh build.sh   # ~1 min
#   sh run_all.sh                      # ~2 min : rodata, catalogue 14 chaines,
#       chaines completes RC_T/RC_A (20 opcodes) + garde (21 opcodes), controles,
#       4 x 12 repetitions.
set -e
cd "$(dirname "$0")"
export WORK=${WORK:-/tmp/ro-sql-lab}
mkdir -p logs
if [ ! -x "$WORK/sim_rosql" ]; then
  sh build.sh
fi
python3 exp_rosql.py rodata > logs/rodata.txt 2>&1
grep -E "^(  ro|rodata|RO strings)" logs/rodata.txt | tail -4
python3 exp_rosql.py cat > logs/cat.txt 2>&1
grep "^ROCAT" logs/cat.txt
python3 exp_rosql.py RC > logs/rc.txt 2>&1
grep -E "^(RO_|ALL)" logs/rc.txt
python3 exp_rosql.py ctrl > logs/ctrl.txt 2>&1
grep -E "^(RO_|PASS|FAIL)" logs/ctrl.txt
python3 exp_rosql.py rep > logs/rep.txt 2>&1
grep -E "^(REPEAT|REPEATS)" logs/rep.txt
echo "run_all: done"
