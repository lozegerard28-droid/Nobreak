#!/bin/sh
# sqllog-lab: replay the whole experiment (lab only, Linux x86_64, ~1 min once built).
#   WORK=/tmp/sqllog-lab sh build.sh   # first time (SQLite 3.54.0 amalgam in /tmp/nb-sq)
#   sh run_all.sh
set -e
cd "$(dirname "$0")"
mkdir -p logs
python3 check_all.py
echo "run_all: done"
