#!/bin/sh
# Reproduce the fce5-aop lab experiments (build + run).  Lab only.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/fce5-aop}
export WORK
sh "$HERE/build.sh"
python3 "$HERE/exps.py" halt result sqlexec chain func
