#!/bin/sh
# fdwrite-scan (wave 24): static scan of the 4 361 portable signed targets for a
# write helper g(fd, buf, N). Lab/static only: no device test (COM.md d367d03).
# Needs: /tmp/nb-ios-venv/bin/python (capstone 5.0.7 + LIEF) and the 42 dsc images
# in /tmp/nb-wave24/dsc (FDW_DSC overrides the directory). Reproduction of the
# images: ipsw dyld extract <27.3 IPSW URL> <image> --arch arm64e -o <dir>.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${FDW_PY:-/tmp/nb-ios-venv/bin/python}
DSC=${FDW_DSC:-/tmp/nb-wave24/dsc}
cd "$HERE"
mkdir -p logs out
test -d "$DSC" || { echo "missing $DSC (see header)"; exit 2; }
"$PY" scan.py > logs/scan.txt 2>&1
"$PY" names.py > logs/names.txt 2>&1
"$PY" cands.py > logs/cands.txt 2>&1
tail -12 logs/scan.txt
tail -1 logs/cands.txt
echo "run_all: done"
