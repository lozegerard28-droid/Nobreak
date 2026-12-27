#!/bin/sh
# disp2-scan - reproduction (statique seule ; aucun test iPhone, directive d367d03).
# Prerequis : /tmp/nb-ios-venv (capstone 5.0.7 + LIEF), /tmp/nb-wave24/dsc (43 images 27.3),
#             agents/universe2/out/auth_div0.tsv. Chemins surchargeables : DISP2_DSC, DISP2_AUTH.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
PY=/tmp/nb-ios-venv/bin/python
[ -x "$PY" ] || PY=python3
mkdir -p "$HERE/out" "$HERE/logs"
"$PY" "$HERE/scan.py" > "$HERE/logs/scan.log" 2> "$HERE/logs/scan.err"
"$PY" "$HERE/summarize.py" > "$HERE/logs/summarize.log" 2>&1
tail -4 "$HERE/logs/scan.log"
tail -3 "$HERE/logs/summarize.log"
echo "run_all: done"
