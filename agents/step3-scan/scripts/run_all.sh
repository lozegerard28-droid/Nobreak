#!/bin/bash
# run_all.sh - reproduce the step3-scan pass (static only, no device).
# Needs: /tmp/ios-sqlite/bin/ipsw (v3.1.763), /tmp/nb-ios-venv (capstone 5.0.7 + lief),
#        /tmp/nb-ios-sqlite/out/libsqlite3.dylib (27.3 24C69), network for the dsc images.
set -e
cd "$(dirname "$0")/.."
PY=/tmp/nb-ios-venv/bin/python
if [ ! -f /tmp/nb-ios-sqlite/out/libsqlite3.dylib ]; then
  bash ../ios-sqlite/extract_libsqlite3.sh /tmp/nb-ios-sqlite/out
fi
if [ ! -x "$PY" ]; then
  python3 -m venv /tmp/nb-ios-venv
  /tmp/nb-ios-venv/bin/pip install -q capstone==5.0.7 lief
fi
mkdir -p out /tmp/step3-scan/dsc /tmp/step3-scan/logs
bash scripts/fetch_images.sh > /tmp/step3-scan/fetch.log 2>&1
grep -c '^ok ' /tmp/step3-scan/fetch.log || true
$PY scripts/scan.py
python3 scripts/analyze.py
echo "done: out/scan_all.tsv out/calls_3v.tsv out/calls_2v.tsv out/stores.tsv out/top3plus.txt out/top2plus.txt out/direct_writes.txt out/summary.txt"
