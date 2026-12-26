#!/bin/sh
# CVE-2026-156329 : tout rejouer (labo 3.54.0/3.55.0 + statique Apple 27.3)
# Prerequis : /tmp/nb-sq/sqlite-amalgamation-{3540000,3550000}, /tmp/nb-ios-sqlite/out/libsqlite3.dylib,
#             /tmp/nb-ios-venv/bin/python (capstone+lief).
set -e
cd "$(dirname "$0")/.."
PY=${PY:-/tmp/nb-ios-venv/bin/python}
export WORK=${WORK:-/tmp/cve156329-check}
sh scripts/build.sh
sh scripts/run_lab.sh > out/run_lab.txt 2>&1 || true
cat out/run_lab.txt
"$PY" scripts/check_apple.py > out/check_apple.txt 2>&1
tail -7 out/check_apple.txt
echo "run_all OK"
