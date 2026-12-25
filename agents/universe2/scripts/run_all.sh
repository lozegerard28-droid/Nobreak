#!/bin/sh
# run_all.sh - reproduce the universe2 analysis (static only).
# Prerequisites (already present in the VM, rebuilt by agents/ios-sqlite/extract_libsqlite3.sh
# and agents/plainptr-scan/fetch_libs.sh):
#   /tmp/nb-ios-venv/bin/python            (capstone 5.0.7 + LIEF)
#   /tmp/nb-ios-sqlite/out/libsqlite3.dylib (27.3, sha256 9e269802...)
#   /tmp/plainptr-scan/dsc/*                (15 dsc images)
#   /tmp/ios-sqlite/bin/ipsw                 (for fetch_extra.sh)
set -e
cd "$(dirname "$0")/.."
PY=/tmp/nb-ios-venv/bin/python
mkdir -p out /tmp/universe2/dsc /tmp/universe2/logs
# 1) optional: extra dsc images (27; +libcorecrypto via the corrected path)
[ -f /tmp/universe2/dsc/Security ] || sh scripts/fetch_extra.sh > /tmp/universe2/fetch.log 2>&1
# 2) portable signed slots (key=IA, addrDiv=0, diversity=0) -> known __text
$PY scripts/scan_signed.py > out/scan_signed.txt
# 3) function-start validation + per-library / family classification + strict exec search
$PY scripts/analyze_universe.py > /dev/null
# 4) any signed pointer (any key/division) to an exec-capable symbol
$PY scripts/scan_exec_any.py > /dev/null
# 5) examples (optional):
#   $PY scripts/verify_callsites.py /tmp/plainptr-scan/dsc/libdispatch.dylib libdispatch.dylib 2
#   $PY scripts/xref_slot.py /tmp/plainptr-scan/dsc/libdispatch.dylib 0x1e54875c8 2
echo "done: out/scan_signed.txt out/universe_summary.txt out/exec_targets_any_div.txt"
