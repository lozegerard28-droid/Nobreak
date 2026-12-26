#!/bin/sh
# Replay the sql-surface-static static analysis (no device, no emulator).
# Needs: /tmp/nb-ios-venv/bin/python (capstone 5.0.7 + LIEF), libsqlite3.dylib iOS 27.3,
# vanilla 3.54.0 amalgamation in /tmp/nb-sq/sqlite-amalgamation-3540000/.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PY:-/tmp/nb-ios-venv/bin/python}
cd "$HERE"
mkdir -p out /tmp/sql-surface-static
"$PY" scripts/dump_strings.py > /dev/null
"$PY" scripts/funcs_check.py > out/functions_vs_vanilla.txt
"$PY" scripts/funcs_table.py > /dev/null 2>&1 || true
"$PY" scripts/pragmas_table.py > out/pragmas_table.txt
"$PY" scripts/modules_probe.py > out/modules_probe.txt
"$PY" scripts/module_reg.py > out/module_reg.txt
"$PY" scripts/fc_callers.py > out/fc_callers.txt
"$PY" scripts/fc_ops_scan.py > out/fc_ops_scan.txt
"$PY" scripts/stub_callers.py > out/stub_callers.txt
"$PY" scripts/compile_opts.py > out/compile_options.txt
"$PY" scripts/key_disasm.py
# assertions
grep -q "binary names NOT in vanilla tables (Apple additions?): \[\]" out/functions_vs_vanilla.txt
grep -q "binary pragmas: 74, vanilla pragmas: 78" out/pragmas_table.txt
grep -q "total hits: 6" out/fc_ops_scan.txt
echo "run_all OK"
