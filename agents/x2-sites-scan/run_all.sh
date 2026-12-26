#!/bin/sh
# Replay the x2-sites-scan static analysis (Linux, read-only inputs).
# Inputs: /tmp/sqllog-static/dsc (39 images), /tmp/nb-ios-sqlite/out/libsqlite3.dylib,
#         agents/universe2/out/auth_div0.tsv, agents/sqllog-static/out/scan_sqllog.tsv,
#         agents/stubs-resolve/out/stub_symbols_all.tsv, /tmp/nb-ios-venv/bin/python (capstone+lief).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
export X2_DSC=${X2_DSC:-/tmp/sqllog-static/dsc}
PY=${PY:-/tmp/nb-ios-venv/bin/python}
"$PY" "$HERE/scripts/analyze_str.py" >/dev/null
"$PY" "$HERE/scripts/scan_x2.py" > "$HERE/out/scan_x2.log"
"$PY" "$HERE/scripts/callee_uses.py" > "$HERE/out/callee_uses.log"
"$PY" "$HERE/scripts/form_c.py"
"$PY" "$HERE/scripts/x01_table.py" >/dev/null
"$PY" "$HERE/scripts/check_cases.py" | tail -2
echo "x2-sites-scan: OK"
