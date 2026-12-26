#!/bin/sh
# Reproduit l'analyse xfc-scan (statique, libsqlite3 27.3 sha256 9e269802...).
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PY:-/tmp/nb-ios-venv/bin/python}
[ -f /tmp/nb-ios-sqlite/out/libsqlite3.dylib ] || { echo "missing /tmp/nb-ios-sqlite/out/libsqlite3.dylib (see agents/ios-sqlite/extract_libsqlite3.sh)"; exit 1; }
OUT="$HERE/../out"
$PY "$HERE/step1_switch.py" > "$OUT/switch_table.txt"
$PY "$HERE/step2_cfg.py"
$PY "$HERE/ops_table.py"
for a in 19e834db0 19e836148 19e834af0 19e834c28 19e8371e8 19e8343f0 19e834538 19e834784 19e8354d0 19e800730 19e800b18 19e8025d8; do
  $PY "$HERE/dis_func.py" 0x$a > "$OUT/f_$a.txt"
done
$PY "$HERE/dis_func.py" 0x19e833a00 0x19e832ff8 0x19e80659c > "$OUT/f_helpers.txt"
echo "run_all OK"
