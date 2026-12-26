#!/bin/sh
# ret-store-scan : scan statique de l'univers signe 27.3 (auth_div0.tsv) a la recherche de
# dispatcheurs qui stockent la valeur de retour d'un appel signe ; puis verification.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PY:-/tmp/nb-ios-venv/bin/python}
DSC=${RS_DSC:-/tmp/sqllog-static/dsc}
if [ ! -f "$DSC/libcorecrypto.dylib" ]; then
  echo "missing dsc dir $DSC (set RS_DSC)" >&2
  exit 2
fi
export RS_DSC="$DSC"
mkdir -p "$HERE/out"
"$PY" "$HERE/scripts/scan_retstore.py"
"$PY" "$HERE/check_all.py"
