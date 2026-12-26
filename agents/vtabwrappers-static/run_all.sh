#!/bin/sh
# vtabwrappers-static : regenere out/ et verifie les faits (statique seule, aucun appareil).
# Usage : sh run_all.sh   (python : /tmp/nb-ios-venv/bin/python par defaut)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PY:-/tmp/nb-ios-venv/bin/python}
cd "$HERE"
"$PY" scripts/stubs_tables.py > out/stubs_tables.txt
"$PY" scripts/classify.py > out/classify.log
"$PY" scripts/check_all.py
echo "run_all OK"
