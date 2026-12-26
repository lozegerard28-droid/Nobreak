#!/bin/sh
# xlog3 — reproduction complete (statique seule, aucun test iPhone).
# Prerequis : /tmp/nb-ios-sqlite/out/libsqlite3.dylib (sha256 9e269802..., cf.
# agents/ios-sqlite/extract_libsqlite3.sh), /tmp/nb-ios-venv (capstone 5.0.7 + lief),
# /tmp/xlog3/dsc (38 images ; sinon lancer scripts/fetch_imgs.sh avec ipsw).
# Usage : cd Nobreak/agents/xlog3 && PY=/tmp/nb-ios-venv/bin/python sh run_all.sh
set -e
PY=${PY:-/tmp/nb-ios-venv/bin/python}
cd "$(dirname "$0")/../.."      # racine Nobreak (les scripts utilisent des chemins relatifs)
D=agents/xlog3
if [ ! -d /tmp/xlog3/dsc ] || [ "$(ls /tmp/xlog3/dsc 2>/dev/null | wc -l)" -lt 38 ]; then
  echo "[!] /tmp/xlog3/dsc incomplet : extraction des images (~2 min)..."
  sh $D/scripts/fetch_imgs.sh || true
fi
[ -f /tmp/nb-ios-sqlite/out/libsqlite3.dylib ] || { echo "dylib 27.3 manquante (/tmp/nb-ios-sqlite/out)"; exit 1; }
$PY $D/scripts/gshape_scan.py  > /tmp/xlog3/gshape_scan.log
$PY $D/scripts/slot_calls2.py  > /tmp/xlog3/slot_calls2.log
$PY $D/scripts/check_xlog3.py  > $D/out/xlog3_check.txt
$PY $D/scripts/shape_check.py  > $D/out/shape_check.txt
echo "---- out/xlog3_check.txt : $(tail -1 $D/out/xlog3_check.txt)"
echo "---- out/shape_check.txt : $(tail -1 $D/out/shape_check.txt)"
echo "OK xlog3"
