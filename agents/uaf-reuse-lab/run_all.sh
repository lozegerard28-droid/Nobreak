#!/bin/sh
# run_all.sh -- uaf-reuse-lab (vague 25) : rejoue tout et sort 0 si les resultats
# attendus sont retrouves. Labo Linux x86_64 + statique/version 3.53.0 ;
# aucun test iPhone (directive d367d03).
# Prerequis : amalgames 3.53.0/3.54.0/3.55.0 dans $AMAL (defaut /tmp/nb-sq), gcc, python3.
# Usage : sh run_all.sh        (WORK surchargeable, defaut /tmp/uaf-reuse-lab)
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/uaf-reuse-lab}
mkdir -p "$W"
WORK="$W" sh "$HERE/build.sh" > "$W/build.log" 2>&1 || { cat "$W/build.log"; exit 1; }
WORK="$W" sh "$HERE/mkdbs.sh" > "$W/mkdbs.log" 2>&1
sha256sum "$W/o1.db" | grep -q "76b724966d6e93e7a35df3707cc72a0828657898ffc8d2fb7f0869c77e6b7735" \
  || { echo "o1.db sha256 inattendu"; exit 1; }
{ echo "# mkdbs.sh (3.53.0)"; cat "$W/mkdbs.log"; echo "# sha256"; sha256sum "$W"/o1.db "$W"/ai.db "$W"/o1_fts5.db "$W"/o1_fts4.db; } > "$HERE/logs/mkdbs.txt"
cp "$W/build.log" "$HERE/logs/build.txt" 2>/dev/null || true
WORK="$W" python3 "$HERE/exp.py" > "$W/exp.out" 2> "$W/exp.err" || { cat "$W/exp.err"; exit 1; }
cp "$W/exp.out" "$HERE/logs/summary.txt"
tail -12 "$HERE/logs/summary.txt"
echo "run_all: OK"
