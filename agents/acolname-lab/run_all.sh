#!/bin/sh
# run_all.sh - rejoue les cas aColName (acolname-lab, vague 29), exit 0.
# Usage : sh run_all.sh    (binaires : $WORK=/tmp/acolname-lab/work ; logs : logs/)
# Labo Linux x86_64 seulement ; aucun test iPhone (directive d367d03).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-/tmp/acolname-lab/work}
LOG="$HERE/logs"
mkdir -p "$LOG"
if [ -z "${NB_RUN_ALL_CHILD:-}" ]; then
  NB_RUN_ALL_CHILD=1 sh "$0" "$@" > "$LOG/run_all.txt" 2>&1
  rc=$?
  cat "$LOG/run_all.txt"
  exit $rc
fi
echo "== 0. build (WORK=$WORK)"
( cd "$HERE" && WORK="$WORK" sh build.sh ) > "$WORK/build_runall.log" 2>&1
rc=$?
echo "  build rc=$rc : $(tail -1 "$WORK/build_runall.log")"
[ "$rc" = 0 ] || { echo "BUILD FAILED"; exit 1; }

echo "== 1. cas aColName (harnais XZone arene : tools/check_hit.py)"
WORK="$WORK" python3 "$HERE/tools/check_hit.py" > "$LOG/check_hit.txt" 2>&1
rc=$?
cat "$LOG/check_hit.txt"
[ "$rc" = 0 ] || { echo "CHECK FAILED"; exit 1; }

# extraits de trace des cas B (hit) et A (controle) pour les logs du depot
grep -E "XZCHUNK id=(17[0-9]) |NBMERGE (start|end)|XZAFTER merge=1|XZARENA tag=overflow|ACOL_" \
  "$WORK/cases/B_tune37.err" 2>/dev/null | head -30 > "$LOG/trace_B_tune37.txt"
grep -E "XZAFTER merge=1|XZARENA tag=overflow|ACOL_|VACUUM main INTO" \
  "$WORK/cases/A_public_params.out" "$WORK/cases/A_public_params.err" 2>/dev/null | head -20 > "$LOG/trace_A_control.txt"
grep -E "XZAFTER merge=1|XZARENA tag=overflow|ACOL_" \
  "$WORK/cases/C_tune39.err" "$WORK/cases/D_noflag.err" 2>/dev/null | head -20 > "$LOG/trace_CD.txt"

echo "== done: ALL OK"
exit 0
