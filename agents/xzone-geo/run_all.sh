#!/bin/sh
# run_all.sh - replay xzone-geo (wave 33): libmalloc source excerpts, static
# checks in iOS 27.3 libsqlite3/libsystem_malloc, XZone variant simulations.
# No iPhone test (directive COM.md d367d03).  Exit 0 expected.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
W=${WORK:-/tmp/xzone-geo/work}
OUT=${MALLOC_OUT:-/tmp/xzone-geo/out}
PY=${PY:-/tmp/nb-ios-venv/bin/python}
LIB=${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib}
MALLOC=${MALLOC:-$OUT/libsystem_malloc.dylib}
mkdir -p "$HERE/logs" "$W" "$W/run"
LOG="$HERE/logs/run_all.txt"
: > "$LOG"
say() { echo "$@"; echo "$@" >> "$LOG"; }

say "== 1. build (build.sh)"
sh "$HERE/build.sh" >> "$LOG" 2>&1

say "== 2. extraits libmalloc (tools/check_sources.py)"
"$PY" "$HERE/tools/check_sources.py" > "$HERE/logs/check_sources.txt" 2>&1 || {
  cat "$HERE/logs/check_sources.txt"; cat "$HERE/logs/check_sources.txt" >> "$LOG"; exit 1; }
cat "$HERE/logs/check_sources.txt" >> "$LOG"

say "== 3. statique 27.3 (tools/check_apple.py)"
if [ ! -f "$MALLOC" ] && [ -x /tmp/ios-sqlite/bin/ipsw ]; then
  for sh in "$HERE/../allocator-273/extract_libsystem_malloc.sh" \
            "$HERE/../../agents/allocator-273/extract_libsystem_malloc.sh"; do
    [ -f "$sh" ] && { bash "$sh" "$OUT" >> "$LOG" 2>&1 || true; break; }
  done
fi
if [ ! -f "$LIB" ]; then
  echo "FAIL libsqlite3 manquant: $LIB" | tee -a "$LOG"; exit 1
fi
LIBSQLITE="$LIB" MALLOC="$MALLOC" "$PY" "$HERE/tools/check_apple.py" \
  > "$HERE/logs/check_apple.txt" 2>&1 || {
  cat "$HERE/logs/check_apple.txt"; cat "$HERE/logs/check_apple.txt" >> "$LOG"; exit 1; }
cat "$HERE/logs/check_apple.txt" >> "$LOG"

say "== 4. labo : VACUUM INTO + variantes d'allocateur (sim_xg)"
run_variant() {
  v=$1; envs=$2
  rm -f "$W/run/$v.db" "$W/run/${v}_out.db"
  "$W/sim_xg" mk "$W/run/$v.db" plain > "$W/run/mk_$v.txt" 2>&1
  env $envs "$W/sim_xg" run "$W/run/$v.db" "$W/run/${v}_out.db" prag \
    > "$HERE/logs/lab_$v.txt" 2>&1
  echo "  $v rc=$?"
}
run_variant base ""
run_variant fifo "NB_XZ_FIFO=1"
run_variant zerooff "NB_XZ_ZERO_OFF=1"
run_variant mag1 "NB_XZ_MAG=1"
run_variant mag8 "NB_XZ_MAG=8"
run_variant mag32 "NB_XZ_MAG=32"
run_variant mag256 "NB_XZ_MAG=256"
run_variant mag512 "NB_XZ_MAG=512"

say "== 5. labo : freevt (DROP TABLE ft -> concat X'79')"
"$W/sim_xg" freevt > "$HERE/logs/freevt_base.txt" 2>&1
NB_XZ_MAG=8 "$W/sim_xg" freevt > "$HERE/logs/freevt_mag8.txt" 2>&1
NB_XZ_ZERO_OFF=1 "$W/sim_xg" freevt > "$HERE/logs/freevt_zerooff.txt" 2>&1
echo "  freevt rc=0"

say "== 6. labo : backtrace du 1er n=72 apres VACUUM (bt_base)"
rm -f "$W/run/bt.db" "$W/run/bt_out.db"
"$W/sim_xg" mk "$W/run/bt.db" plain > /dev/null 2>&1
NB_LOG=1 NB_LOG_MIN=72 NB_BT=1 NB_REPORT=0 "$W/sim_xg" run "$W/run/bt.db" \
  "$W/run/bt_out.db" prag > "$HERE/logs/bt_base.txt" 2>&1
echo "  bt rc=0"

say "== 7. verifications (tools/checks.py)"
SIM_XG="$W/sim_xg" python3 "$HERE/tools/checks.py" > "$HERE/logs/checks.txt" 2>&1 || {
  cat "$HERE/logs/checks.txt"; cat "$HERE/logs/checks.txt" >> "$LOG"; exit 1; }
cat "$HERE/logs/checks.txt" >> "$LOG"
echo "run_all exit=0"
