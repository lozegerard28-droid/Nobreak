#!/bin/sh
# run_lab.sh - passe les 8 PoC du second rapport du 01/12/2026 sur 3.54.0 ASan
# (source du fork Apple 27.3) et 3.55.0 ASan (corrige), et resume.
# Usage : sh tools/run_lab.sh [logs_dir]
set -u
HERE=$(cd "$(dirname "$0")/.." && pwd)
W=${WORK:-/tmp/report-1102}
OUT=${1:-$HERE/logs}
mkdir -p "$OUT"
ASAN_OPTIONS="detect_leaks=0:abort_on_error=0:halt_on_error=1"
export ASAN_OPTIONS
SUM="$OUT/lab_matrix.txt"
: > "$SUM"
for poc in issue1 issue2a issue2b issue3 issue4 issue5a issue5b issue6; do
  f="$HERE/pocs/$poc.sql"
  for b in 354 355; do
    bin="$W/sq$b""_asan"
    err="$OUT/${poc}_$b.err"
    out="$OUT/${poc}_$b.out"
    timeout 60 "$bin" < "$f" > "$out" 2> "$err"
    rc=$?
    first=$(grep -m1 -E "ERROR: AddressSanitizer|SUMMARY: AddressSanitizer|runtime error|SEGV|stack-overflow" "$err" || true)
    [ -z "$first" ] && first=$(grep -m1 -E "Runtime error" "$err" || true)
    [ -z "$first" ] && first=$(head -1 "$err" | cut -c1-120)
    printf '%-8s %s rc=%-3s %s\n' "$poc" "$b" "$rc" "${first:-<clean>}" >> "$SUM"
  done
done
cat "$SUM"
