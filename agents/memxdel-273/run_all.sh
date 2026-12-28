#!/bin/sh
# run_all.sh - rejoue les verifications statiques de memxdel-273 (exit 0 = tout OK).
# Prereqs : /tmp/nb-ios-venv (capstone 5.0.7 + LIEF), /tmp/nb/ios/libsqlite3.dylib (27.3,
# sha256 9e269802...), /tmp/nb-sq/sqlite-amalgamation-3540000, gcc.
# Aucun test iPhone (directive d367d03) ; statique + labo Linux seulement.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PY:-/tmp/nb-ios-venv/bin/python}
LIB=${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib}
W=${WORK:-/tmp/memxdel-273}
mkdir -p "$HERE/logs" "$W"
LOG="$HERE/logs/run_all.txt"
: > "$LOG"
say() { echo "$@" | tee -a "$LOG"; }
fail=0

[ -f "$LIB" ] || { say "FAIL libsqlite3 manquant: $LIB"; exit 1; }

say "== 1. Mem vanilla 3.54.0 (mem_layout)"
sh "$HERE/build.sh" >>"$LOG" 2>&1
OUT=$("$W/mem_layout")
echo "$OUT" >> "$LOG"
echo "$OUT" | grep -q '^sizeof(Mem)=56$' || { say "FAIL sizeof(Mem) vanilla != 56"; fail=1; }
echo "$OUT" | grep -q 'xDel=48' || { say "FAIL xDel vanilla != 48"; fail=1; }
[ $fail -eq 0 ] && say "ok   vanilla: sizeof(Mem)=56, xDel=+0x30"

say "== 2. sites d'appel Mem.xDel dans libsqlite3 27.3 (find_xdel_sites.py)"
"$PY" "$HERE/tools/find_xdel_sites.py" "$HERE/logs/xdel_exact.tsv" > "$W/find.out" 2>>"$LOG"
cat "$W/find.out" >> "$LOG"
N=$(awk -F'\t' 'NR>1 && $8 ~ /Mem.z/' "$HERE/logs/xdel_exact.tsv" | wc -l)
[ "$N" -eq 2 ] || { say "FAIL: $N sites Mem.z attendus 2"; fail=1; }
awk -F'\t' 'NR>1 && $8 ~ /Mem.z/ {print $3}' "$HERE/logs/xdel_exact.tsv" | sort > "$W/sites.txt"
printf '0x19e7bdf7c\n0x19e845a48\n' | sort > "$W/sites.exp"
if diff -u "$W/sites.exp" "$W/sites.txt" >> "$LOG"; then say "ok   2 sites xDel: 0x19e7bdf7c (sqlite3VdbeMemGrow), 0x19e845a48 (release helper)"; else say "FAIL sites"; fail=1; fi

say "== 3. layout Mem Apple 27.3, aColName 640, PAC blraaz (check_apple.py)"
if "$PY" "$HERE/tools/check_apple.py" > "$W/apple.out" 2>&1; then
  grep -E '^checks:|^aColName' "$W/apple.out" >> "$LOG"
  say "ok   check_apple.py exit 0"
else
  cat "$W/apple.out" >> "$LOG"; say "FAIL check_apple.py"; fail=1
fi

say "== 4. univers signe copiable (check_universe.py)"
if "$PY" "$HERE/tools/check_universe.py" > "$W/universe.out" 2>&1; then
  grep -E '^universe:|^checks:|aSyscall\.(unlink|rmdir|mkdir|open )' "$W/universe.out" >> "$LOG"
  say "ok   check_universe.py exit 0"
else
  cat "$W/universe.out" >> "$LOG"; say "FAIL check_universe.py"; fail=1
fi

[ $fail -eq 0 ] && say "== ALL OK" || say "== FAILURES: $fail"
exit $fail
