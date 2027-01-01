#!/bin/sh
# run_all.sh - replay fst5config-273 (static 27.3 + lab Linux x86_64; no iPhone
# test, directive COM.md d367d03). Prereqs: gcc, python3, /tmp/nb-ios-venv
# (capstone 5.0.7 + LIEF), /tmp/nb/ios/libsqlite3.dylib (27.3, sha256 9e269802...),
# /tmp/nb-sq/sqlite-amalgamation-3540000 (or build.sh downloads it).
# Exit 0 expected.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PY:-/tmp/nb-ios-venv/bin/python}
LIB=${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib}
W=${WORK:-/tmp/fst5config-273/work}
mkdir -p "$HERE/logs" "$W"
LOG="$HERE/logs/run_all.txt"
: > "$LOG"
say() { echo "$@"; echo "$@" >> "$LOG"; }

if [ ! -f "$LIB" ]; then
  echo "FAIL libsqlite3 manquant: $LIB" | tee -a "$LOG"; exit 1
fi

say "== 1. build (build.sh)"
sh "$HERE/build.sh" >> "$LOG" 2>&1

say "== 2. layout vanilla 3.54.0 (tools/vanilla_layout.c)"
"$W/vanilla_layout" > "$HERE/logs/vanilla_layout.txt"
cat "$HERE/logs/vanilla_layout.txt" >> "$LOG"
grep -c '^VAN ' "$HERE/logs/vanilla_layout.txt" | sed 's/^/VAN lines: /' >> "$LOG"

say "== 3. statique libsqlite3 27.3 (tools/check_apple.py)"
if LIBSQLITE="$LIB" "$PY" "$HERE/tools/check_apple.py" > "$HERE/logs/check_apple.txt" 2>&1; then
  cat "$HERE/logs/check_apple.txt" >> "$LOG"
  grep -E '^checks:' "$HERE/logs/check_apple.txt"
else
  cat "$HERE/logs/check_apple.txt"; cat "$HERE/logs/check_apple.txt" >> "$LOG"; exit 1
fi

say "== 4. labo : VACUUM INTO OK, trigger concat, pragmas Apple sur la copie (sim_fc)"
rm -f "$W/fc_plain.db" "$W/fc_plain_out.db"
"$W/sim_fc" mk "$W/fc_plain.db" plain > "$W/mk_plain.txt" 2>&1
"$W/sim_fc" run "$W/fc_plain.db" "$W/fc_plain_out.db" prag > "$HERE/logs/lab_plain.txt" 2>&1
cat "$HERE/logs/lab_plain.txt" >> "$LOG"

say "== 5. labo : VACUUM INTO en erreur (RAISE ABORT) : meme ordre (sim_fc)"
rm -f "$W/fc_raise.db" "$W/fc_raise_out.db"
"$W/sim_fc" mk "$W/fc_raise.db" raise > "$W/mk_raise.txt" 2>&1
"$W/sim_fc" run "$W/fc_raise.db" "$W/fc_raise_out.db" prag > "$HERE/logs/lab_raise.txt" 2>&1
cat "$HERE/logs/lab_raise.txt" >> "$LOG"

say "== 6. labo : DROP TABLE ft -> free(vtab) -> concat(X'79') sur la meme connexion (sim_fc freevt)"
"$W/sim_fc" freevt > "$HERE/logs/lab_freevt.txt" 2>&1
cat "$HERE/logs/lab_freevt.txt" >> "$LOG"

say "== 7. labo : pragma_* TVF (writable_schema('RESET') refuse) (sim_fc probe)"
"$W/sim_fc" probe > "$HERE/logs/probe_pragma.txt" 2>&1
cat "$HERE/logs/probe_pragma.txt" >> "$LOG"

say "== 8. verifications (tools/checks.py)"
if python3 "$HERE/tools/checks.py" > "$W/checks.out" 2>&1; then
  cat "$W/checks.out"; cat "$W/checks.out" >> "$LOG"
else
  cat "$W/checks.out"; cat "$W/checks.out" >> "$LOG"; exit 1
fi
echo "run_all exit=0"
