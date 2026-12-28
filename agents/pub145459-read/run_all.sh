#!/bin/sh
# run_all.sh - rejoue les verifications statiques de pub145459-read (vague 28).
# Prereqs : /tmp/nb-ios-venv/bin/python (capstone 5.0.7 + LIEF 1.0.0),
#           /tmp/nb/ios/libsqlite3.dylib (27.3, sha256 9e269802...),
#           /tmp/nb-sq/sqlite-amalgamation-{3540000,3550000} (optionnel, verif D),
#           agents/universe2/out/auth_div0.tsv (verif C).
# Aucun reseau, aucun test iPhone (directive d367d03).
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PY:-/tmp/nb-ios-venv/bin/python}
LIB=${LIBSQLITE:-/tmp/nb/ios/libsqlite3.dylib}
mkdir -p "$HERE/logs"

if [ ! -x "$PY" ]; then
  echo "python venv introuvable: $PY" >&2
  exit 2
fi
if [ ! -f "$LIB" ]; then
  echo "libsqlite3 27.3 introuvable: $LIB" >&2
  exit 2
fi

LIBSQLITE="$LIB" "$PY" "$HERE/tools/check_27_3.py" > "$HERE/logs/check_27_3.txt" 2>&1
rc=$?
cat "$HERE/logs/check_27_3.txt"
[ "$rc" -eq 0 ] || { echo "check_27_3.py FAIL rc=$rc" >&2; exit "$rc"; }

R="$HERE/RAPPORT.md"
fail=0
for pat in \
  '## 0. Réponse courte' \
  '## 2. La chaîne publique' \
  '## 3. Pourquoi ça marche côté SQLite' \
  '## 4. Statique 27.3' \
  '## 5. Transposition' \
  '## 6. Hypothèses, limites, échecs' \
  '## 7. Pistes concrètes' \
  '17ca6256' \
  "type='index'" \
  '0x19e903e30' \
  '0x19e845a48' \
  '0x69600001804602AC' \
  'blraaz' \
  'trusted_schema' ; do
  if grep -qF -- "$pat" "$R"; then :; else echo "RAPPORT: motif manquant: $pat" >&2; fail=1; fi
done
if [ "$fail" -ne 0 ]; then exit 1; fi

echo "----"
echo "pub145459-read run_all : ALL OK"
exit 0
