#!/bin/sh
# run_all.sh - verifie la structure du rapport de veille web (sous-agent web-watch-2612, vague 27).
# Aucun test appareil ; aucun acces reseau necessaire. Sortie : logs/run_all.txt ; exit 0 si OK.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
R="$HERE/RAPPORT.md"
mkdir -p "$HERE/logs"
OUT="$HERE/logs/run_all.txt"
: > "$OUT"
fail=0
ck() { # ck <label> <condition-exit-status>
  if [ "$2" -eq 0 ]; then echo "ok   - $1" >> "$OUT"; else echo "FAIL - $1" >> "$OUT"; fail=1; fi
}
[ -s "$R" ]; ck "RAPPORT.md present et non vide" $?

# Sections obligatoires (numeros 0 a 9, titres verifies par mots-cles)
for num in 0 1 2 3 4 5 6 7 8 9; do
  grep -q "^## $num\. " "$R"; ck "section: ## $num." $?
done
for t in "Calif" "Terminus" "CVE-2026-145459" "TrollStore" "Versions iOS" "hotd0g" \
         "SQLite" "Ce que ça change" "Sources"; do
  grep -q "$t" "$R"; ck "titre present: $t" $?
done

# Mots-cles cles attendus (faits de la periode 23-28/12)
for k in "CVE-2026-114015" "CVE-2026-145443" "Private Relay" "24D5036l" "27.2.1" \
         "Revealer-team/Terminus" "acheong08" "fts5MergePrefixLists" "17ca6256" \
         "aColName" "xDel" "paci0" "TrollStore27" "CVE-2023-41991" "OneInstaller" \
         "registerApplicationDictionary" "GestaltX" "MyCERT" "27.3.2" "bêta 2"; do
  grep -qF "$k" "$R"; ck "mot-cle: $k" $?
done

# Sources : nombre d'URL et domaines cles
n=$(grep -o 'https\?://[^ )]*' "$R" | sort -u | wc -l | tr -d ' ')
[ "$n" -ge 40 ]; ck "au moins 40 URL uniques ($n)" $?
for d in "calif.io/research/airdrop" "github.com/Revealer-team/Terminus" \
         "github.com/acheong08/CVE-2026-145459" "support.apple.com/en-us/150281" \
         "cisa.gov/known-exploited-vulnerabilities-catalog" "sqlite.org/bugs/info/2026-12-01T10:50:37Z" \
         "github.com/huami1314/GestaltX/blob/main/CHANGELOG.md" "github.com/opa334/TrollStore/pull/967" \
         "github.com/akshaynexus/OneiOS/pull/523" "nextjailbreak.com/spot-fake-ios-jailbreak-scam-guide"; do
  grep -qF "$d" "$R"; ck "source: $d" $?
done

# Garde-fous de redaction : directive d367d03 + pas de conclusion triomphale
grep -qF "d367d03" "$R"; ck "directive d367d03 citee" $?
grep -qiF "aucun test téléphone" "$R"; ck "mention aucun test telephone" $?
grep -qF "aucun jailbreak public pour A15 / 27.3" "$R"; ck "etat: aucun jailbreak public A15/27.3" $?
grep -qF "Non fiable" "$R"; ck "TrollStore27 qualifie non fiable" $?

echo "----" >> "$OUT"
echo "URL uniques: $n" >> "$OUT"
if [ "$fail" -eq 0 ]; then echo "ALL OK" >> "$OUT"; cat "$OUT"; exit 0; else echo "ECHEC" >> "$OUT"; cat "$OUT"; exit 1; fi
