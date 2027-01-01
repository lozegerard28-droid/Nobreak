#!/bin/sh
# run_all.sh - verifie la structure du rapport de veille web (sous-agent web-watch-0101, vague 32).
# Aucun test appareil ; aucun acces reseau necessaire. Sortie : logs/run_all.txt ; exit 0 si OK.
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

# Sections obligatoires (numeros 0 a 9)
for num in 0 1 2 3 4 5 6 7 8 9; do
  grep -q "^## $num\. " "$R"; ck "section: ## $num." $?
done

# Mots-cles cles attendus (faits du 29/12/2026 au 01/01/2027)
for k in "d0wnp0ur" "CVE-2026-132519" "CVE-2026-113897" "sl0pra1n" "CVE-2026-145459" \
         "acheong08" "WEAPONIZATION" "tc4dy" "joomo-enterprises" "iCrazeiOS" \
         "24C101" "24D5036l" "27.3.2" "27.2.1" "libsqlite3" "xnu-13432.62.1" \
         "Terminus" "SPTM" "Cyanide" "Penumbra" "TrollStore" "hotd0g" "GestaltX" \
         "CVE-2026-152923" "CVE-2026-161338" "CVE-2026-161339" "CVE-2026-162305" \
         "CVE-2026-162306" "CVE-2026-162307" "CVE-2026-162312" "3.55.0" "3.55.1" \
         "BackupAgent2" "aColName" "paci0" "BOD 26-04" "d0wnp0ur.com"; do
  grep -qF "$k" "$R"; ck "mot-cle: $k" $?
done

# Garde-fous de redaction : directive d367d03, pas de conclusion triomphale
grep -qF "d367d03" "$R"; ck "directive d367d03 citee" $?
grep -qF "aucun test téléphone" "$R"; ck "mention aucun test telephone" $?
grep -qF "aucun jailbreak public pour 27.3.1" "$R"; ck "etat: aucun jailbreak public 27.3.1" $?
grep -qF "iOS 27.x explicitement non supporté" "$R"; ck "TrollStore: iOS 27.x non supporte" $?
grep -qF "non vérifié" "$R"; ck "revendication iCloud marquee non verifiee" $?

# Sources : nombre d'URL et domaines cles
n=$(grep -o 'https\?://[^ )]*' "$R" | sort -u | wc -l | tr -d ' ')
[ "$n" -ge 40 ]; ck "au moins 40 URL uniques ($n)" $?
for d in "support.apple.com/en-us/150281" "cisa.gov/known-exploited-vulnerabilities-catalog" \
         "github.com/acheong08/CVE-2026-145459" "blog.report-uri.com/discovering-d0wnp0ur" \
         "iverify.com/blog/attackers-build-d0wnp0ur-ios-27-exploit-kit" \
         "github.com/Revealer-team/Terminus/pull/66" "sqlite.org/chronology.html" \
         "onejailbreak.com/blog/ios-27-3-1-update" "github.com/3j27/sl0pra1n" \
         "github.com/joomo-enterprises/ios-cve-2026-145459"; do
  grep -qF "$d" "$R"; ck "source: $d" $?
done

# Le marqueur de travail ne doit pas rester
grep -qF "<!-- SUITE -->" "$R"; [ $? -ne 0 ]; ck "pas de marqueur de travail restant" $?

echo "----" >> "$OUT"
echo "URL uniques: $n" >> "$OUT"
if [ "$fail" -eq 0 ]; then echo "ALL OK" >> "$OUT"; cat "$OUT"; exit 0; else echo "ECHEC" >> "$OUT"; cat "$OUT"; exit 1; fi
