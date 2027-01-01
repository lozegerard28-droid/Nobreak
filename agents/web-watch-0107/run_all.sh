#!/bin/sh
# run_all.sh - verifie la structure du rapport de veille web (sous-agent web-watch-0107, vague 33).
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

# Mots-cles cles attendus (faits du 01/01/2027)
for k in "27.3.1" "24C101" "27.3.2" "27.4 bêta 2" "24D5036l" "27.2.1" "libsqlite3" \
         "d0wnp0ur" "CVE-2026-132519" "CVE-2026-113897" "sl0pra1n" \
         "CVE-2026-145459" "acheong08" "tc4dy" "MobileBackupFix" "BackupAgent2" "paci0" \
         "Terminus" "SPTM" "TrollStore" "hotd0g" "GestaltX" "Cyanide" "Penumbra" \
         "Liter8" "Facet" "24C69" "24B156" \
         "CVE-2026-152923" "CVE-2026-161338" "CVE-2026-161339" "CVE-2026-162305" \
         "CVE-2026-162306" "CVE-2026-162307" "CVE-2026-162312" "CVE-2026-162672" \
         "CVE-2026-162442" "3.55.0" "3.55.1" "tabIsReadOnly" "DBCONFIG_DEFENSIVE" \
         "d0wnp0ur.com" "BOD 26-04"; do
  grep -qF "$k" "$R"; ck "mot-cle: $k" $?
done

# Garde-fous de redaction
grep -qF "d367d03" "$R"; ck "directive d367d03 citee" $?
grep -qF "aucun test téléphone" "$R"; ck "mention aucun test telephone" $?
grep -qF "aucun jailbreak public pour 27.3.1" "$R"; ck "etat: aucun jailbreak public 27.3.1" $?
grep -qF "iOS 27.x explicitement non supporté" "$R"; ck "TrollStore: iOS 27.x non supporte" $?
grep -qF "non vérifiée" "$R"; ck "revendication iCloud marquee non verifiee" $?
grep -qF "expérimentaux, jamais bootés" "$R"; ck "Liter8: profils 27.3.1 experimentaux" $?

# Sources : nombre d'URL et domaines cles
n=$(grep -o 'https\?://[^ )]*' "$R" | sort -u | wc -l | tr -d ' ')
[ "$n" -ge 35 ]; ck "au moins 35 URL uniques ($n)" $?
for d in "developer.apple.com/news/releases" "support.apple.com/en-us/100100" \
         "github.com/acheong08/CVE-2026-145459" "api.github.com/repos/acheong08/CVE-2026-145459/commits" \
         "github.com/Revealer-team/Terminus/pull/68" "github.com/Revealer-team/Terminus/pull/69" \
         "github.com/Xplo8E/Liter8/releases/tag/v0.4.2" "github.com/huami1314/Facet/blob/v0.4.12/CHANGELOG.md" \
         "github.com/opa334/TrollStore" "www.cve.org/CVERecord?id=CVE-2026-162672" \
         "github.com/sqlite/sqlite/commit/d2708a67f8a10270ad563b2f21933a4caf580bcb" \
         "www.sqlite.org/releaselog/current.html" "iverify.com/blog/attackers-build-d0wnp0ur-ios-27-exploit-kit" \
         "blog.report-uri.com/discovering-d0wnp0ur-a-new-ios-27-exploit-kit-in-the-wild" \
         "github.com/Ping-2o/duper-cves/blob/main/27_3_1_24C101_mobilebackup_145459/91_mobilebackup_145459.md"; do
  grep -qF "$d" "$R"; ck "source: $d" $?
done

# Le marqueur de travail ne doit pas rester
grep -qF "<!-- SUITE -->" "$R"; [ $? -ne 0 ]; ck "pas de marqueur de travail restant" $?

echo "----" >> "$OUT"
echo "URL uniques: $n" >> "$OUT"
if [ "$fail" -eq 0 ]; then echo "ALL OK" >> "$OUT"; cat "$OUT"; exit 0; else echo "ECHEC" >> "$OUT"; cat "$OUT"; exit 1; fi
