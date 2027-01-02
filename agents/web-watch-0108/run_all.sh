#!/bin/sh
# run_all.sh - verifie la structure du rapport de veille web (sous-agent web-watch-0108, vague 34).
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

# Mots-cles cles attendus (faits du 02/01/2027)
for k in "27.3.1" "24C101" "27.3.2" "27.4 bêta 2" "24D5036l" "27.2.1" "libsqlite3" \
         "d0wnp0ur" "CVE-2026-132519" "sl0pra1n" \
         "CVE-2026-145459" "acheong08" "tc4dy" "BackupAgent2" "paci0" \
         "Terminus" "SPTM" "TrollStore" "hotd0g" "GestaltX" "Cyanide" "Penumbra" \
         "Liter8" "Facet" "24C69" "24B156" \
         "CVE-2026-162672" "CVE-2026-162442" "CVE-2026-162312" \
         "3.55.0" "3.55.1" "tabIsReadOnly" "DBCONFIG_DEFENSIVE" "sqlite3ReadOnlyShadowTables" \
         "nVdbeExec" "delete.c" "d2708a67f8a1" "072c06af7c7b17bb5" "shadowname.test" \
         "KEV"; do
  grep -qF "$k" "$R"; ck "mot-cle: $k" $?
done

# Details nouveaux de la vague 34 (Beta 12, correctif 162672, trunk 01/01)
for k in "2.0.14" "beta-12" "beta-12-dynamic-diag" "6d55f501ce" "244f8b4e29" \
         "3fa90598ae" "f9884ece39" "78a6e01939" "9e269802" "api.ipsw.me" \
         "Ostorlab" "aucune PR #70 orientée 27.3" "merged: false"; do
  grep -qF "$k" "$R"; ck "nouveaute: $k" $?
done

# Garde-fous de redaction
grep -qF "d367d03" "$R"; ck "directive d367d03 citee" $?
grep -qF "aucun test téléphone" "$R"; ck "mention aucun test telephone" $?
grep -qF "ucun jailbreak public pour 27.3.1" "$R"; ck "etat: aucun jailbreak public 27.3.1" $?
grep -qF "iOS 27.x explicitement non supporté" "$R"; ck "TrollStore: iOS 27.x non supporte" $?
grep -qF "non vérifiée" "$R"; ck "revendication iCloud marquee non verifiee" $?
grep -qF "expérimentaux, jamais bootés" "$R"; ck "Liter8: profils 27.3.1 experimentaux" $?
grep -qF "trunk" "$R"; ck "correctifs trunk seulement mentionnes" $?

# Sources : nombre d'URL et domaines cles
n=$(grep -o 'https\?://[^ )]*' "$R" | sort -u | wc -l | tr -d ' ')
[ "$n" -ge 45 ]; ck "au moins 45 URL uniques ($n)" $?
for d in "developer.apple.com/news/releases" "support.apple.com/en-us/100100" \
         "api.ipsw.me/v4/device/iPhone14,2?type=ipsw" \
         "sqlite.org/bugs/forumpost/ef72949a5d" \
         "github.com/sqlite/sqlite/commit/d2708a67f8a10270ad563b2f21933a4caf580bcb" \
         "github.com/sqlite/sqlite/commit/d2708a67f8a10270ad563b2f21933a4caf580bcb.diff" \
         "sqlite.org/src/info/072c06af7c7b17bb5" "sqlite.org/src/timeline?y=ci&n=25" \
         "www.cve.org/CVERecord?id=CVE-2026-162672" "www.cve.org/CVERecord?id=CVE-2026-162442" \
         "www.cve.org/CVERecord?id=CVE-2026-162312" "www.sqlite.org/changes.html" \
         "github.com/acheong08/CVE-2026-145459" \
         "api.github.com/repos/acheong08/CVE-2026-145459/commits" \
         "github.com/Revealer-team/Terminus/pull/69" \
         "api.github.com/repos/Revealer-team/Terminus/pulls/69" \
         "github.com/kolbicz/Cyanide-terminus/releases/tag/beta-12" \
         "github.com/kolbicz/Cyanide-terminus/releases/tag/beta-12-dynamic-diag" \
         "github.com/Xplo8E/Liter8/releases/tag/v0.4.2" \
         "github.com/huami1314/Facet/releases/tag/v0.4.12" \
         "github.com/opa334/TrollStore" \
         "blog.ostorlab.co/ios-27-safari-exploit-kit-d0wnp0ur-cve-2026-132519.html" \
         "securityaffairs.com/207043" \
         "iverify.com/blog/attackers-build-d0wnp0ur-ios-27-exploit-kit"; do
  grep -qF "$d" "$R"; ck "source: $d" $?
done

echo "----" >> "$OUT"
echo "URL uniques: $n" >> "$OUT"
if [ "$fail" -eq 0 ]; then echo "ALL OK" >> "$OUT"; cat "$OUT"; exit 0; else echo "ECHEC" >> "$OUT"; cat "$OUT"; exit 1; fi
