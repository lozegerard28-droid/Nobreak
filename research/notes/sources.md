# Sources consultées — 21–22/12/2026 (sessions 1 à 11)

## Primaire (Apple)

- About the security content of iOS 27.3 and iPadOS 27.3 — https://support.apple.com/en-us/150141
- About the security content of iOS 27.3.1 and iPadOS 27.3.1 (21/12/2026) — https://support.apple.com/en-us/150281
- Apple Developer, releases (iOS 27.3.1 24C101, 21/12/2026 ; iOS 27.4 bêta 1, 15/12/2026) — https://developer.apple.com/news/releases/
- Operating system integrity (Platform Security) — https://support.apple.com/guide/security/operating-system-integrity-sec8b776536b/web
- Apple SoC security (tableau des protections par puce) — https://support.apple.com/guide/security/apple-soc-security-sec87716a080/web
- CVE-2026-145402 (cve.org) — https://www.cve.org/CVERecord?id=CVE-2026-145402
- CVE-2026-145396 (cve.org) — https://www.cve.org/CVERecord?id=CVE-2026-145396
- api.ipsw.me, iPhone 13 Pro (signature 27.3.1 et 27.3 ; 27.2.1 plus signé au 22/12 ; URL des IPSW) — https://api.ipsw.me/v4/device/iPhone14,2?type=ipsw

## Dépôts et code

- Dopamine (opa334) — https://github.com/opa334/Dopamine (clone local `upstream/Dopamine`)
- momentarius (staturnzz, TheRealClarity, MIT) — https://github.com/staturnzz/momentarius
- hotd0g (lostfnm / Simon Münch, GPL-3.0) — https://github.com/lostfnm/hotd0g
- Titan (alfiecg24) — https://github.com/alfiecg24/Titan
- vphone-cli (Lakr233, MIT) — https://github.com/Lakr233/vphone-cli
- WQFiles (Kolbicz) — https://github.com/kolbicz/WQFiles
- WQFiles, rapport hotd0g sur iOS 27.3 (24C69) — https://github.com/kolbicz/WQFiles/issues/104
- blacktop/ipsw-diffs — https://github.com/blacktop/ipsw-diffs

## Analyses tierces `[non vérifié]`

- Ping-2o/duper-cves — diff CVE 27.2 → 27.3 (noyau, Secure Exclaves, etc.) — https://github.com/Ping-2o/duper-cves
- abit-foggy/stpm-ios27-0-beta4 — SPTM 27.0 bêta 4, GXF, `sptm_retype`, correctifs 27.2 bêta 3 — https://github.com/abit-foggy/stpm-ios27-0-beta4
- IvanIVGrozny/iOS27.0.1-SPTM-Research — course TLB dans SPTM (27.2 bêta 1 → bêta 3) — https://github.com/IvanIVGrozny/iOS27.0.1-SPTM-Research
- lqvp/cider27_fixed, `SPTM-MIE-27.2.md` — SPTM / MIE 27.2, Titan, pistes — https://github.com/lqvp/cider27_fixed/blob/a4565d4ffb2df1c5675c189c15c477e6b73a9f6a/docs/SPTM-MIE-27.2.md
- AzozzALFiras/iOS-Research — diff SPTM 27.0.1 / 27.2 / 27.3 bêta — https://github.com/AzozzALFiras/iOS-Research
- reyyanbereka2010-dotcom/sptm-dart-diff — SPTM / DART TOCTOU (27.0.1 → 27.2) — https://github.com/reyyanbereka2010-dotcom/sptm-dart-diff
- Rapport SPTM 27.2 de `murk-sus/natsuk1` — https://github.com/murk-sus/natsuk1/blob/main/reports/SPTM_27.2_TTBAT_2026-11-04.md
- Statut de recherche `AzozzALFiras/iOS-Research` — https://github.com/AzozzALFiras/iOS-Research/blob/main/STATUS.md

## Conférence

- Diapositives POC 2026 « iOS Jailbreaking: From P(PL)ast to PreS(PTM)ent », Lars Fröder — https://powerofcommunity.net/uploads/2026/slides/2571ef7659fc95df.pdf (copie locale `docs/ppl-to-sptm.pdf` et texte extrait)
- Talk Momentarius à POC 2026 — https://powerofcommunity.net/talk/2026/clarity-staturnz

## Presse et suivi (secondaire)

- Next Jailbreak : statut 27.3 — https://nextjailbreak.com/ios-27-jailbreak-status-security-fixes-usbliter8/
- Next Jailbreak : hotd0g sur 27.3 — https://nextjailbreak.com/hotd0g-ios-27-3-sandbox-escape-facet-tools/
- Next Jailbreak : Terminus — https://nextjailbreak.com/terminus-ios-27-kernel-exploit-status/
- ONE Jailbreak : Slopamine (Terminus + Momentarius) — https://onejailbreak.com/blog/dopamine-combines-terminus-with-a12-a13-sptm-bypass
- ONE Jailbreak : iOS 27, appareils testés — https://onejailbreak.com/blog/ios-27-jailbreak-devices-tested-and-when-you-should-update
- The Apple Wiki : PPL/SPTM Bypasses — https://theapplewiki.com/wiki/PPL/SPTM_Bypasses
- The Apple Wiki : Momentarius — https://theapplewiki.com/wiki/Momentarius
- The Apple Wiki : Secure Page Table Monitor — https://theapplewiki.com/wiki/Secure_Page_Table_Monitor
- 8kSec : SPTM and TXM Explained, Part 1 — https://www.8ksec.io/sptm-txm-part1-basics/
- sigreturn.com : SPTM, TXM and PPL — https://sigreturn.com/blog/sptm-txm-memory-tagging
- Calif.io, démo Hexacon (iPhone 18 Pro, 27.0.1) — https://blog.calif.io/p/iphone ; couverture heise — https://www.heise.de/en/news/Calif-io-jailbreak-How-the-untethered-tool-cracks-iOS-27-0-1-11492321.html
- MacRumors, test de 27.3.1 — https://www.macrumors.com/2026/12/17/apple-testing-ios-27-3-1/
- iphonewired / borncity : hotd0g toujours ouvert après 27.3 — https://borncity.com/news/ios-27-3-hotd0g-luecke-offenbar-weiter-offen-trotz-apples-update/
- UpdateOrNot : signature d'iOS 27.2.1 — https://updateornot.com/ios/27-2-1/
- Beta Profiles : iPhone 13 Pro Max (signature 27.3 et 27.2.1) — https://betaprofiles.com/ipsw/iphone-13-pro-max/
- Radixical : correctifs 27.3 (dont CVE-2026-132409, root) — https://radixical.com/apple-ios-27-3-security-fixes-keystroke-logging-root
- iGeneration : iOS 27.3.1 en préparation — https://www.igen.fr/ios/2026/12/ios-2731-dans-les-tuyaux-pour-corriger-plusieurs-failles-de-securite-159895
- Next Jailbreak : Erosion 1.0 (limites iOS 27) — https://nextjailbreak.com/erosion-0-3-ios-27-sandbox-escape-toolbox
- Tech How : LocalDevVPN retiré, solution WireGuard — https://www.techy.how/tutorials/sidestore-not-working-localdevvpn-removed-fix
- iPhone Wired : iOS 27.3.1 (24C101), 3 CVE, hotd0g non listé — https://iphonewired.com/firmware-update/1200617
- Trustloud : iOS 27.3.1, ce qui est corrigé — https://trustloud.com/ios-27-3-1-update
- Trustloud : calendrier iOS 27.4 (bêta 2 pas encore sortie au 20/12) — https://trustloud.com/ios-27-4-release-date/
- Next Jailbreak : statut de hotd0g sur 27.3 (24C69), 27.4 bêta 1 — https://nextjailbreak.com/hotd0g-ios-27-3-sandbox-escape-facet-tools/
- The Next Web : hotd0g non corrigé dans 27.3 — https://thenextweb.com/news/ios-27-3-private-relay-ip-leak-hotd0g-zero-day
- Search & Shield : hotd0g, versions touchées, pas de CVE ni de correctif — https://searchandshield.com/news/hotd0g-ios-vulnerability
- Malwarebytes : hotd0g non corrigé (post de l'auteur du 14/12) — https://www.malwarebytes.com/blog/bugs/2026/12/unpatched-iphone-flaw-hotd0g-lets-apps-spy-on-other-apps
- Stalkchain : citation du post de lostfnm du 14/12 (« appears to be unfixed ») — https://stalkchain.com/news/hotd0g-iphone-exploit-crypto-wallets-ios-sandbox
- Kivorent : iOS 27.3.1, hotd0g non annoncé — https://kivorent.news/stories/apple-ios-27-3-1-security-update-private-relay
- Onie : hotd0g, rapport à Apple le 24/07/2026 — https://onie.fr/securite-arnaques/faille-ios-exploit-non-corrige-hotd0g/

## Outils sans Mac et sideload (sessions 4 et 5)

- xtool (xtool-org) — https://github.com/xtool-org/xtool
- xtool, versions (bêta 4 du 18/12/2026, bêta 5 du 21/12/2026) — https://github.com/xtool-org/xtool/releases
- xtool, support des projets Xcode (PR #449) — https://github.com/xtool-org/xtool/pull/449
- xtool, installation Linux/Windows — https://xtool.sh/documentation/xtool/installation-linux
- xtool, tutoriel Linux — https://xtool.sh/tutorials/xtool/first-app
- xtool, code source 2.x (`--scheme`, `dev build`, `dev run`, `auth status`, `xcode`) — https://github.com/xtool-org/xtool/tree/pre/2.x
- xtool, issue #487 (configuration du schéma en 2.0 bêta) — https://github.com/xtool-org/xtool/issues/487
- xtool, issue #541 (macros Swift au build 2.0 bêta) — https://github.com/xtool-org/xtool/issues/541
- Guide Linux + compte gratuit, teemow/auv3-probe — https://github.com/teemow/auv3-probe/blob/main/docs/building-on-linux.md
- Guide Linux (projets Xcode, go-ios), omarchy-apple-dev — https://github.com/joshuaswarren/omarchy-apple-dev/blob/main/GETTING-STARTED.md
- Guide WSL + xtool 2.0 (Qiita) — https://qiita.com/0x5bfa/items/e616bbe75ddc44e19e1c
- xcross (arxdeus, AGPL-3.0) — https://github.com/arxdeus/xcross
- xcross, prérequis — https://github.com/arxdeus/xcross/blob/main/docs/requirements.md
- iLoader (nab138, MIT) — https://github.com/nab138/iloader ; site — https://iloader.app/
- Impactor, ex-PlumeImpactor (claration, MIT) — https://github.com/claration/impactor
- SideInstaller (FrizzleM) — https://github.com/FrizzleM/SideInstaller ; v2.5.0 Loopback WireGuard — https://github.com/FrizzleM/SideInstaller/releases/tag/v2.5.0
- SideStore, FAQ — https://docs.sidestore.io/docs/faq
- cfw.guide, installer Dopamine — https://ios.cfw.guide/installing-dopamine
- Dopamine, issue #825 (retours iLoader / SideStore) — https://github.com/opa334/Dopamine/issues/825
- TrollStore officiel (opa334) — https://github.com/opa334/TrollStore
- Fork `embabyty/TrollStore27` (non officiel, écarté) — https://github.com/embabyty/TrollStore27
- Erosion (jailbreakdotparty) — https://github.com/jailbreakdotparty/Erosion

## TrollStore et permanence (session 7, 22/12/2026)

- TrollStore officiel, README 2.1.1 (14.0 bêta 2 → 17.0) — https://github.com/opa334/TrollStore
- Fork `embabyty/TrollStore27` : dépôt, API (0 étoile, 0 issue, aucune release, dernier push 10/09/2026), diff avec l'officiel — https://github.com/embabyty/TrollStore27 ; https://api.github.com/repos/embabyty/TrollStore27
- TrollStore, PR #967 « Fix app registration on iOS 27 (error 181) » (16/11/2026) — https://github.com/opa334/TrollStore/pull/967
- The Apple Wiki, CoreTrust Multiple Signer Validation Vulnerability (CVE-2023-41991) — https://theapplewiki.com/wiki/CoreTrust_Multiple_Signer_Validation_Vulnerability
- Apple, notes de sécurité iOS 26.6.1 (148282), iOS 27 (149034), iOS 27.2 (149230), iOS 27.2.1 (149715), iOS 27.3 (150141), iOS 27.3.1 (150281) : aucune mention de CoreTrust (27.3 : CVE-2026-132445, validation de signature dans Game Center) — https://support.apple.com/en-us/150141
- LiveContainer, releases (3.8.0, support iOS 27 bêta dev) — https://github.com/LiveContainer/LiveContainer/releases
- LiveContainer + SideStore — https://livecontainer.github.io/docs/installation/lc_sidestore
- SideStore, FAQ (3 apps, 10 App IDs, 7 jours ; compte payant 99 $/an) — https://docs.sidestore.io/docs/faq
- SideStore, issue #1745 (503 connexion depuis le 20/11/2026) — https://github.com/SideStore/SideStore/issues/1745
- SideStore, PR #1809 (connexion, appairage ; ouvert au 17/12/2026) — https://github.com/SideStore/SideStore/pull/1809
- SideStore, issue #1813 (nightly = build du 27/10/2026) — https://github.com/SideStore/SideStore/issues/1813
- iloader, issue #1547 (échec SideStore sur 27.3 bêta dev) — https://github.com/nab138/iloader/issues/1547
- Reddit r/jailbreak_, « Trollstore for iOS 27 is possible? » (16/12/2026) — https://www.reddit.com/r/jailbreak_/comments/1ym3s5p
- iPhonePlay, démo de Huy Nguyen (TrollStore Lite, iOS 26.2, 07/12/2026) `[non vérifié]` — https://www.iphoneplay.cn/course/jailbreak/ios-262-trollstore-demo-huy-internal-device
- Next Jailbreak, TrollStore vs TrollStore Lite — https://nextjailbreak.com/trollstore-vs-trollstore-lite-comparison
- alfiecg24, « The State of iOS Jailbreaking in 2025 » (CVE-2023-41991 : détail du bug) — https://raw.githubusercontent.com/alfiecg24/Presentations/main/The%20State%20of%20iOS%20Jailbreaking%20in%202025.pdf
- ChOma, `tests/ct_bypass` (exploit CoreTrust de TrollStore 2) — https://github.com/opa334/ChOma/blob/main/tests/ct_bypass/main.c
- TrollStore officiel, code source (clone local `upstream/TrollStore`, 2.1.1 + ChOma) — https://github.com/opa334/TrollStore
- Kernelcaches iPhone 14,2 : 17.0 (21A329), 17.0.1 (21A340), 26.6.1 (23G83), 27.0 (24A437) — https://api.ipsw.me/v4/device/iPhone14,2?type=ipsw (kexts CoreTrust/AMFI extraits dans `lab/13pro/kexts/`)

## Session 9 (22/12/2026) — CoreTrust, AMFI, MobileBackup, Terminus

- alfiecg24 & opa334, diapos « The State of iOS Jailbreaking in 2025 » (texte extrait) : « CoreTrust is pretty strong now », « Essentially ignores any other signers completely » — https://raw.githubusercontent.com/alfiecg24/Presentations/main/The%20State%20of%20iOS%20Jailbreaking%20in%202025.pdf
- GitHub Advisory CVE-2026-145459 (MobileBackup, 27.3.1) — https://github.com/advisories/GHSA-c7wr-6357-x3m7
- NVD CVE-2026-145459 — https://nvd.nist.gov/vuln/detail/cve-2026-145459
- Apple, notes de sécurité iOS 27.3.1 (150281) — https://support.apple.com/en-us/150281
- Rescana, analyse CVE-2026-145459 (lecture « backupd », sans PoC) — https://www.rescana.com/post/apple-ios-ipados-27-3-1-cve-2026-145459-mobilebackup-zero-day-update-now
- SXZ.io, ce qu'Apple dit / ne dit pas (CWE-89 = CISA, pas Apple) — https://sxz.io/apple-mobilebackup-zero-day-ios-27-3-1-twelve-older-device-models-no-listed-fix-cisa-labels-ai-claim
- MSAB, « vacuum » SQLite des sauvegardes avant iOS 17.4 — https://www.msab.com/blog/apple-deleted-data-itunes-backups
- ZENA Forensics, extraction iOS et vacuuming SQLite — https://blog.digital-forensics.it/2025/09/exploring-data-extraction-from-ios.html
- theos/sdks, MobileBackup.tbd (symboles SQLite : `MBSQLitePathExtensions`, `MBSQLiteJournalSuffixes`, `kMBBehaviorOptionEnableSQLiteArchiving`) — https://github.com/theos/sdks/blob/master/iPhoneOS13.7.sdk/System/Library/PrivateFrameworks/MobileBackup.framework/MobileBackup.tbd
- zhlynn/zsign #396 : iOS 26, AMFI exige `CS_EXECSEG_MAIN_BINARY` sur tout exécutable avec privilèges — https://github.com/zhlynn/zsign/issues/396
- bitcoin/bitcoin #37305 : macOS 27.4 bêta 1 tue les binaires « not signed as a main binary » — https://github.com/bitcoin/bitcoin/issues/37305
- sigreturn.com, « The iOS code-signing pipeline » (AMFI, trustcache, CoreTrust) — https://sigreturn.com/blog/ios-code-signing-pipeline
- The Apple Wiki, Terminus (27.0–27.2.1, corrigé en 27.3) — https://theapplewiki.com/wiki/Terminus
- ONE Jailbreak, Slopamine (Terminus + Momentarius, A12/A13 seulement) — https://onejailbreak.com/blog/dopamine-combines-terminus-with-a12-a13-sptm-bypass
- Next Jailbreak, statut de Terminus — https://nextjailbreak.com/terminus-ios-27-kernel-exploit-status
- Next Jailbreak, hotd0g sur 27.3 (24C69 non confirmé) — https://nextjailbreak.com/hotd0g-ios-27-3-sandbox-escape-facet-tools/
- Fork `youssryeldmasy59-ops/TrollStore27` (copie du fork, 21/12) — https://github.com/youssryeldmasy59-ops/TrollStore27 ; artefacts Actions (non téléchargés) — https://api.github.com/repos/youssryeldmasy59-ops/TrollStore27/actions/runs/50754607976/artifacts
- Catalogue OTA Apple (iPhone14,2 en 27.3.1 : 7,9 Go, `9.9.27.3.1`) — https://mesu.apple.com/assets/com_apple_MobileAsset_SoftwareUpdate/com_apple_MobileAsset_SoftwareUpdate.xml

## Session 10 (22/12/2026) — hotd0g sur 24C69, extraction de backupd

- Journal du test hotd0g sur iPhone 13 Pro, iOS 27.3.0 (24C69), fourni par l'utilisateur (22/12/2026) — données locales non publiées.
- ForceDuoApp, issue #32 « HotD0g new sandbox escape » (hotd0g sur iOS 27.3.0, build 24C65 ; portée `/private/var/mobile/{Containers,Media,Library}` ; `fid=` refusé hors arbre) — https://github.com/34306/ForceDuoApp/issues/32
- WQFiles, README (`hotd0g` : portée selon iOS ; Library sur iOS 27 seulement) — https://github.com/kolbicz/WQFiles/blob/main/README.md
- WQFiles, issue #98 (Library refusé sur iOS 18.7.8) — https://github.com/kolbicz/WQFiles/issues/98
- WQFiles, issue #101 (iOS 27.2.1 : Library partiel, Caches/Preferences refusés) — https://github.com/kolbicz/WQFiles/issues/101
- WQFiles, issue #104 (échec hotd0g sur iPhone 17, 27.3, 24C69 : signature non reconnue par `siriactionsd`) — https://github.com/kolbicz/WQFiles/issues/104
- ipsw (blacktop), outil 3.1.763 (`dyld extract`, `extract --remote --files --ranged`, `macho disass`, `class-dump`) — https://github.com/blacktop/ipsw
- IPSW iPhone14,2 27.3 (24C69) — https://updates.cdn-apple.com/2026FallFCS/a78b8702-7658-49ec-a510-29b8e47ba505/iPhone14,2_27.3_24C69_Restore.ipsw
- IPSW iPhone14,2 27.3.1 (24C101) — https://updates.cdn-apple.com/2026FallFCS/528f0d6b-8fd5-4dbf-9ae2-d4ba944ba416/iPhone14,2_27.3.1_24C101_Restore.ipsw
- MSAB, vacuum SQLite des sauvegardes (avant iOS 17.4) — https://www.msab.com/blog/apple-deleted-data-itunes-backups
- ZENA Forensics, extraction iOS et vacuuming SQLite — https://blog.digital-forensics.it/2025/09/exploring-data-extraction-from-ios.html

## Session 11 (22/12/2026) — CVE-2026-145459, VACUUM, SQLite 3.55.0

- Apple, notes de sécurité iOS 27.3.1 (150281) — https://support.apple.com/en-us/150281
- GitHub Advisory CVE-2026-145459 — https://github.com/advisories/GHSA-c7wr-6357-x3m7
- CVE-2026-145459 (cve.org) — https://www.cve.org/CVERecord?id=CVE-2026-145459
- NVD CVE-2026-145459 — https://nvd.nist.gov/vuln/detail/CVE-2026-145459
- Rescana, lecture de CVE-2026-145459 (sans PoC) — https://www.rescana.com/post/apple-ios-ipados-27-3-1-cve-2026-145459-mobilebackup-zero-day-update-now
- Threataft, CVE-2026-145459 (CWE-89 attribué par CISA-ADP) — https://threataft.com/articles/apple-ios-cve-2026-145459-mobilebackup-zero-day
- Brandefense, CVE-2026-145459 (ce que le bulletin ne dit pas) — https://brandefense.io/security-news/cve-2026-145459-mobilebackup-ios-update
- SQLite, `vacuum.c` 3.54.1 — https://github.com/sqlite/sqlite/blob/version-3.54.1/src/vacuum.c ; 3.55.0 — https://github.com/sqlite/sqlite/blob/version-3.55.0/src/vacuum.c
- SQLite, release 3.54.0 (2026-10-09) — https://www.sqlite.org/releaselog/3_54_0.html ; 3.54.1 (2026-10-16) — https://www.sqlite.org/releaselog/3_54_1.html ; 3.55.0 (2026-12-07) — https://www.sqlite.org/releaselog/3_55_0.html
- Amalgamation SQLite 3.54.0 (test local) — https://www.sqlite.org/2026/sqlite-amalgamation-3540000.zip
- CVE-2026-156329 (VACUUM `execSql`, récursion `INSERT…RETURNING`, 3.35.0–3.55.0) — https://www.cve.org/CVERecord?id=CVE-2026-156329 ; correctif SQLite `7379e92` — https://github.com/sqlite/sqlite/commit/7379e9243411a79b413267cb2420cdf38b49743e ; avis VulnCheck — https://www.vulncheck.com/advisories/sqlite-3.35.0-before-3.55.0-stack-exhaustion-via-vacuum-execsql-recursion
- CVE-2026-154739 (FTS5 `pgsz=65536` + `NEAR`, heap buffer overflow, ≤ 3.55.0) — https://www.cve.org/CVERecord?id=CVE-2026-154739 ; rapport SQLite — https://sqlite.org/bugs/forumpost/9c774e7435 ; correctif SQLite `2f98790` (16/12/2026) — https://github.com/sqlite/sqlite/commit/2f98790dd224128726c92a5771334d50fbab5f3a
- CVE-2026-156335 (SQLite `sqlite3Insert` sur-lecture tas, < 3.55.0) — https://www.cve.org/CVERecord?id=CVE-2026-156335
- SQLite, liste des vulnérabilités — https://sqlite.org/cves.html

## Session 11 (suite, 22/12/2026) — labo SQLite, backupd root, CVE voisines

- SQLite Bug Forum, « FTS5 NEAR heap buffer overflow with pgsz=65536 » (16/12/2026, reproducteur) — https://sqlite.org/bugs/forumpost/9c774e7435
- CVE-2026-154739, NVD — https://nvd.nist.gov/vuln/detail/CVE-2026-154739 ; Cloudflare Radar Zero Wire — https://radar.cloudflare.com/zero-wire/cves/CVE-2026-154739 ; VulnCheck — https://www.vulncheck.com/advisories/sqlite-through-3.55.0-heap-buffer-overflow-via-fts5-near-query
- CVE-2026-152923 (FTS5, use-after-free, lecture de tas libéré, ≤ 3.55.0) — https://www.cve.org/CVERecord?id=CVE-2026-152923
- Série VulnCheck/AntAISecurityLab (20/12/2026) : CVE-2026-156330 — https://www.cve.org/CVERecord?id=CVE-2026-156330 ; CVE-2026-156331 — https://www.cve.org/CVERecord?id=CVE-2026-156331 ; CVE-2026-156332 — https://www.cve.org/CVERecord?id=CVE-2026-156332 ; CVE-2026-156334 — https://www.cve.org/CVERecord?id=CVE-2026-156334
- Check Point Research, Omer Gull, « SELECT code_execution FROM * USING SQLite » (10/08/2019) — https://research.checkpoint.com/2019/select-code_execution-from-using-sqlite/ ; diapos DEF CON 27 — https://media.defcon.org/DEF%20CON%2027/DEF%20CON%2027%20presentations/DEFCON-27-Omer-Gull-SELECT-code-execution-FROM-USING-SQLite.pdf ; code QOP — https://github.com/CheckPointSW/QueryOrientedProgramming
- Maddie Stone (X, 21/12/2026) : 0-day in-the-wild, aide de GPT-6.2 Cyber, sans détail technique — https://x.com/maddiestone/status/2135098405185900775
- CVE Record JSON CVE-2026-145459 (plage 0 ≤ v < 27.3.1) — https://cveawg.mitre.org/api/cve/CVE-2026-145459
- SXZ.io, CVE-2026-145459 : ce qu'Apple dit / ne dit pas, portée < 27.3.1, CWE-89 = CISA, pas dans KEV au 22/12 — https://sxz.io/apple-mobilebackup-zero-day-ios-27-3-1-twelve-older-device-models-no-listed-fix-cisa-labels-ai-claim
- Breach Bulletin, 22/12/2026 (pas de rapport Citizen Lab/OpenAI publié) — https://breachbulletin.com/post/2026-12-22-apple-ios-27-3-1-mobilebackup-zero-day
- HackingPassion, « iPhone Backup Flaw… » (22/12/2026, rappelle le papier Check Point, sans confirmer la technique) — https://hackingpassion.com/iphone-mobilebackup-sqlite-zero-day
- entdb (codecolor.ist), entitlements de backupd (iOS 26.5.2, comparaison) — https://codecolor.ist/entdb/os/bin?os=iOS/26.5.2_23F84&path=%2FSystem%2FLibrary%2FPrivateFrameworks%2FMobileBackup.framework%2Fbackupd
- Apple, Domains.plist de MobileBackup.framework, extrait localement de l'IPSW 27.3 — `lab/plists/24C69__iPhone14,2/System/Library/PrivateFrameworks/MobileBackup.framework/Domains.plist` (local)
