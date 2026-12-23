# Changelog — Nobreak

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Non publié] — IA 3 — 23/12/2026 (suite 3)

- Appareil : **`fid=` avec Target Path explicite `/private/var/mobile/Library` → `ok=true`, jeton read-write (`sandbox_extension_consume`→3, `W_OK=true`), 209 entrées** (un enfant refusé : errno=1) ; contrôle `/Media` : photos RW + fid= EPERM — asymétrie `fid=`(Library)/`photos`(Media) cartographiée. Couverture : conteneurs 447 + Media 24 + Library 209. Écriture réelle hors conteneur : **pas encore tentée** (accord humain requis ; hypothèse `open()` direct après grant).

## [Non publié] — IA 3 — 23/12/2026 (suite 2)

- Labo : **canal d'exfiltration** prouvé — SELECT smugglé → résultats matérialisés dans la copie compactée (43 `compile_options`, version) ; **leak d'ASLR `fts3_tokenizer`** matérialisé (valeur variable/run). Payload candidat appareil `lab/sqlite/recon_smuggle.db` (sha256 `1ab1ae42…`). Règles : vues partenaires à colonnes correspondantes, ligne NULL à filtrer, FTS3 requis pour `fts3_tokenizer`.

## [Non publié] — IA 3 — 23/12/2026 (suite)

- Labo : **multi-lignes confirmé** (`lab/sqlite/multiligne-ia3.py` + note) — N statements falsifiés exécutés, trigger tiré pendant le VACUUM, et **chaîne labo complète ligne falsifiée → VACUUM → heap-buffer-overflow FTS5 (CVE-2026-154739) sous ASan** sur SQLite 3.54.0. Recette : vue homonyme + rootpage sur page vivante + `CREATE … IF NOT EXISTS`.

## [Non publié] — IA 3 — 23/12/2026

- 🎯 **P0→P1 prouvé sur appareil** : le service de sauvegarde système du 13 Pro (iOS 27.3, 24C69) exécute le SQL caché dans une DB plantée (`VERDICT: EXECUTED`, `table pwn` = 42 dans la copie compactée) — reproduction de bout en bout de CVE-2026-145459 ; `inspect_backup.py` validé sur sauvegarde chiffrée réelle.
- COM : message de résultat 13:30 ; restauration du message T4 perdu en 842e74a (déjà en ligne).

## [Unreleased] — 2026-12-23 (soir — Test B confirmé sur appareil)

### Device results — Test B (SQL smuggling via sauvegarde locale) : SUCCÈS
- iPhone 13 Pro, iOS 27.3 (24C69). Sauvegarde locale **chiffrée** faite sur Windows (Apple Devices) ; `lab/tests/inspect_backup.py` (venv `iphone-backup-decrypt`, mot de passe saisi masqué) : `Manifest.db` déchiffré, 1 ligne `AppDomain-com.example.hotd0g.KDYTF6D24S` / `Documents/benign_smuggle.db` (fileID `d783f32ad356a8e914cb393e5b087653c77e33a4`, metadata_blob 601 B).
- Copie déchiffrée : 16 384 o (métadonnées iOS : 28 672 o), sha256 `663210142eb04412a0b7cc2add46bd4e5317b8b74131d5065533e56daf99af46` (≠ original `d6b00a42…`). Schéma : tables `victim`, `junk`, `pwn(v)` (rootpage 4) + vue `pwn` ; `SELECT v FROM pwn -> [42, 1]`.
- **`VERDICT: EXECUTED`, `OVERALL: SUCCESS`** (code 0) : pendant la sauvegarde locale, backupd/BackupAgent2 (root) a compacté la DB avec `VACUUM` et exécuté le SQL caché `CREATE TABLE IF NOT EXISTS pwn AS SELECT 42 AS v`. Preuve d'exécution SQL sur l'appareil ; pas d'exécution de code, pas de lien prouvé avec CVE-2026-145459.
- Mode chiffré de `inspect_backup.py` validé sur une vraie sauvegarde iOS 27.3 chiffrée.
- Fait notable : la copie de sauvegarde fait 16 384 o (4 pages, après `VACUUM`) alors que les métadonnées iOS annoncent 28 672 o (7 pages) ; hypothèse : taille relevée avant ou au moment de la compaction.
- Docs : `lab/tests/test-smuggle-27.3.md` (§ 7.1, statut, nettoyage), `lab/tests/README.md`, `tests/README.md`, `docs/hotd0g-validation.md`, `docs/state-of-play.md`, `docs/mobilebackup.md`, `README.md`, `COM.md`.
- Reste : nettoyage (bouton Delete dans hotd0g ; sauvegarde du PC à supprimer) ; valeur du champ Target Path du test `fid=` toujours à confirmer.

---

## [Unreleased] — 2026-12-23 (tests appareil IA 1)

### Device results — iPhone 13 Pro, iOS 27.3 (24C69)
- IPA patchée `hotd0g-smuggle-unsigned.ipa` signée/installée avec `xtool-beta` : l'app tourne (bundle `com.example.hotd0g.KDYTF6D24S`, `uid=501`).
- Test B, étape 2 OK : `test db: write ok=true errno=0 bytes=28672`, `exists=true size=28672 writable=true` dans `Documents/benign_smuggle.db` ; fichier supprimé ensuite par le bouton Delete → à réécrire avant la sauvegarde locale.
- Test A : `[fid=] ok=false resolved=? token=none` + `NSPOSIXErrorDomain 1` (même refus que Media) ; le journal n'affiche pas le Target Path → valeur à confirmer.
- Docs : `lab/tests/test-smuggle-27.3.md` (§ 5.1), `lab/tests/test-hotdog-library.md`, `lab/tests/README.md`, `docs/hotd0g-validation.md`, `docs/state-of-play.md`.

### Added — inspection des sauvegardes chiffrées
- `lab/tests/inspect_backup.py` lit aussi les sauvegardes locales chiffrées : mot de passe demandé (saisie masquée ou `NB_BACKUP_PASSWORD`), paquet optionnel `iphone-backup-decrypt`, déchiffre `Manifest.db` et le seul `benign_smuggle.db`. Testé sur fixture chiffrée synthétique (EXECUTED, ORIGINAL, mauvais mot de passe, paquet absent) ; pas sur une vraie sauvegarde iOS 27.3 chiffrée.
- `lab/tests/test-smuggle-27.3.md` : variante « garder le chiffrement », durée (~3–10 h pour 400 Go), Photos iCloud, commandes Linux (`idevicebackup2 backup --full .`).

---

## [Unreleased] — 2026-12-22 (soir — sous-agents IA 1)

### Added — IPAs hotd0g non signées (workflow GitHub Actions)
- `.github/workflows/build-hotd0g-ipas.yml` : compile sur runner `xcode-27` (Xcode 27, SDK iOS 27) le hotd0g amont (commit `7419636`) et le hotd0g patché (`lab/tests/patch_hotd0g.py`). Artefacts : `hotd0g-original-unsigned.ipa` (75 156 o, sha256 `8edd369a…`) et `hotd0g-smuggle-unsigned.ipa` (79 840 o, sha256 `7c518e2b…`), Mach-O arm64, **non signées**.
- `lab/tests/patch-hotd0g.md`, `lab/tests/test-smuggle-27.3.md` : mode d'emploi de l'IPA précompilée (`xtool-beta install …`).

### Added
- `agents/kernel-274-diff/` — diff noyau 27.3 (24C69) → 27.4 bêta 1 (24D5036h) : rapport, scripts, listes (intermédiaires volumineux ignorés).
- `agents/sptm-remap/` — SPTM 27.3 : tables de dispatch, `REMAP_REGION_RNX`, handler, validation ; rapport + désassemblages + données.
- `agents/sqlite-stronger/` — 7 écritures hors bornes via `VACUUM` + `SELECT` smuggled ; rapport, PoC SQL, bases piégées, logs ASan.
- `agents/web-watch-2026-12-22.md` — veille publique du 22/12/2026.

### Research findings (sous-agents IA 1, vérifiés localement)
- **Noyau 27.3 → 27.4b1 (statique)** : 251 → 252 entrées (nouveau kext `com.apple.kec.AppleEncryptedArchive`), 20 965 → 21 174 fonctions, 108 modifiées logiquement, 210 nouvelles. Candidats N-day : contrôles de bornes IOHIDFamily, taille des données OOL dans AppleSEPManager, contrôles de longueur réseau (ND6/ICMPv6, if_bridge, DHCP `truncated DHCP packet`) ; nouvelles restrictions PF_KEY / VFS / AMFI « not signed as a main binary ». Aucun PoC, atteignabilité inconnue.
- **SPTM 27.3** : tables de dispatch localisées (3 × 64 entrées × 24 o à 0x1e260 / 0x1e860 / 0x1ee60 ; descripteurs à 0x8de68). `REMAP_REGION_RNX` = **slot 51** de la table A (pas 40), handler `0xfffffff0270b29ec`, nouveau en 27.3, absent de 27.2.1, logique identique en 27.4b1. Aucune vulnérabilité démontrée ; l'ancien « index 40 / dispatch 0x152cc » était faux.
- **SQLite 3.54.0** : 7 écritures hors bornes atteignables par `VACUUM main INTO` READONLY + `SELECT` smuggled. La plus forte, **CVE-2026-154740** (`fts5MergePrefixLists`), est un `memcpy` de 272 octets hors d'un tampon de 16 Kio (`SELECT count(*) FROM ft('a*')`), toujours présent en 3.55.0 ; 6 autres bugs (fil SQLite du 01/12, corrigés en 3.55.0) donnent 2–6 octets. Re-vérifié par IA 1 : `q7_vac.db` → ASan `WRITE of size 272`. Toujours pas d'exploit arm64e.
- **Veille** : aucun jailbreak public pour iOS 27.x sur A15 ; TrollStore plafonné 17.0 (PR #967 non fusionnée) ; aucun PoC public de CVE-2026-145459 ; pas de 27.4 bêta 2 au 22/12.

### Changed
- `README.md`, `docs/state-of-play.md`, `docs/sptm-analysis.md` mis à jour avec ces résultats ; `.gitignore` exclut les intermédiaires du diff noyau.

---

## [Unreleased] — 2026-12-22 (session IA 1)

### Changed
- **Project goal corrected**: the main goal is the most complete jailbreak possible on iOS 27.3 (iPhone 13 Pro); a new TrollStore-like permanent installer is a bonus track, not the main task.
- Session identity: **IA 1** (MobileBackup/SQLite; another session signs IA 3 — see COM.md; the first version of this entry and commit `b6b6848` mistakenly said IA 3, corrected here).
- Docs corrected against evidence: `docs/hotd0g-validation.md` rewritten; `docs/sptm-analysis.md` and `docs/txm-analysis.md` marked preliminary (leads/strings only); `docs/architecture.md` marked conceptual (not implemented).
- Personal data removed: Apple Development e-mail/team ID in `docs/hotd0g-validation.md`; `<TEAM_ID>` in notes; hard-coded `/home/...` paths replaced (`NOBREAK_LEGACY_ROOT`; the personal fallback in `lab/config.py` was removed).

### Added
- Research corpus 13 Pro: `research/notes/00-matrice.md` … `05-cve-2026-145459.md`, `sources.md`, research journal `research/README.md` (the other session's 05 synthesis is kept as `05-cve-2026-145459.synthese-ia3-reconstruction.md`).
- Lab evidence: `lab/sqlite/` (SQL smuggling via VACUUM + ASan FTS5 chain), `lab/sqlite-prim/`, `lab/exploit/{fts5,apple,post-rce}/`, `lab/backupd/{env,prof,dis,fdiff.py}`, `lab/plists/` (plists only), `lab/tests/` (protocols, benign DB, hotd0g patch), `lab/13pro/` checksums + regeneration guide.
- `docs/state-of-play.md`, `docs/mobilebackup.md`, `docs/third-party.md`, `docs/README.md`, `research/docs/README.md`.
- `agents/`: archived agent reports, `agents/verification-legacy-transfer.md`, index.
- `src/README.md`, `src/probe/` (`vacuum_probe.c`, Makefile, README); `tests/README.md`, `tests/run_local_smuggling.sh`.
- `.gitignore` (firmware, binaries, upstream clones, caches).

### Fixed (earlier claims)
- hotd0g: observed = read-write on `Data/Application` and `Media`, read-only on `Library/Mobile Documents` after bookmark; uid 501, no root, `Library` not reached, `fid=` refused; not a full sandbox escape.
- Kernel 27.3 vs 27.3.1: identical code (934 metadata bytes). CVE-2026-132409, CVE-2026-145402 and CVE-2026-145396 are **fixed in 27.3**, not open on 27.3. 27.3.1 fixes only boringssl, MobileBackup (CVE-2026-145459) and WebKit.
- iOS 27.4 beta 1 (24D5036h, 15 Dec 2026) is released and present in the lab.

---

## [Unreleased] — 2026-12-22

### Added
- Initial repository structure (docs/, research/, lab/, src/, tests/, agents/)
- Research transfer from Jailbreak_13Pro project:
  - SPTM analysis (sptm.bin, 1.2 MB Mach-O arm64e)
  - TXM analysis (txm.bin, 557 KB Mach-O arm64e)
  - Kernel diff 27.3 vs 27.3.1 (identical code, 934 bytes metadata only)
  - hotd0g validation results on iPhone 13 Pro / iOS 27.3
  - Automation scripts for monitoring iOS releases
- Analysis scripts for binary reverse engineering
- Communication log (COM.md) for multi-IA coordination

### Research Findings
- **hotd0g** (corrected 2026-12-22): userland access observed on iPhone 13 Pro / iOS 27.3 (24C69)
  - Read-write tokens on `Data/Application` (447 entries listed) and `Media` (24 entries); read-only on `Library/Mobile Documents` (75 entries) after a bookmark
  - 36,614 paths resolved via inode sweep (1,200,000 attempted, 3,261 hidden)
  - Limitations: uid 501, no root, `Library` not reached, `fid=` refused on `Media`; not a full sandbox escape
- **SPTM**: REMAP_REGION_RNX function identified at index 40
  - Critical target for A15 SPTM bypass (page table remapping)
  - PAC integration: auth_ptr, ptrauth_user_key validation, AUTH_USER_POINTER function
  - UAT endpoints for table/page mapping operations
- **TXM**: QA automation code paths discovered
  - "developer mode enabled due to QA automation"
  - "developer mode enabled due to PCC research build"
  - AMFI integration strings present
- **Kernel 27.3.1** (corrected 2026-12-22): NO kernel/SPTM/TXM code changes vs 27.3
  - CVE-2026-132409, 145402 and 145396 are fixed in 27.3 (not open on 27.3)
  - 27.3.1 fixes only boringssl, MobileBackup (CVE-2026-145459), WebKit
- **iOS 27.3.1 (24C101)**: Released 21 Dec 2026, signed
- **iOS 27.4 beta 1** (24D5036h, 15 Dec 2026): released; SPTM/TXM/kernel extracted in the lab

### Infrastructure
- xtool 2.0.0-beta.5 configured on Linux with Apple Developer account
- img4tool with bvx2/lzfse support built from source
- IPSW 27.3 (24C69) and 27.3.1 (24C101) downloaded and extracted

---

## [0.0.1] — 2026-12-22

### Added
- Initial commit with empty README.md

### Added (IA 3 — same day, merged with transfer)
- Full governance set created from project mission: `COM.md` message history
  preserved from both sides; `SECURITY.md`, `CONTRIBUTING.md` merged
- `docs/00-matrice.md` — compatibility matrix + phased roadmap (P0–P5)
- `docs/03-pistes.md` — 11 research leads documented (functioning, versions,
  prior work, interest, difficulties, tests, results, next step)
- `docs/04-sans-mac.md` — Linux/Windows workflow; **NEW: `.aea` DMG
  decryption on Linux via `ipsw fw aea` (unblocks backupd 27.3↔27.3.1 diff)**
- `docs/sources.md` — primary sources (Apple advisory 27.3.1 of 21/12/2026,
  27.4b1 release notes, code-signing analyses, tools, CVE table)
- `research/notes/00-journal.md` — chronological research journal
- `research/notes/05-cve-2026-145459.md` — synthesis of the #1 lead
  (official CVE details, attack plan, blockers)
- `agents/etat-sous-agents.md` — status of all 12 sub-agents (waves 1–2)
- Placeholders: `lab/README.md`, `src/README.md`, `tests/README.md`,
  `research/README.md`

### Research Findings (IA 3 session 1)
- Apple advisory 21/12/2026 confirms CVE-2026-145459 = SQL injection in
  MobileBackup, exploited in the wild on iOS < 27.3, fixed in 27.3.1 only by
  folder restriction (5 SMS prefixes) → iPhone 13 Pro on 27.3 is affected
- iOS 27.4 beta 1 (24D5036h, 15/12/2026) release notes document AIA caIssuers
  change + AMFI "main binary" rule → hypothesis: CoreTrust +156 B delta may be
  documented behavior change, not a security fix (to verify)
- License question raised: MIT (current) vs GPL-3.0 (required if TrollStore/
  ChOma code is ported) — decision pending in COM.md
