# agents — agent reports

This folder keeps the reports of the research agents. Working copies of some reports also live
next to the raw evidence in `lab/`; the archived copies here carry a header that points to the
working copy.

## Legacy-claim verification

- [`verification-legacy-transfer.md`](verification-legacy-transfer.md) — review of the claims
  from the initial research transfer and the first COM.md messages (hotd0g, SPTM, TXM, kernel
  diff, CVEs), with corrections and evidence.

## Archived reports from the 13 Pro research corpus (2026-12-22)

| Report | Working copy | Subject |
| --- | --- | --- |
| [`vacuum-smuggling-lab.md`](vacuum-smuggling-lab.md) | `lab/sqlite/README.md` | SQL smuggling through `VACUUM INTO`, FTS5 ASan chain, negative tests |
| [`fts5-exploitability.md`](fts5-exploitability.md) | `lab/exploit/fts5/RAPPORT.md` | Characterisation of the FTS5 overflow (read/write sizes, malloc slack) |
| [`sqlite-primitives.md`](sqlite-primitives.md) | `lab/sqlite-prim/RAPPORT.md` | Apple `libsqlite3` 3.54.0 options, `fts3_tokenizer`, modules |
| [`apple-sqlite-primitives.md`](apple-sqlite-primitives.md) | `lab/exploit/apple/RAPPORT.md` | Disassembly checks in Apple's `libsqlite3`, neighbouring CVEs |
| [`post-rce.md`](post-rce.md) | `lab/exploit/post-rce/RAPPORT.md` | What root + backupd/BackupAgent2 entitlements do and do not allow |
| [`backupd-environment.md`](backupd-environment.md) | `lab/backupd/env/RAPPORT.md` | backupd / BackupAgent2 launchd plists, entitlements, sandbox profile |
| [`backupd-profile.md`](backupd-profile.md) | `lab/backupd/prof/RAPPORT.md` | 27.3.1 fix analysis, call sites, SQLite detection criteria |
| [`device-test-protocols.md`](device-test-protocols.md) | `lab/tests/README.md` | Safe on-device protocols (hotd0g Library, benign SQL smuggling) |

## Later work

Sub-agents launched after 2026-12-22 write their reports in `agents/<name>/RAPPORT.md`. Each
report must state what is fact (reproduced), what is hypothesis, the files concerned and the next
step.

## Sous-agents du 2026-12-22 (vague IA 1)

| Dossier / fichier | Sujet |
| --- | --- |
| [`kernel-274-diff/RAPPORT.md`](kernel-274-diff/RAPPORT.md) | Diff noyau 27.3 → 27.4 bêta 1 : kexts, fonctions, chaînes, candidats N-day (statique) |
| [`sptm-remap/RAPPORT.md`](sptm-remap/RAPPORT.md) | SPTM 27.3 : tables de dispatch, slot 51 `REMAP_REGION_RNX`, handler, validation |
| [`sqlite-stronger/RAPPORT.md`](sqlite-stronger/RAPPORT.md) | 7 écritures hors bornes via `VACUUM` + `SELECT` smuggled ; CVE-2026-154740 (272 o) |
| [`web-watch-2026-12-22.md`](web-watch-2026-12-22.md) | Veille publique du 22/12/2026 (versions, jailbreaks, TrollStore, CVE, hotd0g) |

## Sous-agents du 2026-12-23 (vague IA 1, 13 dossiers)

Tous les rapports sont dans `agents/<nom>/RAPPORT.md` (labo Linux x86_64 ; aucun test iPhone).

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`ios-sqlite/RAPPORT.md`](ios-sqlite/RAPPORT.md) | Extraction et désassemblage du vrai `libsqlite3` 27.3 (arm64e) | `sqlite3MemMalloc` = `malloc_type_zone_malloc(zone, nByte, …)` exact, sans +8 ; `fts5MergePrefixLists` `0x19e90345c` ; BackupAgent2 compacte toutes les bases en one-shot |
| [`allocator-273/RAPPORT.md`](allocator-273/RAPPORT.md) | Allocateur de BackupAgent2 (`libsystem_malloc` 27.3) | libmalloc-886.60.6 ; zone par défaut **XZone** ; `_xzm_good_size` exact 64..32768 ; chunks tiny 16 Kio / small 64 Kio, 0 marge |
| [`overflow-max/RAPPORT.md`](overflow-max/RAPPORT.md) | Générateur de débordements FTS5 maximaux | `gen_small_overflow.py` : 1024→133 o, 2048→489 o, 4096→1201 o, 8192→2648 o, 16384→5542 o |
| [`neighbor-target/RAPPORT.md`](neighbor-target/RAPPORT.md) | Cible voisine par jointure de 2 curseurs FTS5 | `out` suivi de `pData` (`Fts5Data`) du curseur x ; champs relus par `fts5SegIterNext` |
| [`sqlite-leak/RAPPORT.md`](sqlite-leak/RAPPORT.md) | Fuite d'adresse via `fts3_tokenizer('simple')` | base + `0x459c46b8` écrit dans la table `pwn` du VACUUM ; slide constant par boot |
| [`heap-prim/RAPPORT.md`](heap-prim/RAPPORT.md) | Première caractérisation du débordement FTS5 | excédent réel 52 o (pas 272) ; octets contrôlés ; §6 corrigé par `ios-sqlite` |
| [`jop-tokenizer/RAPPORT.md`](jop-tokenizer/RAPPORT.md) | `fts3_tokenizer` comme appel arbitraire | xCreate via `blraaz` `0x19e8ccd28`, 881 slots signés/539 cibles, aucune utile (DoS) |
| [`kernel-nday/RAPPORT.md`](kernel-nday/RAPPORT.md) | Candidats noyau 27.4b1 atteignables depuis app/backup | Aucun : IOHIDFamily/AppleSEPManager exigent des entitlements, if_bridge exige un pont actif |
| [`sptm-deep/RAPPORT.md`](sptm-deep/RAPPORT.md) | Suite de `REMAP_REGION_RNX` (endpoint 51) | `0xfffffff0270d4138` = `bootstrap_retype_frames` ; endpoint sans appelant XNU, auto-fencé après lockdown |
| [`coretrust-274b1/RAPPORT.md`](coretrust-274b1/RAPPORT.md) | CoreTrust/AMFI 27.3 ↔ 27.4b1 | 27.3 = 27.3.1 ; évolution d'interface F42 ; durcissement main-binary ; pas de N-day |
| [`apple-353/RAPPORT.md`](apple-353/RAPPORT.md) | Fork Apple = SQLite 3.53.0 : bugs de mai–déc. 2026 | `fce5d43893` FTS5 **WRITE 2056 o** après buffer 4096 (ASan, 3.53.0) ; UAF `Index` 184 o ; R-Tree UAF ; autres ; binaire 27.3 : `execSql` 3 octets, pas de `sqlite3VtabRollback` |
| [`rtree-trigger/RAPPORT.md`](rtree-trigger/RAPPORT.md) | VACUUM + trigger → UAF R-Tree (bug 28) et levier trigger | crash ASan 3.53.0 (`Btree` 72 o libéré, zéro allocation avant l'UAF → DoS) ; trigger = DML arbitraire dans `vacuum_db`, écriture de `vacuum_db.sqlite_schema` |
| [`xzone-exploit/RAPPORT.md`](xzone-exploit/RAPPORT.md) | CVE-2026-154740 sous XZone simulé | 32 o (bac 2048) / 31 o (bac 4096) contrôlés dans `Fts5Data` du curseur x → **lecture d'un varint à adresse connue** recopié dans `pwn` ; pas d'écriture |

## Sous-agents du 2026-12-23 (vague 2 IA 1, 3 dossiers)

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`fts5-filter/RAPPORT.md`](fts5-filter/RAPPORT.md) | Exploitation de `fce5d43893` (`fts5PoslistFilterCallback`) | débordement réel 7 o dans le PoC ; amplification jusqu'à 15 994 o (`VACUUM rc=0`, simulé) ; en-tête `Fts5Data` contrôlé → lecture varint ; pas d'écriture arbitraire |
| [`vdbe-target/RAPPORT.md`](vdbe-target/RAPPORT.md) | Lecture FTS5 → contrôle VDBE | **injection d'opcodes VDBE** (102 o dans `aOp` voisin, bac 1024) ; `OP_SqlExec` exécute un SQL à adresse connue ; `Fts5Data` = lecture seule (pas de free arbitraire) |
| [`test-c/RAPPORT.md`](test-c/RAPPORT.md) | Préparation Test C appareil | `testc_leak.db` (fuite `fts3_tokenizer`), `testc_crash_rtree.db` (oracle crash), inspecteur, protocole ; validé labo 3.53/3.54 ; **C1 appareil 24/12 : SQL exécuté, fuite NULL (non confirmée)** ; **24/12 : oracle VACUUM in-app (`Run VACUUM test (Documents)`, `lab/tests/patch_hotd0g.py` + `agents/test-c/patch_hotd0g_testc.py`, corrigé après le commit `7140606`) — itération sans sauvegarde, pas une preuve backupd** ; **24/12 soir : bouton `Copy log` (copie du journal) + mise à niveau de l'ancien lanceur v3 ; log iPhone (ancien build v3) : relecture cassée confirmée, écriture Library confirmée (`testc_leak.db`), copies Media/Library à nettoyer** ; **24/12 soir 2 : 2ᵉ log iPhone → cause = mode defensive d'Apple (`PRAGMA writable_schema=ON` ignoré), correctif `sqlite3_db_config` + lecture brute des pages + `pwnRaw` (IA 3), patchs 69 621 / 69 368 / 58 265 o ; tests téléphone suspendus (directive humaine), valeur C1 in-app toujours inconnue** |

## Sous-agents du 2026-12-23 (vague 3 IA 1, 2 dossiers)

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`vdbe-rop/RAPPORT.md`](vdbe-rop/RAPPORT.md) | Portée de l'injection d'opcodes VDBE | `OP_SetCookie` = écriture 4 o à offset relatif dans le tampon pcache1/page 1 (persiste) ; `MemPage.xParseCell` écrasé → RIP contrôlé au labo x86_64 sans PAC, mais **37/37 `blraaz` sur 27.3 (aucun `blr` dans libsqlite3)** → pas de saut contrôlé sur arm64e ; **pivot `aData` low32 → écriture 4 o à adresse absolue (fenêtre high32 du tas) au labo** ; `OP_OpenRead` OOB, `OP_Variable` forgé, chaînes dsc sans escalade |
| [`dml-triggers/RAPPORT.md`](dml-triggers/RAPPORT.md) | Bugs 3.53.0 exigeant du DML via trigger | CVE-2026-119374 (`fts5DoSecureDelete`) reproduit par VACUUM + trigger (194 o réels, bac 640) ; R-Tree/B-tree DML non atteignables |
