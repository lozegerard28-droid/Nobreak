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

## Sous-agents du 2026-12-24 (vagues 7–11, IA 1 — 24 dossiers)

Tous les rapports sont dans `agents/<nom>/RAPPORT.md` (labo Linux x86_64 + statique `libsqlite3.dylib` 27.3 ; aucun test iPhone — directive `d367d03`).

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`heap-leak/RAPPORT.md`](heap-leak/RAPPORT.md) | Fuite de pointeur tas en SQL pur | TVF `bytecode()` → `p4` = `vtab:%p` = `Fts5Table*`, dans `VACUUM main INTO` READONLY (`rc=0`) ; vérif statique du binaire 27.3 (init à l'ouverture, `sqlite3VdbeDisplayP4` 0x19e846a44, case `P4_VTAB` 0x19e846bd0) ; `fts3_tokenizer` flag OFF → NULL (contrôle) |
| [`xzone-write/RAPPORT.md`](xzone-write/RAPPORT.md) | Écriture sans adresse connue + fuite `bytecode()` | Même fuite trouvée indépendamment (adresse = bloc `req=72` de `fts5InitVtab`) ; cible `Fts5Buffer`/`s.aBuf` fermée (alloué avant `out`, `p` en tête) ; excédent max ~438 o en bac 2048 ; tailles/bacs des structures |
| [`dsc-target/RAPPORT.md`](dsc-target/RAPPORT.md) | Cibles dans les données inscriptibles du dsc (statique) | `__DATA` 0x1eba97e00, `__DATA_DIRTY` 0x1edec1b00, `__AUTH` 0x1ef3aaa80 ; `sqlite3Config` 0x1edec21e8 (`xFree` 0x1edec2218) ; `aBuiltinFunc` 0x1edec2888+ ; tous les pointeurs de fonction PAC ; `aSyscall` ; `fts5DoSecureDelete` inlinée 0x19e8fd434 |
| [`secdel-xzone/RAPPORT.md`](secdel-xzone/RAPPORT.md) | CVE-2026-119374 sur 27.3 + XZone | Code vulnérable confirmé dans 27.3 (`iKeyIn` 32 bits sans borne, 0x19e8fdb84–0x19e8fdc84) ; labo XZone : 180 o hors bloc 640 écrits dans `aIdx`, puis libéré → pas de primitif |
| [`hid-sep-reach/RAPPORT.md`](hid-sep-reach/RAPPORT.md) | Reachabilité noyau C1/C2 (27.4b1) | C1 IOHIDFamily = lecture OOB noyau mais HID virtuel exige `com.apple.hid.manager.user-access-device` ou `com.apple.developer.hid.virtual.device` (reste : HID physique) ; C2 AppleSEPManager exige `com.apple.private.applesepmanager.allow` |
| [`sandbox-diff/RAPPORT.md`](sandbox-diff/RAPPORT.md) | Diff sandbox 27.3→27.4b1, PF_KEY, VFS, réseau | Delta `__TEXT.__const` décodé (SBPL) : assouplissements, aucune piste d'évasion ; `MobileBackup` inchangé ; PF_KEY (29) non atteignable d'une app ; C7 = `O_DP_GETRAWUNENCRYPTED` root ; C3 réseau = pair d'un pont actif |
| [`dyn-payload/RAPPORT.md`](dyn-payload/RAPPORT.md) | Pont dynamique SQL → corruption FTS5 | Chaîne complète labo : leak `bytecode()` → `LE64(pointeur−14)` → `pdyn` → trigger/vtabs `vacuum_db` → débordement → `Fts5Data.p` = adresse runtime → varint lu (`+0x60`) dans `pwn` ; limites `szLeaf` (résolues par dyn-read), bac 4096 non calé |
| [`fce5-aop/RAPPORT.md`](fce5-aop/RAPPORT.md) | Débordement `fce5d43893` en bac 1024 | 901 o contrôlés dans l'`aOp` 1000 o de `ty_idx` (21 opcodes via `OP_Goto` 18–20 ; 19 `OP_SetCookie` enchaînés ; `OP_SqlExec` ; `OP_Function` appel natif labo x86_64 seulement) |
| [`apple-offsets/RAPPORT.md`](apple-offsets/RAPPORT.md) | Offsets Apple 27.3 (statique) | Fts5Table pConfig+0x18, pIndex+0x20 ; Fts5FullTable 0x48 ; Fts5Config 0x100 ; sqlite3 0x350, pVfs+0 ; module FTS5 0x1e41548f8 ; `base_libsqlite3 = pModule − 0x459c48f8` ; `simpleTokenizerModule` delta −0x240 ; lecture 8 o décrite ; chemin 3.53/3.54 identique |
| [`funcflags/RAPPORT.md`](funcflags/RAPPORT.md) | `SQLITE_FUNC_INTERNAL` (cible 4 o) | 13 fonctions INTERNAL (9 ALTER + 4 tests) ; appelables après effacement, texte SQL seulement ; 889 cas hostiles : 0 WRITE, OOB reads/crashes → DoS seulement |
| [`jop-signed-ptrs/RAPPORT.md`](jop-signed-ptrs/RAPPORT.md) | JOP par copie de pointeurs signés | 6 030 `blraaz`, 0 `blr`, 0 `svc` ; 863 slots IA/mod 0 copiables (521 cibles) ; JOP par copie exige lire 8 o + écrire 8 o ; gadgets `x0` et `aSyscall` listés |
| [`web-watch-2412/RAPPORT.md`](web-watch-2412/RAPPORT.md) | Veille 22–24/12/2026 | CVE-2026-145459 au KEV CISA (22/12), aucun write-up/PoC public ; 27.4 bêta 1 v2 = 24D5036l ; hotd0g/Splork ; correctifs SQLite 22/12 (`ORDER BY rank`/DIRECTONLY), CVE-2026-159504 |
| [`dyn-read/RAPPORT.md`](dyn-read/RAPPORT.md) | Lecture runtime fiable (verrou `szLeaf` levé) | `nn=szLeaf=0x7ffffff0` + `LIMIT 1 OFFSET 266` ; `pModule` lu en K=0,1,2 ; `slide = pModule − 0x1e41548f8` ; `tools/decode_slide.py` (49 072/49 152 uniques, 80 paires ambiguës) ; stratégie 2 sauvegardes |
| [`arb-write/RAPPORT.md`](arb-write/RAPPORT.md) | Écriture 4/8 o à adresse runtime (labo) | Pivot page_size 1024 : P2=301/302 ; 4 o dynamiques (10/10 runs, `iSavepoint` du Fts5Table fuité) ; 8 o via P2=0,1 (2/2) ; 21 opcodes dynamiques en SQL ; cible iOS `funcFlags` calculée ; VACUUM rc=11 après écriture |
| [`rank-directonly/RAPPORT.md`](rank-directonly/RAPPORT.md) | `ORDER BY rank` / DIRECTONLY (correctif 7e4e637d) | Bug présent dans 27.3 (`fts5CursorFirstSorted` 0x19e8f095c sans contrôle) ; labo : fonction DIRECTONLY appelée ; mais `fts3_tokenizer` reste bloqué et aucune fonction utile → inerte |
| [`jop-x1/RAPPORT.md`](jop-x1/RAPPORT.md) | Scan x1/x2, aSyscall, échanges | Aucun appel indirect via x1/x2 ; 18 stubs `aSyscall` copiables ; classement des échanges ; hypothèses `nArg=-1`, `szOsFile` ; `pUserData` math = pointeurs libsystem_m (diversité 1) |
| [`chain-ios/RAPPORT.md`](chain-ios/RAPPORT.md) | Plan d'ensemble M0→M9 | Chaîne complète, contraintes réelles (one-shot, slide/boot, canal `inspect_backup.py`, éviter `pwn` homonyme), squelette des bases, verrous classés |
| [`exploit-gen/RAPPORT.md`](exploit-gen/RAPPORT.md) | Générateur consolidé (2 sauvegardes) | `gen_stage1.py` → `decode_slide.py` → `gen_stage2.py --slide … --offset … --value …` ; démo 2 processus OK (lecture `pModule` puis écriture 4 o au canari) ; README paramètres iOS ; exemple `funcFlags` généré |
| [`escalate-hyp/RAPPORT.md`](escalate-hyp/RAPPORT.md) | Hypothèses data-only (`nArg`, `szOsFile`) | `nArg=-1` : OOB read, 52 crashes, aucune fuite ; `szOsFile` réduit : WRITE 120 dans 64 (56 zéros) mais VACUUM n'ouvre aucun fichier trié, pager cassé sinon ; autres champs : rien → DoS seulement |
| [`jop-endgame/RAPPORT.md`](jop-endgame/RAPPORT.md) | Design JOP final (statique) | Copie de pointeur signé faisable en principe (même boot, lecture 8 o, écriture 8 o, même processus/COW) ; meilleur échange `xFree` 0x1edec2218 ← gadget 0x19e913078 ; pas d'execve/system/mprotect dans l'univers copiable ; pas encore de code exec |
| [`mobilebackup-fix/RAPPORT.md`](mobilebackup-fix/RAPPORT.md) | Portée du correctif 27.3.1 (CVE-2026-145459) | `_MBShouldCompactFileAtRelativePath` (0x1001677f4) n'exempte que 5 chemins Messages (HomeDomain `Library/MessagesMetaData`, MediaDomain `Library/SMS/{Attachments,Parts,StickerCache,Recents}`) ; une base en conteneur d'app serait encore compactée sur 27.3.1 ; hypothèse vecteur = pièces jointes de messages |
| [`jop-lab/RAPPORT.md`](jop-lab/RAPPORT.md) | Validation labo du swap `xFree` + scan multi-args | 1er free après l'écriture = curseur Vdbe blob (440 o) non contrôlé → le swap échouerait ; avec un tampon contrôlé libéré : `fn(x0)` choisi OK (2ᵉ free) ; 28 sites multi-args, pas de stub avec x0..x2 pleinement contrôlés |
| [`beta1v2-diff/RAPPORT.md`](beta1v2-diff/RAPPORT.md) | iOS 27.4 bêta 1 v2 (24D5036l) | 24D5036l = 24D5036h : aucune section changée (47 runs / 882 o : UUID + `KERNEL:__PRELINK_INFO`), SPTM/TXM identiques ; aucun N-day nouveau ; backupd non vérifié |
| [`iohid-digitizer/RAPPORT.md`](iohid-digitizer/RAPPORT.md) | Audit des diffs IOHID digitizer (27.4b1) | 5 grosses fonctions = nettoyage/features (événement vendorDefined 0x2003, `relativeScanTime`) ; pas de 2ᵉ correctif mémoire ; HID virtuel toujours hors d'atteinte d'une app |

Voir `docs/state-of-play.md` §2.6 (synthèse) et `agents/chain-ios/RAPPORT.md` (plan M0→M9).

## Sous-agents du 2026-12-25 (vagues 12–13, IA 1 — 10 dossiers)

Tous les rapports sont dans `agents/<nom>/RAPPORT.md` (labo Linux x86_64 + statique `libsqlite3.dylib` 27.3 ; aucun test iPhone — directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.7.

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`jop-firstfree/RAPPORT.md`](jop-firstfree/RAPPORT.md) | 1er free contrôlé après swap `xFree` | 9 opcodes : pivot, 4 `SetCookie` `[fn][x0]`, `OP_Blob P1=1250`, `OP_Concat` (2504 o), `OP_Move` (libère → `sqlite3_free`), `Halt` → 1er free = tampon attaquant, `fn(x0)` dès n=1 (12/12 runs) ; lookaside ≤ 1200 o contourne `sqlite3_free` |
| [`jop-callsite/RAPPORT.md`](jop-callsite/RAPPORT.md) | Sites d'appel signés à arguments attaquant | **`xLog` 0x1edec2378** : `OP_Halt p1=11` → `sqlite3VdbeLogAbort` → `sqlite3_log` → `xLog(pLogArg, rc, zMsg)` ; 40 o écrits → `fn(arg)` ; collations (`vdbeCompareMemString` 0x19e84c9d0, `xCmp` sur tas), `xSFunc`, vtabs, VFS écartés |
| [`xlog-lab/RAPPORT.md`](xlog-lab/RAPPORT.md) | Démo labo route `xLog` | 12 opcodes dynamiques (1 pivot + 10 `SetCookie` + `Halt p1=11`) : 12/12 runs, `fn(arg)` exact (variant courte + 10 dwords), contrôle négatif `xLog=NULL` ; un seul appel `xLog` |
| [`blueprint-root/RAPPORT.md`](blueprint-root/RAPPORT.md) | Plan d'ensemble étape 2 (statique) | **Numérotation VDBE Apple ≠ vanilla** (`IfNotOpen` à 25 ; `Halt` 72, `SetCookie` 102, `Blob` 79, `Move` 81…) ; chemin `OP_Halt`→`xLog` et handler `SetCookie` revérifiés ; 3 plans générés (12/19/13 opcodes, framing OK) ; ≈ 20–29 sauvegardes |
| [`jop-step2/RAPPORT.md`](jop-step2/RAPPORT.md) | Étape 2 JOP : 2 arguments choisis | `P2` signé 32 bits → 20 écritures 4 o dans ±8 GiB (labo) ; `aSyscall.munmap` ← `F` + `T = 0x19e7eb618` (`unixClose`) + fausse `unixFile` → `F(arg0, arg1)` ; `F` = write-8 arbitraire (`0x19e803ff8`…), write-32, copie de pointeur signé, syscalls 2 args ; pas de ≥3 args, pas de `_mmap`, pas de code exec |
| [`write80-lab/RAPPORT.md`](write80-lab/RAPPORT.md) | Écriture multi-mots / éparse (labo) | 72 o contigus (18 dwords) en statique, 52 o en dynamique ; chemin high32 différent démontré ; mitigation framing `0x01` par `P2=0x80000000+k` (20/20) ; démo 48 o (slot + structure) ; dynamique ~1–2 % d'échecs |
| [`sqlite-ndays-2612/RAPPORT.md`](sqlite-ndays-2612/RAPPORT.md) | Correctifs SQLite post-avril 2026 vs 27.3 | 27.3 contient déjà les correctifs FTS5 du 11/05 (3.53.2) ; CVE-2026-11824/11822 fermés ; ouvert : `fts5ChunkIterate` `nChunk<0` (forum 29/10, garde absente à 0x19e90181c) → 5 o bornés (faible) ; CVE-2026-119375 reproduit en 3.53.0 |
| [`wal-leak-273/RAPPORT.md`](wal-leak-273/RAPPORT.md) | CVE-2026-119375 dans 27.3 | **Correctif présent** : `readDbPage` 0x19e7ac0a0 → `bzero(queue)` + clamp avant `xRead` → fermé (corrige l'hypothèse « probablement ouvert ») |
| [`post-root-273/RAPPORT.md`](post-root-273/RAPPORT.md) | Ce que root dans BackupAgent2 permet | Entitlements vérifiés (62 clés ; `com.apple.rootless.install`, 7 classes `storage.*`, `mobileinstall.allowedSPI`) ; bit de credence 0x8 (AMFI) ; SPI = apps signées seulement ; restauration = données ; pas de persistance de code |
| [`rootless-data/RAPPORT.md`](rootless-data/RAPPORT.md) | Classes rootless modifiables par root | Table statique classe→chemin du kext sandbox (128 chaînes) ; `trustd-private` → `/private/var/protected/trustd/private` (magasin de confiance admin) = piste data-only persistante ; pas de code exec/bypass/persistance |

## Sous-agents du 2026-12-25 (vague 14, IA 1 — 4 dossiers)

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`stage2lab/RAPPORT.md`](stage2lab/RAPPORT.md) | Démo labo étape 2 (`F(arg0,arg1)`) | 1 VACUUM, 20 slots : `xLog` → gadget → `unixClose` (fausse `unixFile`, offsets Apple) → slot `munmap` échangé → `F(arg0,arg1)` → thunk write-8 → **écriture 8 o arbitraire** (12/12 runs, 3 marqueurs) ; contrôles OK ; PAC/`unixBigLock`/`close` non simulés |
| [`gen-apple-nums/RAPPORT.md`](gen-apple-nums/RAPPORT.md) | Générateur bi-numérotation (vanilla / Apple) | `vdbeop.py`, `gen_stage2.py --nums apple|vanilla`, tables complètes (Apple 192 / vanilla 191), round-trip ; `xlog_gadget` Apple identique à `blueprint-root` (sha256 `8bdc5cac…`) ; vanilla rejoué (2/2) ; `Halt p2=2` → deux appels `fn(arg)` (vs un seul avec `p2=0`) |
| [`plainptr-scan/RAPPORT.md`](plainptr-scan/RAPPORT.md) | Pointeurs non signés dans les autres dylibs | 15 bibliothèques du dsc 27.3 : **0 `blr`**, 0 pointeur de code brut inscriptible ; seuls des `br x16` bornés → piste fermée ; reste : tables signées des autres dylibs |
| [`truststore-273/RAPPORT.md`](truststore-273/RAPPORT.md) | Magasin de confiance admin (`trustd-private`) | `TrustStore.sqlite3` schéma v2 `tsettings` ; BackupAgent2 a la classe `trustd-private` + `rootless.install` ; racine auto-signée = ancre TLS persistante (pinning) ; trustd cache `containsSettings` (relance/reboot) ; ni code exec ni bypass |

## Sous-agents du 2026-12-25 (vague 15, IA 1 — 2 dossiers)

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`universe2/RAPPORT.md`](universe2/RAPPORT.md) | Univers des pointeurs signés copiables hors libsqlite3 | 43 images du dsc 27.3 : 5 440 slots portables → 4 339 cibles ; 51 223 mots `auth=1, bind=0` : seulement `_exit`/`___exit` + 3 blocs `SecTrust` (clé DA) ; aucun `system`/`posix_spawn`/`execve`/`mprotect`/`dlopen`/`pthread_create`/`mach_msg`/`setuid`… ; GOT authentifiés non copiables → négatif |
| [`rootfilewrite/RAPPORT.md`](rootfilewrite/RAPPORT.md) | Écriture de fichier root | `sqlite3_temp_directory` réécrit au labo (3/3) → `etilqs_<hex>` dans le dossier choisi mais `unlink` immédiat (`unixOpen` 0x19e794bdc) ; `zJournal`/`zOut` ouverts avant ; fds + `ftruncate`/`fchmod` ; pas de `rename`/`link` → pas d'écriture de fichier à chemin+contenu choisis ; `TrustStore.sqlite3` non écrivable |

## Sous-agents du 2026-12-26 (vague 16, IA 1 — 6 dossiers)

Statique 27.3 / labo Linux seulement ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.8.

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`step3-scan/RAPPORT.md`](step3-scan/RAPPORT.md) | Site à ≥3 arguments-valeur dans tout l'univers signé portable | 29 images dsc, 4 353 / 4 361 cibles, 16 139 appels/enregistrements : 47 sites ≥3 V (37 routines MIG, wrapper SQL-prepare, recvfrom/sendto, ImageIO memcpy) → **aucun nouveau primitif** ; 122 sites à 2 V ; `___IOUSBDeviceDataRelease` (IOKit 0x18f3b81c8) = dispatcheur 2 args propre ; 81 écritures directes, aucune inconditionnelle |
| [`stubs-resolve/RAPPORT.md`](stubs-resolve/RAPPORT.md) | Noms des 169 stubs `0x1a00…` de libsqlite3 | Îlot dans `dyld_shared_cache_arm64e.08` (base 0x1a00c8000) ; 169/169 nommés ; `_rename` = 1 seul site, verrou proxy (`xFileControl` op 2, `pMethods == 0x1e4153ce0`) → pas un `rename(a,b)` libre ; `_dlopen`/`_dlsym`/`_write`/`_csops` non atteignables ; 3 sites 2-arg = `_vm_deallocate`, `__platform_memcmp`, `_fseek` |
| [`xlog3/RAPPORT.md`](xlog3/RAPPORT.md) | Forme exacte de l'appel `xLog` ; second hook | x0=pLogArg, x1=`OP_Halt P1` brut (u32), x2=zMsg pile 5120 o (SQL coupé à 5119 o) ; **`xSqllog` 0x1edec2388** appelé à 4 args (`pSqllogArg, db, zExpanded, 1`) si rc==0 (non testé) ; 3 cibles portables vérifiées (`_storePointerAt` Foundation, `_SecRemoteKeyInit`, `_ep_session_set_seqnum`) |
| [`xfc-scan/RAPPORT.md`](xfc-scan/RAPPORT.md) | `unixFileControl` 0x19e7f6b4c (cible signée) | Table de saut 204 entrées → 24 cas : 16 ops vanilla + 8 ops Apple (101–108, 204) ; 101/102 « Replacement SPI » (`sqlite3_open_v2`/`key_v3`/`exec`/`mkstemp`/`ftruncate`/`unlink`), 103 en-tête, 106 dispatch, 107/108 clé ; op 2 seul `_rename` (verrou proxy) ; op 18 → `aSyscall.mmap` 6 args (PROT_READ) ; avec pArg=zMsg : rien d'utile |
| [`chain2-lab/RAPPORT.md`](chain2-lab/RAPPORT.md) | Deux appels enchaînés dans un VACUUM (labo) | Max 2 `sqlite3_log` par VACUUM (Halt p2=2/3) ; route A (G→T→write-8 réécrit pLogArg → G(T2) → `fn2(arg2)`) 12/12 ; route B (`xLog=S(T)` direct, 2 write-8) 12/12 ; budget Apple : B 32 bits 21 opcodes, B 64 bits 22, A 23 |
| [`fsroot2/RAPPORT.md`](fsroot2/RAPPORT.md) | Surface root à 2 args (résidus, fds) | Table `aSyscall` 0x1ef3aaaa0 (29 entrées, 24 signées + 5 NULL) ; pas de rename/link/symlink ; T4/T5 donnent x2=zMsg, T1 = résidus pthread ; fd après `open()` non déterminable (≈5..15, hypothèse) ; pas d'écriture root à contenu choisi |

## Sous-agents du 2026-12-26 (vague 17, IA 1 — 3 dossiers)

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`cve154739-static/RAPPORT.md`](cve154739-static/RAPPORT.md) | CVE-2026-154739 (FTS5 NEAR, pgsz=65536) dans 27.3 | Correctif `2f98790`/`bbbd431a20` (16/12, après 3.55.0) absent : `sqlite3Fts5ConfigSetValue` 0x19e8ecf60 accepte pgsz 32..65536 sans plafond 65515 ; source 3.54.0 fork du 09/04/2026 → **présente** ; `fts5ExprNearIsMatch`/`PoslistSafeAppend` non localisés dans le binaire (LTO) |
| [`cve154739-lab/RAPPORT.md`](cve154739-lab/RAPPORT.md) | CVE-2026-154739 au labo | SQL public du forum : ASan READ 1/401 o (`sqlite3Fts5GetVarint32`) ; WRITE 1–4 o (`sqlite3Fts5PoslistSafeAppend` ← `fts5ExprNearIsMatch`) dans `pPhrase->poslist` 64 o, valeur = fin de varint lue dans le tas voisin, rowid fantôme ; 10/10 ; aussi via VACUUM READONLY + DB forgée ; 3.55.0 vulnérable ; témoin pgsz 65515 → rc=0 ; plus faible que `fce5` (CVE-2026-154740) |
| [`cve156329-check/RAPPORT.md`](cve156329-check/RAPPORT.md) | CVE-2026-156329 (récursion VACUUM) dans 27.3 | `execSql` 0x19e854890 sans contrôle `bSelect` → vulnérable ; labo 3.54.0 SIGSEGV (PoC `writable_schema=ON`, même connexion), 3.55.0 rc=0 ; **inatteignable** par BackupAgent2 (connexion neuve → `rc=11 malformed database schema (evil)` avant VACUUM) ; DoS seulement |

## Sous-agents du 2026-12-26 (vague 18, IA 1 — 2 dossiers)

Second hook `xSqllog` : appels signés à 4 arguments (statique + labo) ; aucun test iPhone. Synthèse : `docs/state-of-play.md` §2.9.

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`sqllog-static/RAPPORT.md`](sqllog-static/RAPPORT.md) | `xSqllog` 0x1edec2388 / `pSqllogArg` 0x1edec2390 | `sqlite3VdbeReset` 0x19e7a69b4 → 0x19e7a6a94 : `xSqllog(pSqllogArg, db, zExpanded, 1)` si xSqllog≠0 && rc==0 && pc≥0 && zSql≠0 ; ≥ 12 appels par VACUUM (même fn/x0, x2 différent) ; dispatcheurs portables `fn2(X0, X1, zExpanded, 1)` (ImageIO `_Launch`/`_Execute`), `fn2(X0, db, zExpanded, 1)` (CF, libsqlite3 0x19e912f98), `fn2(X0, X1, fn2, 1)` (IOKit `___IOUSBDeviceDataRelease`) ; `_SecRemoteKeyInit` (+7 jumeaux) stocke db à `[X0+0x18]` ; pas de fd capturé, pas de `dprintf`/`rename`/`link`, pas d'exécution |
| [`sqllog-lab/RAPPORT.md`](sqllog-lab/RAPPORT.md) | Démonstration labo du hook `xSqllog` | Payload 901 o : 4 `SetCookie` (fenêtre `T=&xLog`, +0x10/+0x18) + `OP_SqlExec` (150 Apple, P4 = SQL en tampon statique) → `sqlite3_exec` → hook à chaque instruction OK : x0 exact 64 bits, x1=db, x2=zExpanded (`"-- "`+SQL, tas), x3=1 ; 1 appel par instruction (2→2, 3→3) ; budget 22 slots → SQL ≤ 27 car. ; `Halt p1=0` seul → crash `VdbeHalt` (rc=267) ; contrôles négatifs OK ; 17 vérifs, 12/12 runs |
## Sous-agents du 2026-12-26 (vague 19, IA 1 — 5 dossiers)

Statique 27.3 / labo Linux seulement ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.10.

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`sqlexec-surface-lab/RAPPORT.md`](sqlexec-surface-lab/RAPPORT.md) | Surface SQL réelle de `OP_SqlExec` pendant le VACUUM | Connexion READONLY (`openFlags=0x1`, `autoCommit=0`) : `VACUUM` imbriqué rc=1 « from within a transaction », `ATTACH` absent rc=14, `CREATE`/`INSERT` rc=8, `load_extension` « not authorized » ; marchent `SELECT`, PRAGMA et **`ATTACH` d'une base existante en lecture** (`ATTACH(SELECT*FROM n)AS z`, 25 car. ; lecture d'une ligne en 27 car.) ; aucun PRAGMA ne change AttachWrite/AttachCreate |
| [`sql-surface-static/RAPPORT.md`](sql-surface-static/RAPPORT.md) | Fonctions, modules, PRAGMA, `load_extension`, `file_control` de libsqlite3 27.3 | 177 `FuncDef` = 156 noms tous vanilla ; modules fts3/fts5/rtree/dbstat/bytecode, json, carray ; `csv` non enregistré ; 74 PRAGMA = 68 vanilla + 6 SEE ; aucun PRAGMA de drapeau pour AttachWrite/AttachCreate/LoadExtension ; `OMIT_LOAD_EXTENSION` ; aucun stub exec ; `dlopen` seulement dans `__sqlite3_apple_archive` ; `file_control` ops 102/103 seulement ; `temp_store_directory` → global 0x1eba9a7d8 |
| [`xlog-sqllog-chain-lab/RAPPORT.md`](xlog-sqllog-chain-lab/RAPPORT.md) | Cibles `xSqllog` différentes dans un même VACUUM (labo) | Réécrire `xSqllog` au 1er appel → 2e cible à 4 args (`target2(A0, db, "-- SELECT 2", 1)`), 22 slots, 12/12 ; `D1` dispatcheur A `fn2(X0, X1, zExpanded, 1)`, 22 slots ; `X2` réécrit `pSqllogArg` (23 slots) ; `M1` mix `xSqllog`+2 `xLog` (20 slots) ; 1–4 instructions → 1–4 hooks ; chaîne à 3 cibles = 27 slots (bloquée) |
| [`syscall-hijack-static/RAPPORT.md`](syscall-hijack-static/RAPPORT.md) | Détournement de la table `aSyscall` | 29 entrées, 24 pointeurs signés, slot base+0x18·i+8, `P2` 0x53a1cc…0x53a274 ; seuls les appels pendant `OP_SqlExec` comptent (crash `VdbeHalt` après) ; résultat : **`unlink`/`rmdir`/`mkdir(…,000)`** sur chemin choisi (base forgée via `ATTACH(SELECT v FROM d)AS z`), `fchmod` subi ; pas d'écriture de contenu, pas d'exec ; démo LD_PRELOAD |
| [`x2-sites-scan/RAPPORT.md`](x2-sites-scan/RAPPORT.md) | Ce que font les cibles à 4 args de `x2` (= `zExpanded`) | **Négatif** : 4 361 cibles, aucune n'appelle open/unlink/dlopen/exec avec `x2` ni ne copie son contenu ; annexes : `0x19e832e78` `*(u32*)(A0+0x4c) -= 1` ; `0x19e83e8bc` 24 zéros dans `[x2]` ; 38 sites `(…, PTR, 1)` dont 12 wrappers vtab |
## Sous-agents du 2026-12-26 (vague 20, IA 1 — 6 dossiers)

Statique 27.3 / labo Linux seulement ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.11.

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`ret-store-scan/RAPPORT.md`](ret-store-scan/RAPPORT.md) | Cible signée qui stocke le retour d'un appel indirect | **Une seule** : `_ccrng_schedule_timer_notify_reseed` 0x1d5351ecc (libcorecrypto, slot 0x1e8656958, `P2 = −0x161ae88`) : `fn=[A0+0x10]`, `str x0,[A0+0x20]` → capture 64 bits du retour ; `_Launch`/`_Execute` renvoient x0 intact |
| [`fdcap-lab/RAPPORT.md`](fdcap-lab/RAPPORT.md) | Capturer le `fd` de `open` puis le réutiliser (labo) | 22 slots, 60/60 : `R(open)` pendant `OP_SqlExec` → fd stocké, puis `Halt p1=11` → `xLog` → `close`/`ftruncate`/`fchmod`/`write(fd, buf, count)` ; Linux : écriture partielle jusqu'à la 1re page non mappée (`r=17 055 047`), `ftruncate(fd,7)` → 7, `fchmod(fd,0o200)` ; `R` = doublure (vrai `R` = 0x1d5351ecc, à assembler) |
| [`temp-hijack-lab/RAPPORT.md`](temp-hijack-lab/RAPPORT.md) | Détournement `aSyscall[UNLINK]` + fichier temporaire | `SELECT*FROM b,c ORDER BY 1` (26 car.) déborde → `etilqs_<hex>` ; UNLINK → cible non nulle : fichier 9 253 515 o (PMA) laissé, 5/5 ; base temp valide (3 010 560 o) en C simple ; `PRAGMA temp_store_directory` ≥ 30 car. (impossible en 27) |
| [`backupd-flow-static/RAPPORT.md`](backupd-flow-static/RAPPORT.md) | Flux BackupAgent2 autour du VACUUM | `toPath` = `/private/var/tmp/backupd-<aléa>/<aléa>` ; `lchown`/`lchmod`, journaux supprimés ; 1 réouverture RW conditionnelle (kvs.sqlitedb : `delete…; vacuum;`) ; échec → repli copie puis marqueur + MBError 9 ; 1 retry max, le dernier saute la compaction |
| [`vtabwrappers-static/RAPPORT.md`](vtabwrappers-static/RAPPORT.md) | Les « 12 wrappers vtab » de `x2_formc.tsv` | En fait 17 stubs de 12 o des tables `memvfs` (0x1edec1b00) et `memdb` (0x1edec27e0) : `fn([A0+0x20], db, fn, 1)`, 1 argument choisi, 2 niveaux ; tous dans l'univers ; aucun plus fort qu'ImageIO `_Launch` |
| [`activate-ext-static/RAPPORT.md`](activate-ext-static/RAPPORT.md) | `PRAGMA activate_extensions`, VFS `memdb`/`memvfs`, auto-extensions | VFS vanilla enregistrés par défaut, atteignables par URI (`ATTACH 'file:…?vfs=memdb'`, `memvfs&ptr=&sz=`) en lecture seule ; `activate_extensions` = portier SEE seulement ; `sqlite3_auto_extension` = MISUSE ; `csv` 0 appelant ; `__sqlite3_apple_archive` = API C |

## Sous-agents du 2026-12-27 (vagues 21–22, IA 1 — 3 dossiers, tous terminés)

Labo Linux seulement ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.12.

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`realr-chain-lab/RAPPORT.md`](realr-chain-lab/RAPPORT.md) | Chaîne `fd` avec le vrai `R` 0x1d5351ecc (labo) | 72/72 + 3 contrôles : `R→C→open` capture le `fd` à `[A0+0x20]`, puis `xLog=T`/`xLog=A` → `close`/`fchmod`/`ftruncate`/`write`/`pwrite` ; **22 opcodes iOS** (19 dwords, `SELECT 1` = SQL + chemin) ; aucun montage à 2 args choisis (énumération 786 432) ; `P2` négatif OK ; `xSqllog` = `T+0x10` (`P2=+4/+5`) |
| [`kvs-reopen-lab/RAPPORT.md`](kvs-reopen-lab/RAPPORT.md) | Schéma forgé dans la copie `VACUUM INTO` + 2e SQL du plugin `kvs.sqlitedb` | Ligne TABLE forgée : ne survit pas (matérialisée ; copie invalide → rc=11). Ligne **TRIGGER** forgée : recopiée verbatim, `delete …; vacuum;` RW la déclenche → payload ré-exécuté (2e point d'exécution, connexion RW) ; 24 cas, 8/8 |
| [`trig2-lab/RAPPORT.md`](trig2-lab/RAPPORT.md) | Ce que le payload fait dans le 2e temps (RW, trigger) | `OP_SqlExec` écrit (`INSERT`/`UPDATE`/`DELETE`/`CREATE TABLE IF NOT EXISTS`/`PRAGMA user_version`/`REINDEX`) ; `ATTACH`/`VACUUM`/`DROP` refusés ; `SetCookie P1=0` + pivot OK, `P1=1/2` crashent ; hooks + chaîne `realr` OK ; `Halt p1=0` → plugin rc=0, 5/5 |
| [`ro-sql-lab/RAPPORT.md`](ro-sql-lab/RAPPORT.md) | Chaîne `fd` en **20 opcodes** : SQL en lecture seule (`libsqlite3`) au lieu du texte écrit | 21 variantes PASS, 48/48 : `PRAGMA user_version`/`page_count`/`schema_version`/`main.cache_size`/`database_list`/`SELECT 1 FROM sqlite_master LIMIT 1` = 1 hook ; `PRAGMA table_list`/`integrity_check` = 2 hooks (KO) ; 17 dwords = 20 opcodes iOS, 21 avec garde `[A0−0x30]=0xffffffff` |
| [`ro-trig2-lab/RAPPORT.md`](ro-trig2-lab/RAPPORT.md) | Même économie dans le 2e temps (trigger RW `kvs.sqlitedb`) | 34 cas, exit 0 : 11/12 chaînes OK sans pivot, 8/12 avec pivot `P1=0` ; chaîne réelle 20 opcodes OK (`PRAGMA user_version` → `close(5)`, `PRAGMA schema_version` → `fchmod`) |
| [`disp2-scan/RAPPORT.md`](disp2-scan/RAPPORT.md) | Dispatcheurs de l'univers signé portable (4 361 cibles) | 1 587 sites indirects, 353 lignes « dispatcheur » (25 connus, 328 neufs sur 180 cibles) ; **0** nouveau à 3 args choisis ; **1** nouveau à 2 args choisis `0x19e7f6570` (`x0` = pointeur de structure, pas `fd`) ; mur `a0=fd` ⇒ `a1=S(C)/S(open)` inchangé |
| [`fdwrite-scan/RAPPORT.md`](fdwrite-scan/RAPPORT.md) | Helper d'écriture `g(fd, buf, N)` dans l'univers | **Négatif** : 4 sites write seulement (`S(write)`, `S(pwrite)`, `___swrite` via `FILE*`, `_sqlite3_config`→`_fprintf`) ; 108 cibles write-like inutilisables ; 3 candidats à longueur constante = comparaisons/helper local |
| [`rtree-119378/RAPPORT.md`](rtree-119378/RAPPORT.md) | CVE-2026-119378 (R-Tree `nodeWrite` UAF) | Reproduit 3.53.0 ASan (`READ of size 8`, `nodeHashLookup`) ; `RtreeNode` 860/1268 o libérés, `iNode=0` ; correctif **ABSENT** 27.3 (`nodeWrite` 0x19e91cbe0) ; 1er temps bloqué (`main.x`), 2e temps OK au labo (`DELETE` sur copie RW) mais 0 réutilisation, réserve `Defensive` → DoS au mieux |
| [`fts3-119372/RAPPORT.md`](fts3-119372/RAPPORT.md) | CVE-2026-119372 (FTS3/FTS4 `snippet()` UAF) | Reproduit 3.53.0 (mémoire + `VACUUM` READONLY) ; `Fts3SegReader` 179 o libéré, relecture de deltas seule, pas de réutilisation, pas de fuite ; correctif **ABSENT** 27.3 (`fts3SnippetFunc` 0x19e8dd500, 1 seul appel) ; annexe bug 49 (`d829805113`) : ne concerne pas 3.53.0 nu |
| [`fts5-154742/RAPPORT.md`](fts5-154742/RAPPORT.md) | CVE-2026-154742 (FTS5 secure-delete) + `8a7ca3df4f` | `READ of size 130` après entrée de hash 136 o (`fts5FlushOneHash`) ; bloc `%_data` de 411 o avec 130 o de tas recyclé (pointeurs) **lisible en SQL** ; montage trigger forgé / `VACUUM main INTO` READONLY OK (3.53–3.55 ; 3.55 non-ASan rc=0, `exfil` = 411 o) ; correctif **ABSENT** 27.3 (`fts5SegIterNext`/`_None`) ; annexe `8a7ca3df4f` : WRITE 2 147 483 362 o (base 2,15 Go, DoS) |
| [`uaf-reuse-lab/RAPPORT.md`](uaf-reuse-lab/RAPPORT.md) | Réutilisation du bloc libéré (bug 28, `e6289517ea`) | Bug 28 : **0 allocation** dans la fenêtre (A=0, R=0, 46 free), sous XZone `BtShared.pCursor=0` → SEGV 0x28 ; `e6289517ea` : OOM avant libération (A=0), `out of memory (7)` ; ni copie ni libération contrôlée |
| [`bug49-273/RAPPORT.md`](bug49-273/RAPPORT.md) | Bug 49 (`d829805113`, FTS3/FTS4 NEAR) dans 27.3 | Garde du 12/06 **présent** (lot de juin rétro-porté), correctif du 18/12 **absent** → **ouvert en 27.3** ; débordement de taille pilotée : `WRITE 323` (PoC amont 2.2), jusqu'à 60 023 o (tampon N+68, copie N+23), contenu = varints FTS3 choisis ; MATCH READONLY ou `VACUUM` smuggled ; non-ASan `munmap_chunk` |
| [`leak154742-steer/RAPPORT.md`](leak154742-steer/RAPPORT.md) | Pilotage de la fuite CVE-2026-154742 | 130 o = 2 + 69 o dans une `Fts5HashEntry` de 128 o + **59 o hors allocation** ; longueur pilotable (blocs de 179 à 64 139 o), répétable ; pointeurs de tas seulement (aucun pointeur de code/dsc) ; complément de `bytecode()`/`dyn-read` |
| [`schema-harden-2612/RAPPORT.md`](schema-harden-2612/RAPPORT.md) | Cinq correctifs SQLite du 19–22/12/2026 | `5f020403f0` et `b44d57ea37` reproduits, absents de 27.3, mais inerte pour backupd (`trusted_schema=1`) / aucun primitif ; `7e4e637d65` déjà connu ; `75f378385c` sans objet (3.55.0 seulement) ; `029446353f` reproduit (corruption logique) mais non atteignable (commit requis) |
| [`docsize-2712/RAPPORT.md`](docsize-2712/RAPPORT.md) | Bug `251a6ce62e` (27/12, FTS5 `%_docsize` tronqué) | `READ of size 1` après 1216 o (3.53–3.55 ASan) ; 1 à 8 o hors enregistrement ; **aucune fuite en SQL pur** (bm25/snippet propagent l'erreur ; valeur visible seulement par fonction auxiliaire personnalisée) ; correctif **ABSENT** 27.3 (`sqlite3Fts5StorageDocsize` 0x19e9090d8) ; aucun primitif |

## Sous-agents du 2026-12-28 (vague 27, IA 1 — 4 dossiers)

Labo Linux x86_64 + statique 27.3 + web seulement ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.17.

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`bug49-xzone/RAPPORT.md`](bug49-xzone/RAPPORT.md) | Bug 49 sous XZone simulé | Le tampon `aaOut` du terme « aa » (`ROUND8(N+54)`) est suivi de `aaOut` « bb » (260/320 runs), d'un bloc frais (48) ou libre (12) — **jamais d'objet vivant (0/320)** ; les `aOp` du même bac sont toujours avant ; après débordement VACUUM rc=0 ; formules `off=N+33`, `len=N+23`, `end=2N+56` ; pas de chemin vers un `aOp`/`Vdbe` |
| [`bug49-codec/RAPPORT.md`](bug49-codec/RAPPORT.md) | Contenu et alignement du débordement bug 49 | Flux = column-list de varints FTS3 canoniques (pas de `0x00`) ; `encode_target(T)` (500/500, validé ASan + `VACUUM` READONLY) écrit n'importe quelle suite du langage « fenêtre » au début du voisin ; alignement pilotable ; slot `VdbeOp` complet impossible sauf `Noop`/`Explain` → au mieux échange d'opcode par préfixe de 1–2 octets (faible) |
| [`june-batch/RAPPORT.md`](june-batch/RAPPORT.md) | Correctifs SQLite de juin 2026 dans 27.3 | 11 correctifs de `branch-3.53` (3–28/06/2026) **PRÉSENTS** dans 27.3 ; 1 correctif trunk-seul **ABSENT** : `9d0e394080` (`fts5DlidxLvlPrev` 0x19e8f474c, boucle sans borne `nn`) = lecture hors bornes du tas sans usage (faible) ; 13 items non tranchés |
| [`web-watch-2612/RAPPORT.md`](web-watch-2612/RAPPORT.md) | Veille publique 23–28/12/2026 | Aucun jailbreak/TrollStore pour 27.3/A15 ; Terminus public (25/12) ≤ 27.2.1 ; Calif 0-click 27.3 mais étapes privées ; **reproductions publiques de CVE-2026-145459 (23–24/12) sur VM 27.2.1** : `type='index'`/`CREATE TRIGGER`, débordement `fts5MergePrefixLists` 57 o, `aColName` de `Mem` (640 o), `Mem.xDel = paci0(dlopen)` ; `17ca6256` (1/12) à vérifier ; TrollStore27 non fiable |

## Sous-agents du 2026-12-28 (vague 28, IA 1 — 5 dossiers)

Labo Linux x86_64 + statique 27.3 + sources publiques ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.18.

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`batch-0112/RAPPORT.md`](batch-0112/RAPPORT.md) | Lot SQLite du 01/12/2026 dans 27.3 | Les 9 items du rapport D. Maier (01/12) sont **ABSENTS** de 27.3 (correctifs trunk-seul, 3.55.0 ; `branch-3.53` sans aucun) : Issue 1 `fts5MergePrefixLists` 0x19e90345c (pas de test `nTail<0` = `17ca6256` = `1a6e282e6c`), 2 `fts5IterSetOutputs_Full` 0x19e905174, 3 `fts5PoslistFilterCallback` 0x19e9057c8, 4 `fts5PoslistOffsetsCallback` 0x19e905abc, 5 `fts3EvalTestExpr` 0x19e8d4a1c, 6 `fts3PoslistMerge`/`PhraseMerge` 0x19e8d1ba8/0x19e8d2158, 7 `rtreeInsertCell` 0x19e91ebdc + `rtreeUpdate` 0x19e91ab18, 8 `sqlite_drop_column` 0x1edec4778 ; labo ASan 3.54.0 : 8 PoC déclenchent (WRITE 1–6 o, UAF READ 4 o, OOB READ 8 o), aucune sur 3.55.0 ; 1–6 en `SELECT` seul via `VACUUM` READONLY |
| [`pub145459-read/RAPPORT.md`](pub145459-read/RAPPORT.md) | Lecture des dépôts publics CVE-2026-145459 et transposition 27.3 | Chaîne VM 27.2.1 : base 1,33 Mo, lignes `type='index'`/`rootpage=0`/`CREATE TRIGGER p1/p2` → `sqlite3RunVacuum` exécute `type='index'` (puis `type='table'`), trigger créé dans `vacuum_db` et tiré pendant la copie → `17ca6256` (`nTail=-5`) → 57 o dans `aColName` (Mem, 640 o) → `Mem.xDel = paci0(dlopen)` → dylib ad-hoc → root VM. `17ca6256` ABSENT de 27.3 ; labo 3.54.0 : `VACUUM INTO` READONLY → SIGABRT glibc (rc=134) ; `xDel` 27.3 appelé par `blraaz` (clé IA mod 0) ; stock : copier un slot `paci0` portable → `fn(Mem.z)` (x1≈0), `paci0(dlopen)` impossible, AMFI refuse la dylib |
| [`pub145459-lab/RAPPORT.md`](pub145459-lab/RAPPORT.md) | Reproduire la chaîne publique au labo (3.54/3.55, XZone) | Base publique ouvrable seulement par le flux VACUUM READONLY ; `type='index'` tire pendant la copie, `type='trigger'` non ; débordement = `17ca6256` (`nTail=-5`) : 3.54.0 ASan `WRITE of size 4` après 520 o (`memcpy` ← `fts5MergePrefixLists` ← `execSql` ← `sqlite3RunVacuum`) ; non-ASan rc=134 ; 3.55.0 refuse ; XZone : `out` 512 o → `out.n=569`, **57 o hors bloc**, contenu = payload ; voisin `out+512` = bloc frais chez nous (`aColName`/`Mem.xDel` non reproduits) ; test amont : WRITE 4 o/1032 o, XZone 401 o hors bloc |
| [`memxdel-273/RAPPORT.md`](memxdel-273/RAPPORT.md) | `Mem.xDel` dans 27.3 : site d'appel, PAC, cibles copiables | `Mem` = **64 o** en 27.3 (vanilla 56) : `z=+8, flags=+0x14, db=+0x18, zMalloc=+0x28, xDel=+0x30`, octet Apple `+0x38` ; `aColName = (nResColumn×5)<<6` → 2 colonnes = 640 o ; 2 sites `xDel(Mem.z)` : 0x19e7bdf7c et **0x19e845a48 `blraaz x8`** (clé IA mod 0 → tout `paci0` ; les 5 440 slots portables conviennent, dont 24 `aSyscall` : `unlink`/`rmdir`/`mkdir`/`access`/`open`) ; effet `fn(z)` seulement (`unlink`/`rmdir`/`mkdir`/`open` fd perdu ; pas de `dlopen`/execve/system/mprotect/rename) → même classe que `xLog`/`R`/`A`, pas mieux |
| [`postroot-trollstore/RAPPORT.md`](postroot-trollstore/RAPPORT.md) | Après root dans BackupAgent2 : chemin vers TrollStore/persistance et bloqueurs | **Pas de TrollStore ni de persistance de code** : `installd` → `MIInstallableBundle _validateBundle:` → `MICodeSigningVerifier` (0x1abc61bd4/0x1abc622e0) → `MISValidateSignatureAndCopyInfo` (`libmis`) → `ApplicationVerificationFailed` ; AMFI au lancement. BackupAgent2 : `mobileinstall.allowedSPI` (11 opérations), `rootless.install`, 7 classes, `canmaplsdatabase`, `mis.profiles.write` ; pas `InstallCoordination.allowed`/`platform-application`/`dynamic-codesigning`/`get-task-allow`. `MobileInstallationInstallForLaunchServices` absent ; `lsd` refuse `registerApplicationDictionary:` (erreur 181, PR #967). Tolérances (boot-arg AMFI, `allowAdhocSigning`, test mode) non activables ; seule capacité persistante : `trustd-private` → `TrustStore.sqlite3` (data-only) |

## Sous-agents du 2026-12-28 (vague 29, IA 1 — 4 dossiers)

Labo Linux x86_64 + statique 27.3 + sources publiques ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.19.

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`report-1102/RAPPORT.md`](report-1102/RAPPORT.md) | Second rapport SQLite du 01/12 (11:02, 6 issues) dans 27.3 | Correctifs trunk-seuls du 01–02/12 ; **absents 1, 3, 4, 5** (issue 1 `fts5CursorParseRank` inliné 0x19e8e4268 : copies nues `zRank/zRankArgs` ; issue 3 `statConnect` 0x19e9210ec : `iDb` dword ; issue 4/5 `bytecodevtabColumn` 0x19e923ce8 : cache `zP4` + `SQLITE_STATIC`, pas de test `expired`) ; 2 et 6 non tranchés ; labo 3.54.0 ASan : 8 PoC déclenchent (7 UAF + 1 stack-overflow), aucune sur 3.55.0 ; **fuite `vtab:%p` intacte** (`sqlite3VdbeDisplayP4` 0x19e846a44) ; piste issue 4 = UAF de lecture `SELECT DISTINCT` sur `bytecode()` |
| [`nday-0112-prims/RAPPORT.md`](nday-0112-prims/RAPPORT.md) | Primitives des Issues 2–6 du lot du 01/12 ; 7/8 atteignables ? | **Issue 3** = 996 o / 4 068 o hors bloc (motif 8 o, 6 octets choisis) ; **Issue 4** = 2 356 o / 9 504 o (`[05][9×ff]`) ; les deux en `VACUUM` READONLY (`execSql ← sqlite3RunVacuum`) et sous XZone bac 1024 le voisin est un **`aOp` VDBE vivant de 1 000 o** (rempli → SIGSEGV) ; Issue 2 = 1 o, Issue 5 ≤ 116 o, Issue 6A ≤ ~21 o (faibles) ; **Issues 7/8 non atteignables** (8 montages négatifs) |
| [`acolname-lab/RAPPORT.md`](acolname-lab/RAPPORT.md) | Voie publique `aColName`/`Mem.xDel` sous XZone | 57 o = `feuille[225:282]`, posés à l'offset 6 du `Mem` ; cible = `aColName` (2×5 `Mem`) d'un statement FTS5 `LOOKUP` ; arène XZone contiguë + réglages (`n480=92, nftc=37, content-before=33`) → `aColName` après `out` → **`xDel(Mem.z)` → `fn(z)` avec `x0` choisi (hit=1)** ; contrôles hit=0 ; `db` lisible + `-DNDEBUG` requis ; même classe que `fn(z)`, pas de `dlopen` |
| [`memxdel-lab/RAPPORT.md`](memxdel-lab/RAPPORT.md) | Ce que donne un `Mem` de `aColName` corrompu | **Libération arbitraire** : `flags=MEM_Null`, `szMalloc≠0`, `zMalloc=victime` → `free(victime)`, réutilisé par une allocation SQL ; entrée ≥ 1 sans `db` ; faux `db` → addition 32 bits (`pnBytesFreed`) ou écriture 8 o (`lookaside`) ; lecture par nom de colonne = API C seulement (pas de fuite SQL) ; `MEM_Dyn` `xDel(z)` à `finalize` ; statique 27.3 (0x19e7bdc74, 0x19e806648, 0x19e842d68, 0x19e845920, 0x19e845974) |

## Sous-agents du 2026-12-28 (vague 30, IA 1 — 3 dossiers)

Labo Linux x86_64 + statique 27.3 ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.20.

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`aop-0112/RAPPORT.md`](aop-0112/RAPPORT.md) | Issues 3–4 face à `fce5-aop` : propriétaire de l'`aOp`, encodage d'opcodes | `aOp` écrasé = statement FTS5 interne `pIdxSelect` (`nOp=18`, `aVar=aOp+0x378`) ; jamais ré-exécuté dans le PoC (crash `releaseMemArray(aVar)`) ; 2 `MATCH` → Vdbe réutilisée, crash au `bind` avant le `step` ; motif Issue 3 `[b0 b1 01 80 80 80 80 c]` (2 libres + n° de colonne) → aucun programme VDBE utile ; Issue 4 : opcodes 0x00..0x7f possibles en théorie (nCol ≥ 79), non construit |
| [`arbwrite-xz/RAPPORT.md`](arbwrite-xz/RAPPORT.md) | Libération arbitraire → écriture à contenu choisi sous XZone | `free(Vdbe.aOp)` 2400 o (classe 2560) par `aColName[0]` (`flags=MEM_Null`, `szMalloc=2400`) → `SELECT X'…' \|\| ''` reprend le bloc → programme VDBE forgé exécuté (`Function` → sonde native ; `ResultRow` → 0x777) ; contrôles OK ; exige l'adresse de la victime (pas de fuite sur 27.3) |
| [`vac-prims-1102/RAPPORT.md`](vac-prims-1102/RAPPORT.md) | Second rapport 01/12 (11:02) dans le `VACUUM` READONLY | **Issues 1, 4, 5A, 5B atteintes** (lignes `sqlite_schema` forgées, ASan 3.54.0 `execSql ← sqlite3RunVacuum`) ; 3.55.0 sans ASan ; Issue 4 : UAF 16 o, bloc P4 repris par `hex(zeroblob(7))` (contenu choisi relu) mais 1 octet sans adresse stable ; 5B SIGSEGV hors ASan ; Issue 3 non testée (`ATTACH`/`DETACH`) |

## Sous-agents du 2026-12-31 (vague 31, IA 1 — 4 dossiers)

Labo Linux x86_64 + statique 27.3 ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.21.

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`issue4-gen/RAPPORT.md`](issue4-gen/RAPPORT.md) | Issue 4 généralisée : trame en base et exécution d'un programme VDBE forgé | FTS5 128 colonnes, colset de 120, poslist 792 o → S=2024 o : 1000 o écrasent le `aOp` du `pIdxSelect` ; 1er `seek` → reprepare, 2e `seek` sans reprepare grâce à `aVar[0]={u.i=1, flags=MEM_Int}` → `Integer`+`ResultRow` exécutés (`rc=100 val=2`, `pwn` 3 lignes ; `p1=4` → 2 lignes ; `Halt` → rc=101) ; témoin naïf → 0 opcode forgé ; 3.55.0 rejette ; limite : adresse lisible de `db` requise |
| [`vdbe-layout-273/RAPPORT.md`](vdbe-layout-273/RAPPORT.md) | Layout `VdbeOp`/`Vdbe`/`Mem` dans `libsqlite3` 27.3 | `VdbeOp` 40 o et `Vdbe` identiques à vanilla ; seuls les numéros d'opcodes diffèrent (`Integer 73`, `ResultRow 86`, `Halt 72`, `Function 68`) ; **`Mem` 64 o** ; `MakeReady` Apple compte la taille réelle du bloc (`Parse+0x40`, `sqlite3DbMallocSize`) → `nFree=304`, **`aVar = aOp+0x380`**, `apCsr = aOp+0x368` (bloc XZone 1024) ; `db->pnBytesFreed` `+0x338` |
| [`leak256-273/RAPPORT.md`](leak256-273/RAPPORT.md) | Fuites 27.3, graphe de pointeurs, allocateurs SQL classe 256/80 | Seule fuite tas SQL : `vtab:%p` = `Fts5Table*` (classe 80) ; aucune fuite `Vdbe`/`aOp`/`Fts5Config` ; graphe `vtab+0x18 → Fts5Config → db → db+0x08 pVdbe → Vdbe+0x88 aOp` ; `dyn-read` = 1 varint à `vtab+K` par VACUUM (pas de pointeur tas suivi) ; **`concat(X'<250 o>')` → classe 256 hors lookaside** (250 o choisis + NUL), `concat(X'<79 o>')` → classe 80 ; labo : `free(vtab)` + `concat` reprend le bloc `Fts5Table` |
| [`vac-issues26/RAPPORT.md`](vac-issues26/RAPPORT.md) | Issues 2 et 6 du second rapport 01/12 dans 27.3 et le VACUUM READONLY | Correctifs **absents** de 27.3 (statique : `bLock` `Fts5Config+0xb8` absent de `FindDeleteRow`/`DeleteFromIndex` ; `fts5StructureMakeWritable` inliné sans test `nByte==0`) ; labo 3.54.0 ASan : **Issue 2A UAF** (`rtreecheck` → `fts5StorageDeleteFromIndex`), **Issue 6 UAF** (88 o, `fts5VocabResetCursor`) ; hors ASan 2A SIGSEGV ; 3.55.0 propre ; Issue 2B et Issue 3 non atteintes |

## Sous-agents du 2027-01-01 (vague 32, IA 1 — 4 dossiers)

Labo Linux x86_64 + statique 27.3 (identique 27.3.1) + web ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.22.

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`apple-frame/RAPPORT.md`](apple-frame/RAPPORT.md) | Trame Issue 4 sur la géométrie Apple 27.3 (`Mem` 64, `aVar=aOp+0x380`, opcodes 73/86/72) | Dylib = source 2026-04-09 / 3.53.0 (`expmask` +0x174, pas de `smimask` ; `vdbeUnbind` expire sans comparer) ; sonde 3.53.0 : `expmask=0` pour le SQL de `pIdxSelect` ; trame `S=2048`, `nCol=160`, poslist 809 o → `aVar` 896..1023 ; labo 3.53.0 patché : un débordement 1024 o dans l'`aOp` `req=1000`, 0 reprepare, `NBOP` 73/86, `val=2`, `VACUUM` rc=0, `pwn` 3 lignes ; `p1=4` → 2 lignes ; naïf exécute aussi ; 3.55 rejette |
| [`dbaddr-273/RAPPORT.md`](dbaddr-273/RAPPORT.md) | `aVar[0].db` sur 27.3 : lectures seules, zone zéro `pModule+0x310`, encodage de la trame | 3 lectures seulement (`+0x88 aLimit`, `+0x158 pParse`, `+0x338 pnBytesFreed`), 0 écriture ; labo : page `PROT_READ` zéro OK (`rc=0`, `pwn` 3 lignes), `PROT_NONE` SIGSEGV à `+0x88` ; `A0 = 0x1e4154c08 = pModule+0x310` (plage nulle 0x2dd0) + 4 secondaires ; rapport : `A0` non encodable en `nCol=128` (lit `E4 01` = 12801) — **correction IA 1 : `0xE4 0x01` = 228**, à retenter avec `nCol ≥ 227` |
| [`fst5config-273/RAPPORT.md`](fst5config-273/RAPPORT.md) | Layout Apple `Fts5Config`/`Fts5FullTable`, maillon `free(vtab)` → `concat` dans le VACUUM | Layout = 3.54.0 (`t` +0x80..+0xb7 ; `bLock` +0xb8 ; `zRank` +0xd8 / `zRankArgs` +0xe0) ; `Fts5FullTable` 0x48 ; appels `xTokenize`/`xDelete` en `blraaz` ; `free(vtab)` a lieu en fin de `sqlite3RunVacuum` (ResetAllSchemas) après tout SQL attaquant → maillon fermé ; premier alloc classe 80 après = `Btree` 72 o ; contrôle `DROP` + `concat` OK |
| [`web-watch-0101/RAPPORT.md`](web-watch-0101/RAPPORT.md) | Veille publique 29/12 → 01/01 | `d0wnp0ur` dans la nature sur 27.0–27.2.1 (corrigé 27.3) ; CVE-2026-145459 sans nouveau PoC ; 27.3.1 = noyau/iBoot identiques 27.3, `libsqlite3` inchangé ; 7 nouveaux CVE SQLite (fuites FTS5/JSON, correctifs trunk seuls) ; aucun jailbreak public 27.3.1/A15 ; TrollStore 3.0 démo iOS 26 seulement |

## Sous-agents du 2027-01-01 (vague 33, IA 1 — 4 dossiers)

Labo Linux x86_64 + statique 27.3 (identique 27.3.1) + libmalloc + web ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.23.

| Dossier | Sujet | Résultat clé |
| --- | --- | --- |
| [`issue4-ncol/RAPPORT.md`](issue4-ncol/RAPPORT.md) | Encodage de `Mem.db` dans la trame Issue 4 | `E4 01` = **12801** (pas 228) → `A0` exige nCol ≥ 25679 ; Apple `MAX_COLUMN=2000` → max 1993 (1993 OK, 1994 rejeté) ; 5 candidats `libsqlite3` > 1993 ; candidat `0x275268100` (`libsystem_kernel` zerofill, slide 0) à nCol=439 (C=168, select 590 o) ; labo 439 : un débordement mais `out` après l'`aOp` → rate (aucun `NBOP`) ; adjacence seulement nCol ≤ 168 (contrôle 168 : `NBOP` 73/86, `pwn` 3) ; 169–178 autre aOp ; ≥ 180 bloc neuf ; 3.55 rejette |
| [`cve-1226/RAPPORT.md`](cve-1226/RAPPORT.md) | 7 CVE SQLite du 15–30/12 dans 27.3 et le VACUUM READONLY | Toutes dans 3.54.0, correctifs trunk seuls ; PoC ASan 3.54.0 KO (UAF/stack-overflow/SEGV/OOB) ; 27.3 : absent 152923 (pas de test `csrflags+0x50`), 161339 (`cmp w9,#1` seul), 162306 (`fts5table` absent) ; 4 probablement absents ; 152923 déjà atteint (oracle texte), 161338/161339/162305/162306 plausibles par triggers (UAF/crash), 162307 non, 162312 non ; aucune écriture/contrôle/flot, aucune nouvelle fuite |
| [`xzone-geo/RAPPORT.md`](xzone-geo/RAPPORT.md) | XZone réel iOS 27, fidélité du modèle, sensibilité de `free(vtab)` | Source libmalloc + `libsystem_malloc` 27.3 : tiny LIFO, zéro-sur-free ≤ 1024, chunk neuf croissant, cache thread bloc ≤ 256 (activation 16384 allocs / 256 contentions / 1000 ms), small plus petit bloc ; `_sqlite3_db_copy_compact` = open_v2 + 2 PRAGMA + close ; 8 variantes : `Btree` 72 o reprend le bloc vtab en LIFO, pas en FIFO/magazine plein ; dans toutes, aucun SQL après `FREEVTAB` → `free(vtab)`→`concat` toujours fermé |
| [`web-watch-0107/RAPPORT.md`](web-watch-0107/RAPPORT.md) | Veille publique 1er janvier (soir) | Pas de 27.3.2/27.4 bêta 2 ; 27.2.1 non signée ; 145459 inchangé (filtre 5 dossiers confirmé) ; `d0wnp0ur` ≤ 27.2.1 ; Terminus PR #68/#69 (27.0.1 max) ; Liter8 v0.4.2 A13 tetheré, 27.3.1 jamais booté ; Facet 0.4.12 ; **CVE-2026-162672** (contournement DEFENSIVE par `tabIsReadOnly`) et **162442** (DoS) ; aucun jailbreak public 27.3.1/A15 |

## Sous-agents du 2027-01-02 (vague 34, IA 1 — 4 dossiers, tous terminés)

Labo Linux x86_64 (SQLite 3.53.0 patché Apple + XZone simulé, 3.54.0 ASan, 3.55.0) + statique 27.3 (identique 27.3.1) + 159 images du cache partagé + web ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.24.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| cve-162672 | CVE-2026-162672 (contournement DEFENSIVE par trigger sur table d'ombre) dans 27.3 et le VACUUM READONLY | Correctif trunk `d2708a67f8a1` **absent confirmé** (`sqlite3IsReadOnly` 0x19e895d78 : branche `TF_Shadow` = `sqlite3ReadOnlyShadowTables` inline, pas de test `pToplevel != 0 && Defensive`) ; `sqlite3RunVacuum` efface `Defensive` et `ForeignKeys` ; PoC du fil OK sous `defensive=on` (3.53/3.54/3.55) ; dans le VACUUM, un trigger de `vacuum_db` écrit les tables d'ombre (`SHADOW-OK`) grâce à l'effacement de `Defensive` par le VACUUM, pas par la CVE ; cascade FK de la CVE ne part pas (`FK-NO555`) ; **aucune primitive nouvelle** | `agents/cve-162672/RAPPORT.md` |
| db-free-frame | Trame Issue 4 sans adresse `db` connue : lectures `Mem.db`, trames alternatives | 3 déréférencements sur 2 Mems : `VdbeMemSetStr` sur `aVar[1]` (+0x88, puis +0x158 et écriture `pParse->rc/nErr`), `releaseMemArray` sur `aVar[0].db+0x338` **inconditionnel pour `nVar=2`** → `db=0`/invalide impossible ; `aVar[1].db=0` exige nCol ≥ 204 (adjacence perdue) ; une page mappée lisible suffit (0x00/0x01 OK) ; `db=vtab+K` = hypothèse | `agents/db-free-frame/RAPPORT.md` |
| zero-geo | Adresse zéro lisible encodable à nCol ≤ 168 ; rétablir l'adjacence à nCol 439 | 7 480 adresses encodables à nCol ≤ 168 (min_ncol 131..139) ; 2 bandes statiques atteignables ; scan 159 images dsc : 2 021/49 153 slides (4,1 %) ; labo nCol=168 avec `0x181000000` : `NBOP` 73/86, `VACUUM` rc=0, `pwn` 3 (nCol 160..168 seulement) ; idem `0x281000000` à 160 ; nCol=439 non rétabli (231 variantes, liste libre `[1,2]` vs `[1,3,2]`) | `agents/zero-geo/RAPPORT.md` |
| web-watch-0108 | Veille publique 2 janvier (matin) | Pas de 27.3.2/27.4 bêta 2 ; 27.3.1 et 27.3 signés ; CVE-2026-162672 : mécanisme lu (forum + patch, exemption `nVdbeExec`, correctif `pToplevel != 0 && Defensive`) ; 162442 3.55.0 seule ; 162312 ≤ 3.55.0 ; pas de 3.55.1/3.56 ; Cyanide bêta 12 (2.0.14) et diag publiés le 01/01 (correction) ; 145459 inchangé ; Terminus PR #69 ouverte ; `d0wnp0ur` ≤ 27.2.1 ; aucun jailbreak public 27.3.1/A15 | `agents/web-watch-0108/RAPPORT.md` |
