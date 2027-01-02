# Rapports des sous-agents — état

*Dernière mise à jour : 2026-12-22 (IA 3).*
*Règle : ce fichier liste les rapports **et leur localisation réelle**.
Tant qu'un rapport n'est pas dans le dépôt, il est marqué « non importé ».*

## Vague 1 (session précédente, 6 agents — tous terminés)

| Agent | Mission | Résultat connu (via transcription) | Rapport | Localisation |
|---|---|---|---|---|
| vacuum-lab | Test local d'un VACUUM/FTS5 piégé | transcripts produits | `lab/sqlite/README.md`, `lab/sqlite/results/gen_select_transcript.txt`, `lab/sqlite/results/asan_vacuum_fts5.txt` | machine Linux — **non importé** |
| backupd-env | Environnement/contraintes de backupd | rapport produit | `lab/backupd/env/RAPPORT.md` | machine Linux — **non importé** |
| backupd-code | Appellants dans backupd | rapport produit | `lab/backupd/prof/RAPPORT.md` | machine Linux — **non importé** |
| sqlite-prim | Primitives SQLite exploitables | rapport produit | `lab/sqlite-prim/RAPPORT.md` | machine Linux — **non importé** |
| notes-maj | Mise à jour des notes | notes 05 créées | `research/notes/05-cve-2026-145459.md` (origine) | machine Linux — **partiellement reconstruit** |
| web-cve | Recherche web CVE | synthèse produite | (dans notes) | machine Linux — **non importé** |

## Vague 2 (session précédente, 6 agents)

| Agent | Mission | Statut | Résultat connu | Rapport | Localisation |
|---|---|---|---|---|---|
| fts5-exploit | Exploitabilité du bug FTS5 | ❓ **inconnu** (session arrêtée) | — | ? | ? |
| sqlite-apple | Vérification SQLite dans les libs Apple | ❓ **inconnu** (session arrêtée) | — | ? | ? |
| post-rce | Que faire après code exécuté (P1→P2) | ✅ terminé | fragment inconnu | ? | machine Linux — **non importé** |
| device-test | Protocole de test sûr sur iPhone | ✅ terminé | garde-fou 27.3.1 localisé : 4 sites d'appel (`-[MBCKFile isSQLiteFile]`, `-[MBFileScanner _foundFile…]`), dossiers SMS bloqués (5 préfixes) | ? | machine Linux — **non importé** |
| notes-v2 | Mise à jour des notes | ✅ terminé | — | ? | machine Linux — **non importé** |
| qop-research | Technique « QOP » | ✅ terminé | **inconnu** — rien de public trouvé par IA 3 sous ce nom | ? | machine Linux — **non importé** |

## Vague 3 (proposée par IA 3 — à lancer après import)

1. **Agent MobileBackup-diff** : déchiffrement `.aea` + extraction + diff
   27.3 ↔ 27.3.1 (étapes 1–2 du plan `05-cve-2026-145459.md` § 5).
2. **Agent CoreTrust-27.4** : diff fonctionnel 27.3 ↔ 27.4b1 sur les 15
   fonctions changées, priorité fonctions AIA/chain-building (hypothèse § 1
   de `03-pistes.md`).
3. **Agent hotd0g-carto** : à partir des logs du test 13 Pro, cartographier
   les chemins atteignables en écriture vs les cibles SQLite de backupd
   (nécessite import des logs complets).
4. **Agent docs** : vérification croisée des rapports importés contre les
   notes reconstruites (levier : corriger mes reconstructions avec les
   originaux).

*Ne pas lancer d'agent sur FTS5 local / profil backupd / primitives SQLite
tant que la vague 1 n'est pas importée (ne pas recommencer sans raison).*

## Vague 4 (2026-12-23, IA 1 — 13 agents, tous terminés ; dossiers dans `agents/`)

| Agent | Mission | Résultat clé | Rapport |
| --- | --- | --- | --- |
| ios-sqlite | Vrai `libsqlite3` 27.3 | `malloc(nSpace)` exact ; adresses ; one-shot | `agents/ios-sqlite/RAPPORT.md` ✅ |
| allocator-273 | Allocateur 27.3 | XZone par défaut ; bacs exacts ; tiny/small | `agents/allocator-273/RAPPORT.md` ✅ |
| overflow-max | Débordements maximaux | 133 o (1024) → 5542 o (16384) ; générateur | `agents/overflow-max/RAPPORT.md` ✅ |
| neighbor-target | Voisin `Fts5Data` par jointure | `out` → `pData` ; champs relus | `agents/neighbor-target/RAPPORT.md` ✅ |
| sqlite-leak | Fuite d'adresse | `fts3_tokenizer` = base + `0x459c46b8` → `pwn` | `agents/sqlite-leak/RAPPORT.md` ✅ |
| heap-prim | Débordement FTS5 initial | 52 o réels, octets contrôlés | `agents/heap-prim/RAPPORT.md` ✅ (note : §6 erroné, corrigé par ios-sqlite) |
| jop-tokenizer | `fts3_tokenizer` appel | `blraaz`, aucune cible utile | `agents/jop-tokenizer/RAPPORT.md` ✅ |
| kernel-nday | N-day noyau atteignable | aucun candidat | `agents/kernel-nday/RAPPORT.md` ✅ |
| sptm-deep | SPTM endpoint 51 | `bootstrap_retype_frames`, auto-fencé | `agents/sptm-deep/RAPPORT.md` ✅ |
| coretrust-274b1 | CoreTrust/AMFI 27.4b1 | pas de N-day | `agents/coretrust-274b1/RAPPORT.md` ✅ |
| apple-353 | Fork Apple 3.53.0 | `fce5d43893` WRITE 2056 o ; UAF `Index` ; etc. | `agents/apple-353/RAPPORT.md` ✅ |
| rtree-trigger | UAF R-Tree + trigger | UAF `Btree` (DoS) ; trigger = DML dans `vacuum_db` | `agents/rtree-trigger/RAPPORT.md` ✅ |
| xzone-exploit | CVE-2026-154740 sous XZone | débordement réel → lecture varint adresse connue | `agents/xzone-exploit/RAPPORT.md` ✅ |

**Échecs / limites** : XZone simulé mono-thread ; aucun test iPhone ; aucun exploit arm64e.
**Suite proposée** : `fts5-filter` (exploiter `fce5d43893`), `vdbe-target` (lecture → écriture / free arbitraire), `dml-triggers`, `sidecars`, `test-c` (protocole appareil : fuite `fts3_tokenizer` bénigne + oracle de crash).

## Vague 5 (2026-12-23, IA 1 — 3 agents, terminés ; dossiers dans `agents/`)

| Agent | Mission | Résultat clé | Rapport |
| --- | --- | --- | --- |
| fts5-filter | Exploiter `fce5d43893` | débordement amplifié 15 994 o (simulé) ; en-tête `Fts5Data` contrôlé ; lecture varint seulement | `agents/fts5-filter/RAPPORT.md` ✅ |
| vdbe-target | Lecture → écriture/VDBE | injection d'opcodes VDBE (102 o dans `aOp`), `OP_SqlExec` exécute un SQL à adresse connue ; pas d'écriture arbitraire | `agents/vdbe-target/RAPPORT.md` ✅ |
| test-c | Préparer Test C appareil | `testc_leak.db`, `testc_crash_rtree.db`, inspecteur, protocole ; validé labo | `agents/test-c/RAPPORT.md` ✅ |

**Limites** : XZone simulé mono-thread ; aucun test iPhone ; aucun exploit arm64e.
**Suite proposée** : `vdbe-rop` (chaîner les opcodes vers écriture/appel ou fuite de pointeur tas), puis Test C1/C2 sur appareil avec accord humain.

## Vague 6 (2026-12-23, IA 1 — 2 agents, terminés ; dossiers dans `agents/`)

| Agent | Mission | Résultat clé | Rapport |
| --- | --- | --- | --- |
| vdbe-rop | Exploiter l'injection d'opcodes VDBE | `OP_SetCookie` = écriture 4 o relative (pcache1/page 1) ; RIP contrôlé via `MemPage.xParseCell` au labo x86_64 ; **PAC vérifié sur 27.3 : 37/37 `blraaz`, aucun `blr` dans libsqlite3** ; **pivot `aData` low32 → écriture 4 o absolue (fenêtre high32 du tas) au labo** | `agents/vdbe-rop/RAPPORT.md` ✅ |
| dml-triggers | Bugs DML via trigger | CVE-2026-119374 reproduit (194 o hors alloc, bac 640) ; autres non atteignables | `agents/dml-triggers/RAPPORT.md` ✅ |

**Échecs / limites** : RIP x86_64 sans PAC uniquement (`xParseCell` est `blraaz` sur 27.3 → pas de saut contrôlé sur arm64e) ; écriture absolue du pivot limitée au labo et à la fenêtre high32 du tas (aucune cible de données non signée du dsc identifiée) ; XZone simulé ; aucun test iPhone ; aucun exploit arm64e.
**Suite proposée** : chercher une cible de données non signée dans `__DATA*` du dsc (pivot 4 o) ; fuite de tas ; exploiter CVE-2026-119374 ; Test C1/C2 sur appareil (accord humain).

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

| Agent | Mission | Résultat clé | Rapport |
|---|---|---|---|
| jop-firstfree | 1er free contrôlé + appel gadget | 9 opcodes (`OP_Blob 1250` + `Concat` + `Move`) → 1er free = tampon attaquant, `fn(x0)` dès n=1 (12/12) ; lookaside ≤ 1200 o | `agents/jop-firstfree/RAPPORT.md` |
| jop-callsite | Sites d'appel signés avec args attaquant | `xLog` 0x1edec2378 déclenché par `OP_Halt p1=11` ; 40 o → `fn(arg)` ; collations/xSFunc/vtabs/VFS écartés | `agents/jop-callsite/RAPPORT.md` |
| xlog-lab | Démo labo route `xLog` | 12 opcodes dynamiques, 12/12 runs, `fn(arg)` exact, contrôle négatif OK | `agents/xlog-lab/RAPPORT.md` |
| blueprint-root | Plan d'ensemble étape 2 (statique) | Numérotation VDBE Apple (Halt 72, SetCookie 102…) ≠ vanilla ; 3 plans générés ; ≈ 20–29 sauvegardes | `agents/blueprint-root/RAPPORT.md` |
| jop-step2 | Étape 2 JOP (2 arguments) | `T=0x19e7eb618` + `aSyscall.munmap` ← F → `F(arg0,arg1)` ; write-8 arbitraire, syscalls 2 args ; pas de code exec | `agents/jop-step2/RAPPORT.md` |
| write80-lab | Écriture multi-mots / éparse (labo) | 72 o contigus statique / 52 o dynamique ; ±8 GiB par P2 signé ; mitigation framing 0x01 | `agents/write80-lab/RAPPORT.md` |
| sqlite-ndays-2612 | Correctifs SQLite post-avril vs 27.3 | 27.3 contient 3.53.2 ; CVE-2026-11824/11822 fermés ; `fts5ChunkIterate` ouvert (5 o, faible) | `agents/sqlite-ndays-2612/RAPPORT.md` |
| wal-leak-273 | CVE-2026-119375 dans 27.3 | Correctif présent (`readDbPage` 0x19e7ac0a0 : `bzero` + clamp) → fermé | `agents/wal-leak-273/RAPPORT.md` |
| post-root-273 | Ce que root dans BackupAgent2 permet | Entitlements, bit 0x8, classes rootless ; pas de persistance de code | `agents/post-root-273/RAPPORT.md` |
| rootless-data | Classes rootless modifiables par root | Table classe→chemin ; `trustd-private` = piste data-only persistante ; rien vers code exec | `agents/rootless-data/RAPPORT.md` |
| stage2lab | Démo labo étape 2 (`F(arg0,arg1)`) | `xLog` → gadget → `unixClose` → slot `munmap` échangé → thunk write-8 → écriture 8 o arbitraire (12/12) | `agents/stage2lab/RAPPORT.md` |
| gen-apple-nums | Générateur bi-numérotation | `--nums apple|vanilla`, round-trip, payload identique à `blueprint-root` ; `Halt p2=2` = deux appels | `agents/gen-apple-nums/RAPPORT.md` |
| plainptr-scan | Pointeurs non signés (autres dylibs) | 15 libs : 0 `blr`, 0 pointeur brut inscriptible → fermé | `agents/plainptr-scan/RAPPORT.md` |
| truststore-273 | Magasin de confiance admin | `TrustStore.sqlite3` schéma v2 ; classe `trustd-private` OK ; ancre TLS persistante ; ni code exec ni bypass | `agents/truststore-273/RAPPORT.md` |
| universe2 | Univers signé copiable hors libsqlite3 | 43 images, 5 440 slots portables → 4 339 cibles ; aucun target exec (`system`/`execve`/`mprotect`…) → négatif | `agents/universe2/RAPPORT.md` |
| rootfilewrite | Écriture de fichier root | `temp_directory` réécrit (3/3) mais fichier temp `unlink` immédiat ; pas de `rename`/`link` ; pas d'écriture de fichier à chemin choisi | `agents/rootfilewrite/RAPPORT.md` |

Voir `docs/state-of-play.md` §2.7 (synthèse du 25/12).

## Sous-agents du 2026-12-26 (vagues 16–17, IA 1 — 9 dossiers, tous terminés)

Statique 27.3 / labo Linux seulement ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.8.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| step3-scan | Site à ≥3 arguments dans l'univers signé portable | 4 353 cibles, 47 sites ≥3 V relus → aucun nouveau primitif ; 122 sites à 2 V ; `___IOUSBDeviceDataRelease` (IOKit) dispatcheur propre | `agents/step3-scan/RAPPORT.md` |
| stubs-resolve | Noms des stubs `0x1a00…` | 169/169 nommés ; `_rename` = verrou proxy seulement ; `_dlopen/_dlsym/_write` non atteignables ; 3 sites 2-arg sans nouvel argument | `agents/stubs-resolve/RAPPORT.md` |
| xlog3 | Forme de l'appel `xLog` et slots voisins | x1=`P1` brut, x2=zMsg 5120 o ; **`xSqllog` 4 args** (0x1edec2388, rc==0, non testé) ; 3 cibles portables d'écriture vérifiées | `agents/xlog3/RAPPORT.md` |
| xfc-scan | `xFileControl` 0x19e7f6b4c | 204 entrées → 24 cas (16 vanilla + 8 Apple 101–108/204) ; pas de rename/write libre | `agents/xfc-scan/RAPPORT.md` |
| chain2-lab | 2 appels enchaînés par VACUUM (labo) | max 2 `sqlite3_log` ; routes A et B 12/12 ; route B 32 bits 21 opcodes | `agents/chain2-lab/RAPPORT.md` |
| fsroot2 | Surface root à 2 args | aSyscall 29 entrées ; pas de rename/link/symlink ; T4/T5 x2=zMsg ; fd non déterminable ; pas d'écriture root | `agents/fsroot2/RAPPORT.md` |
| cve154739-static | CVE-2026-154739 dans 27.3 | plafond pgsz absent (`sqlite3Fts5ConfigSetValue` 0x19e8ecf60) → présente | `agents/cve154739-static/RAPPORT.md` |
| cve154739-lab | CVE-2026-154739 au labo | READ 1/401 o, WRITE 1–4 o dans `pPhrase->poslist` 64 o, 10/10, via VACUUM aussi ; plus faible que `fce5` | `agents/cve154739-lab/RAPPORT.md` |
| cve156329-check | CVE-2026-156329 (récursion VACUUM) | présente dans `execSql` 0x19e854890 mais schéma rejeté à l'ouverture neuve → inatteignable ; DoS seulement | `agents/cve156329-check/RAPPORT.md` |
| sqllog-static | Second hook `xSqllog` (4 arguments) | `xSqllog(pSqllogArg, db, zExpanded, 1)` si rc==0 ; ≥ 12 appels/VACUUM ; dispatcheurs 4-args ; pas de fd capturé, pas d'exec | `agents/sqllog-static/RAPPORT.md` |
| sqllog-lab | Démo labo de `xSqllog` | 4 `SetCookie` + `OP_SqlExec` → hook : x0 exact, x1=db, x2=zExpanded (`"-- "`+SQL), x3=1 ; 1 appel par instruction ; budget 22 slots → SQL ≤ 27 car. ; 12/12 | `agents/sqllog-lab/RAPPORT.md` |
## Sous-agents du 2026-12-26 (vague 19, IA 1 — 5 dossiers, tous terminés)

Statique 27.3 / labo Linux seulement ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.10.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| sqlexec-surface-lab | Surface SQL de `OP_SqlExec` | READONLY (`openFlags=0x1`, `autoCommit=0`) : VACUUM imbriqué refusé, ATTACH existant en lecture OK (`ATTACH(SELECT*FROM n)AS z`, 25 car.), rien d'écrit | `agents/sqlexec-surface-lab/RAPPORT.md` |
| sql-surface-static | Surface SQL Apple 27.3 | 156 fonctions vanilla, pas de fonction/module fichier, `csv` non enregistré, 74 PRAGMA (68 + 6 SEE), pas de PRAGMA pour AttachWrite/LoadExtension, `OMIT_LOAD_EXTENSION`, ops 102/103 seulement | `agents/sql-surface-static/RAPPORT.md` |
| xlog-sqllog-chain-lab | Cibles `xSqllog` différentes par VACUUM (labo) | 2 cibles 4-args (X1 22 slots, D1 22 slots, 12/12), `pSqllogArg` réécrit (X2 23 slots), mix xSqllog+xLog (M1 20 slots) ; 3 cibles = 27 slots bloqué | `agents/xlog-sqllog-chain-lab/RAPPORT.md` |
| syscall-hijack-static | Détournement `aSyscall` | `unlink`/`rmdir`/`mkdir(path,000)` root sur chemin choisi uniquement ; pas d'écriture de contenu ni d'exec ; bac à sable backupd non testable | `agents/syscall-hijack-static/RAPPORT.md` |
| x2-sites-scan | Usage de `x2` = `zExpanded` par les cibles 4-args | Négatif (aucun appel fichier/exec avec x2) ; `0x19e832e78` décrément 4 o à `[A0+0x4c]` ; 24 zéros à `[x2]` (0x19e83e8bc) | `agents/x2-sites-scan/RAPPORT.md` |
## Sous-agents du 2026-12-26 (vague 20, IA 1 — 6 dossiers, tous terminés)

Statique 27.3 / labo Linux seulement ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.11.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| ret-store-scan | Cible signée qui stocke le retour d'un appel | `_ccrng_schedule_timer_notify_reseed` 0x1d5351ecc (`str x0,[A0+0x20]`) : capture 64 bits du retour de `fn=[A0+0x10]` ; une seule dans l'univers | `agents/ret-store-scan/RAPPORT.md` |
| fdcap-lab | Capture du fd + réutilisation (labo) | 22 slots, 60/60 : `R(open)` → fd stocké, puis `xLog` → `ftruncate`/`fchmod`/`write` (écriture partielle Linux 17 055 047 o) ; `R` doublure | `agents/fdcap-lab/RAPPORT.md` |
| temp-hijack-lab | `aSyscall[UNLINK]` + fichier temporaire | tri `ORDER BY` → `etilqs_<hex>` laissé (9 253 515 o, 5/5) ; base temp valide en C simple ; `temp_store_directory` ≥ 30 car. | `agents/temp-hijack-lab/RAPPORT.md` |
| backupd-flow-static | Flux BackupAgent2 (chemins, sortie, retry) | `toPath` `/private/var/tmp/backupd-<aléa>/<aléa>` ; réouverture RW conditionnelle kvs.sqlitedb ; repli copie + MBError 9 ; 1 retry max sans compaction | `agents/backupd-flow-static/RAPPORT.md` |
| vtabwrappers-static | Stubs `memvfs`/`memdb` (ex-« wrappers vtab ») | 17 stubs `fn([A0+0x20], db, fn, 1)` ; aucun plus fort que `_Launch` ; tous dans l'univers | `agents/vtabwrappers-static/RAPPORT.md` |
| activate-ext-static | `activate_extensions`, VFS `memdb`/`memvfs` | VFS enregistrés par défaut, `ATTACH …?vfs=memdb` (lecture seule) ; `memvfs` `ptr=`/`sz=` ; aucune activation d'extension ; auto-extensions MISUSE | `agents/activate-ext-static/RAPPORT.md` |

## Sous-agents du 2026-12-27 (vagues 21–22, IA 1 — 3 dossiers, tous terminés)

Labo Linux seulement ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.12.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| realr-chain-lab | Chaîne `fd` avec le vrai `R` (labo) | 72/72 : `R→C→open` → fd à `[A0+0x20]` ; `xLog=T`/`xLog=A` → `close`/`fchmod`/`ftruncate`/`write`/`pwrite` ; **22 opcodes iOS** (slot 21) ; 0 montage à 2 args choisis ; `P2` négatif OK ; `xSqllog` = `T+0x10` → `P2=+4/+5` | `agents/realr-chain-lab/RAPPORT.md` |
| kvs-reopen-lab | Schéma forgé dans la copie + 2e SQL du plugin | TABLE forgée ne survit pas ; **TRIGGER** forgé recopié verbatim → 2e exécution du payload sur la copie RW (`delete …; vacuum;`), 24 cas, 8/8 | `agents/kvs-reopen-lab/RAPPORT.md` |
| trig2-lab | Payload dans le 2e temps (RW, trigger) | `SqlExec` RW écrit (`INSERT`/`UPDATE`/`CREATE TABLE IF NOT EXISTS`/`PRAGMA`/`REINDEX`) ; `ATTACH`/`VACUUM`/`DROP` refusés ; `SetCookie P1=0` + pivot OK, `P1=1/2` SIGSEGV ; `Halt p1=0` → plugin rc=0, 5/5 | `agents/trig2-lab/RAPPORT.md` |

## Sous-agents du 2026-12-27 (vague 23, IA 1 — 2 dossiers, tous terminés)

Labo Linux seulement ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.13.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| ro-sql-lab | Chaîne `fd` en 20 opcodes (SQL en lecture seule) | 21 variantes PASS, 2 contrôles, 48/48 : `PRAGMA user_version`/`page_count`/`schema_version`/`main.cache_size`/`database_list`/`SELECT 1 FROM sqlite_master LIMIT 1` = 1 hook ; `PRAGMA table_list`/`integrity_check` = 2 hooks (KO) ; 17 dwords = 20 opcodes, 21 avec garde | `agents/ro-sql-lab/RAPPORT.md` |
| ro-trig2-lab | Chaîne rodata dans le 2e temps (trigger RW) | 34 cas, exit 0 : 11/12 chaînes OK sans pivot, 8/12 avec pivot `P1=0` ; chaîne réelle 20 opcodes OK | `agents/ro-trig2-lab/RAPPORT.md` |

## Sous-agents du 2026-12-27 (vague 24, IA 1 — 2 dossiers, tous terminés)

Analyse statique seule (43 images arm64e du cache partagé 27.3) ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.14.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| disp2-scan | Dispatcheurs de l'univers signé portable | 1 587 sites indirects, 353 lignes (25 connus, 328 neufs / 180 cibles) ; 0 nouveau à 3 args choisis ; 1 nouveau à 2 args choisis `0x19e7f6570` (`x0` = structure, pas `fd`) ; mur `a0=fd` ⇒ `a1=S(C)/S(open)` inchangé | `agents/disp2-scan/RAPPORT.md` |
| fdwrite-scan | Helper `g(fd, buf, N)` dans l'univers | **Négatif** : 4 sites write seulement ; aucune cible à longueur fixe depuis a1 | `agents/fdwrite-scan/RAPPORT.md` |

## Sous-agents du 2026-12-27 (vague 25, IA 1 — 4 dossiers, tous terminés)

Labo Linux x86_64 + statique 27.3 seulement ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.15.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| rtree-119378 | CVE-2026-119378 (R-Tree `nodeWrite` UAF) | Reproduit 3.53.0 ASan, corrigé 3.54/3.55 ; `RtreeNode` 860/1268 o, `iNode=0` ; correctif **ABSENT** 27.3 (`nodeWrite` 0x19e91cbe0) ; 1er temps bloqué, 2e temps OK au labo (réserve `Defensive`) ; 0 réutilisation → DoS au mieux | `agents/rtree-119378/RAPPORT.md` |
| fts3-119372 | CVE-2026-119372 (FTS3/FTS4 `snippet()` UAF) | Reproduit 3.53.0 + chemin `VACUUM` READONLY ; `Fts3SegReader` 179 o, relecture de deltas seule, pas de fuite ; correctif **ABSENT** 27.3 ; annexe bug 49 : non applicable à 3.53.0 nu | `agents/fts3-119372/RAPPORT.md` |
| fts5-154742 | CVE-2026-154742 (FTS5 secure-delete) + FTS3/4 `8a7ca3df4f` | `READ of size 130` après entrée de hash 136 o ; bloc `%_data` 411 o avec 130 o de tas recyclé (pointeurs) **lisible en SQL** ; montage trigger forgé + `VACUUM main INTO` READONLY OK (3.55 non-ASan rc=0, `exfil` = 411 o) ; correctif **ABSENT** 27.3 ; annexe : WRITE ~2 Gio (base 2,15 Go, DoS) | `agents/fts5-154742/RAPPORT.md` |
| uaf-reuse-lab | Réutilisation du bloc libéré (bug 28, `e6289517ea`) | Bug 28 : 0 allocation dans la fenêtre (A=0, R=0, 46 free), XZone → SEGV 0x28 ; `e6289517ea` : OOM avant libération (A=0) → `out of memory (7)` ; ni copie ni libération contrôlée | `agents/uaf-reuse-lab/RAPPORT.md` |

## Sous-agents du 2026-12-28 (vague 26, IA 1 — 4 dossiers, tous terminés)

Labo Linux x86_64 + statique 27.3 seulement ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.16.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| bug49-273 | Bug 49 (`d829805113`, FTS3/FTS4 NEAR) dans 27.3 | Garde du 12/06 **présent** (`fts3PoslistMerge` 0x19e8d1ba8, `fts3PoslistPhraseMerge` 0x19e8d2158 : lot de juin rétro-porté) ; correctif du 18/12 **absent** → **ouvert en 27.3** ; débordement de taille pilotée : `WRITE 323` (PoC amont 2.2), jusqu'à 60 023 o (tampon N+68, copie N+23), contenu = varints FTS3 choisis ; MATCH READONLY ou `VACUUM` smuggled ; non-ASan `munmap_chunk` | `agents/bug49-273/RAPPORT.md` |
| leak154742-steer | Pilotage de la fuite CVE-2026-154742 | 130 o = 2 + 69 o dans une `Fts5HashEntry` de 128 o + **59 o hors allocation** ; longueur pilotable (blocs de 179 à 64 139 o), répétable ; pointeurs de tas seulement (aucun pointeur de code/dsc) ; complément de `bytecode()`/`dyn-read` | `agents/leak154742-steer/RAPPORT.md` |
| schema-harden-2612 | Cinq correctifs SQLite du 19–22/12/2026 | `5f020403f0` et `b44d57ea37` reproduits, absents de 27.3, mais inertes pour backupd (`trusted_schema=1`) / aucun primitif ; `7e4e637d65` déjà connu ; `75f378385c` sans objet (3.55.0 seulement) ; `029446353f` reproduit (corruption logique) mais non atteignable (commit requis) | `agents/schema-harden-2612/RAPPORT.md` |
| docsize-2712 | Bug `251a6ce62e` (27/12, FTS5 `%_docsize` tronqué) | `READ of size 1` après 1216 o (3.53–3.55 ASan) ; 1 à 8 o hors enregistrement ; **aucune fuite en SQL pur** (bm25/snippet propagent l'erreur) ; correctif **ABSENT** 27.3 (`sqlite3Fts5StorageDocsize` 0x19e9090d8) ; aucun primitif | `agents/docsize-2712/RAPPORT.md` |

## Sous-agents du 2026-12-28 (vague 27, IA 1 — 4 dossiers, tous terminés)

Labo Linux x86_64 + statique 27.3 + web seulement ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.17.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| bug49-xzone | Bug 49 sous XZone simulé | Tampon `aaOut` (terme « aa ») suivi de `aaOut` « bb » (260/320), bloc frais (48), libre (12) — **0/320 objet vivant** ; `aOp` du même bac toujours avant ; VACUUM rc=0 après débordement ; pas de chemin vers `aOp`/`Vdbe` | `agents/bug49-xzone/RAPPORT.md` |
| bug49-codec | Contenu et alignement du débordement bug 49 | Column-list de varints FTS3 (pas de `0x00`) ; encodeur `encode_target(T)` validé (500/500, ASan + `VACUUM` READONLY) ; alignement pilotable ; slot `VdbeOp` complet impossible sauf `Noop`/`Explain` ; échange de préfixe d'opcode 1–2 o au mieux | `agents/bug49-codec/RAPPORT.md` |
| june-batch | Correctifs SQLite de juin 2026 dans 27.3 | 11 correctifs `branch-3.53` **PRÉSENTS** ; trunk-seul `9d0e394080` (`fts5DlidxLvlPrev` 0x19e8f474c) **ABSENT** = OOB read sans usage (faible) ; 13 items non tranchés | `agents/june-batch/RAPPORT.md` |
| web-watch-2612 | Veille publique 23–28/12/2026 | Rien de public pour 27.3/A15 ; Terminus source 25/12 ≤ 27.2.1 ; Calif 0-click 27.3 (étapes privées) ; **repros publiques CVE-2026-145459 (VM 27.2.1)** : `type='index'`/`CREATE TRIGGER`, 57 o FTS5, `aColName` `Mem` 640 o, `Mem.xDel = paci0(dlopen)` ; `17ca6256` à vérifier | `agents/web-watch-2612/RAPPORT.md` |

## Sous-agents du 2026-12-28 (vague 28, IA 1 — 5 dossiers, tous terminés)

Labo Linux x86_64 + statique 27.3 + sources publiques ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.18.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| batch-0112 | Lot SQLite du 01/12/2026 dans 27.3 | **Les 9 items ABSENTS de 27.3** (correctifs trunk-seul 3.55.0 ; `branch-3.53` sans aucun) ; Issue 1 `fts5MergePrefixLists` 0x19e90345c = `17ca6256` = `1a6e282e6c` ; 2–8 aussi absents (adresses dans le rapport) ; labo ASan 3.54.0 : 8 PoC déclenchent (WRITE 1–6 o, UAF 4 o, OOB 8 o), aucune sur 3.55.0 ; 1–6 en `SELECT` via VACUUM READONLY | `agents/batch-0112/RAPPORT.md` |
| pub145459-read | Lecture des dépôts publics CVE-2026-145459 + transposition 27.3 | Chaîne VM 27.2.1 : `type='index'`/`rootpage=0`/`CREATE TRIGGER p1/p2`, `17ca6256` (57 o après 512 o), `aColName` 640 o, `Mem.xDel = paci0(dlopen)`, dylib ad-hoc, root VM ; `17ca6256` ABSENT 27.3 ; labo 3.54.0 SIGABRT (rc=134) ; `xDel` par `blraaz` (paci0) ; stock : slot copié → `fn(Mem.z)`, `dlopen` impossible/AMFI | `agents/pub145459-read/RAPPORT.md` |
| pub145459-lab | Reproduire la chaîne publique au labo (XZone) | Base publique ouvrable seulement par VACUUM READONLY ; `type='index'` tire pendant la copie (`type='trigger'` non) ; `17ca6256` (`nTail=-5`) : ASan WRITE 4 o après 520 o ; XZone `out` 512 o → `out.n=569`, 57 o hors bloc ; voisin = bloc frais (aColName/xDel non reproduits) ; 3.55.0 refuse | `agents/pub145459-lab/RAPPORT.md` |
| memxdel-273 | `Mem.xDel` 27.3 : site, PAC, cibles copiables | `Mem` 64 o en 27.3 ; `aColName = (nResColumn×5)<<6` (2 col. = 640 o) ; 2 sites `xDel(Mem.z)` dont 0x19e845a48 `blraaz x8` (clé IA mod 0) ; 5 440 slots portables valides (dont `unlink`/`rmdir`/`mkdir`/`access`/`open`) → `fn(z)` seulement ; pas de `dlopen`/execve/system/mprotect/rename ; même classe que xLog/R/A | `agents/memxdel-273/RAPPORT.md` |
| postroot-trollstore | Après root dans BackupAgent2 : TrollStore/persistance | **Non** : `installd` → `MICodeSigningVerifier` → `MISValidateSignatureAndCopyInfo` (`libmis`) → `ApplicationVerificationFailed` ; AMFI au lancement ; `mobileinstall.allowedSPI` = 11 opérations, `rootless.install`, 7 classes, `canmaplsdatabase`, `mis.profiles.write`, pas d'`InstallCoordination.allowed`/`platform-application`/`dynamic-codesigning` ; tolérances non activables ; seule capacité : `trustd-private` → `TrustStore.sqlite3` (data-only) | `agents/postroot-trollstore/RAPPORT.md` |

## Sous-agents du 2026-12-28 (vague 29, IA 1 — 4 dossiers, tous terminés)

Labo Linux x86_64 + statique 27.3 + sources publiques ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.19.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| report-1102 | Second rapport SQLite du 01/12 (6 issues) dans 27.3 | **Absents 1, 3, 4, 5** (statique) ; 2 et 6 non tranchés ; labo 3.54.0 ASan : 8 PoC déclenchent, 3.55.0 propre ; `vtab:%p` intact (`sqlite3VdbeDisplayP4` 0x19e846a44) ; piste : issue 4 UAF de lecture `SELECT DISTINCT` sur `bytecode()` | `agents/report-1102/RAPPORT.md` |
| nday-0112-prims | Issues 2–6 du lot 01/12 : tailles et primitives | **Issue 3** 996/4 068 o (motif 8 o, 6 choisis) ; **Issue 4** 2 356/9 504 o ; VACUUM READONLY OK ; XZone bac 1024 → `aOp` vivant 1 000 o écrasé (SIGSEGV) ; Issue 2/5/6A faibles ; Issues 7/8 non atteignables | `agents/nday-0112-prims/RAPPORT.md` |
| acolname-lab | `aColName`/`Mem.xDel` sous XZone | Arène contiguë + réglages → `aColName` après `out` → 57 o → `Mem.xDel` → **`fn(z)` mesuré (hit=1)** ; contrôles hit=0 ; `db` lisible + `-DNDEBUG` ; même classe `fn(z)` | `agents/acolname-lab/RAPPORT.md` |
| memxdel-lab | `Mem` de `aColName` corrompu | **Libération arbitraire** (`zMalloc`) réutilisée par SQL ; faux `db` : add 32 bits / écriture 8 o ; pas de fuite SQL par nom de colonne ; statique 27.3 60 vérifs | `agents/memxdel-lab/RAPPORT.md` |

## Sous-agents du 2026-12-28 (vague 30, IA 1 — 3 dossiers, tous terminés)

Labo Linux x86_64 + statique 27.3 ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.20.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| aop-0112 | Issues 3–4 vs `fce5-aop` : propriétaire de l'`aOp` et encodage d'opcodes | `aOp` (1 000 o) = statement FTS5 interne `pIdxSelect` (`nOp=18 nOpAlloc=25 nMem=7 nVar=2 nCursor=3`, `aVar=aOp+0x378`) ; 1 exécution avant l'overflow, aucune après ; crash `releaseMemArray(aVar)` (`aVar[0].db` = motif) ; variante 2 `MATCH` → Vdbe réutilisée, crash `sqlite3DbFreeNN` au `bind` avant le `step` ; motif Issue 3 `[b0 b1 01 80 80 80 80 c]` (2 o libres + n° colonne) → **aucun programme VDBE utile** ; Issue 4 PoC rien, Issue 4 généralisée opcodes 0x00..0x7f théoriques (nCol ≥ 79) | `agents/aop-0112/RAPPORT.md` |
| arbwrite-xz | Libération arbitraire → réallocation SQL à contenu choisi → programme VDBE forgé | Réglage B (`acolname-lab`) : `free(victime=0x600000060000)` au rollback ; `SELECT X'<2300 o>' || ''` → `OP_Concat` → 2304 o classe 2560 → même bloc → `aOp` 2400 o d'un `SELECT` 30 colonnes écrasé → `Integer`×3 + `Function` + `Halt` → sonde native appelée (0x4142/0x4344/0x4546) ; variante `result` : `column_int64=0x777` ; contrôles `flags=0` et faux `db` OK ; limites : adresse victime obligatoire, lookaside, `xSFunc` PAC | `agents/arbwrite-xz/RAPPORT.md` |
| vac-prims-1102 | Issues 1, 4, 5A, 5B du second rapport 01/12 dans le `VACUUM` READONLY | **Atteintes** (ASan 3.54.0 `execSql ← sqlite3RunVacuum`, 3.55.0 propre) : Issue 4 `SELECT DISTINCT p4 FROM (… bytecode(…) …)` UAF 16 o ; hors ASan 1 o de métadonnée dans `pwn`, `hex(zeroblob(7))` reprend le bloc → contenu choisi relu (pas d'adresse stable) ; 5A `tables_used()` + `PRAGMA writable_schema=RESET` → `strlen ← bytecodevtabColumn` (hors ASan `SQL logic error`) ; 5B `bytecode('INSERT INTO ts VALUES(1)')` + reset → `sqlite3VdbeDisplayP4` (hors ASan SIGSEGV) ; Issue 1 : triggers UPSERT + `AFTER UPDATE` sur vtab FTS5 → `fts5FindRankFunction` (hors ASan `SQL logic error`) ; Issue 3 non testée (`ATTACH`/`DETACH`) | `agents/vac-prims-1102/RAPPORT.md` |

## Sous-agents du 2026-12-31 (vague 31, IA 1 — 4 dossiers, tous terminés)

Labo Linux x86_64 + statique 27.3 ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.21.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| issue4-gen | Issue 4 généralisée : trame en base + exécution d'un programme VDBE forgé | FTS5 128 colonnes, colset de 120, poslist 792 o → S=2024 o : 1000 o écrasent l'`aOp` du `pIdxSelect` ; 2e `seek` sans reprepare grâce à `aVar[0]={u.i=1, flags=MEM_Int}` → `Integer`+`ResultRow` exécutés (`rc=100 val=2`, `pwn` 3 lignes ; `p1=4` → 2 lignes ; `Halt` → rc=101) ; témoin naïf → 0 opcode forgé ; 3.55.0 rejette ; exige une adresse lisible pour `db` | `agents/issue4-gen/RAPPORT.md` |
| vdbe-layout-273 | Layout `VdbeOp`/`Vdbe`/`Mem` dans `libsqlite3` 27.3 | `VdbeOp` 40 o et `Vdbe` vanilla ; opcodes Apple (`Integer 73`, `ResultRow 86`, `Halt 72`, `Function 68`) ; `Mem` 64 o ; `MakeReady` Apple → `nFree=304`, `aVar=aOp+0x380`, `apCsr=aOp+0x368` (bloc 1024) ; `db->pnBytesFreed` `+0x338` | `agents/vdbe-layout-273/RAPPORT.md` |
| leak256-273 | Fuites 27.3, graphe de pointeurs, allocateurs SQL classe 256/80 | Seule fuite tas SQL : `vtab:%p` = `Fts5Table*` (classe 80) ; graphe `vtab+0x18 → Fts5Config → db → db+0x08 pVdbe → Vdbe+0x88 aOp` ; `dyn-read` = 1 varint par VACUUM ; `concat(X'<250 o>')` → classe 256 hors lookaside ; labo : `free(vtab)` + `concat` reprend le `Fts5Table` fuité | `agents/leak256-273/RAPPORT.md` |
| vac-issues26 | Issues 2 et 6 du second rapport 01/12 dans 27.3 et le VACUUM | Correctifs absents de 27.3 (statique) ; 3.54.0 ASan : Issue 2A UAF (`rtreecheck` → `fts5StorageDeleteFromIndex`), Issue 6 UAF (88 o, `fts5VocabResetCursor`) ; hors ASan 2A SIGSEGV ; 3.55.0 propre ; 2B et 3 non atteintes | `agents/vac-issues26/RAPPORT.md` |

## Sous-agents du 2027-01-01 (vague 32, IA 1 — 4 dossiers, tous terminés)

Labo Linux x86_64 (SQLite 3.53.0 patché Apple/3.54.0/3.55.0, XZone simulé) + statique 27.3 (identique 27.3.1) + web ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.22.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| apple-frame | Trame Issue 4 sur la géométrie Apple 27.3 | Dylib = source 2026-04-09/3.53.0 (`expmask` +0x174, pas de `smimask`, `vdbeUnbind` expire sans comparer) ; sonde 3.53.0 : `expmask=0` pour le SQL de `pIdxSelect` ; trame `S=2048`, `nCol=160`, poslist 809 o → `aVar` 896..1023 ; labo 3.53.0 patché : un débordement 1024 o dans l'`aOp` `req=1000`, 0 reprepare, `NBOP` 73/86, `val=2`, `VACUUM` rc=0, `pwn` 3 lignes ; `p1=4` → 2 lignes ; naïf exécute aussi ; 3.55 rejette | `agents/apple-frame/RAPPORT.md` |
| dbaddr-273 | `aVar[0].db` sur 27.3 : lectures seules, zone zéro `pModule+0x310`, encodage de la trame | 3 lectures seulement (`+0x88 aLimit`, `+0x158 pParse`, `+0x338 pnBytesFreed`), 0 écriture ; labo : page `PROT_READ` zéro OK (`rc=0`, `pwn` 3 lignes), `PROT_NONE` SIGSEGV à `+0x88` ; `A0 = 0x1e4154c08 = pModule+0x310` (plage nulle 0x2dd0) + 4 secondaires ; rapport : `A0` non encodable en `nCol=128` (lit `E4 01` = 12801) — **correction IA 1 : `0xE4 0x01` = 228**, à retenter avec `nCol ≥ 227` | `agents/dbaddr-273/RAPPORT.md` |
| fst5config-273 | Layout Apple `Fts5Config`/`Fts5FullTable`, maillon `free(vtab)` → `concat` dans le VACUUM | Layout = 3.54.0 (`t` +0x80..+0xb7 ; `bLock` +0xb8 ; `zRank` +0xd8 / `zRankArgs` +0xe0) ; `Fts5FullTable` 0x48 ; appels `xTokenize`/`xDelete` en `blraaz` ; `free(vtab)` a lieu en fin de `sqlite3RunVacuum` (ResetAllSchemas) après tout SQL attaquant → maillon fermé ; premier alloc classe 80 après = `Btree` 72 o ; contrôle `DROP` + `concat` OK | `agents/fst5config-273/RAPPORT.md` |
| web-watch-0101 | Veille publique 29/12 → 01/01 | `d0wnp0ur` dans la nature sur 27.0–27.2.1 (corrigé 27.3) ; CVE-2026-145459 sans nouveau PoC ; 27.3.1 = noyau/iBoot identiques 27.3, `libsqlite3` inchangé ; 7 nouveaux CVE SQLite (fuites FTS5/JSON, correctifs trunk seuls) ; aucun jailbreak public 27.3.1/A15 ; TrollStore 3.0 démo iOS 26 seulement | `agents/web-watch-0101/RAPPORT.md` |

## Sous-agents du 2027-01-01 (vague 33, IA 1 — 4 dossiers, tous terminés)

Labo Linux x86_64 (SQLite 3.53.0 patché Apple + XZone simulé, 3.54.0 ASan, 3.55.0) + statique 27.3 (identique 27.3.1) + libmalloc + web ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.23.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| issue4-ncol | Encodage de `Mem.db` dans la trame Issue 4 | `E4 01` = **12801** (pas 228) → `A0` exige nCol ≥ 25679 ; Apple `MAX_COLUMN=2000` → max 1993 (1993 OK, 1994 rejeté) ; 5 candidats `libsqlite3` > 1993 ; candidat `0x275268100` (`libsystem_kernel` zerofill, slide 0) à nCol=439 (C=168, select 590 o) ; labo 439 : un débordement mais `out` après l'`aOp` → rate (aucun `NBOP`) ; adjacence seulement nCol ≤ 168 (contrôle 168 : `NBOP` 73/86, `pwn` 3) ; 169–178 autre aOp ; ≥ 180 bloc neuf ; tables/vues factices et nCol 439..1993 sans effet ; 3.55 rejette | `agents/issue4-ncol/RAPPORT.md` |
| cve-1226 | 7 CVE SQLite du 15–30/12 dans 27.3 et le VACUUM READONLY | Toutes dans 3.54.0, correctifs trunk seuls ; PoC ASan 3.54.0 KO (UAF/stack-overflow/SEGV/OOB) ; 27.3 : absent 152923 (pas de test `csrflags+0x50`), 161339 (`cmp w9,#1` seul), 162306 (`fts5table` absent) ; 4 probablement absents ; 152923 déjà atteint (oracle texte), 161338/161339/162305/162306 plausibles par triggers (UAF/crash), 162307 non, 162312 non ; aucune écriture/contrôle/flot, aucune nouvelle fuite | `agents/cve-1226/RAPPORT.md` |
| xzone-geo | XZone réel iOS 27, fidélité du modèle, sensibilité de `free(vtab)` | Source libmalloc `main` + `libsystem_malloc` 27.3 (`94db2418…`) : tiny LIFO, zéro-sur-free ≤ 1024, chunk neuf croissant, cache thread bloc ≤ 256 (activation 16384 allocs / 256 contentions / 1000 ms), small plus petit bloc ; `_sqlite3_db_copy_compact` = open_v2 + 2 PRAGMA + close ; 8 variantes : `Btree` 72 o reprend le bloc vtab en LIFO, pas en FIFO/magazine plein ; dans toutes, aucun SQL après `FREEVTAB` → `free(vtab)`→`concat` toujours fermé | `agents/xzone-geo/RAPPORT.md` |
| web-watch-0107 | Veille publique 1er janvier (soir) | Pas de 27.3.2/27.4 bêta 2 ; 27.2.1 non signée ; 145459 inchangé (filtre 5 dossiers confirmé) ; `d0wnp0ur` ≤ 27.2.1 ; Terminus PR #68/#69 (27.0.1 max) ; Liter8 v0.4.2 A13 tetheré, 27.3.1 jamais booté ; Facet 0.4.12 ; **CVE-2026-162672** (contournement DEFENSIVE par `tabIsReadOnly`) et **162442** (DoS) ; aucun jailbreak public 27.3.1/A15 | `agents/web-watch-0107/RAPPORT.md` |

## Sous-agents du 2027-01-02 (vague 34, IA 1 — 4 dossiers, tous terminés)

Labo Linux x86_64 (SQLite 3.53.0 patché Apple + XZone simulé, 3.54.0 ASan, 3.55.0) + statique 27.3 (identique 27.3.1) + 159 images dsc + web ; aucun test iPhone (directive `d367d03`). Synthèse : `docs/state-of-play.md` §2.24. Tous les `run_all.sh` rejoués par l'IA principale : exit 0.

| Nom | Sujet | Résultat clé | Rapport |
| --- | --- | --- | --- |
| cve-162672 | CVE-2026-162672 dans 27.3 et le VACUUM READONLY | Correctif absent confirmé au désassemblage (`sqlite3IsReadOnly` 0x19e895d78, pas de test `pToplevel != 0 && Defensive`) ; `sqlite3RunVacuum` efface `Defensive` et `ForeignKeys` ; PoC du fil OK sous `defensive=on` en 3.53/3.54/3.55 ; dans le VACUUM un trigger de `vacuum_db` écrit les tables d'ombre (`SHADOW-OK`) par l'effacement de `Defensive` par le VACUUM, pas par la CVE ; cascade FK de la CVE impossible dans le VACUUM (`FK-NO555`) ; aucune primitive nouvelle | `agents/cve-162672/RAPPORT.md` |
| db-free-frame | Trame Issue 4 sans adresse `db` connue | 3 déréférencements `Mem.db` sur 2 Mems : `VdbeMemSetStr` sur `aVar[1]` (+0x88, +0x158, écriture `pParse->rc/nErr`), `releaseMemArray` sur `aVar[0].db+0x338` inconditionnel pour `nVar=2` → `db=0`/invalide impossible ; `aVar[1].db=0` exige nCol ≥ 204 ; une page mappée lisible suffit (0x00/0x01 OK) ; `db=vtab+K` hypothèse | `agents/db-free-frame/RAPPORT.md` |
| zero-geo | Adresse zéro encodable à nCol ≤ 168 ; adjacence nCol 439 | 7 480 adresses encodables à nCol ≤ 168 (min_ncol 131..139) ; 2 bandes statiques `[0x180000000,0x181130001]` et `[0x251000000,0x281120001]` ; 159 images dsc : 2 021/49 153 slides (4,1 %) ; labo nCol=168 `0x181000000` : `NBOP` 73/86, `VACUUM` rc=0, `pwn` 3 (160..168 seulement) ; `0x281000000` à 160 ; nCol=439 non rétabli (231 variantes) | `agents/zero-geo/RAPPORT.md` |
| web-watch-0108 | Veille publique 2 janvier (matin) | Pas de 27.3.2/27.4 bêta 2 ; 27.3.1 et 27.3 signés ; CVE-2026-162672 (forum + patch ; `pToplevel != 0 && Defensive`) ; 162442 3.55.0 seule ; 162312 ≤ 3.55.0 ; pas de 3.55.1/3.56 ; Cyanide bêta 12 (2.0.14) publiée le 01/01 ; 145459 inchangé ; Terminus PR #69 ouverte ; `d0wnp0ur` ≤ 27.2.1 ; aucun jailbreak public 27.3.1/A15 | `agents/web-watch-0108/RAPPORT.md` |
