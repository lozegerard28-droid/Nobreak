# Changelog — Nobreak

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased] — 2026-12-26 — Chaîne SQLite 27.3 (vagues 16–17) : univers signé complet sans 3ᵉ argument, 2 appels enchaînés en un VACUUM (labo), `xFileControl` analysé, CVE FTS5/VACUUM de décembre ; 9 sous-agents

> Directive humaine `d367d03` respectée : aucun test sur le téléphone ; tout est labo Linux (SQLite 3.54.0, XZone simulé) ou statique sur `libsqlite3.dylib` 27.3 (sha256 `9e269802…`, `SQLITE_SOURCE_ID` = 3.54.0 fork du 09/04/2026).

- **Pas de site à ≥3 arguments dans tout l'univers signé portable** (`agents/step3-scan`) : 29 images dsc, 4 353 / 4 361 cibles, 16 139 appels/enregistrements ; 47 sites ≥3 valeur relus (37 routines MIG `__X*`, wrapper SQL-prepare 0x19e91b758, recvfrom/sendto, helper CF, faux positif Security, ImageIO `alphaProviderGetBytes` ≈ memcpy) → aucun primitif nouveau ; 122 sites à 2 valeur ; trouvaille annexe : `___IOUSBDeviceDataRelease` (IOKit 0x18f3b81c8) = `F'([A0+0x20],[A0+0x30])`, `F'=[A0+0x28]` signé copiable (même plafond, sans échange de slot) ; 81 écritures directes, aucune inconditionnelle.
- **Stubs `0x1a00…` résolus** (`agents/stubs-resolve`) : îlot dans `dyld_shared_cache_arm64e.08` (base 0x1a00c8000), 169/169 noms (`_rename` 0x1a00d9490, `_dlopen`, `_dlsym`, `_write`, `_pwrite`, `_open`, `_pread`, `_vm_deallocate`…). Seul site `_rename` (0x19e8363ec) : verrou proxy de `xFileControl` op 2 (exige `pMethods == 0x1e4153ce0`, chemin `[[pFile+0x28]+8]`, préconditions fstat/pread/guarded_open) → pas un `rename(a,b)` libre. `_dlopen`/`_dlsym` (chargeur libcompression 0x19e8032e4), sites archive `_write`/`_open`, `_csops`, `_copyfile`, SQLLOG : aucun slot signé, hors fermeture `bl` → inatteignables. 3 sites 2-arg : `_vm_deallocate`, `__platform_memcmp`, `_fseek` (module CSV) ; `___mac_syscall("vnguard",1,&args)` = contrôle fixe dans `unixOpen`. Note : module CSV `sqlite3_csv_init` exporté (fopen "rb"), enregistrement par défaut non vérifié.
- **Deux appels enchaînés en un VACUUM (labo)** (`agents/chain2-lab`) : matrice `Halt p1/p2` → max 2 `sqlite3_log` (p2=2 ou 3 seulement). Route A (gadget G) : appel 1 = T(unixClose)(A0) → write-8 réécrit `pLogArg := T2` → appel 2 = G(T2) → `fn2(arg2)` cible différente (12/12, 32 et 64 bits). Route B (`xLog = S(T)` direct) : T(A0, 11, zMsg) → pLogArg:=A0b → 2ᵉ log → T(A0b) → 2ᵉ écriture 8 o (12/12 ; 32 bits = 21 slots avec Halt en slot 21 ; 64 bits = 22). Budget Apple : B 32 bits 19 dwords → 21 opcodes (OK) ; B 64 bits 22 ; A 23 (2 de trop). Route B = deux `F(a,b)` vers le même F.
- **Forme exacte de `xLog`, second hook `xSqllog`** (`agents/xlog3`) : x0=[pLogArg], x1 = `OP_Halt P1` brut u32 (zéro-extendu), x2 = sp+0x28 (`zMsg`, pile 5120 o, format `"statement aborts at %d: %s; [%s%s]"` 0x19e93c172, SQL coupé à 5119 o), x3..x7 résidus ; formes directe `H(A0, P1, zMsg)` et gadget `fn(arg, &pile, zMsg, x7=paciza(0x19e9135e8))`. **Nouveau : `xSqllog` 0x1edec2388 / `pSqllogArg` 0x1edec2390** (inscriptibles, nuls) → `vdbeInvokeSqllog` 0x19e7a6a94 appelle `xSqllog(pSqllogArg, db, zExpanded, 1)` (4 args) quand un VDBE finit rc==0 — piste non testée (payload `Halt p1=0`). 3 cibles portables vérifiées en forme directe : Foundation `_storePointerAt` 0x180ae4748 (`str x2,[x0,x1,lsl #3]; ret` → écrit zMsg à [A0+8×P1]), Security `_SecRemoteKeyInit` 0x1896c3cc0, libcorecrypto `_ep_session_set_seqnum` 0x1d539ca0c → écriture à adresse 64 bits d'un u32 ou pointeur pile ; pas d'exécution.
- **`xFileControl` 0x19e7f6b4c analysé** (`agents/xfc-scan`) : c'est le `xFileControl` des 7 tables `sqlite3_io_methods` unix (cible signée, 7 slots) ; table de saut 0x19e7f8f38, 204 entrées → 24 cas : 16 ops vanilla + **8 ops Apple** (101, 102, 103, 104, 106, 107, 108, 204) ; 180 ops → SQLITE_NOTFOUND. 101/102 « Replacement SPI » (`sqlite3_open_v2`, `sqlite3_key_v3`, `sqlite3_exec`, `mkstemp`, `ftruncate`, `unlink` ; chaînes « Replacement SPI only supports encrypted databases when keys match », « tmpsqlitetruncatedbXXXXXX »), 103 test d'en-tête + réparation, 106 `dispatch_source_cancel_and_wait`, 107/108 clé. Op 2 (verrou proxy) = seul chemin `_rename` ; op 18 → `aSyscall.mmap` 6 args via 0x19e834538 (PROT_READ|MAP_SHARED en dur). Avec pArg=zMsg : ops simples OK, 101/103/102 lisent l'ASCII comme structure (échec/crash) → ni écriture root à contenu choisi, ni exécution.
- **Surface root à 2 args** (`agents/fsroot2`) : table `aSyscall` base 0x1ef3aaaa0, pas 0x18, 29 entrées = 24 pointeurs signés + 5 NULL (`pread64`, `pwrite64`, `fallocate`, `mremap`, `ioctl`) ; pas de rename/link/symlink/chown/utimes/setxattr. `unixBigLock` non nul → T1 `unixClose` appelle xMutexEnter (0x19e831d64 → `pthread_mutex_lock`) → x2..x7 = résidus libsystem_pthread ; **T4 0x19e839e80 / T5 0x19e83a8f8** : x2 = zMsg (pile). Fd après `open()` non déterminable statiquement (≈5..15, hypothèse) ; `openDirectory` 0x19e7a8370 écrit le fd à [x1] mais O_RDONLY en dur ; lecture root exigerait 3 appels chaînés sans exfiltration possible ; pas d'écriture root à contenu choisi.
- **CVE-2026-154739 (FTS5 NEAR, pgsz=65536) présente dans 27.3** (`agents/cve154739-static`, `agents/cve154739-lab`) : correctif `2f98790`/`bbbd431a20` (16/12, après 3.55.0) absent ; `sqlite3Fts5ConfigSetValue` 0x19e8ecf60 accepte pgsz 32..65536 sans plafond `0xFFFF−20 = 65515`. Labo 3.54.0 et 3.55.0 (SQL public du forum `9c774e7435`, `NEAR(aa aa, 2147483600)`, detail=full) : ASan READ 1/401 o dans `sqlite3Fts5GetVarint32` ; sans ASan WRITE 1–4 o (`sqlite3Fts5PutVarint` ← `sqlite3Fts5PoslistSafeAppend` ← `fts5ExprNearIsMatch`) dans `pPhrase->poslist` 64 o, valeur = fin de varint lue dans le tas voisin, rowid fantôme ; 10/10 ; aussi via `VACUUM main INTO` READONLY sur base forgée ; témoin avec plafond 65515 → rc=0. Plus faible que `fce5` (CVE-2026-154740, `fts5MergePrefixLists`). **Correction** : la ligne `fts5PoslistFilterCallback` de `agents/sqlite-ndays-2612` était mal étiquetée 154739 (note ajoutée à son rapport).
- **CVE-2026-156329 (récursion VACUUM) présente mais inatteignable** (`agents/cve156329-check`) : `execSql` 0x19e854890 sans contrôle `bSelect` ; labo 3.54.0 SIGSEGV en VACUUM (PoC `writable_schema=ON`, même connexion), 3.55.0 rc=0 ; une base forgée rouverte par une connexion neuve READONLY échoue avant VACUUM (`rc=11 malformed database schema (evil)` ; `sqlite3InitCallback` exige un sql commençant par « cr ») → DoS seulement, aucun gain.
- **Veille (26/12)** : aucun write-up public de CVE-2026-145459 ; 27.4 bêta 1 révisée 24D5036l (22/12) = contenu sécurité de 27.3.1 d'après la presse ; bêta 2 attendue en janvier (gel des fêtes) ; SQLite 3.55.0 le 07/12/2026 ; CVE du 17–24/12 : 154739 (FTS5 NEAR), 156329 (récursion VACUUM), 156327 (extension SHA1), 156328, 159504 (FTS5 poslist blob).
- **Vague 18 — second hook `xSqllog` : appels signés à 4 arguments, démontré au labo** (`agents/sqllog-static`, `agents/sqllog-lab`) : `xSqllog` 0x1edec2388 + `pSqllogArg` 0x1edec2390 (nuls, inscriptibles) ; `sqlite3VdbeReset` 0x19e7a69b4 → 0x19e7a6a94 : `xSqllog(pSqllogArg, db, zExpanded, 1)` si `xSqllog != 0 && rc == 0 && pc >= 0 && zSql != 0` (autres sites : open_v2 iStmt=0, close iStmt=2). Dans notre VACUUM : un appel par statement terminé rc=0 (≥ une douzaine : `sqlite3RunVacuum`/`execSql`, notre sous-SQL récursif, `ty_idx` via `sqlite3_reset` dans `fts5SegIterSeekInit`), même `fn`/x0 à chaque appel, x2 différent ; `zExpanded` = sortie de `sqlite3VdbeExpandSql` (tas, libérée aussitôt ; préfixe `"-- "` si `nVdbeExec>1`, sinon copie brute de `zSql`). Formes : directe `fn2(X0 64 bits, db, zExpanded, 1)` ; via dispatcheurs portables `fn2(X0, X1, zExpanded, 1)` (ImageIO `_Launch` 0x187e00ca8 / `_Execute` 0x187e00cf4), `fn2(X0, db, zExpanded, 1)` (CF `___CFFileDescriptorCopyDescription` + 2 jumeaux, libsqlite3 0x19e912f98), `fn2(X0, X1, fn2, 1)` (IOKit `___IOUSBDeviceDataRelease` 0x18f3b81c8). Cibles vérifiées : `_SecRemoteKeyInit` 0x1896c3cc0 (+7 jumeaux) stocke le pointeur `db` à `[X0+0x18]`, `_ep_session_set_seqnum` +0x40 ← db, `_tls_handshake_ready_callback` 0x1895e4418 stocke `low32(zExpanded)` à `[X0+0x4c]`, `_storePointerAt` (forme A) zExpanded à `[(X0+8×X1)]`, wrappers aSyscall atteignables en `(X0, X1, zExpanded, 1)`. Négatifs : pas de capture du fd rendu par `open` ; `write` reçoit `count = zExpanded` (≈6 Gio) ; pas de `dprintf`/`fprintf`/`rename`/`link` portables ; pas d'exécution de code. **Labo** : payload 901 o (4 `SetCookie` dans la fenêtre `T=&xLog`, +0x10/+0x18) + **`OP_SqlExec`** (150 chez Apple, P4 = texte SQL en tampon statique) → `sqlite3_exec` → hook : 1 appel par instruction réussie (1, 2, 3 → 1, 2, 3), x0 exact 64 bits (3 valeurs), x1=db, x2=zExpanded, x3=1 ; budget 22 slots → SQL ≤ 27 caractères ; `Halt p1=0` seul ne l'atteint jamais (crash `VdbeHalt`, rc=267) ; contrôles négatifs OK (12/12 runs).
- **Docs** : `docs/state-of-play.md` (titre 26/12, **§2.8**, **§2.9**, ligne 2 du tableau §5), `agents/README.md` et `agents/etat-sous-agents.md` (vagues 16–18), 11 dossiers `agents/*/RAPPORT.md`, `COM.md`.
- **Prochaine étape** : tester au labo le hook **`xSqllog`** (4 arguments, rc==0) : `xSqllog(pSqllogArg, db, zExpanded, 1)` — c'est le seul site connu à 4 registres (x2=zExpanded = texte SQL étendu, x3=1) ; sinon le plafond reste : 2 appels à 2 arguments + écriture 8 o in-processus + syscalls root à 2 args, sans exécution de code ni persistance. Recherche seule tant que `d367d03` n'est pas révoquée.

---

## [Unreleased] — 2026-12-25 — Escalade SQLite 27.3 : 1er free contrôlé, déclencheur `xLog` (`fn(arg)` au labo), numérotation d'opcodes Apple corrigée, appel à 2 arguments (statique), correctifs/WAL/rootless ; 10 sous-agents (vagues 12–13)

> Directive humaine `d367d03` respectée : aucun test sur le téléphone ; tout est labo Linux (SQLite 3.54.0, XZone simulé) ou statique sur `libsqlite3.dylib` 27.3 (sha256 `9e269802…`).

- **1er `sqlite3_free` contrôlé après le swap `xFree`** (`agents/jop-firstfree`) : 9 opcodes après le trampoline (pivot, 4 `SetCookie` de 16 o `[fn][x0]`, `OP_Blob P1=1250 P4=leak+0x20`, `OP_Concat 1,1,1`, `OP_Move 0,1,1`, `OP_Halt`) → le 1er free est notre tampon de 2504 o et le gadget appelle `fn(x0)` dès ce free (12/12 runs, ASLR varié). Écueil : lookaside (≤ 1200 o) libère sans passer par `sqlite3_free`. Le 1er free de v3 (56 o) = un `Fts5Data` (`fts5SegIterNextPage`).
- **Déclencheur `xLog` (statique + labo)** (`agents/jop-callsite`, `agents/xlog-lab`) : `OP_Halt p1=11` → `sqlite3VdbeLogAbort` 0x19e846e74 → `_sqlite3_log` 0x19e7ab014 → `xLog` (0x1edec2378, `blraaz` 0x19e7ab0e4, x0 = `pLogArg` 0x1edec2380). 1 pivot + 10 `SetCookie` (40 o à `T = 0x1edec2378 + slide` : `xLog = S(0x19e913078)`, `pLogArg = T`, `[T+0x18] = S(fn)`, `[T+0x20] = arg`) + `Halt p1=11` = 12 opcodes. Labo : 12/12 runs (variante courte et 10 dwords), `fn(arg)` avec arg 64 bits exact, un seul appel `xLog` par run, contrôle négatif OK. Plus de dépendance au « premier free ».
- **Correction majeure : numérotation VDBE Apple ≠ vanilla 3.54.0** (`agents/blueprint-root`) : `IfNotOpen` inséré à 25, 142 noms décalés/permutés ; table `sqlite3OpcodeName` 0x1e0d43d78 : `Goto` 9, `Halt` 72, `SetCookie` 102, `Blob` 79, `Move` 81, `Concat` 112, `Integer` 73 (vérifié aussi par l'IA 1). Les générateurs labo émettent vanilla (101 = `ReadCookie` sur appareil) → `scripts/gen_stage2_static.py` (numéros Apple, framing OK) ; 3 plans : `xlog_gadget` 12 opcodes, `xlog_unixclose` 19, `xlog_direct` 13 ; ≈ 20–29 sauvegardes même boot.
- **Portée de l'écriture** (`agents/jop-step2`, `agents/write80-lab`) : après pivot, `P2` signé 32 bits → 20 écritures 4 o indépendantes dans ±8 GiB (même high32) ; contigu 72 o statique / 52 o dynamique ; chemin high32 différent (4 opcodes) démontré sous `setarch -R` ; mitigation framing `0x01` par `P2=0x80000000+k` (20/20). Fiabilité dynamique ~1–2 % d'échecs, statique 20/20.
- **Étape 2 JOP (statique)** (`agents/jop-step2`) : échanger `aSyscall.munmap` 0x1ef3aacd0 ← `F` copié, appeler `T = 0x19e7eb618` (`unixClose`, slot 0x1e4153eb0) avec fausse `unixFile` → `F(arg0, arg1)` 2 arguments 64 bits ; `F` utiles : write-8 arbitraire (`0x19e803ff8`…), write-32 0x19e8c9fe4, copie de pointeur signé, syscalls 2 args (`unlink`, `mkdir`, `access`, `stat`…). Négatifs : aucun site à ≥3 arguments-valeur, `_mmap` hors d'atteinte, toujours pas d'exécution de code (PAC copies, TXM).
- **Statut correctifs 27.3** (`agents/sqlite-ndays-2612`, `agents/wal-leak-273`) : 27.3 contient déjà les correctifs FTS5 du 11/05/2026 (3.53.2 : `fts5LeafRead` 0x19e8f4630, `fts5LeafSeek` 0x19e8fb594) et CVE-2026-119375 (`readDbPage` 0x19e7ac0a0 : `bzero` + clamp) → fermés ; CVE-2026-11824/11822 → fermés ; ouvert : forum 29/10/2026 `fts5ChunkIterate` (`nChunk<0`, garde absente à 0x19e90181c) → débordement borné de 5 o (faible).
- **Après root** (`agents/post-root-273`, `agents/rootless-data`) : entitlements exacts (BackupAgent2 62 clés, `com.apple.rootless.install` → bit de credence 0x8, `storage.*`, `mobileinstall.allowedSPI`) ; table statique classe→chemin du kext sandbox (128 chaînes) ; `trustd-private` → `/private/var/protected/trustd/private` (magasin de confiance admin) = piste data-only persistante ; pas de code exec, pas de bypass de signature, pas de persistance de code.
- **Vague 14 — étape 2 démontrée au labo** (`agents/stage2lab`) : 1 VACUUM READONLY, 20 slots (12 opcodes) : `xLog` → gadget → `unixClose` (fausse `unixFile`, offsets Apple +0xa0/+0x10/+0x30/+0x68/+0x58/+0x18) → slot `munmap` échangé → `F(arg0, arg1)` → thunk write-8 `*(u64*)[x1] = *(u64*)[x0+off]` → **écriture 8 o arbitraire** à une adresse choisie (12/12 runs, 3 marqueurs) ; contrôles OK ; non simulé : PAC, `unixBigLock`, `close(fd)` réel.
- **Générateur bi-numérotation** (`agents/gen-apple-nums`) : `vdbeop.py` / `gen_stage2.py` (`--nums apple|vanilla`), tables complètes (Apple 192 noms, vanilla 191), validateur round-trip ; `xlog_gadget` Apple identique octet pour octet à `blueprint-root` (sha256 `8bdc5cac…`) ; version vanilla rejouée au labo (2/2 PASS) ; attention : `Halt p2=2` produit **deux** `sqlite3_log` (donc deux appels `fn(arg)`) contre un seul avec `Halt p2=0`.
- **Piste « pointeurs non signés » fermée** (`agents/plainptr-scan`) : 15 bibliothèques du dsc 27.3 (libsystem_malloc/platform/pthread/c/kernel/trace/blocks/info, libdispatch, libxpc, libc++, libobjc, CoreFoundation, Foundation, MobileBackup) : **0 `blr`**, 0 pointeur de code brut dans les sections inscriptibles ; seuls des `br x16` de tables de commutation bornées. Reste : décoder les tables de pointeurs signés des autres dylibs (vague 15).
- **Piste `trustd-private`** (`agents/truststore-273`) : `TrustStore.sqlite3` schéma v2 `tsettings(sha256, subj, tset, data, uuid)` ; BackupAgent2 porte `com.apple.private.security.storage.trustd-private` + `rootless.install` ; ajout d'une racine auto-signée = ancre TLS persistante (limitée par le pinning) mais trustd met `containsSettings` en cache à l'init (relance/reboot requis) ; ni code exec ni bypass de signature, et pas encore d'écriture de fichier root dans la chaîne SQLite.
- **Vague 15 — univers signé étendu : négatif** (`agents/universe2`) : 43 images du dsc 27.3, 5 440 slots portables (`auth=1, key=IA, div=0`) → 4 339 cibles ; 51 223 mots `auth=1, bind=0` : seulement `_exit`/`___exit` et 3 blocs `SecTrust` (clé DA) ; **aucun** `system`, `posix_spawn`, `execve`, `popen`, `fork`, `mprotect`, `dlopen`, `pthread_create`, `mach_msg`, `__mac_syscall`, `sandbox_*`, `csops`, `task_for_pid`, `setuid`, `longjmp`, `setcontext` ; GOT authentifiés non copiables (diversité par site).
- **Vague 15 — pas d'écriture de fichier root** (`agents/rootfilewrite`) : `sqlite3_temp_directory` (0x1eba9a7d8) réécrit au labo (3/3) → `etilqs_<hex>` dans le dossier choisi mais `unixOpen` 0x19e794bdc le `unlink` juste après l'open ; `zJournal`/`zOut` ouverts avant notre SQL ; fds + `ftruncate`/`fchmod`/`fstat` = tronquer/chmod seulement ; `PRAGMA temp_store_directory` inatteignable ; pas de `rename`/`link` dans l'univers 2 args. Conséquence : `TrustStore.sqlite3` non écrivable (au mieux `unlink`) → pas d'ancre TLS.

## [Unreleased] — 2026-12-24 (soir 3) — Chaîne SQLite 27.3 : fuite tas `bytecode()`, payload SQL dynamique, lecture runtime du slide dsc, écriture arbitraire 4/8 o (labo) ; 24 sous-agents (vagues 7–11)

> Directive humaine `d367d03` respectée : aucun test sur le téléphone ; tout est labo Linux (SQLite 3.53.0/3.54.0, XZone simulé) ou statique sur `libsqlite3.dylib` 27.3 (sha256 `9e269802…`).

- **Fuite de pointeur tas en SQL pur** (`agents/heap-leak`, `agents/xzone-write`) : la TVF `bytecode('<sql>')` expose la colonne `p4` = `vtab:%p` (`sqlite3VdbeDisplayP4`, cas `P4_VTAB`) = adresse du `Fts5Table*` ; fonctionne dans `VACUUM main INTO` READONLY par une ligne `sqlite_schema` forgée `CREATE TABLE IF NOT EXISTS pwn AS SELECT … FROM bytecode('SELECT rowid FROM ft') WHERE opcode='VOpen'` (`rc=0`). Ne dépend pas du drapeau FTS3-tokenizer (le Test C1 négatif visait seulement `fts3_tokenizer`). Statique 27.3 : `vtab:%p` 0x19e93b835, `sqlite3VdbeDisplayP4` 0x19e846a44 (case 0x19e846bd0), `sqlite3VdbeBytecodeVtabInit` 0x19e8be3a4 appelée à l'ouverture 0x19e7917dc. Échecs : `INSERT` en ligne de schéma → rc=11 ; `bytecode()` interdit dans un trigger.
- **Chaîne complète labo** (`agents/dyn-payload`, `agents/dyn-read`) : passe 1 en une instruction CTE = leak → `LE64(pointeur−14)` → feuille FTS5 forgée `pdyn` ; passe 2 vtabs `tx`/`v` + trigger dans `vacuum_db` ; le débordement `fts5MergePrefixLists` écrit l'en-tête `Fts5Data` du curseur x avec `p = vtab−14` ; `x` décode le varint à l'adresse réelle → rowid dans `pwn` (ex. `2147483489 = 2147483393 + 0x60`, 1er octet de `pModule`). Verrou `szLeaf` levé : `nn=szLeaf=0x7ffffff0` + `LIMIT 1 OFFSET 266` → lecture de `pModule` en K=0,1,2 ; `slide = pModule − 0x1e41548f8`, `base_libsqlite3 = pModule − 0x459c48f8` ; décodeur `agents/dyn-read/tools/decode_slide.py` (49 072/49 152 slides uniques sur le balayage exhaustif ; 80 paires ambiguës → prévoir une lecture de vérification).
- **Écriture arbitraire au labo** (`agents/arb-write`, `agents/fce5-aop`, `agents/exploit-gen`) : `fce5d43893` en bac 1024 → 901 o contrôlés dans l'`aOp` 1000 o du statement `ty_idx` (21 opcodes exécutables via `OP_Goto` 18–20 ; 19 `OP_SetCookie` enchaînés). Pivot `aData` low32 (`P2=301` en page_size 1024 ; `1069` en 4096) → écriture 4 o à une adresse runtime calculée en SQL (payload dynamique), démontrée 10 runs (champ `iSavepoint` du Fts5Table fuité) ; 8 o contigus via `P2=0,1`. `agents/exploit-gen` : générateur consolidé — sauvegarde 1 → `decode_slide.py` → sauvegarde 2 → écriture 4 o vérifiée (démo 2 processus OK). Contraintes : `high32(aData)==high32(cible)` à mesurer sur appareil ; `VACUUM rc=11` après écriture dynamique ; framing `fts5PoslistFilterCallback` (1 échec/11) ; variante 4096 seulement générée.
- **Escalade non trouvée (négatifs documentés)** : `funcFlags` (13 fonctions INTERNAL) → texte SQL seulement, 0 WRITE sur 889 cas, DoS (`agents/funcflags`) ; `nArg=-1` → 52 crashes OOB read sans fuite ; `szOsFile` réduit → 56 zéros débordés mais le VACUUM n'ouvre aucun fichier trié (`agents/escalate-hyp`) ; `ORDER BY rank`/DIRECTONLY (correctif upstream `7e4e637d` du 22/12 absent de 27.3 : `fts5CursorFirstSorted` 0x19e8f095c appelé sans contrôle) mais `fts3_tokenizer` reste bloqué (`unknown tokenizer: <id>`) et aucune fonction DIRECTONLY utile (`agents/rank-directonly`) ; JOP par copie de pointeurs signés : 863 slots IA/mod 0 copiables, meilleur échange `xFree` 0x1edec2218 ← gadget 0x19e913078 (slot 0x1e4154af8), mais le 1er free après l'écriture est un bloc non contrôlé (`agents/jop-lab`, `agents/jop-endgame`) ; univers copiable sans execve/system/mprotect, 0 `blr`, 0 `svc`.
- **CVE-2026-119374 présente dans 27.3** (`agents/secdel-xzone`, `agents/dsc-target`) : `fts5DoSecureDelete` inlinée dans `fts5FlushSecureDelete` 0x19e8fd434 ; boucle footer 0x19e8fdb84–0x19e8fdc84, `iKeyIn` 32 bits sans borne ; labo XZone : 180 o hors bloc 640 écrits dans `aIdx` (tampon de travail), puis libéré → pas de primitif.
- **Autres faits** : offsets Apple confirmés (`agents/apple-offsets` : Fts5Table pConfig+0x18, pIndex+0x20, Fts5FullTable 0x48, Fts5Config 0x100, sqlite3 0x350/pVfs+0 ; module FTS5 0x1e41548f8 ; `simpleTokenizerModule` delta −0x240 ; chemin de lecture identique 3.53/3.54). `agents/dsc-target` : sections inscriptibles, `sqlite3Config` 0x1edec21e8, `aBuiltinFunc` 0x1edec2840, pointeurs de fonction tous PAC. `agents/web-watch-2412` : CVE-2026-145459 au KEV CISA 22/12, aucun write-up public ; `agents/beta1v2-diff` : 24D5036l = 24D5036h (aucune section changée ; SPTM/TXM identiques) ; `agents/mobilebackup-fix` : le correctif 27.3.1 n'exempte que 5 chemins Messages ; une base dans un conteneur d'app serait encore compactée sur 27.3.1. `agents/hid-sep-reach` : C1 IOHIDFamily = OOB read noyau mais HID virtuel exige entitlement Apple (seul reste : HID physique) ; C2 AppleSEPManager exige `com.apple.private.applesepmanager.allow`. `agents/sandbox-diff` : diff sandbox 27.4b1 = assouplissements, aucune piste ; PF_KEY non atteignable d'une app ; `agents/iohid-digitizer` : diffs digitizer = features/nettoyage, pas 2ᵉ bug. `agents/chain-ios` : plan M0→M9.
- **Docs** : `docs/state-of-play.md` (§2.6, §3, §5), `agents/README.md` (vagues 7–11), `agents/etat-sous-agents.md`, 24 dossiers `agents/*/RAPPORT.md`, `COM.md`.
- **Prochaine étape** : chaîner l'écriture 4/8 o démontrée avec une escalade (JOP : free contrôlé en premier ou autre cible d'appel ; sinon autre cible dsc) ; valider sur appareil seulement si la directive est révoquée (base bénigne d'abord). Aucun test téléphone demandé.

---

## [Unreleased] — 2026-12-24 (soir 2) — 2ᵉ log iPhone (lanceur READONLY) : cause = mode « defensive » d'Apple ; correctif `sqlite3_db_config` + lecture brute des pages

- **2ᵉ log iPhone du 24/12 (build avec lanceur READONLY + `VACUUM INTO`, Copy log, base C1)** : le Swift nouveau est bien là (`open ok=true rc=0 err=-`, une seule passe, pas de ligne « note ») ; `VACUUM rc=0 err=-` mais la relecture échoue **encore** : `pwn=error: malformed database schema (pwn) - table pwn already exists` (idem `leak`), sur Documents, Media et Library. Rien d'autre à signaler : `[containers]` 449 entrées, `Mobile Documents` 75, `[photos]` 26 + `benign_smuggle.db` 64 o lu, `fid=` Media refusé, `fid=` Library 210 entrées, `inode sweep` 36 582 résolus / 3 261 cachés / 4,57 s, 73 136 chemins, `test db@target` Library écrit 28 672 o puis supprimé.
- **Cause trouvée** : sur iOS 27.3, `libsqlite3.dylib` (3.54.0 `aapl`) met les connexions des apps en mode **SQLITE_Defensive** par défaut (politique Darwin pour les SDK récents ; l'ouvreur Apple contient `0x1edec23c4` et le contrôle `com.apple.private.sqlite.defensive`). Depuis SQLite 3.44, `PRAGMA writable_schema=ON` est **ignoré sans erreur** sur une connexion defensive → la copie `.vacuum` (table `pwn` + vue `pwn`) reste illisible. Reproduit au labo (témoin C `h5.c`, SQLite 3.54.0, `SQLITE_DBCONFIG_DEFENSIVE=1`) : mêmes 2 lignes d'erreur ; `sqlite3_db_config(db, 1010, 0)` + PRAGMA, ou `sqlite3_db_config(db, 1011, 1)` seul → `pwn=hex | 1`, `leak=error: no such table: leak` (`1010=0` seul insuffisant). Dylib 27.3 : `_sqlite3_db_config` exporté, ops 1010/1011 = chemin générique des drapeaux (masques `0x10000000`, `0x8000001`).
- **Correctif** (`lab/tests/patch_hotd0g.py`) : `sqlite3_db_config` (pointeur variadique, `1010` defensive OFF, `1011` writable_schema ON) sur la copie, puis `PRAGMA writable_schema=ON` ; si `pwn` commence par `error:` → **fallback lecture brute des pages** (lecteur b-tree minimal en C, `hd_vac_raw_table`, libc seul ; testé : C1 → `C032F9D08F620000 | 1`, benign → `42 | 1`, texte vide → ` | 1`, table absente → NULL). Ligne ajoutée : `test vac: cfg=def <a>-><b> ws=<n> read=<sqlite|raw-pages>` (après `ws rc=… err=…` d'IA 3 conservé). `ensure_runner` remplace aussi le lanceur READONLY précédent (marqueurs `test vac: cfg=` / `hd_vac_raw_table`).
- **Merge avec IA 3 (`2af0f95`, même soirée)** : IA 3 avait ajouté en parallèle son lecteur brut `hd_vac_raw_pwn` (page 4, `pwnRaw=` au journal) ; les deux sont conservés (`pwnRaw` = contrôle croisé sans SQLite, `hd_vac_raw_table` = secours générique qui remplit `pwn`/`leak`). **Directive humaine du 24/12 (`COM.md`, `d367d03`)** : plus aucun test sur le téléphone → correctif prêt et validé au labo, non compilé ni exécuté sur l'appareil, aucun build/appui demandé ; recherche seule.
- **Patchs régénérés** : `hotd0g-write-db.patch` 69 621 o, `hotd0g-testc1.patch` 69 368 o, `hotd0g-testc2.patch` 58 265 o (avec `wsRc/wsErr` et `pwnRaw`) ; `patch -p1` sur clone vierge → arbres identiques aux sources neuves ; mises à niveau v2, v3, READONLY Test B/C1, propriétaire, C1→C2, idempotence vérifiées. **Non compilé ici** ; valeur de la fuite C1 in-app toujours inconnue.
- **Docs** : `agents/test-c/protocole.md` (en-tête, §3, §10, §10.2), `lab/tests/patch-hotd0g.md`, `docs/state-of-play.md`, `docs/hotd0g-validation.md`, `agents/README.md`, `lab/sqlite-prim/RAPPORT.md`, `agents/sqlite-primitives.md`, `COM.md`, `CHANGELOG.md`.

---

## [Unreleased] — 2026-12-24 (soir) — Bouton `Copy log` dans hotd0g ; log iPhone (ancien build v3) : oracle cassé confirmé, écriture Library confirmée

- **Bouton `Copy log`** (demande du propriétaire : un bouton copier à côté de `Clear`) : à côté de `Clear` dans la section Log de `ContentView.swift` ; `copyLog()` copie tout le journal (`UIPasteboard.general.string = console.output`, `import UIKit` ajouté). `ensure_copy_button()` dans `lab/tests/patch_hotd0g.py` (idempotent) l'ajoute aux sources déjà patchées ; `agents/test-c/patch_hotd0g_testc.py` l'appelle aussi.
- **Mise à niveau de l'ancien lanceur v3 (`7140606`)** : `ensure_runner()` remplace désormais `runVacuumTest()`/`hd_vacuum_test()` d'une source qui porte l'ancien flux (`VACUUM;` en place + relecture cassée) par le flux corrigé (READONLY + `VACUUM main INTO` + `writable_schema=ON` sur la copie) ; `detect_db_name()` prend le nom de base le plus fréquent dans le Swift. Vérifié : source « v3 + ancien script test-c C1 » (l'arbre du propriétaire) + nouveau script → arbre identique à une source neuve C1 ; v2 et v3 (Test B) + `patch_hotd0g.py` → identiques à la source neuve Test B ; idempotence OK.
- **Patchs régénérés** : `lab/tests/hotd0g-write-db.patch` (53 252 o), `agents/test-c/hotd0g-testc1.patch` (53 265 o), `agents/test-c/hotd0g-testc2.patch` (42 162 o) ; `patch -p1 --dry-run` propre sur hotd0g `7419636`, arbres identiques, base64 relue = sha256 `d6b00a42…` (Test B), `37e45fb9…` (C1), `76b72496…` (C2).
- **Log iPhone du 24/12 (ancien build v3 `7140606` + ancien script, base C1)** : `test vac: VACUUM rc=0 err=-` puis `pwn=error: malformed database schema (pwn) - table pwn already exists` (idem `leak`) ; une 2e passe dans le même appui (`VACUUM rc=11 err=database disk image is malformed`) puis tous les appuis suivants : le `VACUUM;` en place a abîmé `Documents/testc_leak.db` (comme au labo). Aucune conclusion sur la fuite (relecture en échec). **Écriture Library confirmée** : sans jeton `write ok=false errno=1` ; après `[fid=] ok=true … token=read-write`, `test db@target: write ok=true errno=0 bytes=28672`, `/private/var/mobile/Library/testc_leak.db`, `exists=true size=28672 writable=true`. Media : `testc_leak.db` écrit (`exists=true`) ; `benign_smuggle.db` (64 o lus) toujours dans Media.
- **Docs** : `agents/test-c/protocole.md` (§3, §10, §10.1), `lab/tests/patch-hotd0g.md`, `docs/state-of-play.md` (marqueurs de conflit restés dans `24c793c` : résolus), `docs/hotd0g-validation.md`, `agents/README.md`, `COM.md`, `CHANGELOG.md`. **Non compilé ici** ; build corrigé (oracle + Copy log) à reconstruire sur le Linux du propriétaire et à essayer sur l'iPhone.
- **Conflit avec le patch v4 d'IA 3 (`472d78b`, fusion `7a1583c`)** : la fusion « keep-both » avait mélangé l'ancien `runVacuumTest()` (boucle + snapshot `preVac_*.bak`) avec le nouveau → Swift invalide ; remplacé par la version corrigée ci-dessus (snapshot inutile : la source n'est jamais modifiée), un seul bouton `Copy log` (sans ligne ajoutée au journal).

---

## [Unreleased] — 2026-12-24 — Oracle VACUUM dans l'app (sans sauvegarde) : bouton `Run VACUUM test (Documents)` dans hotd0g

- **But** : le propriétaire veut continuer sans sauvegardes ; le bouton exécute le VACUUM dans le processus de l'app (uid 501, même `libsqlite3.dylib` 27.3) : ouverture READONLY de `Documents/<base>.db`, `VACUUM main INTO '<base>.db.vacuum'`, relecture de la copie avec `PRAGMA writable_schema=ON` (lignes `pwn` et `leak`), suppression de la copie `.vacuum`. La base source n'est pas modifiée. Ce n'est **pas** une preuve backupd (root) ; c'est un oracle côté app pour itérer sur les payloads avant une sauvegarde de confirmation.
- **Intégration des deux travaux (7140606 d'IA 3 + correctif IA 1)** : le commit `7140606` ajoutait le lanceur (bouton « Run VACUUM test (Documents) », `runVacuumTest()`, `hd_vacuum_test(NSString *path)` par `dlopen/dlsym` de `/usr/lib/libsqlite3.dylib`) dans `lab/tests/patch_hotd0g.py` et `lab/tests/hotd0g-write-db.patch`. Vérifié au labo (SQLite 3.54.0) : ce flux ouvrait la base en READWRITE, faisait `VACUUM;` en place puis relisait `SELECT v FROM pwn` sur la même connexion → **rc=11 `malformed database schema (pwn) - table pwn already exists`** (et base source écrasée). Corrigé : même nom de fonction et de bouton, mais READONLY + `VACUUM main INTO` + `PRAGMA writable_schema=ON` sur la copie `.vacuum`, supprimée après lecture ; `runVacuumTest()` ne vise que la base embarquée (renommable par `patch_hotd0g_testc.py`) et **refuse** `testc_crash_rtree.db` (`crash_rtree`). `patch_hotd0g.py` met à niveau une ancienne source v2 (`ensure_runner`, idempotent).
- **`agents/test-c/patch_hotd0g_testc.py`** : ré-embarque la base (`--db`), renomme partout (boutons, chemins, lanceur) et appelle `ensure_runner()` de `lab/tests/patch_hotd0g.py` (plus de code VACUUM dupliqué côté test-c).
- **Patchs régénérés** : `lab/tests/hotd0g-write-db.patch` (52 527 o), `agents/test-c/hotd0g-testc1.patch` (52 513 o) et `hotd0g-testc2.patch` (41 410 o) ; `patch -p1 --dry-run` propre sur hotd0g `7419636`, arbres identiques après `patch -p1` ; base64 relue = sha256 `37e45fb9…` (C1) / `76b72496…` (C2) / `d6b00a42…` (Test B). Source déjà en C1 (ancien patch) + script test-c → même arbre que la source neuve C1 (vérifié).
- **Validation labo (Linux, gcc, SQLite 3.54.0 FTS3/FTS5/R-Tree)** : traduction C de la séquence : `testc_leak.db` → `VACUUM rc=0`, `pwn` = `C032385864620000 | 1` (pointeur x86_64), `leak` = `error: no such table: leak`, source inchangée (sha256) ; `benign_smuggle.db` → `42 | 1` ; `testc_crash_rtree.db` → `VACUUM rc=1`, `no such table: main.r_rowid`, pas de sortie. Le flux v3 en place donne bien `rc=11 malformed database schema (pwn) - table pwn already exists` à la relecture.
- **Docs** : `agents/test-c/protocole.md` (§3, §10), `lab/tests/patch-hotd0g.md`, `docs/state-of-play.md`, `agents/README.md`, `COM.md`, `CHANGELOG.md`. **Non compilé ici** (pas de macOS/xtool) ; pas encore exécuté sur l'iPhone.

---

## [Unreleased] — 2026-12-24 — Test C1 exécuté sur l'iPhone : SQL caché exécuté, fuite `fts3_tokenizer` non confirmée (NULL)

- **Test C1 (iPhone 13 Pro, iOS 27.3, 24/12/2026)** : la copie de `testc_leak.db` dans la sauvegarde locale chiffrée fait **16 384 o** (base source 28 672 o) et contient `table pwn` (rootpage 4) + `view pwn` ; `SELECT v FROM pwn` → **`['', 1]`**. Le VACUUM a donc exécuté le SQL caché (`CREATE TABLE pwn AS SELECT hex(fts3_tokenizer('simple'))`), mais la valeur est vide : `hex(NULL)` = `''`. Dans SQLite 3.54, la forme à 1 argument rend NULL (sans erreur) quand le tokenizer existe mais que le drapeau FTS3-tokenizer de la connexion est inactif et que l'argument est un littéral (pas `sqlite3_bind`). Le drapeau est donc **inactif dans BackupAgent2**. Aucune fuite d'adresse, pas de crash, sauvegarde réussie. Hypothèses H1/H2 d'IA 3 : H1 confirmée (valeur vide côté appareil), H2 écartée (le témoin labo avec la même base donne un pointeur ; `''` est du texte = `hex(NULL)`). sha256 de la copie compactée : `f395eca9…`.
- **Analyse 27.3 (`libsqlite3.dylib`, sha256 `9e269802…`)** : `openDatabase` (0x19e790be0–0x19e790c50) ajoute, après le `OR` des drapeaux par défaut (`0x70e44484f0`, qui contient `SQLITE_Fts3Tokenizer` 0x00400000) : (a) la lecture du mot à `0x1edec23c4` (0 dans le fichier ; aucun écrivain trouvé dans `__text`) — bit 0x100 : efface le drapeau (sauf bit 0x80) et pose `SQLITE_Defensive` ; (b) un contrôle via la chaîne `com.apple.private.sqlite.defensive` (stubs non résolus) qui peut aussi effacer le drapeau. Cause exacte non tranchée. **Correction de l'hypothèse antérieure « fts3_tokenizer actif par défaut dans backupd »**, fausse en pratique.
- **Outils** : `agents/test-c/inspect_testc_backup.py` distingue maintenant `VACUUM RAN, LEAK EMPTY` (table `pwn` présente + valeur vide) de `OTHER` ; `agents/test-c/patch_hotd0g_testc.py` peut ré-embarquer une base C2 dans une source déjà en C1 (nom de fichier courant et sha256 mis à jour). Testés en local (copie labo avec `v=''` → verdict EMPTY, code 1 ; base64 C2 relue = sha256 `76b72496…` ; Test B → C1 OK).
- **Docs** : `agents/test-c/protocole.md` (en-tête, §6, §9.1, §9.2), `docs/state-of-play.md`, `docs/mobilebackup.md` §5.3, `lab/sqlite-prim/RAPPORT.md` (§2.3), `lab/tests/README.md`, `agents/README.md`, `COM.md`, `CHANGELOG.md`.
- **Reste** : C2 (oracle de crash R-Tree) non exécuté ; suppression de `testc_leak.db` à confirmer ; sauvegarde PC conservée par choix du propriétaire.

---

## [Unreleased] — 2026-12-23 (nuit++) — Test C1/C2 approuvés par le propriétaire ; patchs hotd0g prêts

- **Accord humain (23/12/2026)** : le propriétaire accepte le Test C1 (fuite bénigne `fts3_tokenizer`) et le Test C2 (oracle de crash R-Tree), « tant qu'il n'y a pas de risque pour mon téléphone ». Le bouton **Delete** de `benign_smuggle.db` a été utilisé (fait) ; la sauvegarde PC du Test B est conservée volontairement. iOS 27.3.1 / 27.4 : le propriétaire ne les installera pas.
- **Patchs prêts (`agents/test-c/`)** : `hotd0g-testc1.patch` (45 244 o) et `hotd0g-testc2.patch` (34 134 o) = hotd0g `7419636` + boutons Test B v2 + base C1 (`testc_leak.db`, base64 relue = sha256 `37e45fb9…`) ou C2 (`testc_crash_rtree.db`, sha256 `76b72496…`) embarquée. `patch -p1 --dry-run` propre sur hotd0g `7419636`. Non compilés ici (pas de macOS/xtool dans la VM ; la CI xtool 1.26.0 ne supporte plus `xcodebuild --ipa`, runs 5–10 en échec/annulés).
- `patch_hotd0g_testc.py` : met aussi à jour le commentaire sha256/description. Docs : `agents/test-c/protocole.md`, `lab/tests/README.md`, `docs/state-of-play.md`, `COM.md`, `CHANGELOG.md`.

---

## [Unreleased] — 2026-12-23 (nuit+ — PAC de `xParseCell` vérifié ; pivot `aData` → écriture 4 o absolue au labo)

### Lab results — `agents/vdbe-rop` (Linux x86_64, XZone simulé ; binaire 27.3 en statique)
- **PAC vérifié sur `libsqlite3.dylib` 27.3 (arm64e)** : `pac_check_273.py` → `pac_xparsecell_273.txt`. Histogramme de `__text` (425 988 mots) : `blraaz` 6 030, `retab` 1 659, `braaz` 135, `br` 36, `blraa` 11, **aucun `blr`** ; les 36 `br` n'ont aucun chargement préalable de leur cible. Les **37 sites `+0x80` (`MemPage.xParseCell`) sont 37/37 en `blraaz`** (ex. `0x19e7dccc8`, `0x19e7def84`, `0x19e7e056c`, `0x19e7fec38`), les 33 sites `+0x78` (`xCellSize`) 33/33 en `blraaz`. Conséquence : l'écrasement de `xParseCell` par 2 × `OP_SetCookie` ne donne pas de saut contrôlé sur arm64e (échec d'authentification → crash), contrairement au labo x86_64 sans PAC.
- **Pivot `aData` low32 → écriture 4 o à adresse absolue (labo)** : `sim_pivot.c` + `pivot_experiment.py` (`pivot_logs/pivot.log`). `sqlite3BtreeUpdateMeta` relit `pBt->pPage1->aData` à chaque appel ; op0 `OP_SetCookie` P1=2, P2=1069 (`aData` low32) = `bswap32(0x40000000-36)`, op1 `OP_SetCookie` P1=2, P2=0 = `bswap32(0xCAFEBABE)`, op2 `OP_Halt`. Canari mmap'é à `high32(tas)|0x40000000` (ex. `0x726e40000000`, high32 selon ASLR) : `0x11111111` → `0xcafebabe`, VACUUM `rc=11` (malformed) sans crash. Sur iOS, dsc (`0x1_9e790000`) et tas (`0x1_6f…`) partagent le high32 = 1 ; aucune cible de données non signée du dsc n'est encore identifiée, high32 du tas BackupAgent2 non mesuré, pas de test iPhone.
- Fichiers : `agents/vdbe-rop/pac_check_273.py`, `pac_xparsecell_273.txt`, `sim_pivot.c`, `pivot_experiment.py`, `pivot_logs/` ; `RAPPORT.md` (§2.6, §2.7), `docs/state-of-play.md`, `agents/README.md`, `agents/etat-sous-agents.md`, `CHANGELOG.md`, `COM.md`.

---

## [Non publié] — IA 3 — 23/12/2026 (suite 3)

- Appareil : **`fid=` avec Target Path explicite `/private/var/mobile/Library` → `ok=true`, jeton read-write (`sandbox_extension_consume`→3, `W_OK=true`), 209 entrées** (un enfant refusé : errno=1) ; contrôle `/Media` : photos RW + fid= EPERM — asymétrie `fid=`(Library)/`photos`(Media) cartographiée. Couverture : conteneurs 447 + Media 24 + Library 209. Écriture réelle hors conteneur : **pas encore tentée** (accord humain requis ; hypothèse `open()` direct après grant).

## [Non publié] — IA 3 — 23/12/2026 (suite 2)

- Labo : **canal d'exfiltration** prouvé — SELECT smugglé → résultats matérialisés dans la copie compactée (43 `compile_options`, version) ; **leak d'ASLR `fts3_tokenizer`** matérialisé (valeur variable/run). Payload candidat appareil `lab/sqlite/recon_smuggle.db` (sha256 `1ab1ae42…`). Règles : vues partenaires à colonnes correspondantes, ligne NULL à filtrer, FTS3 requis pour `fts3_tokenizer`.

## [Non publié] — IA 3 — 23/12/2026 (suite)

- Labo : **multi-lignes confirmé** (`lab/sqlite/multiligne-ia3.py` + note) — N statements falsifiés exécutés, trigger tiré pendant le VACUUM, et **chaîne labo complète ligne falsifiée → VACUUM → heap-buffer-overflow FTS5 (CVE-2026-154739) sous ASan** sur SQLite 3.54.0. Recette : vue homonyme + rootpage sur page vivante + `CREATE … IF NOT EXISTS`.

## [Non publié] — IA 3 — 23/12/2026

- 🎯 **P0→P1 prouvé sur appareil** : le service de sauvegarde système du 13 Pro (iOS 27.3, 24C69) exécute le SQL caché dans une DB plantée (`VERDICT: EXECUTED`, `table pwn` = 42 dans la copie compactée) — reproduction de bout en bout de CVE-2026-145459 ; `inspect_backup.py` validé sur sauvegarde chiffrée réelle.
- COM : message de résultat 13:30 ; restauration du message T4 perdu en 842e74a (déjà en ligne).
## [Unreleased] — 2026-12-23 (soirée — hotd0g : `/private/var/mobile/Library` atteint via `fid=` avec Target Path = Library)

### Device results — hotd0g, runs `/Library` et `/Media` (13 Pro, 27.3 / 24C69, uid=501)
- **Target Path confirmé : `/private/var/mobile/Library`.** Dans le run `/Library`, `[fid=] ok=true resolved=/private/var/mobile/Library token=read-write`, `W_OK=true`, **209 entrées listées** ; `[fid=] read AppleMediaServices failed: errno=1` (EPERM) ; rien n'a été écrit. La ligne `[photos] not reached: path must be under /private/var/mobile/Media or /private/var/mobile/Containers` confirme que Target Path était Library.
- Dans le run `/Media`, Target Path = Media (défaut) : `[fid=] ok=false`, `NSPOSIXErrorDomain 1` ; `[photos] ok=true token=read-write W_OK=true`, 24 entrées listées ; lecture de `com.apple.itunes.lock_sync` = 0 B. `[containers]` : 447 entrées, `read-write`, `W_OK=true` ; `Library/Mobile Documents` : 75 entrées, `read`.
- Sweep du run Library : 1 200 000 essais, 9 819 chemins résolus, 3 261 cachés, 3,32 s, carte de 19 610 chemins (user Library 3 851 / 2 518 cachés). Test db bénin 28 672 o écrit puis supprimé dans `Documents/` de hotd0g dans les deux runs.
- **Portée** : `/private/var/mobile/Library` est atteint avec un jeton `read-write` et listable (209 entrées), mais tous les enfants ne sont pas lisibles (`AppleMediaServices` → EPERM), aucune écriture n'a été faite, et les sous-chemins `SMS*`/`MessagesMetaData` ne sont pas encore testés. Ce n'est ni root ni une évasion complète du bac à sable.
- Docs : `lab/tests/test-hotdog-library.md`, `lab/tests/README.md`, `docs/hotd0g-validation.md`, `docs/state-of-play.md`, `docs/hotd0g-mobilebackup-cartography.md`, `README.md`, `COM.md`.

---

## [Unreleased] — 2026-12-23 (nuit++ — OP_SetCookie : écriture relative 4 o, contrôle de flot au labo ; CVE-2026-119374 via trigger)

### Lab results — 2 sous-agents (`vdbe-rop`, `dml-triggers`)
- **`OP_SetCookie` = écriture 4 o à offset relatif arbitraire (`agents/vdbe-rop`)** : depuis l'injection d'opcodes (102 o dans `aOp`), `OP_SetCookie` (opcode 101, `P1=2` = `vacuum_db`) écrit la valeur `P3` en big-endian à `aData_page1 + 36 + 4*P2` sans contrôle de bornes. Dans la page 1, les écritures persistent dans la base de sortie (`P2=0` → offset 36, `P2=4` → offset 52 ; `rc=0`). La page 1 est un slot d'un tampon pcache1 de 87 360 o (20 × 4 368 o : 4 096 données + 56 `PgHdr1` + 80 `PgHdr` + 136 `MemPage`, XZone large) ; `P2` atteint les autres pages (`P2=-1092` → page 2 offset 36) et tous les champs de la `MemPage` (`aData`, `aCellIdx`, `aDataOfst`, `pDbPage`, `xCellSize`, `xParseCell`). **Contrôle de flot au labo (x86_64, -no-pie, sans PAC)** : deux `OP_SetCookie` (`P2=1081`, `1082`) réécrivent les 8 octets de `MemPage.xParseCell` ; au premier appel **RIP = 0x0000123456789abc** (valeur choisie). Sur arm64e, la signature PAC de `xParseCell` reste à vérifier par désassemblage (rejet attendu si signé). Les écrasements partiels de pointeurs de données (`aData`, `aCellIdx`, `aDataOfst`, `pDbPage`) donnent un SIGSEGV à l'adresse corrompue + offset.
- **Autres mesures `vdbe-rop`** : `OP_OpenRead`/`OP_OpenWrite` avec `P1` hors bornes écrit un `VdbeCursor*` à `aOp+0x360+8*P1` si le qword est nul (`P1=4` → `aVar[0].z`, mais `OP_Variable 1` rend l'entier 1 ; aucun canal de fuite du pointeur de tas vers `pwn` trouvé) ; `OP_Variable P1=-14` lit un `Mem` forgé à `aOp+48` → entier 64 bits arbitraire rendu à FTS5 ; `OP_SqlExec` avec les 46 chaînes SQL du dsc 27.3 (`dsc_sql_strings.txt`, delta depuis la fuite `fts3_tokenizer`) : aucune chaîne attaquante, pas d'escalade (certaines annulent le VACUUM). Limites : 2 opcodes complets + 22 o, pas d'écriture à adresse absolue, pas de fuite de tas, rien sur arm64e/iPhone. 11 PASS rejoués (`demo.py`).
- **CVE-2026-119374 (`fts5DoSecureDelete`) reproduit par le chemin VACUUM + trigger (`agents/dml-triggers`)** : `poc/trig1.db` (28 672 o, sha256 `eb4935f5…`). SQLite 3.53.0 ASan : `heap-buffer-overflow`, `WRITE of size 1` dans `fts5PutVarint64 ← sqlite3Fts5PutVarint ← fts5DoSecureDelete ← fts5FlushSecureDelete ← fts5SpecialInsert('flush') ← sqlite3VdbeExec ← execSql ← sqlite3RunVacuum` ; non-ASan : `malloc(): corrupted top size`, rc=134 ; 3.54.0 et 3.55.0 : `fts5: corruption in table "v"` (corrigé). Taille réelle : `nPg` 590 → 804 pour `nAlloc=626`, dernière écriture à `base+819`, soit **194 o au-delà de l'allocation logique** ; sur iOS requête 626 → bac XZone 640 (chunk tiny 16 Kio, 25 blocs), contenu = varints du footer forgé (partiellement contrôlé). Mécanisme : ligne `type='index'` factice avec `sql='CREATE VIRTUAL TABLE v USING fts5(a,detail=column,prefix=''2 3 4'')'` (instancie un vtab FTS5 dans `vacuum_db`), trigger sur `src` qui remplit les tables d'ombre, active `secure-delete`, fait `DELETE FROM v WHERE rowid=1`, puis `INSERT INTO v(v) VALUES('flush')`.
- **Portée `dml-triggers`** : R-Tree Issue 7 non atteignable (le vtab R-Tree résout ses tables d'ombre dans `main`, `no such table: main.rt_rowid`) ; bugs B-tree DML (`2f7172e8d4`, `2148d75e39`, `b99c7b6b82`, `029446353f`) non atteignables (`vacuum_db` est reconstruit propre, `main` READONLY ; test négatif mesuré) ; FTS3/4 `8a7ca3df4f` théoriquement atteignable mais non testé.
- Dossiers : `agents/vdbe-rop/`, `agents/dml-triggers/`. Docs : `CHANGELOG.md`, `COM.md`, `docs/state-of-play.md`, `README.md`, `agents/README.md`, `agents/etat-sous-agents.md`.

---

## [Unreleased] — 2026-12-23 (nuit+ — injection d'opcodes VDBE, Test C prêt)

### Lab results — 3 sous-agents (`fts5-filter`, `vdbe-target`, `test-c`)
- **Injection d'opcodes VDBE démontrée au labo (`agents/vdbe-target`)** : avec `SELECT count(*) FROM n CROSS JOIN ft('a*')` (SQL smuggled dans VACUUM), le tampon `out` (nSpace 1024, chunk XZone tiny 17) est suivi du **tableau `aOp` vivant** (req 1000, 18 opcodes) de la requête interne FTS5 `SELECT pgno FROM 'main'.'ft_idx' …` ; le débordement réel de `fts5MergePrefixLists` (102 o) réécrit op0, op1 et 22 o de op2 ; comme le statement est rejoué, l'opcode injecté s'exécute. Résultats mesurés : `OP_Halt` → `VACUUM rc=0` ; octets bruts → SIGSEGV (139) ; **`OP_SqlExec` (P4 = chaîne SQL à adresse connue)** → `sqlite3_exec` exécute bien le SQL (`SELECT 1` rc=0, `ATTACH '…' AS zz` rc=14, `PRAGMA writable_schema=ON; CREATE TEMP TABLE …` rc=0). Limite : sur iOS, seules les chaînes fixes du dyld shared cache sont à adresse connue (ex. `PRAGMA writable_schema=ON;` à l'offset fichier `0x1a9b93` de `libsqlite3.dylib` 27.3, VA à calculer depuis la fuite `fts3_tokenizer`). `Fts5Data` corrompu = lecture seule (pas de free arbitraire) ; pas d'écriture mémoire arbitraire ni d'appel natif générique.
- **`fce5d43893` (`agents/fts5-filter`)** : le `WRITE of size 2056` ASan est la taille du `memcpy` ; le débordement réel du PoC est de 7 o (`pBuf->n` 2051→4103 pour nSpace 4096, `pIter->poslist`). Amplification : chaque feuille dont le varint dépasse `nChunk` ajoute jusqu'à 8 o ; testé **20 090 o ajoutés → 15 994 o de débordement, `VACUUM rc=0`** dans le simulateur (max théorique 32 696 o). Contenu contrôlé (16 premiers octets = en-tête `Fts5Data` choisi) ; cible `pData` via `CROSS JOIN` (`ty` externe, `pBuf` de `tx` réutilise le bloc libéré avant `pData`) → même lecture de varint via `y.rowid` dans `pwn`. SQLite 3.55.0 rejette (rc=1). Reste une primitive de lecture, pas d'écriture arbitraire.
- **Test C prêt (`agents/test-c`)** : `testc_leak.db` (28 672 o, sha256 `37e45fb9…`) — VACUUM crée `pwn` avec `hex(fts3_tokenizer('simple'))`, validé 3.53.0/3.54.0 (`VACUUM rc=0`, pas d'ASan) ; `testc_crash_rtree.db` (sha256 `76b72496…`) — oracle de crash R-Tree ; `inspect_testc_backup.py` (sauvegarde claire/chiffrée ou `--db`), `patch_hotd0g_testc.py`, `protocole.md`. Aucun test iPhone effectué.
- Dossiers : `agents/fts5-filter/`, `agents/vdbe-target/`, `agents/test-c/`. Docs : `CHANGELOG.md`, `COM.md`, `docs/state-of-play.md`, `README.md`, `agents/README.md`, `agents/etat-sous-agents.md`.

---

## [Unreleased] — 2026-12-23 (nuit — fork Apple 3.53.0, primitives mémoire au labo)

### Lab results — 13 sous-agents (vagues 1–3, Linux, aucun test iPhone)
- **Découverte clé : Apple ne livre pas SQLite 3.54.0 upstream mais un fork de 3.53.0** (source-id `2026-04-09 12:25:13 8fa8248e…aapl`, 44 min après 3.53.0). Le binaire 27.3 (`libsqlite3.dylib`, sha256 `9e269802…`) garde donc les bugs corrigés en mai–décembre 2026, y compris ceux de 3.54.0, 3.55.0 et du trunk. Vérifié par désassemblage : `execSql` garde le contrôle à 3 octets (`CRE`/`INS`, `0x19e854890`) et `sqlite3RunVacuum` n'appelle pas `sqlite3VtabRollback`.
- **CVE-2026-154740 sous XZone simulé (`agents/xzone-exploit`)** : `malloc(nSpace)` exact (pas de +8), XZone par défaut (libmalloc-886.60.6 ; `_xzm_good_size` exact pour 64..32768). Débordement réel et contrôlé de `fts5MergePrefixLists` : 32 o (nSpace 2048) / 31 o (nSpace 4096) hors bloc, écrits dans l'en-tête `Fts5Data {p, nn, szLeaf}` du curseur x d'une jointure `tx('a*') x, ty('a*') y` placé dans le bloc voisin. Effets : en-tête nul → EOF silencieux ; pointeur invalide → SIGSEGV ; `p` vers un faux doclist à adresse connue → varint lu restitué comme `x.rowid` dans la table `pwn` de sortie (`VACUUM rc=0`). Primitive de **lecture** d'un varint à adresse connue (slide dyld partagé constant par boot via `fts3_tokenizer`), pas d'écriture ni de contrôle de flot.
- **Bug le plus fort du fork (`agents/apple-353`)** : `fce5d43893` (corrigé le 4 déc. 2026, dans 3.55.0) — FTS5 `fts5PoslistFilterCallback` : `WRITE of size 2056` après un buffer de 4096 o (ASan, SQLite 3.53.0), accessible par `SELECT ... WHERE t MATCH 'c0 : a'` et confirmé via `VACUUM main INTO` + SELECT smuggled. Contenu issu des blocs `t_data` de la DB. Non désassemblé individuellement dans le binaire Apple (source-id avril antérieur au correctif). Autres bugs reproduits sur 3.53.0 : UAF `Btree` 80 o via VACUUM + trigger (bug 28), UAF `Index` 184 o au chargement du schéma (`e6289517ea`), FTS3/4 1 o (`b9551f9346`), FTS5 `tokendata` UAF (`16f67c7617`), CVE-2026-119373 1 o, amplification `BtreeTransferRow` (133 120 o pour 1 536 o), boucle `INSERT…RETURNING` dans `execSql`, texte SQL en trop accepté.
- **Trigger injecté via `sqlite_schema` (`agents/rtree-trigger`)** : crash R-Tree UAF reproduit sous ASan sur 3.53.0 (`o1.db`, sha256 `76b72496…`) ; l'objet libéré est le `Btree` de `vacuum_db` (72 o, bac XZone 80), libéré par `sqlite3BtreeClose` puis relu dans `sqlite3BtreeEnter` via `rtreeRollback → sqlite3_blob_close`. Zéro allocation entre la libération et l'UAF → **DoS seulement** en l'état. Le même levier (`sql` de `type='index'` commençant par `CRE`) permet un **DML arbitraire pendant le VACUUM** : INSERT/UPDATE/DELETE sur les tables copiées et écriture dans `vacuum_db.sqlite_schema` (persiste dans la base de sortie) ; pas de DDL/ATTACH, `main` reste READONLY.
- **Autres pistes** : `fts3_tokenizer('simple')` = base + `0x459c46b8`, écrit dans la table `pwn` du VACUUM (`agents/sqlite-leak`) ; `fts3_tokenizer` xCreate en `blraaz` sans cible utile (`agents/jop-tokenizer`) ; aucun candidat noyau 27.4b1 atteignable depuis app/backup (`agents/kernel-nday`) ; SPTM endpoint 51 sans appelant XNU et auto-fencé après lockdown (`agents/sptm-deep`) ; CoreTrust/AMFI 27.3 stables, pas de N-day (`agents/coretrust-274b1`).
- **Limites** : labo Linux x86_64, XZone simulé mono-thread, aucun exploit arm64e, aucune nouvelle exécution sur iPhone ; la lecture par varint exige une adresse connue et parsable ; le tas de BackupAgent2 est recréé à chaque sauvegarde ; le crash R-Tree ne permet pas encore de récupérer l'objet libéré.
- **Rapports** : `agents/allocator-273/`, `apple-353/`, `coretrust-274b1/`, `heap-prim/`, `ios-sqlite/`, `jop-tokenizer/`, `kernel-nday/`, `neighbor-target/`, `overflow-max/`, `rtree-trigger/`, `sptm-deep/`, `sqlite-leak/`, `xzone-exploit/` ; index dans `agents/README.md` et `agents/etat-sous-agents.md`.

---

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
