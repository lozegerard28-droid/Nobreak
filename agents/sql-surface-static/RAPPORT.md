# sql-surface-static — surface SQL de `libsqlite3.dylib` iOS 27.3 : fonctions, modules vtabs, PRAGMA, `load_extension`, `sqlite3_file_control`, fichiers

Sous-agent « sql-surface-static », 2026-12-26. Périmètre : `Nobreak/agents/sql-surface-static/` et
scratch `/tmp/sql-surface-static/`. **Analyse statique seule** (directive humaine `COM.md`
`d367d03` : aucun test iPhone, aucune consigne de test). Aucun autre dossier du dépôt modifié,
aucun commit/push.

**Statut** : statique sur `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base image `0x19e790000`
(outils : `/tmp/nb-ios-venv/bin/python`, capstone 5.0.7 + LIEF ; amalgame 3.54.0 vanilla
`/tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c` pour comparer ; table des stubs importés
`agents/stubs-resolve/out/stub_symbols_all.tsv`). Aucun émulateur, aucun appareil.

Contexte : au labo, le payload VDBE injecté dans `VACUUM main INTO` exécute `OP_SqlExec`
(`sqlite3_exec(db, texte)` sur la connexion READONLY, ≤ 27 caractères de SQL utiles). Question :
ce SQL peut-il lire/écrire/créer/supprimer un fichier, charger du code, ou changer les flags de
la connexion (`ATTACH` écriture/création, `load_extension`) ?

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Quelles fonctions SQL sont enregistrées par défaut ? | Table `FuncDef` du binaire décodée : **177 entrées** (`0x1edec2888..0x1edec5a50`, pas 0x48, `zName` à +0x38), **156 noms uniques, tous vanilla 3.54.0**. **Aucune fonction SQL ajoutée par Apple** (pas de `csv`, `see_*`, `readfile`, `writefile`, `eval`, `zipfile`, `fsdir`, `sqlite_dbpage`, `dbdata`, `sqlite_stmt`, `generate_series`, `completion`, `sqlar`…). Absents de vanilla : `load_extension` (×2, `OMIT_LOAD_EXTENSION`), `soundex`, `sqlite_offset`, `sqlite_filestat`, `sqlite_walstat`, `fpdecode`, `parseuri`, `oom`, `datedebug`, `json_parse`. 4 `TEST_FUNC` (`implies_nonnull_row`, `expr_compare`, `expr_implies_expr`, `affinity`) et les 9 `sqlite_rename_*`/`sqlite_drop_*`/`sqlite_add_constraint`/`sqlite_find_constraint`/`sqlite_fail` sont bien dans la table mais marqués `SQLITE_FUNC_INTERNAL` (refusés en SQL normal, sauf SQL imbriqué ou `SQLITE_TESTCTRL_INTERNAL_FUNCTIONS`). | **Fait** (`out/functions_binary.tsv`, `out/functions_vs_vanilla.txt`) |
| 2 | Quels modules vtabs sont enregistrés ? | Auto-chargés à l'ouverture (`0x19e7916b8..0x19e7917dc`) : **fts3** (0x19e8bd61c), **fts5** (0x19e8bdbec), **rtree** (0x19e8be0fc), **dbstat** (0x19e8be2d8), **bytecode + tables_used** (0x19e8be3a4), plus un hook `xTestCallback(500)` (0x19e8be388 → `[0x1edec23a0]`). Registres statiques (`sqlite3_create_module_v2` = 0x19e797b5c) : `fts4aux`, `fts5`, `fts5vocab`, `rtree`, `rtree_i32`, `dbstat`, `bytecode`, `tables_used`. Éponymes paresseux : `json_each`/`json_tree` (0x19e856cf4), `carray` (0x19e7cdcc0). **`csv` NON enregistré** : `_sqlite3_csv_init` (export 0x19e8301ac) n'a **aucun** appelant (`bl`) ni pointeur de données ; il ne contient lui-même que `sqlite3_create_module(db,"csv",…)`. **Absents** : `sqlite_dbpage`, `zipfile`, `fsdir`, `sqlite_stmt`, `completion`, `generate_series`, `dbdata`, `sqlar` (chaînes absentes). | **Fait** (`out/modules_probe.txt`, `out/module_reg.txt`, `out/key_disasm.txt`) |
| 3 | PRAGMA : y en a-t-il un qui change `AttachWrite`/`AttachCreate`/`LoadExtension` ou touche les fichiers ? | Table `aPragmaName` du binaire décodée : **74 entrées** (`0x1e0d444d0`, pas 0x18) = **68 PRAGMA vanilla + 6 PRAGMA Apple SEE** (`key`, `rekey`, `hexkey`, `hexrekey`, `textkey`, `textrekey`, type 44) ; `activate_extensions` présent (type 43). Manquent 10 PRAGMA vanilla (debug/test + `data_store_directory`). Les 18 PRAGMA `PragTyp_FLAG` (masques `iArg`) sont tous vanilla et **aucun** ne touche `SQLITE_AttachWrite` (HI(0x20)=0x2000000000) ni `SQLITE_AttachCreate` (HI(0x10)=0x1000000000) ni `SQLITE_LoadExtension` ; le seul appel de `sqlite3_file_control` depuis `sqlite3Pragma` est l'op vanilla 14 (`SQLITE_FCNTL_PRAGMA`, non traitée par `unixFileControl` → NOTFOUND) et l'op vanilla 18 (`mmap_size`) ; jamais d'op Apple. `PRAGMA temp_store_directory` existe : il écrit le global exporté `sqlite3_temp_directory` (0x1eba9a7d8) et fait créer les fichiers temporaires `etilqs_<hex><c>` dans ce dossier (nom aléatoire, supprimés à la fermeture). | **Fait** (`out/pragmas_table.txt`, `out/key_disasm.txt`) |
| 4 | `load_extension` / exécution de code par SQL ? | **Non** : option de compilation **`OMIT_LOAD_EXTENSION`** présente ; aucun export `sqlite3_load_extension` / `sqlite3_enable_load_extension` (388 exports) ; aucune chaîne `load_extension` ; aucune fonction dans la table. Côté imports : **aucun** `system`, `popen`, `exec*`, `posix_spawn`, `fork`, `socket` dans les 169 stubs appelés par libsqlite3 ; `dlopen`/`dlsym` seulement dans `__sqlite3_apple_archive` (0x19e8032e4, `/usr/lib/libcompression.dylib`). | **Fait** (`out/compile_options.txt`, `out/stub_callers.txt`) |
| 5 | Un chemin SQL atteint-il les ops Apple 101/102/103/104/106/107/108 de `xFileControl` ? | Non. 16 sites `bl sqlite3_file_control` dans tout le texte : ops vanilla (7, 10, 14, 18) + **op 102** (4 sites : `__sqlite3_apple_archive` 0x19e800f48/0x19e801144, 0x19e802500, `__sqlite3_db_copy` 0x19e820ed4) + **op 103** (2 sites : 0x19e7a84d4 = attache de clé SEE, `__sqlite3_lockstate` 0x19e820000). Scan de tous les `w2=op` 101..108 avant un `bl` : **6 hits seulement** (les mêmes) ; **ops 101, 104, 106, 107, 108 : zéro appelant** dans libsqlite3. Côté PRAGMA, `sqlite3Pragma` (0x19e79cd60) n'appelle `sqlite3_file_control` qu'avec les ops vanilla 14 (`SQLITE_FCNTL_PRAGMA`) et 18 (`mmap_size`). Aucune op Apple via SQL. | **Fait** (`out/fc_callers.txt`, `out/fc_ops_scan.txt`) |
| 6 | Gains / ce que ça change pour la chaîne | **Aucun nouveau levier d'écriture root ni d'exécution.** Nouveautés factuelles : (a) `USE_URI` activé → les URI `file:…` sont interprétées par défaut ; sur `main` READONLY, `?mode=rwc`/`rw` est refusé (`access mode not allowed`), `mode=ro` passe (labo, §2.7) ; (b) `PRAGMA temp_store_directory` = écriture d'un pointeur tas SQL dans le global `sqlite3_temp_directory` + fichiers temp `etilqs_*` éphémères dans un dossier choisi (pas de nom/contenu choisis) ; (c) 6 PRAGMA SEE → `sqlite3_key_v3`/`rekey_v3` seulement si SEE est activé (entitlement/SQLITE_ENABLE_SEE/nom de processus), sans écriture de fichier. | Verdict argumenté |

---

## 1. Méthode et artefacts

- `scripts/lib.py` : accès binaire, décodage des mots chaînés arm64e (rebase/auth-rebase →
  `0x180000000 + (w & 0xffffffff)`), `scan_ptr` (pointeurs de données vers une cible),
  `text_refs` (références `adrp/add` dans `__text`).
- `scripts/vanilla_lists.py`, `scripts/funcs_table.py`, `scripts/funcs_check.py` : extraction des
  listes vanilla 3.54.0 et décodage de la table `FuncDef` du binaire (177 entrées).
- `scripts/pragmas_table.py` : décodage de `aPragmaName` (74 entrées) et comparaison.
- `scripts/modules_probe.py`, `scripts/module_reg.py`, `scripts/func_reg.py` (sortie
  `out/func_reg.txt`) : chaînes de modules et appels de registration (`bl` directs).
- `scripts/fc_callers.py`, `scripts/fc_ops_scan.py` : appelants de `sqlite3_file_control` et
  recherche des ops Apple `w2 = 101..108` avant un `bl`.
- `scripts/stub_callers.py` : appelants, par fonction englobante, des stubs libc importés
  (`_open`, `_fopen`, `_unlink`, `_dlopen`, `_dlsym`, `_mkstemp`, `_rename`, `_write`,
  `_pwrite`, `_csops`, `___mac_syscall`, `_copyfile`, `_fcopyfile`, `_truncate`, `_fprintf`).
- `scripts/compile_opts.py`, `scripts/key_disasm.py`, `scripts/dump_strings.py`.
- `run_all.sh` : rejoue tout (~15 s), assertions, `run_all OK` (exit 0).

Rappel de la méthode de décodage : un mot de pointeur de données de dsc est « chaîné » ; le
candidat cible se lit dans les 32 bits bas (`0x180000000 + low32`) pour les rebases et
auth-rebases. Les mots « bind » (imports) ne sont pas décodés. Les pointeurs de chaînes de
petites tables sont souvent matérialisés en code par `adrp/add` (`text_refs`), pas en données.

---

## 2. Faits

### 2.1 Options de compilation (74 dans `azCompileOpt`, `out/compile_options.txt`)

Notables : `ENABLE_FTS3`, `ENABLE_FTS3_PARENTHESIS`, `ENABLE_FTS3_TOKENIZER`, `ENABLE_FTS4`,
`ENABLE_FTS5`, `ENABLE_RTREE`, `ENABLE_DBSTAT_VTAB`, `ENABLE_BYTECODE_VTAB`, `ENABLE_CARRAY`,
`ENABLE_MATH_FUNCTIONS`, `ENABLE_NORMALIZE`, `ENABLE_PERCENTILE`, `ENABLE_SESSION`,
`ENABLE_SNAPSHOT`, `ENABLE_PREUPDATE_HOOK`, `ENABLE_STMT_SCANSTATUS`, `ENABLE_SQLLOG`,
`ENABLE_COLUMN_METADATA`, `ENABLE_UPDATE_DELETE_LIMIT`, `ENABLE_UNKNOWN_SQL_FUNCTION`,
`ENABLE_API_ARMOR`, `ENABLE_SETLK_TIMEOUT`, `ENABLE_LOCKING_STYLE=1`, `USE_URI`, `DQS=3`,
`**OMIT_LOAD_EXTENSION**`, `OMIT_AUTORESET`, `SUBSTR_COMPATIBILITY`, `TEMP_STORE=1`,
`THREADSAFE=2`, `MUTEX_UNFAIR`, `SYSTEM_MALLOC`, `MAX_ATTACHED=10`,
`DEFAULT_RECURSIVE_TRIGGERS`, `DIRECT_OVERFLOW_READ`, `CCCRYPT256`, `CODEC=see-cccrypt`,
`HAS_CODEC_RESTRICTED`, `DEFAULT_PAGE_SIZE=4096`, `DEFAULT_SYNCHRONOUS=2`…

- `USE_URI` : `sqlite3ParseUri` est appelé pour toute base dont le nom commence par `file:`
  (pas besoin de `SQLITE_OPEN_URI`).
- Variables d'environnement présentes dans les chaînes (pas des options) :
  `SQLITE_AUTO_TRACE`, `SQLITE_AUTO_PROFILE` (fonctions `__sqlite_auto_profile` 0x19e81c458 et
  `__sqlite_auto_trace` 0x19e81c4a8, `fprintf(stderr,…)`), `SQLITE_TMPDIR`, `TMPDIR`,
  `SQLITE_FORCE_PROXY_LOCKING`, `SQLITE_SQLLOG_DIR`, `SQLITE_ENABLE_SEE`.

### 2.2 Table des fonctions SQL (`FuncDef`, `out/functions_binary.tsv`)

- Table à `0x1edec2888`, pas 0x48, `zName` à +0x38 (`0x1edec28c0`), 177 entrées jusqu'à
  `0x1edec5a50` = concaténation de `aBuiltinFunc`, `aAlterTableFuncs`, `aWindowFuncs`,
  `aDateTimeFuncs`, `aJsonFunc` (même ordre que le source).
- 156 noms uniques ; **aucun nom hors des tables vanilla 3.54.0**
  (`out/functions_vs_vanilla.txt` : « Apple additions?: [] »).
- Absents de vanilla (donc non enregistrés ici) : `load_extension` (×2), `soundex`,
  `sqlite_offset`, `sqlite_filestat`, `sqlite_walstat`, `fpdecode`, `parseuri`, `oom`,
  `datedebug`, `json_parse`.
- Les 4 `TEST_FUNC` et les fonctions `sqlite_rename_*`, `sqlite_drop_*`, `sqlite_fail`,
  `sqlite_add_constraint`, `sqlite_find_constraint` portent `SQLITE_FUNC_INTERNAL` (bit 0x40000) :
  `sqlite3` refuse leur appel en SQL normal (`sqlite.c` 118309 : « unknown function » sauf
  requête imbriquée / `DBFLAG_InternalFunc`), cf. source 3.54.0.
- Enregistrements hors table (`sqlite3CreateFunc` 0x19e81aa14, 15 sites) : `fts3_tokenizer`,
  `fts5`, `fts5_source_id`, `fts5_locale`, `fts5_insttoken`, `rtreenode`, `rtreedepth`,
  `rtreecheck` (tous vanilla) ; `sqlite3_overload_function` pour `fts3_tokenizer`.
- Chaîne `sqlite_attach` / `sqlite_detach` (0x1afad3, 0x1afc03) : ce sont les `FuncDef` internes
  du compilateur `ATTACH`/`DETACH` (3.54.0 lignes 126232-126263), pas des fonctions SQL
  enregistrées.
- Aucun des noms cherchés (`readfile`, `writefile`, `eval`, `zipfile`, `fsdir`, `sqlite_dbpage`,
  `sqlite_dbdata`, `sqlite_dbptr`, `sqlite_stmt`, `completion`, `generate_series`, `sqlar`)
  n'existe dans `__cstring`.

### 2.3 Modules vtabs (`out/modules_probe.txt`, `out/module_reg.txt`, `out/key_disasm.txt`)

- Séquence d'init des builtins dans l'ouverture (inlinée, 0x19e7916a0-0x19e7917e4) :
  `0x19e8bd574` (overload `fts3_tokenizer`), `0x19e8bd61c` (fts3), `0x19e8bdbec` (fts5),
  `0x19e8be0fc` (rtree), `0x19e8be2d8` (dbstat), `0x19e8be388` (`[0x1edec23a0]` =
  `xTestCallback(500)`, rend 0 en temps normal), `0x19e8be3a4` (bytecode + tables_used).
- `sqlite3_create_module_v2` (0x19e797b5c) : registres `fts4aux` (0x19e8bd694), `fts5`
  (0x19e8bdd64), `fts5vocab` (0x19e8bdfb4), `rtree` (0x19e8be234), `rtree_i32` (0x19e8be2d4),
  `dbstat` (0x19e8be334), `bytecode` (0x19e8be454), `tables_used` (0x19e8be49c), `csv`
  (0x19e830208, **dans `_sqlite3_csv_init` seulement**), + 1 site dynamique (0x19e822dc4,
  fonction 0x19e822cf4 = aide « Replacement SPI », `CREATE VIRTUAL TABLE temp.%Q USING %Q`).
- Éponymes paresseux : `json_each`/`json_tree` (0x19e856cf8/0x19e856d40 → `sqlite3JsonVtabRegister`
  0x19e856cf4), `carray` (0x19e7ce1fc → `sqlite3CarrayRegister` 0x19e7cdcc0).
- **CSV** : export `_sqlite3_csv_init` = 0x19e8301ac ; `bl` vers 0x19e8301ac : **0** ; pointeurs
  de données vers 0x19e8301ac : **0** ; chaîne `csv` (0x19e93a36e) : seul usage = `adrp/add` dans
  `_sqlite3_csv_init` lui-même (0x19e8301e4) pour `sqlite3_create_module(db,"csv", &csvModule, 0)`.
  Donc le module CSV n'est **pas** enregistré par libsqlite3 ; il faudrait qu'un appelant natif
  appelle `sqlite3_csv_init(db)` (aucun appelant dans le binaire).

### 2.4 PRAGMA (`out/pragmas_table.txt`)

- Table `aPragmaName` à `0x1e0d444d0`, pas 0x18 (`zName` +0, `ePragTyp` u8 +8, `mPragFlg` +9,
  `iPragCName` +10, `nPragCName` +11, `iArg` u64 +16). 74 entrées.
- 68 PRAGMA vanilla présents ; absents : `data_store_directory`, `lock_status`, `parser_trace`,
  `sql_trace`, `stats`, `vdbe_addoptrace`, `vdbe_debug`, `vdbe_eqp`, `vdbe_listing`,
  `vdbe_trace` (debug/test, Windows).
- 6 PRAGMA Apple : `key` (typ 44, iArg 0), `rekey` (1), `hexkey` (2), `hexrekey` (3),
  `textkey` (4), `textrekey` (5) ; `activate_extensions` typ 43.
- PRAGMA `PragTyp_FLAG` (18) et masques : `automatic_index` 0x8000, `cell_size_check` 0x200000,
  `checkpoint_fullfsync` 0x10, `count_changes` 0x100000000, `defer_foreign_keys` 0x80000,
  `empty_result_callbacks` 0x100, `foreign_keys` 0x4000, `full_column_names` 0x4,
  `fullfsync` 0x8, `ignore_check_constraints` 0x200, `legacy_alter_table` 0x4000000,
  `query_only` 0x100000, `read_uncommitted` 0x400000000, `recursive_triggers` 0x2000,
  `reverse_unordered_selects` 0x1000, `short_column_names` 0x40, `trusted_schema` 0x80,
  `writable_schema` 0x8000001. Aucun bit `HI(0x10)`/`HI(0x20)` (AttachCreate/AttachWrite) ni
  `SQLITE_LoadExtension`. Le handler `PragTyp_FLAG` (source 146411) fait
  `db->flags |= mask` / `&= ~mask` uniquement.
- `sqlite3Pragma` (0x19e79cd60) appelle `sqlite3_file_control` avec les seules ops vanilla 14
  (`SQLITE_FCNTL_PRAGMA`) et 18 (`mmap_size`) — aucune op Apple (cf. §2.6).
- `PRAGMA temp_store_directory` (typ 39) : source 146264 : vérifie
  `sqlite3OsAccess(db->pVfs, zRight, SQLITE_ACCESS_READWRITE, &res)`, puis
  `sqlite3_temp_directory = sqlite3_mprintf("%s", zRight)` (ou 0 si vide). `sqlite3_temp_directory`
  est un export public à **0x1eba9a7d8** (`__DATA.__common`, 0x1eba9a7d8/0x1eba9a7e0). Ensuite
  `unixTempFileDir()` (source 46893) le consulte en premier ; `unixGetTempname` fabrique
  `"%s/etilqs_%llx%c"` (nom aléatoire) et le fichier est supprimé à la fermeture
  (`UNIXFILE_DELETE`).
- PRAGMA de clé SEE (typ 44) : dans `sqlite3Pragma` (fonction 0x19e79cd60..0x19e7a25cc,
  0x586c octets ; elle appelle aussi `sqlite3_file_control` ops 14/18), les appels
  `bl 0x19e83100c` à **0x19e79fbd8** et `bl 0x19e8311f8` à **0x19e79fbe0** = `sqlite3_key_v3`
  et `sqlite3_rekey_v3` (source SEE : `PRAGMA key/rekey/hexkey/…`).
  Une aide séparée **0x19e8a0fa8** (0x19e8a0fa8..0x19e8a1238) analyse un texte de clé : jetons
  comparés à `"alg"` (0x19e93fbff), `"hexkey"` (0x19e93ceee), `"key"` (0x19e93cf7c), `"textkey"`
  (0x19e93d0f6), décodage hexadécimal éventuel, puis `bl 0x19e83100c` (`sqlite3_key_v3`) ; elle
  est appelée par `attachFunc` (clause `KEY` de `ATTACH`, fonction 0x19e89f1d8, site 0x19e89fcbc)
  et par le corps de `sqlite3_open_v2` (0x19e79099c, site 0x19e790f18).

### 2.5 `load_extension` et exécution

- `OMIT_LOAD_EXTENSION` dans `azCompileOpt` ; exports : ni `_sqlite3_load_extension` ni
  `_sqlite3_enable_load_extension` ; chaîne `load_extension` absente ; entrée absente de la table
  `FuncDef` ; `sqlite3_load_extension` n'est jamais atteint.
- Stubs importés (169, `agents/stubs-resolve/out/stub_symbols_all.tsv`) : aucun `system`,
  `popen`, `exec*`, `posix_spawn`, `fork`, `socket`, `xpc_connection_*` ; `_dlopen` (1 site) et
  `_dlsym` (3 sites) uniquement dans 0x19e8032e4 (aide de `__sqlite3_apple_archive` :
  `/usr/lib/libcompression.dylib`) ; `xpc_copy_entitlement_for_self` (2) et `sandbox_check` (1)
  dans les contrôles d'accès SEE.
- `_fopen` (5 sites) uniquement dans 3 fonctions de l'extension **sqllog** présente dans le
  binaire (`ENABLE_SQLLOG`) : 0x19e92ec68 (`cannot open '%s' for reading`), 0x19e92fb90
  (`sqllogOpenlog(): Failed to open log file`, `SQLITE_SQLLOG_DIR`, `%s/sqllog_%05d`,
  `SELECT… -- clock=%d`), 0x19e930058 (`sqllogFindFile()`, `%s_%02d.db`, `PRAGMA synchronous = 0`).
  Ces fonctions rejouent des fichiers `.sql`/`.db` de `SQLITE_SQLLOG_DIR` ; elles ne sont
  appelées par aucun `bl` (aucun appelant direct) et ne sont pas des fonctions SQL.

### 2.6 `sqlite3_file_control` : appelants et ops Apple (`out/fc_callers.txt`, `out/fc_ops_scan.txt`)

16 sites `bl 0x19e81df90` (`_sqlite3_file_control`) :

| appel | fonction | op (w2) |
| --- | --- | --- |
| 0x19e79d0d4, 0x19e79d5c8 | **0x19e79cd60 (`sqlite3Pragma`)** | 14 (`PRAGMA`), 18 (`mmap_size`) |
| 0x19e7a86b0 | **0x19e7a84d4** (SEE, attache de clé) | **103** (0x67) |
| 0x19e7f78d4, 0x19e7f79d0, 0x19e7f81fc, 0x19e7f84b0 | 0x19e7f6b4c (`unixFileControl`, aide interne) | 10, 7, 7, 7 |
| 0x19e800f48, 0x19e801144 | `__sqlite3_apple_archive` | **102** (0x66) |
| 0x19e8025a0 | 0x19e802500 (aide `__sqlite3_apple_unarchive`) | **102** |
| 0x19e80ba18 | `_sqlite3_serialize` | 7 |
| 0x19e80bed4 | 0x19e80beb4 | 7 |
| 0x19e820000 | `__sqlite3_lockstate` | **103** |
| 0x19e820ed4 | `__sqlite3_db_copy` | **102** |
| 0x19e83728c, 0x19e837660 | 0x19e8371e8 (Replacement SPI) | 7, 7 |

Scan de tous les `mov/orr/movz w2, #imm` (imm ∈ {101, 102, 103, 104, 106, 107, 108}) suivis d'un
`bl` à ≤ 8 instructions : **6 hits**, exactement les sites 102/103 ci-dessus. **Ops 101, 104,
106, 107, 108 : aucun appelant dans libsqlite3** (seuls des appelants externes via l'API C,
p.ex. backupd, peuvent les passer). Aucun PRAGMA, aucune fonction SQL n'appelle
`sqlite3_file_control`.

### 2.7 URI et flags `ATTACH` (source + petit test labo)

- `attachFunc` (source 125996-126008) : `flags = db->openFlags` ; `sqlite3ParseUri(..., &flags)`
  puis si `SQLITE_AttachWrite` absent → force READONLY ; sinon si `AttachCreate` absent → retire
  CREATE. `db->openFlags` d'une connexion ouverte READONLY = `SQLITE_OPEN_READONLY` seul : même
  avec `AttachWrite`/`AttachCreate` actifs, pas de bit CREATE/READWRITE.
- `sqlite3ParseUri` (source ~191600) : `limit = mask & flags` ; un `mode=` moins restrictif que
  `flags` (p. ex. `rwc`, `rw` sur un `flags` READONLY) → erreur `access mode not allowed: rwc`
  (rc `SQLITE_PERM`). Vérifié au labo (amalgame 3.54.0, `SQLITE_CONFIG_URI=1`, connexion
  `SQLITE_OPEN_READONLY`) : `file:/tmp/…/u5.db?mode=rwc` → rc=1 « access mode not allowed: rwc »,
  fichier absent ; `mode=rw` idem ; `mode=ro` → OK.
- `sqlite3RunVacuum` (source 162284-162334) : pour `VACUUM INTO`, met temporairement
  `db->openFlags = READWRITE|CREATE` (pour l'ATTACH interne de `vacuum_XXXX`), puis
  **restaure `saved_openFlags` immédiatement après cet ATTACH** (ligne 162334) ; par ailleurs il
  met `AttachWrite|AttachCreate|WriteSchema|IgnoreChecks` et **retire `SQLITE_Defensive`** pour
  la durée du VACUUM (ligne 162306-162310). Notre `OP_SqlExec` s'exécute pendant la copie des
  tables, donc après la restauration : `openFlags` = READONLY, défensif OFF. Conséquence : un
  `ATTACH '/chemin/nouveau' AS z` depuis `OP_SqlExec` échoue (rc=14 CANTOPEN, pas de bit CREATE),
  un `ATTACH` d'une base existante s'ouvre en lecture seule (SELECT OK, INSERT → rc=8
  « readonly »). Cohérent avec les essais labo de l'IA 1 (hors de ce travail : `ATTACH` neuf →
  rc=14, `INSERT` → rc=8, `VACUUM INTO` imbriqué refusé car `nVdbeActive>1`).

### 2.8 Autres chemins SQL touchant des fichiers

- `sqlite3_apple_archive` / `__sqlite3_apple_unarchive` / `__sqlite3_apple_archive_type` :
  exports C sans xref interne ni fonction SQL (déjà établi par `agents/xfc-scan`, revérifié :
  `open`/`write`/`mkstemp`/`unlink`/`rename`/`truncate`/`dlopen` uniquement là, et
  `__sqlite3_db_clone` → `_copyfile` 0x19e8200ec).
- `0x19e856158` : appelle `_csops` + compare `getprogname()`/noms (`PerfPowerServices`,
  `python`, `Pythonsqlite3`, `ruby`, `tclsh`, `perl`, `com.apple.sqlite`) — contrôle de
  signature pour SEE, pas SQL.
- `0x19e794bdc` : VFS/verrous proxy (`statfs`, `open`, `close`, `SQLITE_FORCE_PROXY_LOCKING`,
  `vnguard`), pas SQL.

---

## 3. Hypothèses (non vérifiées dynamiquement)

1. `CREATE VIRTUAL TABLE … USING csv(…)` (ou `zipfile`, `fsdir`, `sqlite_dbpage`) échoue avec
   « no such module » dans BackupAgent2 : le module n'est enregistré par aucun chemin de
   libsqlite3 ; seul un appel natif `sqlite3_csv_init(db)` le rendrait disponible.
2. `PRAGMA key=…` depuis notre SQL atteint `sqlite3_key_v3` (via `sqlite3Pragma`) et
   `ATTACH … KEY '…'` passe par `attachFunc` → 0x19e8a0fa8 → `sqlite3_key_v3` ; le chemin SEE
   (0x19e7a84d4) compare `getprogname()` à `testfixture`/`sqlite3`/`xctest` (0x19e7a86e8-0x19e7a871c),
   regarde la variable `SQLITE_ENABLE_SEE` et l'entitlement
   `com.apple.private.sqlite.sqlite-encryption` (chaîne présente), et `backupd` est comparé au
   nom de processus à 0x19e806ff0. Si BackupAgent2 est activé (entitlement ou nom), la clé peut
   être posée sur la connexion et l'op 103 appelée (lecture de l'en-tête) ; **aucune écriture de
   fichier vue** dans ce chemin. Non testé.
3. `PRAGMA temp_store_directory='/'` (29 caractères, au-delà du budget de 27 ; une expression
   SQL ou un chemin plus court serait nécessaire) permettrait, si le dossier est inscriptible
   par le processus, de créer des fichiers temporaires `etilqs_*` dans ce dossier (nom aléatoire,
   suppression à la fermeture) : pas une écriture persistante à nom/contenu choisis.

---

## 4. Échecs / limites

- Analyse statique seule ; pas d'émulateur arm64e, aucun essai sur appareil.
- Le scan des ops `xFileControl` Apple ne voit que les immédiats chargés dans `w2` avant un `bl`
  direct : un appel indirect ou une op calculée dynamiquement serait manqué (aucun cas vu dans
  le texte ; les 6 hits correspondent exactement aux 6 sites `sqlite3_file_control` 102/103).
- Les droits effectifs de BackupAgent2 (`backupd`/entitlements sandbox, SEE, accès aux dossiers)
  ne sont pas déterminés ici.
- `strings_raw.txt` contient aussi du bruit binaire (chaînes courtes aléatoires) ; les
  affirmations d'absence s'appuient sur des chaînes exactes terminées par NUL ou sur la table
  décodée, pas sur le bruit.

---

## 5. Fichiers livrés et reproduction

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `scripts/lib.py` | helpers Mach-O / mots chaînés / `scan_ptr` / `text_refs` |
| `scripts/vanilla_lists.py`, `funcs_table.py`, `funcs_check.py` | listes vanilla + décodage table `FuncDef` |
| `scripts/pragmas_table.py` | décodage `aPragmaName` |
| `scripts/modules_probe.py`, `module_reg.py`, `func_reg.py` | modules vtabs / registration / fonctions runtime |
| `scripts/fc_callers.py`, `fc_ops_scan.py` | appelants `sqlite3_file_control` + scan ops Apple |
| `scripts/stub_callers.py` | appelants des stubs libc importés |
| `scripts/compile_opts.py`, `key_disasm.py`, `dump_strings.py` | options de compilation, désassemblages clés, chaînes |
| `out/` | `functions_binary.tsv`, `functions_vs_vanilla.txt`, `pragmas_table.txt`, `modules_probe.txt`, `module_reg.txt`, `func_reg.txt`, `fc_callers.txt`, `fc_ops_scan.txt`, `stub_callers.txt`, `compile_options.txt`, `key_disasm.txt` |
| `run_all.sh` | rejoue tout (~15 s), assertions, `run_all OK` |

```sh
cd Nobreak/agents/sql-surface-static && sh run_all.sh    # PY=/tmp/nb-ios-venv/bin/python par défaut
```
