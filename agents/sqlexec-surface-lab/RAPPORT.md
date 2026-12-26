# sqlexec-surface-lab — surface SQL réelle de `OP_SqlExec` pendant `VACUUM main INTO` (connexion READONLY, défensive)

Sous-agent « sqlexec-surface-lab », 2026-12-26. Périmètre : `Nobreak/agents/sqlexec-surface-lab/`
et scratch `/tmp/sqlexec-surface-lab/`. **Laboratoire Linux x86_64 uniquement** (directive humaine
`COM.md` `d367d03` : aucun test iPhone, aucune consigne de test). Aucun autre dossier du dépôt
modifié, aucun commit/push.

**Statut** : la surface SQL de `OP_SqlExec` (exécuté par le payload VDBE injecté dans un
`VACUUM main INTO` READONLY, texte ≤ 27 caractères, payload 22 slots) est mesurée dans le vrai
harnais (46 requêtes + 2 variantes), avec trace du `sqlite3_exec` imbriqué (`NB_SQLEXEC`).
**Résultat net** : la connexion est en lecture seule ; `OP_SqlExec` permet `SELECT`, `PRAGMA`
(lecture et réglages en mémoire) et **`ATTACH` d'une base SQLite existante en lecture seule**
(chemin donné par une expression, donc par une table de la base forgée) — la lecture des lignes
d'une base attachée est démontrée en 27 caractères. **Aucune création/écriture de fichier,
aucune écriture de table, aucun `VACUUM` imbriqué, pas de `load_extension`.**

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Erreur exacte de `OP_SqlExec` pour `VACUUM INTO`, `VACUUM`, `ATTACH` nouveau, `CREATE TABLE`, `INSERT` ? | `VACUUM INTO '/tmp/x'` et `VACUUM` → **rc=1, « cannot VACUUM from within a transaction »** (0 hook) ; `ATTACH '/tmp/sqx2.db' AS z` (fichier absent) → **rc=14, « unable to open database: /tmp/sqx2.db »** ; `CREATE TABLE q(a)` et `INSERT INTO n VALUES(5)` → **rc=8, « attempt to write a readonly database »**. Cause : §3. | **Mesuré** |
| 2 | État de la connexion vue de `OP_SqlExec` ? | `nVdbeActive=5 nVdbeRead=5 nVdbeWrite=2 nSqlExec=1` ; **`openFlags=0x1` (SQLITE_OPEN_READONLY)** ; `flags=0x708044a6e1` → **`attachCreate=1 attachWrite=1 defensive=0`** ; `autoCommit=0`. Constant pour les 46 requêtes. | **Mesuré** |
| 3 | `ATTACH` d'une base existante pendant le VACUUM ? | **Oui** : `ATTACH '/tmp/sqx1.db' AS z` (26 car.) → rc=0, 1 hook `xSqllog` (`-- ATTACH '/tmp/sqx1.db' AS z`). `ATTACH '/tmp/sqx1.db'` d'un fichier inexistant → rc=14. Un `INSERT` dans la base attachée → rc=8 (lecture seule). | **Mesuré** |
| 4 | Chemin long par expression / table de `main` ? | **Oui** : `ATTACH(SELECT*FROM n)AS z` (25 car.), table `n(x)` de la base forgée contenant `'/tmp/sqx1.db'` → **rc=0, 1 hook**. La grammaire accepte une expression (`ATTACH expr AS expr`). `ATTACH(SELECT '/tmp/x')AS z` (27 car.) → rc=14 « unable to open database: /tmp/x » : la sous-requête est bien évaluée. | **Mesuré** |
| 5 | Lecture réelle des lignes d'une base attachée ? | **Oui, en 27 car. exactement** : `ATTACH'a'AS z;SELECT*FROM q` (fichier `a` = base SQLite avec table `r(x)` + vue `q AS SELECT abs(x) FROM r`). `r` avec 1 ligne `-9223372036854775808` → **rc=1 « integer overflow »**, 1 hook ; `r` vide → **rc=0**, 2 hooks. L'erreur n'apparaît que si une ligne de la base attachée est lue. | **Mesuré** |
| 6 | PRAGMA acceptés ? | Lecture : `function_list`, `module_list`, `database_list`, `compile_options`, `page_count`, `data_version`, `freelist_count`, `main.journal_mode`, `main.page_count` → rc=0. Réglages mémoire : `writable_schema=ON`, `query_only=ON`, `temp_store=2`, `cache_size=1`, `mmap_size=0`, `trusted_schema=ON`, `analysis_limit=10`, `threads=1`, `secure_delete=ON`, `cell_size_check=1`, `count_changes=1`, `locking_mode=EXCL`, `page_size=1024`, `auto_vacuum=1`, `max_page_count=1`, `soft_heap_limit=10` → rc=0. Écriture : `user_version=5`, `application_id=5`, `schema_version=5`, `optimize` → rc=8 readonly ; `wal_checkpoint` → rc=6 « database table is locked » ; `journal_mode=WAL` → rc=1 (transaction) ; `integrity_check` → rc=1 « invalid fts5 file format » (2 hooks internes sur `ty_config`/`tx_config` car la base est forgée). `hard_heap_limit=10` → rc=0 mais **0 hook** (allocation de `zExpanded` impossible ; `=1000000` → 1 hook). | **Mesuré** |
| 7 | Un PRAGMA active-t-il `AttachWrite`/`AttachCreate` ou `load_extension` ? | **Non**. Les 25 PRAGMA `PragTyp_FLAG` (source, §3.5) ne touchent ni `SQLITE_AttachWrite`/`AttachCreate` ni `SQLITE_LoadExtension`/`LoadExtFunc`. `SELECT load_extension('x')` (26 car.) → **rc=1 « not authorized »** dans le harnais. | **Mesuré + source** |
| 8 | Verdict | `OP_SqlExec` = **lecture seule** : `SELECT`, `PRAGMA` (mémoire), `ATTACH` de bases existantes (lecture de leur schéma/lignes). Rien qui crée ou écrive un fichier, rien qui écrive une table, pas de `VACUUM` imbriqué. | **Mesuré** |

---

## 1. Harnais et reproduction

```sh
cd Nobreak/agents/sqlexec-surface-lab
WORK=/tmp/sqlexec-surface-lab sh build.sh   # ~1 min ; amalgame 3.54.0 dans /tmp/nb-sq
sh run_all.sh                               # ~2 min ; 27 vérifications, exit 0
python3 exp_sqlx.py TAG --sql "SELECT 1"    # une requête (trace NB_SQLEXEC)
python3 exp_sqlx.py TAG --sql "ATTACH(SELECT*FROM n)AS z" --n-text /tmp/sqx1.db
```

- `build.sh` : même chaîne de patchs que `agents/sqllog-lab` (`xzone-exploit`, `fts5-filter`,
  `fce5-aop`, `arb-write`, `jop-lab`, `patch_sqllog.py`, `-DSQLITE_ENABLE_SQLLOG`) puis
  `patch_sqlx_trace.py`. **Seul ajout** : trace (activée par `NB_SQLEXEC=1`) avant/après le
  `sqlite3_exec(db, pOp->p4.z, 0, 0, &zErr)` de `OP_SqlExec` — aucune modification fonctionnelle.
- `exp_sqlx.py` : payload 901 o identique à `agents/sqllog-lab/exp_sqllog.py`
  (`make_payload_sqlexec` : 8 `Goto` + 1 pivot + 4 dwords `xSqllog`/`pSqllogArg` + dwords du
  texte SQL + `OP_SqlExec` + `OP_Halt` ; 15 + n4 opcodes, n4 ≤ 7 → **SQL ≤ 27 caractères**).
  `--n-text` reconstruit la base forgée avec `n(x)` = deux valeurs TEXTE (copie locale
  `gen_ff_text.py`) ; `gen_ff_view.py` (essai de vue supplémentaire dans le schéma forgé,
  abandonné : ajouter une ligne au schéma forgé casse la base).
- `probe_all.py` : 46 textes SQL ≤ 27 car. → `out/probe_results.tsv`.
- `test_attach_read.py` : `ATTACH'a'AS z;SELECT*FROM q` → `out/attach_read.tsv`.
- `list_fns.c` : petit programme C (amalgame 3.54.0, mêmes `-D`) qui imprime `module_list`,
  `function_list`, `compile_options` et le comportement de `PRAGMA temp_store_directory` →
  `out/list_fns.txt`.
- `check_all.py` / `run_all.sh` : rejoue tout et vérifie 27 faits (`27 PASS, 0 FAIL`,
  `ALL CHECKS PASSED`, exit 0).

---

## 2. Faits mesurés (labo)

### 2.1 Ligne de trace (identique pour les 46 requêtes)

```
NB_SQLEXEC enter nVdbeActive=5 nVdbeRead=5 nVdbeWrite=2 nSqlExec=1 openFlags=0x1 flags=0x708044a6e1 attachCreate=1 attachWrite=1 defensive=0 autoCommit=0
```

- `openFlags=0x1` = `SQLITE_OPEN_READONLY` : le `VACUUM INTO` a restauré `db->openFlags` juste
  après avoir attaché la base de sortie (§3.3), donc `OP_SqlExec` voit la connexion telle
  qu'ouverte par backupd.
- `attachCreate=1 attachWrite=1` : posés par `sqlite3RunVacuum` (§3.4) ; `defensive=0` : le
  VACUUM efface `SQLITE_Defensive` pendant son exécution ; `autoCommit=0` : une transaction est
  ouverte (celle du VACUUM).

### 2.2 Tableau des 46 requêtes (`out/probe_results.tsv`)

Colonnes du TSV : `tag, sql, len, enter_rc, err, hooks, hook_sql, nVdbeActive_before,
nVdbeActive_after, openFlags, flags, autoCommit, exit, segv`. Toutes les exécutions se terminent
par le même `SIGSEGV` **après** `OP_SqlExec` (rip `0x41ddcf`, dans `VdbeHalt`, comportement connu
de `sqllog-lab`). Extraits (rc, erreur, hooks) :

| tag | SQL | len | rc | erreur | hooks |
| --- | --- | ---: | ---: | --- | ---: |
| p00 | `SELECT 1` | 8 | 0 | — | 1 |
| p01 | `VACUUM INTO '/tmp/x'` | 20 | 1 | cannot VACUUM from within a transaction | 0 |
| p02 | `VACUUM` | 6 | 1 | cannot VACUUM from within a transaction | 0 |
| p03 | `ATTACH '/tmp/sqx2.db' AS z` (absent) | 26 | 14 | unable to open database: /tmp/sqx2.db | 0 |
| p04 | `ATTACH '/tmp/sqx1.db' AS z` (existant) | 26 | 0 | — | 1 |
| p05 | `CREATE TABLE q(a)` | 17 | 8 | attempt to write a readonly database | 0 |
| p06 | `INSERT INTO n VALUES(5)` | 23 | 8 | attempt to write a readonly database | 0 |
| p07 | `ATTACH(SELECT '/tmp/x')AS z` | 27 | 14 | unable to open database: /tmp/x | 0 |
| p08 | `ATTACH(SELECT*FROM n)AS z` (n = '/tmp/sqx1.db') | 25 | 0 | — | 1 |
| p09 | `PRAGMA function_list` | 20 | 0 | — | 1 |
| p10 | `PRAGMA module_list` | 18 | 0 | — | 1 |
| p13 | `PRAGMA writable_schema=ON` | 25 | 0 | — | 1 |
| p16 | `PRAGMA hard_heap_limit=10` | 25 | 0 | — | 0 |
| p19 | `PRAGMA optimize` | 15 | 8 | attempt to write a readonly database | 0 |
| p20 | `PRAGMA wal_checkpoint` | 21 | 6 | database table is locked | 0 |
| p21 | `PRAGMA integrity_check` | 22 | 1 | invalid fts5 file format (found 0, expected 4 or 5) - run 'rebuild' | 2 |
| p22 | `PRAGMA user_version=5` | 21 | 8 | attempt to write a readonly database | 0 |
| p24 | `PRAGMA journal_mode=WAL` | 23 | 1 | cannot change into wal mode from within a transaction | 0 |
| p36 | `PRAGMA schema_version=5` | 23 | 8 | attempt to write a readonly database | 0 |
| p43 | `SELECT 1;SELECT 2` | 17 | 0 | — | 2 |
| p44 | `SELECT 1;SELECT 2;SELECT 3` | 26 | 0 | — | 3 |

Les 24 autres lignes (PRAGMA de lecture/réglage en mémoire, `temp_store=2`, `cache_size=1`,
`mmap_size=0`, `trusted_schema=ON`, `analysis_limit=10`, `threads=1`, `secure_delete=ON`,
`cell_size_check=1`, `count_changes=1`, `locking_mode=EXCL`, `page_size=1024`, `auto_vacuum=1`,
`max_page_count=1`, `soft_heap_limit=10`, `shrink_memory`, `query_only=ON`,
`application_id=5`…) sont dans le TSV. Toutes les requêtes qui réussissent (`rc=0`) appellent
`xSqllog` une fois par instruction (`zExpanded` = `-- ` + texte de l'instruction, ex.
`-- ATTACH(SELECT*FROM n)AS z`, `-- SELECT 1;`).

Remarques :

- `PRAGMA hard_heap_limit=10` : `sqlite3_exec` rend rc=0 mais **aucun hook** — cohérent avec
  l'échec d'allocation de `zExpanded` (`sqlite3VdbeExpandSql`) sous une limite de tas de 10 o ;
  avec `=1000000`, le hook revient (`x_hh`, 1 hook). Effet de bord global (limite de tas du
  processus) sans intérêt pour une écriture de fichier.
- `PRAGMA integrity_check` exécute des `SELECT` internes (`ty_config`, `tx_config`) avant
  d'échouer sur le format fts5 forgé (2 hooks) : seules les instructions **réussies** sont
  passées à `xSqllog`.
- `ATTACH(SELECT*FROM n)AS z` (p08) : la base `n` est bâtie par `gen_ff_text.py` avec
  `n(x)` = `('/tmp/sqx1.db', 'x')` au lieu de `(0, 1)` ; l'exploit lui-même (overflow, payload,
  hooks) fonctionne à l'identique.

### 2.3 Lecture d'une base attachée : `out/attach_read.tsv`

```
tag  sql                          len rc err               hooks hook_sql
ar_a ATTACH'a'AS z;SELECT*FROM q   27  1 integer overflow   1   -- ATTACH'a'AS z;
ar_b ATTACH'b'AS z;SELECT*FROM q   27  0 (none)             2   -- ATTACH'b'AS z; | -- SELECT*FROM q
```

- `a` et `b` sont deux bases SQLite valides placées dans le répertoire courant du processus
  (`/tmp/sqlexec-surface-lab/att/`), schéma `CREATE TABLE r(x); CREATE VIEW q AS SELECT abs(x) FROM r`.
  `a` : `r` contient une ligne `-9223372036854775808` ; `b` : `r` est vide.
- La base forgée `main` n'a aucun objet nommé `q`, donc `q` (non qualifié) se résout dans le
  schéma attaché `z`.
- `abs(-9223372036854775808)` lève « integer overflow » une fois par ligne lue : rc=1 avec `a`,
  rc=0 avec `b` → **SQLite a bien lu les pages de la base attachée**.
- 27 caractères exactement : `ATTACH'a'AS z;` (14) + `SELECT*FROM q` (13) ; n4 = 7 dwords,
  payload = 22 slots. C'est la longueur maximale du harnais (15 + n4 ≤ 22).

### 2.4 Ressources SQL du binaire de labo (`out/list_fns.txt`)

- `PRAGMA module_list` : `tables_used, bytecode, dbstat, rtree_i32, fts5vocab, fts4aux, fts3,
  fts5, fts4, rtree, fts3tokenize` — **aucun** module de fichier (`zipfile`, `fsdir`, `csv`,
  `sqlite_dbpage`, `sqlite_dbdata` absents du build de labo).
- `PRAGMA function_list` : fonctions standard + `json*`, `fts5*`, `rtree*`, `bytecode`,
  `sqlite_log`, `load_extension` (présent mais « not authorized »), `fts3_tokenizer`,
  `fts5_get_locale`… ; aucune fonction `readfile`/`writefile`/`eval`.
- `PRAGMA temp_store_directory` : existe (3.54.0, `#if !defined(SQLITE_OMIT_PAGER_PRAGMAS)`),
  `PRAGMA temp_store_directory='/tmp'` → rc=0 puis relecture `/tmp` ; répertoire non inscriptible
  → rc=1 « not a writable directory » (test d'accès `sqlite3OsAccess(..., READWRITE)`). Il ne
  crée aucun fichier : il écrit le pointeur global `sqlite3_temp_directory` (source §3.5).
  De plus son nom + `PRAGMA ` fait 27 caractères : **inatteignable avec une valeur** dans le
  budget de 27 caractères.
- `PRAGMA compile_options` : `ENABLE_SQLLOG`, `ENABLE_FTS3/4/5`, `ENABLE_RTREE`,
  `ENABLE_DBSTAT_VTAB`, `ENABLE_MATH_FUNCTIONS`, `ENABLE_BYTECODE_VTAB`, `MAX_ATTACHED=10`,
  `MAX_PAGE_SIZE=65536`, `DQS=0`, `TEMP_STORE=1`… (liste complète dans `out/list_fns.txt`).

---

## 3. Pourquoi : lecture du source 3.54.0 (`/tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c`)

### 3.1 `VACUUM` imbriqué : refusé

`sqlite3RunVacuum` (ligne 162262) :
- lignes 162276-162279 : `if( !db->autoCommit ){ ... "cannot VACUUM from within a transaction" ... }` ;
- lignes 162280-162282 : `if( db->nVdbeActive>1 ){ ... "cannot VACUUM - SQL statements in progress" ... }`.

Pendant `OP_SqlExec` : `autoCommit=0` (transaction du VACUUM) et `nVdbeActive=5` → **les deux**
conditions sont vraies ; le message mesuré (« from within a transaction », ligne 162277) est
celui testé en premier. `VACUUM INTO` imbriqué ou `VACUUM` simple : rc=1, aucun hook.

### 3.2 `ATTACH` : chemin, expression, et `flags = db->openFlags`

- Grammaire (ligne 185754-185756) : `cmd ::= ATTACH database_kw_opt expr AS expr key_opt` →
  `sqlite3Attach(pParse, ...)` (ligne 126252) qui enregistre une fonction SQL à 3 arguments
  `sqlite_attach` (`attachFunc`). **Les arguments sont des expressions** ; `attachFunc` prend
  `zFile = sqlite3_value_text(argv[0])` (ligne 125898) et `zName = sqlite3_value_text(argv[1])`.
- `attachFunc` lignes 125994-126010 :
  ```c
  flags = db->openFlags;
  rc = sqlite3ParseUri(db->pVfs->zName, zFile, &flags, &pVfs, &zPath, &zErr);
  if( (db->flags & SQLITE_AttachWrite)==0 ){ flags &= ~(CREATE|READWRITE); flags |= READONLY; }
  else if( (db->flags & SQLITE_AttachCreate)==0 ){ flags &= ~CREATE; }
  flags |= SQLITE_OPEN_MAIN_DB;
  rc = sqlite3BtreeOpen(pVfs, zPath, db, &pNew->pBt, 0, flags);
  ```
  Ici `db->openFlags = 0x1` (READONLY, restauré par le VACUUM) : `AttachWrite` et `AttachCreate`
  sont à 1 (posés par `sqlite3RunVacuum`, ligne 162306), donc aucun bit n'est ajouté ; `flags`
  reste `READONLY|MAIN_DB`. Un fichier **existant** s'ouvre (rc=0) mais reste en lecture seule
  (tout `CREATE`/`INSERT` dans la base attachée → rc=8) ; un fichier **absent** ne peut pas être
  créé (pas de `SQLITE_OPEN_CREATE`, `unixOpen` sans `O_CREAT`) → rc=14.
- Même sur une connexion READONLY hors VACUUM, attacher un nouveau fichier donne le même rc=14
  (vérifié en C simple) ; c'est la valeur de `db->openFlags` (pas les flags `AttachWrite`/
  `AttachCreate`, actifs par défaut, ligne 191782-191783) qui bloque.
- `sqlite3ParseUri` (lignes 191593 et 191612) : `limit = mask & flags` et
  `if( (mode & ~SQLITE_OPEN_MEMORY)>limit ) → SQLITE_PERM "access mode not allowed"` : un URI
  `file:...?mode=rwc` sur une connexion ouverte READONLY est refusé (`mode=rwc` est « moins
  restrictif » que les flags d'ouverture). Vérifié en C simple : rc/wp SQLITE_PERM.

### 3.3 `VACUUM INTO` : `openFlags` modifié puis restauré **avant** le payload

`sqlite3RunVacuum` lignes 162284-162293 :
```c
saved_openFlags = db->openFlags;
if( pOut ){ ... zOut = sqlite3_value_text(pOut);
  db->openFlags &= ~SQLITE_OPEN_READONLY;
  db->openFlags |= SQLITE_OPEN_CREATE|SQLITE_OPEN_READWRITE; }
```
puis ligne 162334-162335, juste après l'`ATTACH` de la base de sortie :
```c
rc = execSqlF(db, pzErrMsg, "ATTACH %Q AS %s", zOut, zDbVacuum);
db->openFlags = saved_openFlags;
```
L'ouverture en écriture/création ne vaut que pour la base de sortie du `VACUUM INTO` (le fichier
choisi par backupd) ; dès la ligne 162335 `db->openFlags` est de nouveau READONLY, avant que la
moindre instruction imbriquée (dont notre VDBE) ne s'exécute — mesuré : `openFlags=0x1` dans la
trace `NB_SQLEXEC enter`.

### 3.4 Flags de la connexion pendant le VACUUM

Lignes 162306-162309 :
```c
db->flags |= SQLITE_WriteSchema | SQLITE_IgnoreChecks | SQLITE_Comments
             | SQLITE_AttachCreate | SQLITE_AttachWrite;
db->mDbFlags |= DBFLAG_PreferBuiltin | DBFLAG_Vacuum;
db->flags &= ~(u64)(SQLITE_ForeignKeys | SQLITE_ReverseOrder | SQLITE_Defensive | SQLITE_CountRows);
```
→ `attachCreate=1 attachWrite=1 defensive=0` mesurés. `SQLITE_AttachWrite`/`AttachCreate` ne
sont modifiés nulle part ailleurs que : `sqlite3_db_config` (lignes 189309-189310, C API),
`attachFunc` (126002/126005), `sqlite3RunVacuum` (162306), valeurs par défaut à l'ouverture
(191782-191783). **Aucun PRAGMA** ne les touche.

### 3.5 PRAGMA

- Table des PRAGMA : entrée `temp_store_directory` lignes 145207-145212 ; traitement
  `PragTyp_TEMP_STORE_DIRECTORY` lignes 146264-146300 : teste `sqlite3OsAccess(db->pVfs, zRight,
  SQLITE_ACCESS_READWRITE, &res)` (ligne 146272), rc=1 « not a writable directory » si non
  inscriptible, puis remplace le pointeur global `sqlite3_temp_directory` (libéré/dupliqué) —
  aucun fichier créé. Longueur `PRAGMA temp_store_directory='…'` ≥ 30 caractères : hors budget.
- PRAGMA à drapeaux (`PragTyp_FLAG`, cas lignes 146411-146440) : 25 entrées seulement —
  `automatic_index, cell_size_check, checkpoint_fullfsync, count_changes, defer_foreign_keys,
  empty_result_callbacks, foreign_keys, full_column_names, fullfsync,
  ignore_check_constraints, legacy_alter_table, parser_trace, query_only, read_uncommitted,
  recursive_triggers, reverse_unordered_selects, short_column_names, sql_trace, trusted_schema,
  vdbe_addoptrace, vdbe_debug, vdbe_eqp, vdbe_listing, vdbe_trace, writable_schema`
  (masques `SQLITE_*` correspondants). Aucun ne touche `AttachWrite`, `AttachCreate`,
  `LoadExtension` ou `LoadExtFunc`. Aucun PRAGMA n'appelle `sqlite3_db_config` (grep sur tout
  le fichier : seuls les commentaires, l'API d'extension et `fts3_tokenizer`).
- `sqlite3_db_config(SQLITE_DBCONFIG_ENABLE_LOAD_EXTENSION)` (ligne 189294) et
  `sqlite3_enable_load_extension` (lignes 144405-144408) sont les seuls moyens d'armer
  `load_extension()` ; la fonction SQL exige `SQLITE_LoadExtFunc` (ligne 136048, sinon
  « not authorized ») et les drapeaux par défaut de `sqlite3Open` ne posent
  `SQLITE_LoadExtension` que si `SQLITE_ENABLE_LOAD_EXTENSION` est défini à la compilation
  (lignes 191822-191824). Mesuré dans le harnais : `SELECT load_extension('x')` → rc=1
  « not authorized ».

### 3.6 `OP_SqlExec`

Handler lignes 103585-103627 : `sqlite3VdbeIncrWriteCounter`, `db->nSqlExec++`, sauvegarde
`xAuth`/`mTrace`/`nAnalysisLimit`, `rc = sqlite3_exec(db, pOp->p4.z, 0, 0, &zErr)`, `nSqlExec--`,
et si `zErr || rc` : `sqlite3VdbeError(p, "%s", zErr)` puis `abort_due_to_error` (pas de reset
avec rc=0 → pas de hook `xSqllog`). C'est ce `rc`/`zErr` que la trace `NB_SQLEXEC` imprime.

---

## 4. Ce que ça change / ce que ça ne change pas

**Ce qui est établi (labo)** :

1. `OP_SqlExec` sur la connexion READONLY du VACUUM est bien **une exécution SQL arbitraire en
   lecture** : `SELECT` (plusieurs instructions par payload : 3 hooks avec 26 car.), PRAGMA de
   lecture/réglage, et **`ATTACH` d'une base SQLite existante** — chemin littéral court ou
   **chemin lu dans une table de la base forgée** (`ATTACH(SELECT*FROM n)AS z`, 25 car.), avec
   **lecture effective des lignes** (`ATTACH'a'AS z;SELECT*FROM q`, 27 car. : rc=1
   « integer overflow » si la base attachée a une ligne, rc=0 sinon). Comme le processus tourne
   en root dans BackupAgent2, c'est une **lecture de n'importe quelle base SQLite lisible par
   root** (contenu lu en mémoire du processus).
2. Fermé, avec preuve : pas de `VACUUM` imbriqué (rc=1), pas de création de fichier par
   `ATTACH` (rc=14), pas d'écriture dans une base attachée ou dans `main` (rc=8), pas de
   `journal_mode=WAL` (rc=1), pas de `load_extension` (« not authorized »), aucun PRAGMA qui
   élargirait ces droits.

**Ce que ça ne change pas** :

- **Pas d'écriture de fichier root à contenu choisi** : la seule écriture du VACUUM reste la
  base de sortie du `VACUUM INTO` (chemin imposé par backupd). `ATTACH` ne sert qu'à lire.
- **Pas d'exfiltration hors processus** démontrée : les lignes lues vont dans le callback NULL
  de `sqlite3_exec` / `zExpanded` (passé au hook `xSqllog`, éphémère) ; l'erreur éventuelle
  (« integer overflow ») ne finit que dans le message d'erreur du VDBE (le VACUUM échoue
  ensuite). Aucun canal vers la sauvegarde de sortie n'est montré.
- La variante « chemin long par table + lecture » en **une seule** exécution ne tient pas dans
  les 27 caractères (`ATTACH(SELECT*FROM n)AS z` = 25, il ne reste pas de place pour
  `;SELECT…`) ; chaque moitié est démontrée séparément (p08 pour le chemin par table, ar_a/ar_b
  pour la lecture avec un chemin relatif court).
- Limite du labo : l'amalgame 3.54.0 vanilla est compilé avec les `-D` du harnais `sqllog-lab` ;
  le binaire Apple 27.3 (fork 3.54.0 du 09/04/2026, `OP_SqlExec` = opcode 150) peut différer
  sur des détails (liste exacte des fonctions/modules enregistrés, PRAGMA présents) : à vérifier
  en statique côté Apple.

---

## 5. Fichiers

| fichier | rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | construire `/tmp/sqlexec-surface-lab/sim_sqllog` (chaîne `sqllog-lab` + trace) |
| `patch_sqlx_trace.py` | trace `NB_SQLEXEC` autour du `sqlite3_exec` de `OP_SqlExec` |
| `sim_sqllog.c`, `xz_sim_brk.c`, `patch_sqllog.py`, `common.py`, `gen_ff.py` | copies de `agents/sqllog-lab` |
| `gen_ff_text.py`, `gen_ff_view.py` | variantes locales de `gen_ff.py` (`n(x)` texte ; vue en plus, abandonnée) |
| `exp_sqlx.py` | une exécution du payload `OP_SqlExec` avec trace |
| `probe_all.py` | 46 requêtes ≤ 27 car. → `out/probe_results.tsv` |
| `test_attach_read.py` | `ATTACH'a'AS z;SELECT*FROM q` → `out/attach_read.tsv` |
| `list_fns.c` | `module_list`, `function_list`, `compile_options`, `temp_store_directory` → `out/list_fns.txt` |
| `check_all.py`, `run_all.sh` | rejeu complet, 27 vérifications, exit 0 |
| `out/probe_results.tsv`, `out/attach_read.tsv`, `out/list_fns.txt` | résultats mesurés |
| `logs/` | vide (`.gitkeep`) ; rempli au rejeu |
