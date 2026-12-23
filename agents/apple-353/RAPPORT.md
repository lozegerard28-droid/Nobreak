# apple-353 — bugs SQLite du fork Apple (3.53.0, avril 2026) : reproduction en labo et classement

Sous-agent « apple-353 », 2026-12-23. Périmètre : `Nobreak/agents/apple-353/` et `/tmp/apple-353/`.
Aucun commit, aucun push, aucun appareil touché.

**Statut : laboratoire Linux x86_64 uniquement** (amalgames officiels SQLite 3.53.0 / 3.54.0 /
3.55.0 + désassemblage du vrai `libsqlite3.dylib` arm64e d'iOS 27.3). Rien n'a été exécuté sur
iPhone. Faits, hypothèses et échecs sont séparés (§6).

---

## 0. Résumé

Le fork Apple de `libsqlite3` sur iOS 27.3/27.3.1 se présente comme « 3.54.0 » mais son
`sqlite3_sourceid()` est `2026-04-09 12:25:13 8fa8248e…aapl`, soit **44 min après la sortie
d'upstream 3.53.0** (2026-04-09 11:41:38). Il est donc antérieur aux correctifs upstream de
mai–décembre 2026 (y compris ceux intégrés à 3.54.0 et 3.55.0). Le binaire 27.3 (iPhone14,2,
sha256 `9e269802…`) garde bien l'ancien contrôle `execSql` à 3 octets (`CRE`/`INS`), vérifié
par désassemblage à `0x19e854890` (§3).

En compilant **SQLite 3.53.0** (le plus proche du fork Apple), on reproduit sous ASan plusieurs
bugs absents du binaire Apple, dont **deux primitifs forts** :

| # | Candidat | Correctif upstream | Déclenchable par une DB piégée lors du traitement MobileBackup ? | Reproduit sur 3.53.0 | Effet mesuré | Force | Dans le binaire Apple 27.3 ? |
|---|---|---|---|---|---|---|---|
| 1 | **`fce5d43893`** — FTS5 `fts5PoslistFilterCallback` | 2026-12-04 (dans 3.55.0) | **Oui** : `SELECT ... MATCH 'c0 : a'` smuggled dans `VACUUM` (SELECT seul) | **Oui**, ASan | **`memcpy` de 2056 o hors d'un tampon de 4096 o** (`WRITE of size 2056`) | **FORTe** (écriture contiguë importante, données de la DB) | Probable : source-id avril < 4 déc. ; non désassemblé individuellement |
| 2 | **`41c2195238` / `acebb1be43` / `077dcbfba7`** — VACUUM + `CREATE TRIGGER` → UAF R-Tree (bug 28) | 2026-12-18/19 (après 3.55.0) | **Oui** : DB piégée, `VACUUM`/`VACUUM INTO` | **Oui**, ASan | **UAF** : relecture d'un `Btree` de 80 o libéré (`READ of size 8` dans `sqlite3BtreeEnter`) ; crash SIGSEGV `0x28` sur build Apple (duper-cves) | **MOYENNE-ÉLEVÉE** (UAF + DML via trigger ; exploitation à faire) | **Oui** : `execSql` 3 octets vérifié ; absence de `sqlite3VtabRollback` dans `RunVacuum` (source 3.53 + duper-cves sur binaire même source-id) |
| 3 | **`e6289517ea`** — collision nom d'index `sqlite_autoindex_*` | 2026-12-08 (après 3.55.0) | **Oui** : chargement du schéma à l'ouverture READONLY / 1re requête (avant VACUUM) | **Oui**, ASan | **UAF** : `READ of size 1` dans un `Index` de 184 o libéré par `sqlite3FreeIndex` | **MOYENNE** (UAF au chargement du schéma, sans VACUUM) | Probable : source-id avril < 8 déc. ; non désassemblé |
| 4 | `b9551f9346` — FTS3/4 jetons différés (`ORDER BY ... DESC`) | 2026-12-18 (après 3.55.0) | Oui : `SELECT ... MATCH ... ORDER BY docid DESC` | Oui, ASan | **WRITE 1 o** après région de 16 o (`sqlite3Fts3PutVarint` via `fts3PoslistNearMerge`) | Faible (1 o ; amplification non étudiée) | Probable (source-id avril) |
| 5 | `16f67c7617` — FTS5 `tokendata=1`, `fts5IterSetOutputsTokendata` | 2026-12-18 (après 3.55.0) | Oui : `SELECT ... highlight(...) ... MATCH 'a'` | Oui, ASan | **UAF read** 1 o dans une feuille FTS5 de 120 o libérée | Faible-Moyenne (lecture UAF) | Probable (source-id avril) |
| 6 | **CVE-2026-119373** — FTS5 `detail=none`, `fts5MergeRowidLists` | 3.54.0 (2026-10-09) | Oui : `SELECT count(rowid) FROM t WHERE t MATCH 'a*'` (table FTS5 ordinaire) | Oui, ASan | **WRITE 1 o** après région de 64 o (`sqlite3Fts5PutVarint`) | Faible en l'état (PoC public 1 o ; amplification possible ?) | Probable : source-id avril < 3.54.0 |
| 7 | `bc35c61923` — `sqlite3BtreeTransferRow` page de débordement auto-référente | 2026-12-20 (après 3.55.0) | Oui : `VACUUM` d'une DB piégée | Oui (non-ASan) | Amplification : **sortie 133 120 o pour une DB d'entrée de 1 536 o** (ASan muet, rc=0) | Faible (ressources/disque, pas de corruption mémoire vue) | Probable (source-id avril) |
| 8 | `7379e92434` — `INSERT…RETURNING` récursif dans `execSql` | 2026-12-04 (dans 3.55.0) | Oui : ligne `sqlite_schema` avec `sql` = `INSERT … RETURNING …` | Oui (blocage) | **Boucle infinie** (timeout 6 s) ; 3.55.0 termine (`count=1`) | Faible (déni de service) | Probable |
| 9 | `61978d90eb` — texte SQL en trop après `CREATE` dans `sqlite_schema.sql` | 2026-10-02 (dans 3.54.0) | Oui à l'ouverture (accepté) ; **pas d'exécution du texte en trop dans VACUUM** | Oui (comportement) | 3.53.0 accepte `CREATE TABLE …; SELECT 'hi!'` ; 3.54/3.55 : `malformed database schema` | Info / injection SQL au **restore** (`_sqlite3_apple_unarchive`) | Probable (source-id avril) |

**Classement pour l'exploitation** : (1) `fce5d43893` est le primitif d'écriture le plus fort
trouvé dans cette passe (2056 o contrôlés par la DB, SELECT-only via VACUUM, comme
CVE-2026-154740 mais autre fonction et autre correctif) ; (2) l'UAF R-Tree (bug 28) est le
chemin le plus « complet » (DML via trigger + UAF) et c'est le candidat n°1 de duper-cves pour
CVE-2026-145459 ; (3) l'UAF autoindex est un UAF déclenché dès le chargement du schéma, sans
VACUUM.

---

## 1. Méthode et builds

- Amalgames téléchargés depuis `sqlite.org/2026/` : `sqlite-amalgamation-3530000.zip`
  (sha256 `bf3733d7…`), `-3540000.zip` (`68e913b0…`), `-3550000.zip` (`c3408626…`).
  `sqlite3_sourceid()` 3.53.0 = `2026-04-09 11:41:38 4525003a…` ; 3.54.0 = `2026-10-09 15:46:58` ;
  3.55.0 = `2026-12-07 14:18:39`.
- Compilation (gcc 13.3, Linux x86_64, mono-thread, `-O1 -g`) avec les options proches d'Apple :
  `SQLITE_ENABLE_FTS5/FTS3/FTS3_TOKENIZER/FTS4/RTREE/DBSTAT/...`, `SQLITE_DQS=3`,
  `SQLITE_MAX_PAGE_SIZE=65536`, `SQLITE_MAX_EXPR_DEPTH=1000`, `SQLITE_MAX_ATTACHED=10`,
  `SQLITE_THREADSAFE=0`. Variantes :
  - `sqlite3_353_pg` (+ `SQLITE_ENABLE_DBPAGE_VTAB`, outil de laboratoire pour forger les pages) ;
  - `sqlite3_353_asan`, `sqlite3_353_pg_asan` (ASan ; SQLite garde son en-tête interne de 8 o) ;
  - `sqlite3_353_exact_asan` : `-DSQLITE_SYSTEM_MALLOC -DSQLITE_MALLOCSIZE=malloc_usable_size`
    (pas d'en-tête de 8 o, tailles d'allocation exactes comme `sqlite3MemMalloc` du binaire Apple —
    cf. `agents/ios-sqlite`) ;
  - `sqlite3_354`, `sqlite3_355` (non-ASan).
  Script : `build.sh` (à lancer dans `/tmp/apple-353`). Les builds non-ASan utilisent l'en-tête
  SQLite de 8 o (les débordements de quelques octets peuvent y rester dans la marge ; les gros
  débordements sont visibles dans les deux modèles).
- Construction des DB piégées avec `.dbconfig defensive off` dans le shell (nécessaire pour
  modifier `sqlite_schema` et les tables d'ombre) ; les requêtes de déclenchement sont ensuite
  faites sur une **connexion neuve READONLY** (`file:x.db?mode=ro`), ou en mémoire pour les tests
  qui le permettent.
- Chaque bug a été testé sur 3.53.0 (ASan) puis, quand c'était pertinent, sur 3.54.0/3.55.0 pour
  vérifier la présence du correctif (ou son absence : les correctifs du 18–20 déc. sont
  postérieurs à 3.55.0).

---

## 2. Détail des candidats reproduits

### 2.1 `fce5d43893` (2026-12-04) — FTS5 `fts5PoslistFilterCallback` : WRITE 2056 o

- **Correctif** : ajout dans `fts5PoslistFilterCallback` (après la boucle
  `while(i<nChunk && pChunk[i]!=0x01) fts5IndexSkipVarint(...)`) de :
  `if( i>nChunk ){ FTS5_CORRUPT_IDX(p); break; }`. Sans ce contrôle, `i` dépasse `nChunk` et
  `fts5BufferSafeAppendBlob(&pCtx->pBuf, &pChunk[iStart], i-iStart)` copie trop d'octets.
- **PoC** : `pocs/03_fts5_filter_2056_build.sql` (table FTS5 `detail=full`, colonnes `c0,c1`,
  `t_idx`/`t_data` remplacés par 4 blocs forgés : taille de poslist 4088 répartie sur 3 feuilles
  remplies de `0x80`), puis `SELECT rowid FROM t WHERE t MATCH 'c0 : a';` sur connexion
  READONLY (`sqlite3_353_exact_asan` ou `sqlite3_353_asan`).
- **ASan (3.53.0)** (`logs/03_fts5_filter_2056_asan.log`) :
  ```
  ERROR: AddressSanitizer: heap-buffer-overflow
  WRITE of size 2056 at 0x521000004d00
  0x521000004d00 is located 0 bytes after 4096-byte region [0x521000003d00,0x521000004d00)
    #0 memcpy
    #2 fts5PoslistFilterCallback  sqlite3.c:253611
    #3 fts5ChunkIterate           sqlite3.c:253653
    #4 fts5SegiterPoslist         sqlite3.c:253703
    #5 fts5IterSetOutputs_Full    sqlite3.c:253909
    #6 fts5MultiIterFinishSetup   sqlite3.c:253970
    #7 fts5MultiIterNew           sqlite3.c:254059
    #8 sqlite3Fts5IndexQuery      sqlite3.c:257502
    ... fts5CursorFirst <- fts5FilterMethod <- sqlite3VdbeExec
  ```
- **3.54.0** (non-ASan) : `corrupted size vs prev_size` (abandon glibc). **3.55.0** :
  `Error ... fts5: corruption in table "t"` (corrigé).
- **Pertinence** : déclenché par un simple `SELECT ... MATCH`. **Vérifié via le chemin exact du
  SQL smuggling** : `f842_vac.db` = `f842.db` + vue `pwn` + ligne `sqlite_schema`
  `type='table', name='pwn', sql='CREATE TABLE IF NOT EXISTS pwn AS SELECT rowid FROM t WHERE t
  MATCH ''c0 : a'''` ; `VACUUM main INTO` sur connexion READONLY → **même WRITE de 2056 o**
  (`logs/03b_fts5_filter_2056_vacuum_asmuggle_asan.log`). C'est le même chemin que le test bénin
  validé sur l'iPhone le 23/12. La taille (2056 o) et le contenu viennent des blocs `t_data`
  de la DB (mêmes questions d'exploitation que CVE-2026-154740 : objet voisin, XZone, PAC ;
  mais le buffer de sortie est ici de 4096 o dans ce PoC, donc classe XZone différente).
- **Vérification binaire Apple** : non désassemblé individuellement ; le binaire 27.3 a le
  source-id du 9 avril 2026 (avant le correctif du 4 décembre) et ne contient pas le contrôle
  `i>nChunk` d'après la source 3.53.0 → **très probablement vulnérable** (à confirmer par
  désassemblage ciblé ou test appareil).

### 2.2 `41c2195238` / `acebb1be43` / `077dcbfba7` (2026-12-18/19) — VACUUM + CREATE TRIGGER → UAF R-Tree (« bug 28 »)

- **Mécanisme** : DB forgée avec une ligne `sqlite_schema` `type='index'`, `sql='CREATE TRIGGER
  tr AFTER INSERT ON t BEGIN INSERT INTO r VALUES(1,0,1); END'` et une table virtuelle R-Tree
  `r` dont `rootpage=2` et dont les tables d'ombre `r_*` sont supprimées du schéma
  (`pocs/01_rtree_trigger_uaf_build.sql`). Dans `sqlite3RunVacuum`, `execSql` exécute tout texte
  de schéma commençant par `CRE`/`INS` : le trigger est créé dans `vacuum_db`. Lors de la copie
  `INSERT INTO vacuum_db.t SELECT * FROM main.t`, le trigger s'exécute, tente d'insérer dans la
  R-Tree `r` (tables d'ombre absentes) → erreur `no such table: main.r_rowid`. Le `VACUUM`
  ferme alors `vacuum_db` (`sqlite3BtreeClose`, `sqlite3RunVacuum:161579` dans 3.53.0), puis le
  rollback de la requête appelle `sqlite3VtabRollback(db)` → `rtreeRollback` → `nodeBlobReset`
  → `sqlite3_blob_close` → `sqlite3_finalize` → `sqlite3VdbeFreeCursorNN` →
  `sqlite3BtreeCloseCursor` sur le `Btree` déjà libéré.
- **Correctif** : `sqlite3VtabRollback(db)` avant la fermeture de `vacuum_db` (18–19 déc.) +
  restriction du préfixe `execSql` à `"CREATE TABLE "`, `"CREATE INDEX "`, `"CREATE UNIQUE INDEX "`,
  `"INSERT INTO "`. Absent de 3.54.0 et 3.55.0 (sortis avant).
- **ASan (3.53.0)** (`logs/01_rtree_trigger_uaf_asan.log`) :
  ```
  ERROR: AddressSanitizer: heap-use-after-free
  READ of size 8 at 0x507000000810
  0x507000000810 is located 16 bytes inside of 80-byte region [0x507000000800,0x507000000850)
    #0 sqlite3BtreeEnter            sqlite3.c:73059
    #1 sqlite3BtreeCloseCursor      sqlite3.c:77923
    #2 sqlite3VdbeFreeCursorNN      sqlite3.c:90471
    ... closeAllCursors <- sqlite3VdbeHalt <- sqlite3VdbeReset <- sqlite3_finalize
    <- sqlite3_blob_close <- nodeBlobReset <- rtreeEndTransaction <- rtreeRollback
    <- callFinaliser <- sqlite3VtabRollback <- sqlite3RollbackAll
  freed by: sqlite3BtreeClose  sqlite3.c:76065
            sqlite3RunVacuum    sqlite3.c:161579
  ```
- **Non-ASan (3.53.0)** : `VACUUM main INTO` renvoie rc=1 (`no such table: main.r_rowid`),
  **pas de crash** sous Linux (la mémoire libérée reste lisible). Duper-cves rapporte sur
  build Apple (macOS) un SIGSEGV 139 et, sur l'iPhone (iOS 27.0 RC, test in-app), un
  `EXC_BAD_ACCESS` à `0x28` dans `rtreeRollback → sqlite3_finalize → sqlite3VdbeFreeCursorNN`
  (mêmes frames). L'écart Linux/Apple est cohérent avec un contenu différent du bloc `Btree`
  libéré (ou réutilisé) ; **sur iOS, un crash ou une réutilisation contrôlée sont possibles**.
- **Ce que le trigger permet en plus** : le corps du trigger s'exécute pendant la copie du
  `VACUUM` et peut faire des INSERT/UPDATE/DELETE/SELECT sur les tables de `vacuum_db`. C'est
  le levier qui rend accessibles les bugs exigeant du DML (« Issues 7/8 », `b99c7b6b82`,
  `2f7172e8d4`, `2148d75e39`, CVE-2026-119374, etc.), non testés ici.
- **Vérification binaire Apple 27.3 (24C69, iPhone14,2)** : désassemblage de `execSql`
  (`0x19e854890`) → comparaisons sur les octets `0x49/0x4e/0x53` (`I/N/S`) ou
  `0x43/0x52/0x45` (`C/R/E`), donc contrôle à 3 octets (ancien) ; la source 3.53.0 ne contient
  `sqlite3VtabRollback(db)` que dans `sqlite3RollbackAll` (lignes 188354, 188584), pas dans
  `sqlite3RunVacuum` ; duper-cves a vérifié la même absence sur le binaire 24C65/27.3.1
  (même source-id).

### 2.3 `e6289517ea` (2026-12-08) — collision `sqlite_autoindex_*` : UAF au chargement du schéma

- **PoC** : `pocs/02_autoindex_uaf_build.sql` — table `comtax` à 10 colonnes `UNIQUE`, index
  `i0` renommé `sqlite_autoindex_comtax_10` avec `sql='CREATE INDEX
  sqlite_autoindex_comtax_10 ON t0(x)'`. Rouvrir en READONLY et exécuter
  `SELECT * FROM comtax;` (le simple chargement du schéma suffit).
- **ASan (3.53.0)** (`logs/02_autoindex_uaf_asan.log`) :
  ```
  ERROR: AddressSanitizer: heap-use-after-free
  READ of size 1 at 0x510000000ad8
  0x510000000ad8 is located 152 bytes inside of 184-byte region [0x510000000a40,0x510000000af8)
    #0 sqlite3StrICmp        sqlite3.c:36756
    #1 findElementWithHash   sqlite3.c:38763
    #2 sqlite3HashInsert     sqlite3.c:38836
    #3 deleteTable           sqlite3.c:127110
    ... sqlite3RunParser <- sqlite3Prepare <- sqlite3InitCallback <- sqlite3_exec
    <- sqlite3InitOne <- sqlite3Init <- sqlite3ReadSchema <- yy_reduce ...
  freed by: sqlite3FreeIndex    sqlite3.c:126843
            sqlite3CreateIndex  sqlite3.c:130783
            ... sqlite3InitCallback ...
  ```
- **Non-ASan (3.53.0)** : `SELECT * FROM comtax` → `Parse error ... out of memory (7)`
  (pas de crash Linux ; le chemin `corruptSchema` est atteint). Objet libéré : un `Index` de
  184 o.
- **Correctif** : `e6289517ea` (8 déc.), déplace la vérification « index existe déjà » après
  la génération du nom. Postérieur à 3.55.0 → absent de 3.55.0 (et a fortiori du fork Apple).
- **Pertinence** : se déclenche au **chargement du schéma** (ouverture READONLY / premier
  PRAGMA de BackupAgent2), sans attendre le VACUUM ; UAF sur un `Index` de 184 o (classe tiny
  XZone) → à étudier pour récupération contrôlée.

### 2.4 `b9551f9346` (2026-12-18, bug 15) — FTS3/4 jeton différé : WRITE 1 o

- **PoC** : `pocs/05_fts3_bug15_defer_overflow.sql` (SQL pur, aucune corruption de page : table
  `fts4(order=asc)`, lignes 0/5/10, 2000 lignes, puis
  `SELECT docid FROM t4 WHERE t4 MATCH 'longw NEAR/350 common OR rare' ORDER BY docid DESC`).
- **ASan (3.53.0)** (`logs/05_fts3_bug15_defer_overflow_asan.log`) :
  ```
  ERROR: AddressSanitizer: heap-buffer-overflow
  WRITE of size 1 at 0x502000021ba0
  0x502000021ba0 is located 0 bytes after 16-byte region [0x502000021b90,0x502000021ba0)
    #0 sqlite3Fts3PutVarint     sqlite3.c:193935
    #1 fts3PutDeltaVarint       sqlite3.c:195666
    #2 fts3PoslistPhraseMerge   sqlite3.c:195972
    #3 fts3PoslistNearMerge     sqlite3.c:196062
    #4 fts3EvalNearTrim         sqlite3.c:198879
    ...
  ```
- **Correctif** : `b9551f9346` ajoute `pExpr->bEof==0 &&` dans `fts3EvalTestExpr` (18 déc.,
  après 3.55.0). Le test upstream couvre `order=asc` et `order=desc` ; seul `asc` a été joué
  ici. Amplification non étudiée (1 o dans le test).

### 2.5 `16f67c7617` (2026-12-18, bug 03) — FTS5 `tokendata=1` : UAF read de 1 o

- **PoC** : `pocs/04_fts5_bug03_tokendata_uaf.sql` (en mémoire ; table FTS5 `tokendata=1`,
  bloc `t_data` forgé à l'id `137438953473`, puis
  `SELECT rowid, highlight(t,0,'[',']') FROM t WHERE t MATCH 'a'`).
- **ASan (3.53.0)** (`logs/04_fts5_bug03_tokendata_uaf_asan.log`) :
  ```
  ERROR: AddressSanitizer: heap-use-after-free
  READ of size 1 at 0x50c000001b66
  0x50c000001b66 is located 38 bytes inside of 120-byte region [0x50c000001b40,0x50c000001bb8)
    #0 sqlite3Fts5PoslistNext64       sqlite3.c:244818
    #1 sqlite3Fts5PoslistReaderNext   sqlite3.c:244849
    #2 sqlite3Fts5PoslistReaderInit   sqlite3.c:244862
    #3 fts5IterSetOutputsTokendata    sqlite3.c:257188
    #4 fts5TokendataIterNext          sqlite3.c:257279
    #5 sqlite3Fts5IterNext            sqlite3.c:257546
    ... fts5NextMethod <- sqlite3VdbeExec
  ```
- **Correctif** : `16f67c7617` ajoute `p->base.bEof==0 &&` dans `fts5IterSetOutputsTokendata`
  (18 déc., après 3.55.0). UAF en lecture (lecture d'une feuille libérée) ; pourrait donner
  une fuite via `highlight()` si la zone libérée est réutilisée avec des données choisies.

### 2.6 CVE-2026-119373 (correctif dans 3.54.0) — FTS5 `detail=none`, `fts5MergeRowidLists`

- **PoC public** (Abraxas Labs/forum 2026-08-04) : `pocs/06_cve_2026_119373_rowidmerge.sql` —
  table FTS5 `detail=none`, 55 rowids 1..55 pour le terme `ab`, rowid
  `-9223372036854775808` pour `abc`, puis `SELECT count(rowid) FROM t WHERE t MATCH 'a*'`.
  Aucune corruption de page n'est nécessaire ; la table FTS5 est ordinaire.
- **ASan (3.53.0)** (`logs/06_cve_2026_119373_rowidmerge_asan.log`) :
  ```
  ERROR: AddressSanitizer: heap-buffer-overflow
  WRITE of size 1 at 0x506000003300
  0x506000003300 is located 0 bytes after 64-byte region [0x5060000032c0,0x506000003300)
    #0 sqlite3Fts5PutVarint     sqlite3.c:267625
    #1 fts5MergeRowidLists      sqlite3.c:256150
    #2 fts5SetupPrefixIter      sqlite3.c:256793
    #3 sqlite3Fts5IndexQuery    sqlite3.c:257510
  ```
- **3.54.0 et 3.55.0** (non-ASan) : terminent sans crash et renvoient `56` (correctif dans
  3.54.0 ; non testé sous ASan ici). Le fork Apple (avril) précède 3.54.0 → probablement
  vulnérable ; débordement de 1 o dans le PoC public, éventuellement amplifiable en jouant sur
  les rowids (chaque delta négatif→positif peut s'allonger de plusieurs octets ; non étudié).

### 2.7 `bc35c61923` (2026-12-20, bug 46) — `sqlite3BtreeTransferRow` : amplification

- **PoC** : `pocs/07_transferrow_amplification.sql` (page de débordement 3 auto-référente,
  payload annoncé 131072 o). Sur 3.53.0 : `VACUUM main INTO` rc=0, **sortie de 133 120 o pour
  une DB d'entrée de 1 536 o**, aucun rapport ASan (`logs/07_transferrow_asan.log` vide).
- Avec un payload proche de 4 Gio, le test upstream indique ~4 Gio écrits pour une ligne
  (« wrote 4 GiB for one row »). Ici : amplification de ressources/disque, **pas de corruption
  mémoire** démontrée ; correctif du 20 déc. (après 3.55.0).

### 2.8 `7379e92434` (2026-12-04) — `INSERT…RETURNING` récursif dans VACUUM

- **PoC** : `pocs/08_insert_returning_vacuum.sql`. Sur 3.53.0 le shell reste bloqué
  (`timeout 6` → rc=124, `logs/08_insert_returning_353.log` = juste la bannière `.dbconfig`) ;
  sur 3.55.0 : rc=0, `SELECT count(*) FROM t` → `1` (`logs/08_insert_returning_355.log`).
- Boucle/récursion infinie → déni de service (le test upstream attend `0 {}` et `1` après
  correction). Pas d'écriture mémoire.

### 2.9 `61978d90eb` (2026-10-02) — texte SQL en trop dans `sqlite_schema.sql`

- Sur 3.53.0 : `UPDATE sqlite_schema SET sql='CREATE TABLE t1(a,b,c); SELECT ''hi!'''` puis
  réouverture → `SELECT * FROM t1` fonctionne (`1|2|3`), sans erreur.
- Sur 3.54.0 et 3.55.0 : `malformed database schema (t1)`.
- Dans `VACUUM`, `execSql` prépare le texte avec `sqlite3_prepare_v2(..., pzTail=0)` : seule la
  première instruction est compilée, le texte en trop n'est pas exécuté. L'impact est donc
  plutôt du côté **archive/unarchive** (`_sqlite3_apple_unarchive` exécute le SQL de schéma via
  `sqlite3_exec`, cf. duper-cves §3.2 ; non testé ici, aucun iPhone). PoC d'observation :
  `pocs/09_surplus_sql.sql`.

---

## 3. Vérification dans le vrai binaire Apple 27.3

Binaire : `/tmp/ios-sqlite/out/libsqlite3.dylib` (iOS 27.3 24C69, iPhone14,2, sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base `0x19e790000`,
source id `2026-04-09 12:25:13 8fa8248e…aapl`). Désassemblage avec
`Nobreak/agents/ios-sqlite/tools/disasm_libsqlite.py` (capstone).

1. **`execSql` = `0x19e854890`** (appelé par `0x19e854714`, lui-même appelé par
   `sqlite3RunVacuum`) : le code compare le premier octet du texte de schéma à `0x49` (`'I'`),
   puis `0x4e`, `0x53` (`N`,`S`), ou à `0x43` (`'C'`), puis `0x52`, `0x45` (`R`,`E`). C'est
   **l'ancien contrôle à 3 octets** (`CRE`/`INS`), pas la version `"CREATE TABLE "` /
   `"CREATE INDEX "` / `"CREATE UNIQUE INDEX "` / `"INSERT INTO "` du correctif du 19 déc.
   ⇒ un texte `CREATE TRIGGER …` est accepté et exécuté dans `vacuum_db` (chemin du bug 28).
   Extrait : `0x19e85491c cmp w8, #0x49` … `0x19e854958 cmp w8, #0x53`, `0x19e854924 cmp w8,
   #0x43` … `0x19e85493c cmp w8, #0x45`.
2. **Pas de `sqlite3VtabRollback` dans `sqlite3RunVacuum`** : vérifié dans la source 3.53.0
   (`grep sqlite3VtabRollback` → lignes 188354/188584 seulement, dans `sqlite3RollbackAll` ;
   rien dans `sqlite3RunVacuum`), et duper-cves a décompilé la même absence sur le binaire
   Apple 24C65/27.3.1 (même source-id, `sqlite3RunVacuum` 0x19e84b738). Notre binaire 24C69
   partage le même source-id et les mêmes adresses de fonctions clés (vérifié pour
   `execSql`/`sqlite3RunVacuum` par `agents/ios-sqlite`).
3. **Autres correctifs (FTS5 `fce5d43893`, autoindex `e6289517ea`, FTS3 `b9551f9346`, etc.)** :
   le binaire Apple est strippé (seuls 608 symboles exportés, pas de noms internes) ; ces
   fonctions n'ont pas été localisées/désassemblées individuellement dans cette passe.
   L'argument est la date du source-id (9 avril 2026) antérieure aux correctifs (4 déc., 8 déc.,
   18–20 déc.) et nos reproductions sur 3.53.0. **À confirmer** par désassemblage ciblé ou, pour
   un test appareil, par le comportement de `BackupAgent2`.
4. Limite : le binaire iPhone17,5 d'iOS 27.3.1 a un sha256 différent (`7d0cfeb4…`, duper-cves)
   mais le même source-id et la même taille ; nos reproductions portent sur 3.53.0 upstream, qui
   peut différer du fork Apple sur des détails (Apple ajoute `_sqlite3_apple_archive`,
   `_sqlite3_db_copy_compact`, etc.). Les comportements testés (execSql 3 octets, schéma avec
   `CREATE TRIGGER` accepté, pas de vtab rollback) sont ceux du fork Apple d'après duper-cves.

---

## 4. Attente / pertinence pour la chaîne MobileBackup (rappel du contexte)

- Le Test B du 23/12/2026 a confirmé sur l'iPhone 13 Pro (27.3, 24C69) que `BackupAgent2`
  compacte `Documents/benign_smuggle.db` via `VACUUM main INTO` et exécute le SQL caché
  (`SELECT 42`) pendant une sauvegarde locale chiffrée. Les chemins ci-dessus sont donc
  déclenchables par une DB placée dans `Documents` d'une app (ou `Media/Downloads` via hotd0g),
  traitée au moment de la sauvegarde :
  - chargement du schéma (autoindex `e6289517ea`) : dès l'ouverture READONLY / `PRAGMA page_count` ;
  - VACUUM + SELECT smuggled : `fce5d43893` (MATCH), CVE-2026-119373 (MATCH), `b9551f9346`
    (MATCH), `16f67c7617` (MATCH), CVE-2026-154740 (déjà connu) ;
  - VACUUM + CREATE TRIGGER smuggled : bug 28 (UAF R-Tree) + accès DML dans `vacuum_db` ;
  - VACUUM + copie B-tree corrompue : `bc35c61923` (amplification), correctifs btree du 19–20 déc.
- Les DB + fichiers voisins (`-wal`/`-shm`/`-journal`) peuvent être déposés dans `Documents`
  par l'app elle-même ; les bugs WAL/super-journal (mai–juin 2026, absents du fork Apple)
  n'ont pas été testés ici.

---

## 5. Hypothèses et prochaines étapes

### Hypothèses (non démontrées)
- `fce5d43893` est présent dans `libsqlite3` Apple 27.3 (source-id avril < 4 déc.) et
  exploitable au-delà du crash : l'écriture de 2056 o est un `memcpy` contigu d'octets issus de
  `t_data` ; il faut choisir l'objet voisin dans XZone (classe du buffer de 4096 o / 8192 o)
  et étudier la suite (comme pour CVE-2026-154740). La taille peut sans doute être augmentée
  (taille de poslist, nombre de feuilles).
- Bug 28 (UAF R-Tree) : le `Btree` libéré (80 o, classe tiny XZone) peut être récupéré avec
  des données contrôlées pendant le VACUUM/trigger (allocations DML), ce qui donnerait un
  contrôle des champs relus par `sqlite3BtreeEnter`/`sqlite3VdbeFreeCursorNN` (pointeurs de
  données, mutex, etc.) ; non démontré.
- Autoindex UAF : l'`Index` libéré (184 o) peut être récupéré par un autre objet de schéma
  contrôlé pendant le parsing ; non démontré.
- CVE-2026-119373 : le débordement de 1 o peut être augmenté (rowids choisis) ; non étudié.
- Lien avec CVE-2026-145459 (exploit in-the-wild) : duper-cves propose le bug 28 comme cause
  racine (CWE-89, correctif du 27.3.1 = restriction de dossiers, absence de correctif SQLite) ;
  c'est une hypothèse (SHAPE), pas une preuve.

### Prochaines étapes concrètes (hand-off)
1. **Priorité 1 (écriture)** : passer `fce5d43893` au crible de l'exploitation arm64e — c'est
   un `memcpy` de 2056 o+ dans `fts5PoslistFilterCallback` déclenchable par SELECT smuggled,
   comme CVE-2026-154740 mais avec un buffer de 4096 o (classe XZone « tiny » de 16 Kio) ;
   réutiliser les travaux `heap-prim` / `allocator-273` / `neighbor-target` / `overflow-max`.
   Vérifier d'abord dans le binaire Apple 27.3 que `fts5PoslistFilterCallback` n'a pas le
   contrôle `i>nChunk` (localiser la fonction, p.ex. via `fts5ChunkIterate` / cross-références).
2. **Priorité 2 (UAF + DML)** : poursuivre le bug 28 (agent `rtree-trigger` en cours) :
   récupération du `Btree` libéré de 80 o, rôle des allocations DML du trigger, et test
   discriminant sur iPhone (la DB `o1prep` crash-t-elle `BackupAgent2` ?).
3. **Autoindex UAF** : étudier la récupération de l'`Index` de 184 o pendant `sqlite3InitOne`.
4. **DML via trigger** : tester sur 3.53.0 les bugs exigeant `DELETE`/`REPLACE`/`COMMIT`
   (`b99c7b6b82`, `2f7172e8d4`, `2148d75e39`, CVE-2026-119374, Issue 7 R-Tree) en les exécutant
   dans le corps d'un trigger créé par `sqlite_schema` (chemin bug 28).
5. **Sidecars** : tester les bugs WAL/super-journal (correctifs mai–juin 2026) avec une DB +
   `-wal`/`-shm`/`-journal` dans le même dossier (app container).
6. Confirmer dans le binaire Apple les 2–3 correctifs non désassemblés (accès symboles
   internes absent ; utiliser motifs/patterns ou test appareil).

---

## 6. Échecs / non testés (honnêteté)

- **`d829805113`** (FTS3 NEAR, bug 49) : correctif absent de 3.53.0, mais les deux blobs
  `t2_segdir.root` du test upstream (198 et 1402 hex) ne déclenchent rien sur 3.53.0
  (`SELECT rowid … MATCH 'aa* NEAR bb*'` renvoie `1`, pas d'ASan ; `logs/x_fts3_bug49_*`).
  Probablement un format de segment/chemin différent entre 3.53 et le trunk de décembre → **non
  reproduit sur 3.53.0**.
- **`a15b130777`** (FTS5 `fts5IndexExtractColset`, bug 34) : correctif absent de 3.53.0, mais le
  blob `t_data` du test trunk ne déclenche aucun ASan sur 3.53.0 (`SELECT rowid FROM t WHERE t
  MATCH '{a b}:x'` ne renvoie rien ; `logs/x_fts5_bug34_failed_353.log` vide) → **non reproduit
  sur 3.53.0**.
- **`ba0c2b9d4a`** (FTS5 surlecture opérateur infix) : nécessite une fonction auxiliaire FTS5
  enregistrée en C (`sqlite3_fts5_create_function`) → **non atteignable par SQL seul** dans
  BackupAgent2 (`load_extension` désactivé).
- **`152da2a612`** (`nOut` en i64 dans `fts5MergePrefixLists`) et **`8a7ca3df4f`** (tailles de
  feuilles FTS3 en i64) : correctifs absents de 3.53.0, mais nécessitent de très gros volumes
  ou le chemin d'écriture (INSERT FTS3) → **non testés**.
- **`b99c7b6b82`** (UAF COMMIT auto-vacuum), **`2f7172e8d4`** (BtreeDelete bornes de cellule),
  **`2148d75e39`** (balance() parent) : nécessitent `DELETE`/`REPLACE`/`COMMIT` sur la base →
  **pas atteignables par VACUUM + SELECT seul** ; à tester via le trigger DML du bug 28.
- **`029446353f`** (page 0xFFFFFFFE) : nécessite un fichier sparse de 2 To → **non testé**.
- **Bugs WAL / super-journal** (correctifs mai–juin, absents du fork Apple) : **non testés**
  (nécessitent des sidecars forgés).
- **Aucun test sur iPhone** : tout est statique/labo Linux ; le lien avec CVE-2026-145459 et
  l'exploit in-the-wild reste une hypothèse.

---

## 7. Fichiers livrés

```
Nobreak/agents/apple-353/
├── RAPPORT.md
├── build.sh                         # builds 3.53.0 (pg / asan / exact_asan), 3.54.0, 3.55.0
├── pocs/
│   ├── 01_rtree_trigger_uaf_build.sql
│   ├── 02_autoindex_uaf_build.sql
│   ├── 03_fts5_filter_2056_build.sql
│   ├── 04_fts5_bug03_tokendata_uaf.sql
│   ├── 05_fts3_bug15_defer_overflow.sql
│   ├── 06_cve_2026_119373_rowidmerge.sql
│   ├── 07_transferrow_amplification.sql
│   ├── 08_insert_returning_vacuum.sql
│   └── 09_surplus_sql.sql
└── logs/
    ├── 01_rtree_trigger_uaf_asan.log
    ├── 02_autoindex_uaf_asan.log
    ├── 03_fts5_filter_2056_asan.log
    ├── 03b_fts5_filter_2056_vacuum_asmuggle_asan.log   # même WRITE via VACUUM + SELECT smuggled
    ├── 04_fts5_bug03_tokendata_uaf_asan.log
    ├── 05_fts3_bug15_defer_overflow_asan.log
    ├── 06_cve_2026_119373_rowidmerge_asan.log
    ├── 07_transferrow_asan.log      (vide : ASan muet)
    ├── 08_insert_returning_353.log
    ├── 08_insert_returning_355.log
    ├── x_fts3_bug49_failed_353.log
    ├── x_fts3_bug49_2_failed_353.log
    └── x_fts5_bug34_failed_353.log  (vide)
```

Reproduction rapide (dans `/tmp/apple-353`, après `build.sh`) :
```sh
# 1. fce5d43893 : WRITE 2056
sqlite3_353_pg f842.db < pocs/03_fts5_filter_2056_build.sql
sqlite3_353_exact_asan "file:f842.db?mode=ro" "SELECT rowid FROM t WHERE t MATCH 'c0 : a';"
#    (via VACUUM + SQL smuggled : ajouter vue pwn + ligne sqlite_schema
#     CREATE TABLE IF NOT EXISTS pwn AS SELECT rowid FROM t WHERE t MATCH 'c0 : a',
#     puis VACUUM main INTO en READONLY -> même WRITE 2056, cf. logs/03b_*)
# 2. bug 28 : UAF R-Tree
sqlite3_353_asan o1.db < pocs/01_rtree_trigger_uaf_build.sql
sqlite3_353_asan "file:o1.db?mode=ro" "VACUUM main INTO 'o1out.db';"
# 3. autoindex : UAF schéma
sqlite3_353_pg ai.db < pocs/02_autoindex_uaf_build.sql
sqlite3_353_pg_asan "file:ai.db?mode=ro" "SELECT * FROM comtax;"
# 4. autres : voir les en-têtes de chaque fichier pocs/*.sql
```

Références (commits SQLite, miroir GitHub) : `fce5d43893` (4 déc.),
`e6289517ea` (8 déc.), `b9551f9346`, `16f67c7617`, `41c2195238`/`acebb1be43`/`077dcbfba7`
(18–19 déc.), `bc35c61923` (20 déc.), `7379e92434` (4 déc.), `61978d90eb` (2 oct.),
`9f51a81f8b`/`7deb69c2c6`/`b712057373` (1er déc., Issues 5–7 déjà connus).
Reproduction et détails du contexte Apple : `/tmp/duper/92_mobilebackup_sqlite_bug.md`,
`/tmp/duper/93_mobilebackup_device_run.md` (recherche publique Ping-2o/duper-cves, générée par
IA, non revue — les éléments utilisés ici ont été revérifiés quand c'était possible).
