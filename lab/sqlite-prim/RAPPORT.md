# Primitives SQL natives — libsqlite3 d'iOS 27.3 (SQLite 3.54.0)

Date : 22/12/2026. Périmètre : `lab/sqlite-prim/`, scratch `/tmp/sqlite/`.
Question : si un attaquant arrive à faire exécuter du SQL à backupd (piste du
« SQL smuggling » de VACUUM, testée par un autre agent), quelles primitives
natives la `libsqlite3.dylib` d'iOS 27.3 offre-t-elle, et laquelle est la plus
prometteuse pour passer de « SQL exécuté » à « code exécuté » ?

Statut : **aucune exécution de code démontrée**. Ce rapport établit des faits
sur le binaire et reproduit un bug mémoire public sur la version exacte.

---

## 0. Résumé

- Binaire analysé : `/tmp/sqlite/27.3/libsqlite3.dylib`, 1 937 408 octets,
  sha256 `9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`
  (identique octet pour octet en 27.3.1, cf. session précédente).
- Version SQLite : **3.54.0** ; `SQLITE_SOURCE_ID` Apple :
  `2026-04-09 12:25:13 8fa8248e303219400c646a885e36dfc52eae33d83f4412e3f369b2be5373aapl`
  (build Apple, fork `aapl` ; FTS5 : `…73aapl` / `…53737732`).
- **`fts3_tokenizer` est activé par défaut** dans le binaire Apple (analyse statique) :
  l'option de compilation `ENABLE_FTS3_TOKENIZER` est présente, le masque de
  flags initial de `sqlite3_open_v2` contient le bit `SQLITE_Fts3Tokenizer`
  (`0x00400000`), et le global qui pourrait l'effacer (bit `0x100`) vaut 0
  dans le fichier. backupd n'appelle ni `sqlite3_db_config` ni `sqlite3_config`.
  **Correction (appareil, 24/12/2026)** : cette conclusion est fausse en pratique.
  Test C1 sur iPhone 13 Pro 27.3 : dans BackupAgent2, `hex(fts3_tokenizer('simple'))`
  rend `''` (fonction → NULL) alors que le SQL caché s'exécute. Le désassemblage
  montre en plus, dans `openDatabase`, un contrôle Apple sur la chaîne
  `com.apple.private.sqlite.defensive` et le mot `0x1edec23c4` (bits 0x80/0x100)
  qui peuvent effacer le drapeau (stubs non résolus). Voir
  `agents/test-c/protocole.md` §9.1.
- **Primitive la plus prometteuse : FTS5 CVE-2026-154739** (heap buffer
  overflow, `pgsz=65536` + requête `NEAR`), présent dans 3.54.0 **et** 3.55.0,
  corrigé upstream seulement le 16/12/2026 (donc absent de 27.3 et 27.3.1).
  Reproduit localement sur SQLite 3.54.0 + ASan : `heap-buffer-overflow READ
  of size 1` dans `sqlite3Fts5GetVarint32`, et en build normal la requête
  renvoie un `rowid` fantôme (`2`) jamais inséré.
- `fts3_tokenizer` : donne (1) un **leak d'adresse** de `libsqlite3`
  (pointeur vers un module tokenizer statique) et (2) l'enregistrement d'un
  **pointeur arbitraire** comme module tokenizer. En pratique, sur arm64e avec
  PAC/ASLR, un faux module sur tas ne peut pas être appelé directement : il
  faut une structure `sqlite3_tokenizer_module` à une adresse connue avec des
  pointeurs de fonction signés valides. C'est un excellent leak + un crash
  (DoS), pas une exécution de code autonome. Combinable avec CVE-2026-154739.
- Pas de `load_extension` (`OMIT_LOAD_EXTENSION`), pas de `eval`, `writefile`,
  `readfile`, `zipfile`, `sqlite_dbpage`, `sqlite_dbdata`, `sqlite_dbptr` dans
  la lib. Les vtabs utiles présents sont `fts3`, `fts4`, `fts5`,
  `fts3tokenize`, `fts4aux`, `fts5vocab`, `rtree`, `rtree_i32`, `dbstat`,
  `bytecode`, `tables_used`, JSON1.

---

## 1. Version et options de compilation

### 1.1 Preuves

- Chaînes version : offset fichier `0x1a11e0` = `3.54.0` ; `0x1aa372` =
  `2026-04-09 12:25:13 8fa8248e303219400c646a885e36dfc52eae33d83f4412e3f369b2be5373aapl`.
- Les options de compilation sont stockées comme une suite de chaînes C
  terminées par NUL (celles imprimées par `PRAGMA compile_options`). Extraction
  par script Python entre `DEFAULT_AUTOVACUUM` et `USE_URI` : **69 entrées**.

### 1.2 Liste complète (extraite du binaire Apple)

```
DEFAULT_AUTOVACUUM
DEFAULT_CACHE_SIZE=128
DEFAULT_CKPTFULLFSYNC
DEFAULT_FILE_FORMAT=4
DEFAULT_JOURNAL_SIZE_LIMIT=32768
DEFAULT_LOOKASIDE=1200,40
DEFAULT_MEMSTATUS=0
DEFAULT_MMAP_SIZE=0
DEFAULT_PAGE_SIZE=4096
DEFAULT_PCACHE_INITSZ=20
DEFAULT_RECURSIVE_TRIGGERS
DEFAULT_SECTOR_SIZE=4096
DEFAULT_SYNCHRONOUS=2
DEFAULT_WAL_AUTOCHECKPOINT=1000
DEFAULT_WAL_SYNCHRONOUS=1
DEFAULT_WORKER_THREADS=0
DIRECT_OVERFLOW_READ
DQS=3
ENABLE_API_ARMOR
ENABLE_BYTECODE_VTAB
ENABLE_CARRAY
ENABLE_COLUMN_METADATA
ENABLE_DBSTAT_VTAB
ENABLE_FTS3
ENABLE_FTS3_PARENTHESIS
ENABLE_FTS3_TOKENIZER
ENABLE_FTS4
ENABLE_FTS5
ENABLE_LOCKING_STYLE=1
ENABLE_MATH_FUNCTIONS
ENABLE_NORMALIZE
ENABLE_PERCENTILE
ENABLE_PREUPDATE_HOOK
ENABLE_RTREE
ENABLE_SESSION
ENABLE_SETLK_TIMEOUT
ENABLE_SNAPSHOT
ENABLE_SQLLOG
ENABLE_STMT_SCANSTATUS
ENABLE_UNKNOWN_SQL_FUNCTION
ENABLE_UPDATE_DELETE_LIMIT
HAS_CODEC_RESTRICTED
HAVE_ISNAN
MALLOC_SOFT_LIMIT=1024
MAX_ATTACHED=10
MAX_COLUMN=2000
MAX_COMPOUND_SELECT=500
MAX_DEFAULT_PAGE_SIZE=8192
MAX_EXPR_DEPTH=1000
MAX_FUNCTION_ARG=127
MAX_LENGTH=2147483645
MAX_LIKE_PATTERN_LENGTH=50000
MAX_MMAP_SIZE=20971520
MAX_PAGE_COUNT=1073741823
MAX_PAGE_SIZE=65536
MAX_SQL_LENGTH=1000000000
MAX_TRIGGER_DEPTH=1000
MAX_VARIABLE_NUMBER=500000
MAX_VDBE_OP=250000000
MAX_WORKER_THREADS=8
MUTEX_UNFAIR
OMIT_AUTORESET
OMIT_LOAD_EXTENSION
STMTJRNL_SPILL=131072
SUBSTR_COMPATIBILITY
SYSTEM_MALLOC
TEMP_STORE=1
THREADSAFE=2
USE_URI
```

### 1.3 Lecture des points importants

| Option | Conséquence |
|---|---|
| `ENABLE_FTS5`, `ENABLE_FTS3`, `ENABLE_FTS3_PARENTHESIS`, `ENABLE_FTS4`, `ENABLE_RTREE` | FTS3/4/5 + R-Tree compilés (auto-extensions enregistrées à l'ouverture). |
| `ENABLE_FTS3_TOKENIZER` | La forme à 2 arguments de `fts3_tokenizer()` est autorisée par défaut (cf. §2). |
| `ENABLE_BYTECODE_VTAB`, `ENABLE_DBSTAT_VTAB` | vtabs `bytecode`, `tables_used`, `dbstat` enregistrées automatiquement (`sqlite3BuiltinExtensions`). |
| `ENABLE_STMT_SCANSTATUS` | Compteurs scanstatus ; nécessaire au fonctionnement complet de `bytecode`. |
| `ENABLE_STAT4` absent | pas de `sqlite_stat4`. |
| `OMIT_LOAD_EXTENSION` | `sqlite3_load_extension`, `sqlite3_enable_load_extension` et la fonction SQL `load_extension()` absents. |
| `DQS=3` | Chaînes entre guillemets doubles acceptées en DDL et DML. |
| `SYSTEM_MALLOC` | Allocation via malloc système (pas le lookaside seul). |
| `THREADSAFE=2`, `MUTEX_UNFAIR` | Multi-threads. |
| `MAX_EXPR_DEPTH=1000`, `MAX_PAGE_SIZE=65536`, `MAX_ATTACHED=10` | Limites ; `MAX_PAGE_SIZE=65536` autorise le `pgsz=65536` de FTS5 (cf. §4). |
| `ENABLE_HIDDEN_COLUMNS` **absent** | CVE-2026-156335 (over-read `sqlite3Insert` avec colonnes cachées) ne s'applique probablement pas à ce build. |

Chaînes absentes du binaire (vérifié par `strings` + comptage exact) :
`load_extension`, `generate_series`, `fsdir`, `completion`, `zipfile`, `eval`,
`writefile`, `readfile`, `sqlite_dbpage`, `sqlite_dbdata`, `sqlite_dbptr`.
(Présentes : `fts5`, `fts4`, `fts3`, `fts3tokenize`, `fts4aux`, `fts5vocab`,
`rtree`, `rtree_i32`, `dbstat`, `bytecode`, `carray`, `tables_used`,
`json_each`, `percentile`, tokenizers `unicode61`, `porter`, `ascii`, `simple`,
`trigram`.)

Note : `carray` est compilé mais n'est **pas** enregistré automatiquement
(`sqlite3_carray_init` doit être appelé par l'hôte ; ce n'est pas fait par
backupd). `percentile` est une fonction d'agrégat, pas une vtab.

---

## 2. `fts3_tokenizer` : forme 1 argument et forme 2 arguments

### 2.1 Source SQLite 3.54.0 (amalgamation)

`/tmp/sqlite/amal354/sqlite-amalgamation-3540000/sqlite3.c` :

- `fts3TokenizerFunc` (ligne 204120) :
  - `argc==2` : si `fts3TokenizerEnabled(context) || sqlite3_value_frombind(argv[1])`
    alors lit `pPtr = *(void **)sqlite3_value_blob(argv[1])` (les 8 premiers
    octets du blob = adresse) et l'insère dans le hash des tokenizers sous le
    nom `argv[0]`. Sinon erreur « `fts3tokenize disabled` » (upstream).
  - `argc==1` : retrouve `pPtr` dans le hash pour le nom donné, et renvoie un
    blob de 8 octets contenant la valeur du pointeur.
- `fts3TokenizerEnabled()` (ligne 204093) : teste le flag de connexion
  `SQLITE_Fts3Tokenizer`.
- Le flag `SQLITE_Fts3Tokenizer = 0x00400000` est ajouté aux flags par défaut
  si `SQLITE_ENABLE_FTS3_TOKENIZER` est défini (ligne 191838).
- `SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER` = `1004` = `0x3ec` (ligne 189293).

### 2.2 Désassemblage Apple (preuves dans `libsqlite3.dylib`)

Analyse capstone de `__TEXT` (base VA `0x19e790998`) :

- `fts3TokenizerFunc` commence à **`0x19e8c6978`**.
- **Forme 2 arguments** (branche `w24==2` vers `0x19e8c6c04`) :
  - `0x19e8c6c2c` : `bl sqlite3_db_config` (`0x19e8192c8`) avec
    `w1 = 0x3ec` (`SQLITE_DBCONFIG_ENABLE_FTS3_TOKENIZER`), `w2 = -1`
    (lecture), `x3 = &valeur` sur la pile (`[sp,#0x1c]`).
  - `0x19e8c6c30` : lit la valeur du dbconfig ; si elle est non nulle, saute le
    contrôle « bound parameter ».
  - `0x19e8c6c54–0x19e8c6c58` : sinon teste `ldrh w8,[argv1,#0x14]` ;
    `tbz w8,#6` → bit 6 = `MEM_FromBind` (`0x0040`, ligne 24875 de
    l'amalgamation). Si non issu de `sqlite3_bind()`, branche vers
    `0x19e8c6e08` → `sqlite3_result_error` avec la chaîne
    **`fts3_tokenizer requires bound parameters`** (VA `0x19e9427b5`).
    (Message propre au fork Apple ; même logique que `fts3TokenizerEnabled()
    || sqlite3_value_frombind()`.)
  - `0x19e8c6ce8` : `bl sqlite3_value_blob` (`0x19e80f27c`) puis
    `0x19e8c6cec` : `ldr x24,[x0]` = lecture des 8 premiers octets du blob
    (l'adresse).
  - `0x19e8c6dc8` : `bl 0x19e797234` (insertion dans le hash FTS3, nom +
    pointeur).
  - Longueur refusée si `!= 8` (`0x19e8c6cdc–0x19e8c6ce0`).
- **Forme 1 argument** : `0x19e8c6e6c–0x19e8c6e80` refait
  `sqlite3_db_config(…0x3ec…)` ; `0x19e8c6e94–0x19e8c6ea4` : si dbconfig=0 et
  `argv[0]` n'a pas `MEM_FromBind`, pas de résultat (NULL) ; sinon
  `0x19e8c6ea8–0x19e8c6ebc` renvoie un blob de 8 octets contenant `pPtr`.

### 2.3 Flags par défaut à l'ouverture (preuve)

`sqlite3_open_v2` (`0x19e790998`) :

```
0x19e790be0: ldr  x8, [x21, #0x30]      ; db->flags
0x19e790be4: mov  w10, #0x84f0
0x19e790be8: movk w10, #0xe444, lsl #16
0x19e790bec: movk w10, #0x70, lsl #32
0x19e790bf0: orr  x8, x8, x10
0x19e790bf4: str  x8, [x21, #0x30]
```

Constante = **`0x00000070e44484f0`**. Décomposition :

- bit `0x00400000` = `SQLITE_Fts3Tokenizer` → **présent** ;
- autres bits : `0x80000000` EnableView, `0x40000000` DqsDML,
  `0x20000000` DqsDDL, `0x04000000` LegacyAlter, `0x00040000` EnableTrigger,
  `0x00008000` AutoIndex, `0x00000400` StmtScanStatus, `0x00000080`
  TrustedSchema, `0x00000040` ShortColNames, `0x00000020` CacheSpill,
  `0x00000010` CkptFullFSync ; high `0x70` = Comments|AttachWrite|AttachCreate.
- Juste après (`0x19e790bf8–0x19e790c1c`) : lecture d'un global
  (`0x1edec2328 + 0x9c` = VA `0x1edec23c4`, `__data`, **8 octets à 0 dans le
  fichier**). Si ses bits `0x80`/`0x100` étaient actifs, le code pourrait
  effacer `0x400000` (sauf si `0x80`) et positionner `SQLITE_Defensive`. Valant
  0 par défaut, `SQLITE_Fts3Tokenizer` reste actif.
- backupd n'importe ni `sqlite3_db_config`, ni `sqlite3_config`, ni
  `sqlite3_create_function`, ni `sqlite3_auto_extension` : aucun réglage
  d'exécution ne désactive ce flag.
  **Mise à jour 24/12/2026** : faux sur appareil. Le même `openDatabase` contient
  aussi, après ce bloc, un contrôle sur la chaîne `com.apple.private.sqlite.defensive`
  (appels non résolus) qui peut effacer `0x400000` ; et la mesure C1 dans BackupAgent2
  montre le drapeau inactif (NULL). Le mot `0x1edec23c4` est peut-être écrit au runtime
  (aucun écrivain trouvé dans `__text`). Détail : `agents/test-c/protocole.md` §9.1.
  **Mise à jour 24/12/2026 (soir, oracle in-app)** : le 2ᵉ essai sur l'iPhone (hotd0g, lanceur
  READONLY + `VACUUM INTO`) échoue encore sur `SELECT v FROM pwn` (rc=11, `malformed database
  schema (pwn) - table pwn already exists`). Reproduction labo 3.54.0 : `SQLITE_DBCONFIG_DEFENSIVE=1`
  + `PRAGMA writable_schema=ON` → **mêmes lignes** (depuis 3.44 le pragma est ignoré en mode
  defensive) ; `sqlite3_db_config(db, 1010, 0)` + PRAGMA, ou `sqlite3_db_config(db, 1011, 1)`
  seul → `pwn=hex | 1`, `leak=error: no such table: leak`. La connexion de l'app est donc en mode
  **defensive** (politique Darwin pour SDK récents). Dans le dylib 27.3, `_sqlite3_db_config` est
  exporté ; ops 1010/1011 = chemin générique des drapeaux (masques `0x10000000`, `0x8000001`).
  Correctif dans `lab/tests/patch_hotd0g.py` (+ lecture brute des pages, `hd_vac_raw_table`).

### 2.4 Tests locaux (SQLite 3.54.0 reconstruit, mêmes options clés)

Build : `/tmp/sqlite/amal354/sqlite3_354` (gcc, `-DSQLITE_ENABLE_FTS3
-DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3_TOKENIZER …`).
Contre-épreuve : `/tmp/sqlite/sqlite3_354_notok` (sans
`-DSQLITE_ENABLE_FTS3_TOKENIZER`).

```
$ ./sqlite3_354 :memory: "SELECT hex(fts3_tokenizer('simple'));"
C010A06B5A630000                         (16 chiffres hex = 8 octets = adresse)
$ ./sqlite3_354 :memory: "SELECT hex(fts3_tokenizer('simple')), hex(fts3_tokenizer('porter'));"
C0E062AEC7630000|00E162AEC7630000        (adresses proches, même segment .data)
$ ./sqlite3_354 :memory: "SELECT hex(fts3_tokenizer('simple')), hex(fts3_tokenizer('simple'));"
C010C285905D0000|C010C285905D0000        (adresse stable dans un même processus)
$ ./sqlite3_354 :memory: "SELECT hex(fts3_tokenizer('evil', x'4141414141414141'));"
4141414141414141                         (enregistrement accepté, littéral autorisé)
$ ./sqlite3_354 :memory: "SELECT hex(fts3_tokenizer('evil', x'4141414141414141'));
    CREATE VIRTUAL TABLE t USING fts4(x, tokenize=evil); INSERT INTO t VALUES('hello');"
Segmentation fault (rc=139)              (appel du pointeur 0x4141… lors du tokenizing)
$ ./sqlite3_354_notok :memory: "SELECT hex(fts3_tokenizer('evil', x'4141414141414141'));"
Error: fts3tokenize disabled            (sans l'option de compilation, littéraux refusés)
```

Note : le message Apple « `fts3_tokenizer requires bound parameters` » diffère
du message upstream « `fts3tokenize disabled` », mais le test
(`dbconfig` actif OU `MEM_FromBind`) est le même. Comme l'option
`ENABLE_FTS3_TOKENIZER` est compilée et que le bit est dans les flags par
défaut, la forme à 2 arguments avec un **littéral** doit fonctionner dans
`libsqlite3` Apple (comme dans notre build) ; le contrôle « bound parameters »
ne s'applique que si le dbconfig est désactivé.

### 2.5 Évaluation du risque

- **Leak (1 arg)** : `fts3_tokenizer('simple')` renvoie un blob de 8 octets =
  adresse d'une structure statique `sqlite3_tokenizer_module` dans
  `libsqlite3` → **contourne PIE/ASLR pour la base de `libsqlite3`**.
  Exploitable entièrement en SQL (p. ex. `INSERT INTO temp.leak SELECT
  fts3_tokenizer('simple')`, puis calculs sur le blob via `substr`/`unicode`/
  `char`/etc., ou réutilisation directe dans un `INSERT`).
- **Pointeur arbitraire (2 args)** : enregistre `*(uint64*)blob` comme
  `sqlite3_tokenizer_module *`. Ensuite, `CREATE VIRTUAL TABLE … USING
  fts4(tokenize=nom)` ou un `INSERT` dans une table FTS3/4 utilisant ce
  tokenizer appelle `pModule->xCreate`, `xOpen`, `xNext`, etc.
- **Blocage arm64e** : ces appels passent par des pointeurs de fonction signés
  (PAC, « address diversity ») ; un faux module placé sur le tas à une adresse
  inconnue ne peut pas être pointé sans fuite d'adresse tas, et un pointeur non
  signé fait échouer l'authentification. Sans primitive d'écriture à adresse
  connue, l'attaquant ne contrôle que la valeur du pointeur, pas le contenu de
  la structure pointée. Résultat autonome : **DoS** (crash de backupd).
- **Combinaison** : avec une primitive de corruption mémoire (CVE-2026-154739)
  ou une réutilisation de pointeurs signés existants (JOP), le leak de base
  `libsqlite3` devient très utile. Rien de tel n'a été démontré ici.

---

## 3. Autres surfaces SQL natives

| Surface | Disponibilité dans la lib Apple 3.54.0 | Effet | Intérêt pour l'exécution de code |
|---|---|---|---|
| `fts5` (vtab, MATCH/NEAR) | `ENABLE_FTS5`, auto-enregistré | requêtes plein texte ; **CVE-2026-154739** (§4) | **Fort** : heap buffer overflow avec écriture hors bornes ; « RCE » selon le finder ; pas d'exploit public. |
| `fts3`/`fts4` + `fts3_tokenizer` | `ENABLE_FTS3`, `FTS4`, `FTS3_TOKENIZER` | cf. §2 | Leak + pointeur arbitraire, bloqué par PAC seul. |
| `rtree`/`rtree_i32` | `ENABLE_RTREE` | index spatiaux | CVE-2026-156328 (récursion non bornée via `%_parent` → stack overflow au DELETE ; DoS/crash). Pas de code exec connu. |
| `dbstat` | `ENABLE_DBSTAT_VTAB` | statistiques de pages/B-tree en lecture | Lecture seule ; pas d'écriture mémoire. |
| `bytecode` / `tables_used` | `ENABLE_BYTECODE_VTAB` (auto-enregistrés) | introspection du bytecode VDBE / des tables utilisées | Information seulement. |
| `json_each`/fonctions JSON, `percentile`, math, `carray` | JSON1 noyau, `ENABLE_PERCENTILE`, `ENABLE_MATH_FUNCTIONS` ; `carray` nécessite `sqlite3_carray_bind` (non appelé par backupd) | calcul | Pas d'accès mémoire/fichier. |
| `load_extension()` | **absent** (`OMIT_LOAD_EXTENSION`) | — | — |
| `eval`, `writefile`, `readfile`, `zipfile`, `sqlite_dbpage`, `sqlite_dbdata`, `sqlite_dbptr` | **absents** de la lib (shell seulement pour eval/writefile/readfile/zipfile) | — | — |
| `fts5vocab`, `fts4aux`, `fts3tokenize` | présents (inits FTS) | vues auxiliaires | Information seulement. |

Rappel des CVE SQLite 3.54.0 → 3.55.0 (7/12/2026) pertinentes :

- **CVE-2026-156329** : `VACUUM` exécute les lignes `sql` de `sqlite_schema`
  commençant par `CRE`/`INS` sans vérifier que la requête source est un
  `SELECT` ; un `INSERT … RETURNING` récursif dans un schéma corrompu provoque
  une récursion infinie de `execSql()` → stack overflow (crash). **DoS seul.**
- **CVE-2026-156335** : over-read dans `sqlite3Insert()` avec colonnes cachées
  → nécessite `SQLITE_ENABLE_HIDDEN_COLUMNS`, non listé dans les options Apple
  → a priori non applicable.
- **CVE-2026-156328** : récursion non bornée R-Tree (crash).
- **CVE-2026-154739** : heap buffer overflow FTS5 (toujours affecté en
  3.55.0), cf. §4.
- D'autres correctifs « découverts par IA » de 3.55.0 (DDL pendant un
  `sqlite3_prepare()` réentrant via `xBestIndex`, `CREATE INDEX` sur tables
  d'ombre en mode défensif, etc.) ne sont pas détaillés ici ; aucun PoC public
  connu à ce jour.

---

## 4. CVE-2026-154739 — FTS5 `pgsz=65536` + `NEAR` (vérifié localement)

### 4.1 Source du bug et correctif

- Rapport SQLite : <https://sqlite.org/bugs/forumpost/9c774e7435> (Q7/LeoQ7,
  16/12/2026) ; correctif commit `2f98790dd224128726c92a5771334d50fbab5f3a`
  / `bbbd431a20` (16/12/2026) ; CVE-2026-154739 (VulnCheck, 17/12/2026,
  CVSS 7.8, CWE-122).
- Cause racine (rapport + diff `/tmp/sqlite/fts5_fix.diff`) :
  1. `INSERT INTO ft(ft, rank) VALUES('pgsz', 65536)` est accepté
     (`pgsz<=FTS5_MAX_PAGE_SIZE`).
  2. `fts5WriteFlushLeaf()` écrit la taille du contenu de la feuille dans un
     champ **16 bits** ; avec `pgsz=65536`, la feuille dépasse 65535 octets et
     la taille 65545 est enregistrée comme 9.
  3. `fts5LeafSeek()` accepte un offset (p. ex. 16360) situé dans le bloc
     physique mais au-delà du contenu déclaré ; les octets à cet endroit
     ressemblent à une entrée de dictionnaire pour `aa`.
  4. `fts5ExprNearTest()` copie une position-list de 64 octets terminée par un
     varint tronqué (`x'81'`) ; `sqlite3Fts5GetVarint32()` lit **au-delà** du
     buffer ; la réécriture en place dans `fts5ExprNearIsMatch()` /
     `sqlite3Fts5PoslistSafeAppend()` écrit alors **hors** du buffer alloué.
- Correctif upstream (non présent dans 3.55.0, publié le 7/12/2026, donc ni
  dans 27.3 ni dans 27.3.1) :
  - `fts5_config.c` : `pConfig->pgsz = MIN(pgsz, 0xFFFF - 20)` (plafond 65515) ;
  - `fts5_expr.c` : zéro-padding de 8 octets (`FTS5_DATA_ZERO_PADDING`) autour
    de la position-list copiée dans `fts5ExprNearTest()` ;
  - `fts5_index.c` : assertion de taille.
- La lib Apple est datée du 09/04/2026 (3.54.0) et **identique** en 27.3 et
  27.3.1 : le bug est présent dans les deux.

### 4.2 Reproduction sur SQLite 3.54.0 (même version qu'iOS 27.3/27.3.1)

Fichier : `lab/sqlite-prim/repro_fts5.sql` (= SQL exact du rapport de bug).
Build ASan : `/tmp/sqlite/asan/sqlite3_354_asan` (gcc 13, `-fsanitize=address`,
3.54.0, FTS5/FTS3/FTS4/RTREE/…, `-DSQLITE_DQS=0`).

Résultat ASan (extrait, log complet dans `lab/sqlite-prim/asan_run.err`) :

```
==13727==ERROR: AddressSanitizer: heap-buffer-overflow ... READ of size 1
    #0 sqlite3Fts5GetVarint32            sqlite3.c:269553
    #1 sqlite3Fts5PoslistNext64          sqlite3.c:246956
    #2 fts5LookaheadReaderNext           sqlite3.c:249014
    #3 fts5ExprNearIsMatch               sqlite3.c:249134
    #4 fts5ExprNearTest                  sqlite3.c:249252
    #5 fts5ExprNodeTest_STRING           sqlite3.c:249463
...
0x507000002ec8 is located 0 bytes after 72-byte region [0x507000002e80,0x507000002ec8)
allocated by ... sqlite3Fts5BufferSet <- fts5ExprNearTest
rc=134 (SIGABRT)
```

Build normal (sans ASan) : la requête
`SELECT rowid FROM ft('NEAR(aa aa, 2147483600)') LIMIT 1;` affiche **`2`**,
alors que les seuls rowids insérés sont `1` et `9223372036854775807` (ligne
fantôme ; conforme au rapport : « returns rowid 2, which was never inserted »).
Le rapport signale aussi qu'avec `-asan-instrument-reads=false` on atteint
l'écriture hors bornes dans `sqlite3Fts5PoslistSafeAppend()` ; ce point n'a
pas été reproduit ici (gcc, pas de flag équivalent testé ; l'over-read ASan
arrête l'exécution en premier).

### 4.3 Ce qu'il faut pour l'exploiter

1. Faire exécuter du SQL à backupd : piste du `VACUUM` de backupd
   (`sqlite3_db_copy_compact` exécute `VACUUM "main" INTO '<tmp>'` sur une DB
   piégée, et `vacuum.c` exécute les textes `sqlite_schema` commençant par
   `CRE`/`INS`). **Testé par un autre agent** ; non validé dans ce rapport.
2. La DB piégée peut être **pré-construite hors ligne** avec la table FTS5
   (`pgsz=65536`, lignes craftées, données dans `ft_data`), ou créée/remplie
   par SQL smuggled (`CREATE VIRTUAL TABLE … USING fts5(...)`,
   `INSERT INTO ft(ft,rank) …`, `INSERT INTO ft …`).
3. La requête `SELECT … FROM ft WHERE ft MATCH 'NEAR(…)` ne commence pas par
   `CRE`/`INS` : il faut la déclencher via un `INSERT … SELECT …` (autorisé)
   ou un `CREATE TABLE … AS SELECT …`.
4. Exploiter ensuite le heap overflow dans le processus backupd (arm64e, PAC,
   ASLR, hardened allocator) : travail lourd, aucun exploit public connu à ce
   jour. Le leak `fts3_tokenizer` peut fournir la base `libsqlite3`.

---

## 5. Conclusion / hiérarchie des primitives

1. **FTS5 CVE-2026-154739** — seule corruption mémoire publique avec impact
   « code execution » sur la version exacte de `libsqlite3` d'iOS 27.3 **et**
   27.3.1. Prérequis : exécution de SQL dans backupd (VACUUM smuggling) et
   exploitation arm64e à développer. C'est la piste la plus prometteuse.
2. **`fts3_tokenizer`** — leak fiable de la base `libsqlite3` (1 arg) et
   enregistrement d'un pointeur arbitraire (2 args) ; en arm64e, PAC rend
   l'appel direct d'un faux module non trivial ; bon support d'exploitation
   (info leak + crash), pas une fin en soi.
3. **CVE-2026-156329 / 156328** — crashes/DoS seulement.
4. `dbstat`, `bytecode`, `tables_used`, JSON, `rtree` (hors crash) — pas
   d'escalade vers l'exécution de code.
5. `load_extension`, `eval`, `writefile`, `readfile`, `zipfile`,
   `sqlite_dbpage` — **absents** : pas de primitive fichier/code via SQL.

---

## 6. Fichiers produits / commandes utiles

- `lab/sqlite-prim/RAPPORT.md` : ce rapport.
- `lab/sqlite-prim/repro_fts5.sql` : SQL de reproduction CVE-2026-154739.
- `lab/sqlite-prim/asan_run.err` : sortie ASan complète (build 3.54.0 locale).
- Hors workspace (scratch `/tmp`) :
  - `/tmp/sqlite/27.3/libsqlite3.dylib` (binaire Apple analysé) ;
  - `/tmp/sqlite/amal354/sqlite3_354` et `/tmp/sqlite/asan/sqlite3_354_asan` ;
  - `/tmp/sqlite/amal354/sqlite-amalgamation-3540000/sqlite3.c` (source 3.54.0) ;
  - `/tmp/sqlite/fts5_fix.diff` (correctif + tests FTS5, 16/12/2026) ;
  - `/tmp/sqlite/asan_run.out` / `asan_run.err`.
- Commandes clés :
  - options : script Python d'extraction `DEFAULT_AUTOVACUUM` → `USE_URI` ;
  - désassemblage `fts3TokenizerFunc` : capstone sur `__TEXT` de
    `libsqlite3.dylib` (référence à la chaîne VA `0x19e9427b5`) ;
  - reproduction : `ASAN_OPTIONS=detect_leaks=0 /tmp/sqlite/asan/sqlite3_354_asan :memory: < lab/sqlite-prim/repro_fts5.sql`.
