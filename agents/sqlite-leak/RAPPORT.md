# sqlite-leak — fuites d'adresses, ASLR, PAC et appelants (chaîne SQLite/VACUUM, iOS 27.3)

Sous-agent « sqlite-leak », 2026-12-23. Périmètre : `Nobreak/agents/sqlite-leak/` et scratch
`/tmp/sqlite-leak`. Aucun commit, aucun push, aucun appareil touché.

**Statut : laboratoire Linux x86_64, SQLite 3.54.0 reconstruit (options Apple-like), harnais
`sim` = `VACUUM main INTO` sur connexion READONLY (comme backupd). Rien n'a été testé sur
l'iPhone ni exécuté sur arm64e. Le `libsqlite3.dylib` 27.3 extrait par l'agent `ios-sqlite`
(`/tmp/ios-sqlite/out/libsqlite3.dylib`) a servi à revérifier les offsets et les pointeurs
signés (analyse statique LIEF/capstone, `pocs/apple_auth_scan.py`, `logs/apple_auth_scan.txt`).**

---

## 0. Résumé

| Question | Résultat | Statut |
| --- | --- | --- |
| `fts3_tokenizer('simple')` donne-t-il un pointeur utilisable via le SELECT smuggled de VACUUM ? | **Oui** : la table `pwn` de la base de **sortie** (celle copiée dans la sauvegarde) contient `hex(pointeur)` (16 car.) ou le blob brut de 8 o. Sur Apple, c'est `&simpleTokenizerModule` = base `libsqlite3` + `0x459c46b8`. | Prouvé en labo (x86_64) ; à confirmer sur appareil |
| Le leak est-il réutilisable ? | Le slide du `dyld_shared_cache` est **par boot et partagé par tous les processus** (iOS 6+) : un pointeur de code/données statiques fuité reste valable pour les sauvegardes suivantes jusqu'au reboot. Le tas, lui, est randomisé par processus : un pointeur de tas n'est pas réutilisable d'un processus à l'autre. | Fait documenté (sources externes) + analyse |
| Peut-on consommer le leak **dans le même VACUUM**, sans retour externe ? | **Oui** : arithmétique de pointeur en SQL (CTE récursif) → `unhex` → `fts3_tokenizer('simple', blob)` remplace le module tokenizer → une 2e ligne `sqlite_schema` (rowid suivant) interroge une table FTS4 → `m->xCreate(iArg, aArg, ppTok)` est appelé sur le pointeur calculé. Vérifié : pointeur bidon → SIGSEGV ; pointeur valide → rc=0 ; pointeur `+0x40` → appel du slot voisin. | Prouvé en labo (x86_64) |
| Sur arm64e, l'appel donne-t-il un saut arbitraire ? | **Non directement** : `xCreate` est appelé par `blraaz` (PAC clé IA, modificateur 0) ; seul un pointeur **déjà signé** (entrée de fixup auth d'une table statique de `libsqlite3`) passe. C'est une « weird machine » / JOP : choisir `R = leak + delta` tel que `[R+8]` soit un pointeur signé existant. Aucune cible utile identifiée sans le binaire. | Hypothèse / à faire (nécessite `libsqlite3.dylib`) |
| Autres fuites atteignables en SELECT-only via VACUUM ? | **CVE-2026-154741** : UAF confirmé sous ASan via VACUUM (READ 4101 dans `strlen` ← `fts5HighlightAppend`) ; sans ASan, la délimiteur libéré rend des zéros dans nos essais → **pas de pointeur fuité obtenu**. **CVE-2026-152923** : adapté en une seule requête smuggled (p≥1), UAF confirmé sous ASan ; `highlight()` rend le contenu de `target` étendu (~11,7 Ko), **pas des octets bruts de tas** → oracle au mieux. **CVE-2026-154742** : exige du DML → hors SELECT-only. | Labo uniquement |
| Contexte d'exécution / appelants | Sauvegarde locale = **BackupAgent2** `--lockdown --oneshot` (un processus par session ; tous les fichiers SQLite de la sauvegarde traités dans ce processus, une connexion par fichier). Sauvegarde iCloud = **backupd**, démon launchd persistant. Les lignes `sqlite_schema` falsifiées s'exécutent dans l'ordre des rowid sur la même connexion ; l'état `Fts3Hash` persiste entre elles. La sortie d'un fichier A n'est pas lisible par le fichier B (pas d'I/O fichier en SQL). | Faits (plists/binaires/rapports) + tests |
| Cibles de corruption réalistes (pointeurs de données vs PAC) | **Correction (rapports `ios-sqlite` §2.4 et `heap-prim`)** : sur le vrai binaire Apple, `sqlite3MemMalloc` = `malloc_type_zone_malloc(zone, nByte)` **sans en-tête de 8 o ni marge** ; l'hypothèse « en-tête de taille sqlite3MemMalloc écrasé » (vraie sur notre build Linux/ASan, région 16 392 o) **ne s'applique pas à iOS**. Le débordement atteint directement les données de l'allocation suivante, si elle existe ; `heap-prim` montre que la scalable zone arrondit (16 Kio → 32 Kio) et absorbe le débordement (52–1 580 o) dans la marge de sa propre allocation, sauf XZone ou classe « small ». Les pointeurs de **données** (`Fts5Buffer.p`, `Mem.z`, listes) ne sont pas signés PAC ; les pointeurs de code (`xMerge`/`xAppend`, modules tokenizer) sont signés (`paciza`/`blraaz`). | Analyse source + ASan + désassemblage Apple (`ios-sqlite`) + modèle libmalloc (`heap-prim`) |

Ce qui n'est **pas** fait : test iPhone, extraction de `libsqlite3.dylib` 27.3, énumération des
pointeurs signés, exploitation complète, test de fiabilité multi-exécutions.

---

## 1. Méthode et conditions

- Amalgame SQLite **3.54.0** (2026-10-09), sha256 `2da161e310ef0aba…` (même que le labo
  précédent), téléchargé depuis <https://www.sqlite.org/2026/sqlite-amalgamation-3540000.zip>.
- Build CLI (`/tmp/sqlite-leak/sqlite3_354`) et harnais `/tmp/sqlite-leak/sim` (copie de
  `src/probe/vacuum_probe.c`, mode `run` = `sqlite3_open_v2(READONLY)` + `VACUUM main INTO`),
  variante ASan `sim_asan` (`-fsanitize=address -g -O1`), avec les options Apple connues :
  `-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS
  -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE
  -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA
  -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS
  -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY
  -DSQLITE_DQS=3 -DSQLITE_THREADSAFE=2 -DSQLITE_SYSTEM_MALLOC`.
- Bases piégées : vue `pwn` (ou `p1`,`p2`) + ligne(s) falsifiée(s) dans `sqlite_schema`
  (`CREATE TABLE IF NOT EXISTS pwn AS <SELECT>`), construites hors ligne avec
  `.dbconfig defensive off` + `PRAGMA writable_schema=ON` ; `sim run` sur connexion neuve
  READONLY, sans `writable_schema`.
- **Limites** : x86_64 (pas arm64e, pas de PAC, pas de chained fixups), glibc (pas libmalloc),
  options proches mais pas identiques : sur Apple `SQLITE_MALLOCSIZE` est défini (zone
  malloc, pas d'en-tête de 8 o — cf. §6.1) et `SQLITE_TrustedSchema` est ON par défaut pour
  `sqlite3_open_v2`. Les comportements dynamiques décrits ici sont ceux du build Linux ;
  les faits Apple viennent du désassemblage (`agents/ios-sqlite/RAPPORT.md`).

Rejeu : `pocs/run_local.sh` ; transcript complet : `logs/run_local.txt`.

---

## 2. Fuite `fts3_tokenizer('simple')` via VACUUM

### 2.1 Mécanique (source 3.54.0)

- `fts3TokenizerFunc` (sqlite3.c:204120) :
  - **1 argument** : `pPtr = sqlite3Fts3HashFind(pHash, zName, nName)` puis
    `sqlite3_result_blob(context, &pPtr, 8, SQLITE_TRANSIENT)` → blob de 8 octets = module.
    Autorisé si `fts3TokenizerEnabled(context)` (flag `SQLITE_Fts3Tokenizer` 0x00400000) ou
    valeur liée ; d'après `lab/exploit/apple/RAPPORT.md`, le flag est actif par défaut dans
    `libsqlite3` Apple et backupd n'appelle ni `sqlite3_db_config` ni `sqlite3_config`.
  - **2 arguments** : exige un blob de **exactement 8 octets** (`n!=sizeof(pPtr)` →
    `argument type mismatch`) et fait `sqlite3Fts3HashInsert(pHash, zName, pPtr)` → remplace
    (ou crée) l'entrée tokenizer ; le nom `simple` peut être écrasé.
- `sqlite3RunVacuum` (sqlite3.c:162300-162310, `saved_flags`/`db->flags`) pose `WriteSchema|IgnoreChecks|Comments|
  AttachCreate|AttachWrite` et efface seulement `ForeignKeys|ReverseOrder|Defensive|CountRows`.
  Il **ne touche pas** à `SQLITE_TrustedSchema` (0x80, posé par défaut à l'ouverture,
  sqlite3.c:191778-191788) ni à `SQLITE_Fts3Tokenizer` (0x400000). Les deux restent donc
  actifs dans le contexte backupd (pas de `db_config` ; le CLI, lui, met `trusted_schema` à 0).
- Exécution : `execSql` (sqlite3.c:162146) exécute, dans l'ordre des rowid, le `sql` de chaque
  ligne `type='table'` dont le préfixe est `CRE` ou `INS` ; les lignes falsifiées
  `CREATE TABLE IF NOT EXISTS pwn AS SELECT …` s'exécutent dans la base `vacuum_db`.
- Ensuite seulement, VACUUM recopie le contenu (`INSERT INTO vacuum_db.<nom> SELECT * FROM
  main.<nom>`) : la table `pwn` fabriquée (1 colonne) est recopiée dans la base de **sortie**.
  La vue `pwn` d'origine doit avoir le **même nombre de colonnes** (1) sinon VACUUM échoue
  (`table vacuum_….pwn has 2 columns but 1 values were supplied`, observé).

### 2.2 Résultat (fait, labo)

Base `pocs/leak_tokenizer_trap.db` (`pocs/leak_tokenizer_build.sql`), sortie
`pocs/leak_tokenizer_trap_output.db` :

```text
$ sim run leak_tokenizer_trap.db leak_tokenizer_trap_output.db
VACUUM main INTO 'leak_tokenizer_trap_output.db': rc=0 extended=0 err=(none)

schema: [('table', 'victim', 2), ('table', 'pwn', 3), ('view', 'pwn', 0)]
pwn row (leak hex + vue=1): [('605286F12C5F0000',), (1,)]
```

- La table `pwn` contient `hex(fts3_tokenizer('simple'))` = 16 caractères hex, valeur
  **little-endian** du pointeur (exemple : `605286F12C5F0000` → `0x00005F2CF1865260`).
  Variante blob brut : `CREATE TABLE pwn AS SELECT fts3_tokenizer('simple') AS v` stocke
  8 octets bruts (vu dans `leak2` : `p1 [(b'\x60\x92F\xde\xd8c\x00\x00',)]`).
- C'est exactement le canal du Test B (`pwn=42`) : la valeur se retrouve dans la copie
  compactée de la sauvegarde. Sur appareil, il faudrait la relire après déchiffrement
  (même procédure que `lab/tests/test-smuggle-27.3.md` § 7.1), avec
  `PRAGMA writable_schema=ON` (table `pwn` + vue `pwn` homonymes).
- Aucune table FTS n'est nécessaire dans la base : la fonction est enregistrée à l'ouverture.

### 2.3 Portée sur Apple (vérifiée le 23/12/2026 dans `libsqlite3.dylib` 27.3)

- `libsqlite3.dylib` 27.3 (extrait par `agents/ios-sqlite` dans
  `/tmp/ios-sqlite/out/libsqlite3.dylib`) : sha256 `9e269802…`, base d'image `0x19e790000`,
  source `2026-04-09 …aapl` (SQLite 3.54.0). `&simpleTokenizerModule` = VA `0x1e41546b8`
  (`__AUTH_CONST.__const`), soit **offset `0x459c46b8` depuis la base `libsqlite3`**, ou
  `0x641546b8` depuis la base du `dyld_shared_cache` (0x180000000 sans slide). Modules
  voisins : `porter` 0x1e41546f0, `unicode61` 0x1e41545b8.
- Contenu relu dans le binaire (`pocs/apple_auth_scan.py`, `logs/apple_auth_scan.txt`) :
  `simple` a `+0x00 iVersion=0`, `+0x08 xCreate` 0x801000001e8c3f54 → 0x19e8c3f54,
  `+0x10 xDestroy` 0x19e8c4120, `+0x18 xOpen` 0x19e8c41e0, `+0x20 xClose` 0x19e8c427c,
  `+0x28 xNext` 0x19e8c43b0, `+0x30 xLanguageid=0` : tous les pointeurs sont des chained
  fixups `auth=1 bind=0 key=IA(0) addrDiv=0 diversity=0` (`blraaz` accepte). Idem `porter`
  et `unicode61` (ex. `unicode61` xCreate 0x19e8be518, `porter` xCreate 0x19e8c45ac).
- Conséquence : `leak_hex` → base `libsqlite3` = `leak − 0x459c46b8` (slide du cache partagé).
  **À vérifier par une mesure sur appareil** (§7 étape 1) : un décalage d'offset ou une
  variante de cache privé invaliderait la formule, pas le principe du leak.

### 2.4 ASLR : ce qui est réutilisable

- D'après les sources publiques (The Apple Wiki « ASLR », Billy Ellis « ASLR & the iOS Kernel »,
  DeepWiki « ASLR ») : le slide du `dyld_shared_cache` est choisi **au boot** et partagé par
  tous les processus (iOS 6+) ; le binaire principal, les dylibs hors cache, le tas et la pile
  sont randomisés **par processus**. Exception à vérifier : un processus en « private shared
  region » aurait un slide distinct.
- Donc : le pointeur `&simpleTokenizerModule` fuité dans une sauvegarde reste valable pour
  **toutes** les sauvegardes et apps suivantes **jusqu'au reboot** (même après un nouveau
  processus BackupAgent2 one-shot). Un pointeur de tas fuité (154741, 152923) n'est valable
  que dans le processus qui l'a produit ; il ne se réutilise pas dans la sauvegarde suivante.

---

## 3. Consommer le leak en SQL, dans le même VACUUM

### 3.1 Arithmétique de pointeur en SQL

`hex(fts3_tokenizer('simple'))` est en little-endian ; un CTE récursif reconstruit l'entier
(accumulation des octets de poids fort au poids faible), ajoute un delta, puis refabrique
l'hex little-endian, `unhex` → blob de 8 o. Testé dans `pocs/ptr_arith_plus_64.sql` :

```text
C050D31863620000|0000626318D35100|0051D31863620000   (orig | +0x40 big-endian | +0x40 little-endian)
0051D31863620000|0051D31863620000                   (fts3_tokenizer('z', unhex(...)) | relecture)
```

Le calcul `+0x40` est correct (`0x…D350C0 + 0x40 = 0x…D35100`). Un `WITH RECURSIVE` dans une
sous-requête scalaire est accepté (SQLite 3.54.0).

### 3.2 Deux lignes `sqlite_schema` = deux étapes dans le même VACUUM

`pocs/leak2_two_rows_build.sql` : rowid 10 enregistre `x` à partir de la fuite ; rowid 11
relit `x`. Résultat (`logs/run_local.txt`) :

```text
p1 [(b'`\x92F\xde\xd8c\x00\x00',), (1,)]      p1 = blob brut 8 o
p2 [('609246DED8630000',), (1,)]              p2 = hex identique
```

L'état `Fts3Hash` de la connexion persiste entre les lignes forgées, dans l'ordre des rowid
`SELECT sql FROM main.sqlite_schema WHERE type='table' …` (sans ORDER BY ; scan par rowid).

### 3.3 Écraser le module `simple` et déclencher l'appel

- `pocs/leak4_overwrite_simple_crash_build.sql` : rowid 20 →
  `fts3_tokenizer('simple', unhex('4141414141414141'))` ; rowid 21 → `SELECT count(*) FROM ft4
  WHERE ft4 MATCH 'hello'` sur une table **FTS4** créée avec le tokenizer par défaut.
  Résultat : `VACUUM` **SIGSEGV** (rc=139) ; contrôle sans la ligne rowid 21 (`leak4b`) : rc=0.
  Le crash vient donc bien de l'utilisation du tokenizer écrasé par la requête suivante.
- `pocs/leak5_overwrite_simple_control_build.sql` : `'copy'` = pointeur valide de `simple` →
  rc=0, `pwn2.c = 1`.
- `pocs/leak6_computed_ptr_build.sql` : rowid 20 calcule `simple + 0x40` **en SQL** (CTE),
  l'enregistre comme `simple` ; rowid 21 interroge `ft4`. Résultat x86_64 : **rc=0**.
  Interprétation (hypothèse non analysée plus avant) : `+0x40` tombe vraisemblablement sur
  un pointeur de fonction valide du module voisin (les modules statiques se suivent) et
  l'appel avec des arguments décalés n'a pas planté. Ce qui est établi : l'adresse
  **calculée à l'exécution à partir du leak** est bien celle utilisée pour l'appel, sans
  intervention extérieure entre les deux lignes.

### 3.4 Ce que l'appel fait sur arm64e (PAC) et contraintes

- Chemin source FTS3/4 : `sqlite3Fts3InitTokenizer` (sqlite3.c:204221) :
  `rc = m->xCreate(iArg, aArg, ppTok)` (l. 204268) ; si `rc==SQLITE_OK`,
  `(*ppTok)->pModule = m` (l. 204273) — **déréférence `*ppTok`** ; sinon erreur
  « unknown tokenizer ». Variante table virtuelle `fts3tokenize` :
  `fts3tokConnectMethod` (l. 204970), `pMod->xCreate(…, &pTok)` (l. 205005), puis
  `pMod->xDestroy(pTok)` en cas d'échec.
- Analyse statique Apple antérieure : l'appel est `blraaz x8` (authentification PAC clé IA,
  modificateur 0) ; un pointeur brut échoue → crash ; un pointeur signé **existant**
  (`auth=1`, `diversity=0`) passe.
- Arguments à l'appel : `x0 = iArg` (nombre d'arguments du tokenizer dans le schéma, ex.
  `tokenize=x "a" "b"`), `x1 = aArg` (tableau `char**` alloué par `sqlite3_realloc64`, chaînes
  déquotées contrôlées par le schéma), `x2 = ppTok` (pointeur vers un local de pile).
- Pour un JOP utile il faut donc trouver une adresse `R` de `libsqlite3` (slide connu par le
  leak) telle que :
  1. `[R+8]` soit un pointeur signé existant (cible de type fonction) ;
  2. la fonction appelée avec `(petit entier, char**, pointeur-sur-pile)` :
     - soit ne renvoie pas 0 (chemin d'erreur propre), soit écrit un `*ppTok` valide (sinon
       `(*ppTok)->pModule = m` sur un pointeur non initialisé) ;
     - et produise un effet utile (écriture, changement d'état, etc.).
- Candidats structurels : modules tokenizer statiques voisins (`porter`, `unicode61`),
  tables `sqlite3_module` (FTS3/4/5, rtree, dbstat…), `sqlite3_io_methods`, `sqlite3_vfs`,
  méthodes de pcache/mutex, etc.
- **Vérifié dans le binaire** (`pocs/apple_auth_scan.py`, `logs/apple_auth_scan.txt`) :
  `sqlite3Fts3InitTokenizer` 0x19e8ccd14 `ldr x8,[x9,#8]` puis 0x19e8ccd28 **`blraaz x8`**
  (x0=x25, x1=x24, x2=x21 = &ppTok) ; retour x0 testé à 0x19e8ccd34.
- **Candidats JOP comptés** : **881** pointeurs du type `auth=1 bind=0 key=IA addrDiv=0
  diversity=0` dans les sections de pointeurs (`__AUTH_CONST.__const` 359, `__AUTH.__data`
  111, `__DATA_DIRTY.__data` 411), dont **863** ciblent `__text` de `libsqlite3`. Pour
  chacun, `R = slot − 8` est calculable depuis le leak :
  `R = leak − 0x459c46b8 + (slot − 0x19e790000) − 8`. Exemples : slot 0x1e4153a40 →
  R 0x1e4153a38 → cible 0x19e803e84 ; slot 0x1e41546c0 (simple.xCreate) → R 0x1e41546b8 →
  cible 0x19e8c3f54. La liste complète est régénérable par le script.
  **Le tri n'est pas fait** : il reste à identifier, parmi ces 863 cibles, celles dont la
  signature `(int, const char**, void**)` ne plante pas immédiatement et produit un effet
  utile (ou renvoie non nul / écrit `*ppTok`). C'est l'étape suivante n°2.

---

## 4. Autres fuites atteignables en SELECT-only via VACUUM

### 4.1 CVE-2026-154741 — UAF `highlight()` dans un lookup external-content

- Source du bug (forum SQLite `84df900bc8`, corrigé `e9fd3210bc`, 16/12/2026 ; non corrigé en
  3.54.0) : `highlight(b.x, …)` dans une vue servant de `content=` à une table FTS5 réentre
  le curseur externe via l'ID de curseur interprété par `fts5ApiCallback` ; `sqlite3_reset`
  libère la délimiteur de 4 104 o pendant que `highlight()` en garde le pointeur.
- Adapté en VACUUM (`pocs/cve_2026_154741_build.sql`) : la table `a(body,content=v)` est
  interrogée par la ligne falsifiée `CREATE TABLE pwn AS SELECT hex(substr(CAST(body AS
  BLOB),1,48)) … FROM a('alpha')`. `trusted_schema` est ON par défaut pour
  `sqlite3_open_v2` (backupd) et VACUUM ne l'efface pas (le CLI le met à 0 : ne pas utiliser
  le CLI seul comme référence).
- **ASan** (`logs/asan_154741.txt`) : `heap-use-after-free`, `READ of size 4101`,
  `strlen` ← `fts5HighlightAppend` (sqlite3.c:246086) ← `fts5HighlightCb` ←
  `fts5UnicodeTokenize` ← … ← `fts5ColumnMethod` ← `fts5SeekCursor` ← `execSql` ←
  `sqlite3RunVacuum` ; région de 4 112 o libérée par `sqlite3MemFree` (reset de la requête).
- **Sans ASan** (glibc) : VACUUM rc=0 ; le corps commence par les octets de l'ancienne
  délimiteur (des `'0'`), pas de pointeur. Balayage de largeurs (`logs/154741_widths.txt`) :
  `w=200/400/1000` → corps = `alpha]` (6 o, pas de préfixe) ; `w=2000/4100/8200` → préfixe de
  zéros, longueurs totales 392/392/376. Aucun octet non-zéro inattendu, contrairement à
  l'observation du rapporteur (« six unexpected bytes before `alpha]` »).
- Lecture : c'est une lecture de mémoire libérée (UAF), mais dans nos essais elle ne rend
  **pas** d'octets de pointeur en SQL. Pour en faire une fuite il faudrait que le bloc de
  4 104 o libéré soit réutilisé/écrasé par une allocation contenant un pointeur (heap
  grooming) avant le `strlen`. Même dans ce cas, l'adresse serait du **tas** (par processus),
  donc non réutilisable dans une sauvegarde ultérieure ; utilité éventuelle : oracle ou
  complément dans le même processus. Non testé sur iOS.

### 4.2 CVE-2026-152923 — UAF lecture, curseur `ORDER BY rank` épuisé + `highlight()`

- PoC public (forum `85a5ac063a`, corrigé `c4b3ee0d69`, 15/12/2026) reproduit avec notre CLI
  (`PRAGMA trusted_schema=ON`) : `q1|2`, `q2|2`, `q3|4`, `q4|1|11270` — le `highlight()` final
  lit la position-list libérée du curseur `target` épuisé.
- **Adaptation VACUUM en une seule requête** (`pocs/cve_2026_152923_vacuum_build.sql`) :
  - la colonne cachée `carrier` d'un plan SPECIAL `MATCH '*reads'` rend `p->nRead` (compteur
    de blocs FTS5 lus, sqlite3.c:259997) ; l'argument de `highlight(carrier,…)` doit égaler
    l'ID du curseur `target` épuisé (les IDs sont séquentiels par connexion) ;
  - en plaçant **p ≥ 1** sous-requêtes `count(*) FROM carrier WHERE carrier MATCH 'ping'`
    avant la sous-requête `target ORDER BY rank`, `nRead` (p+1) s'aligne sur l'ID du curseur
    épuisé dans notre contexte VACUUM.
  - Résultat (`logs/run_local.txt`, `pocs/p923_loop.py`) :
    `p=0` → `rc=1 err=no such cursor: 0` ; `p=1..5` → VACUUM rc=0, `pwn.v` contient
    `1|1|11774` (ou 11832, 13314, 11278 selon p). Le `highlight()` rend **11 774 octets**
    (`alpha [beta] alpha [beta] …`) = le contenu de `target` (5 632 o) avec balises, au lieu
    de `ping pong` (9 o) — donc le curseur épuisé de `target` est bien utilisé.
  - **ASan** (`logs/asan_152923_p1.txt`) : `heap-use-after-free READ of size 1` dans
    `sqlite3Fts5PoslistNext64` ← `sqlite3Fts5PoslistReaderInit` ← `fts5CacheInstArray` ←
    `fts5ApiInstCount` ← `fts5HighlightFunction` ← `fts5ApiCallback` ← … ← `execSql` ←
    `sqlite3RunVacuum` ; région de 2 064 o libérée par `fts5SorterNext` → `sqlite3VdbeHalt`
    → `releaseMemArray` (blob de position-list du sorter).
  - Serialisation : `pocs/cve_2026_152923_vacuum_build.sql` stocke
    `hex(highlight(...))` dans `pwn` (23 552 car. hex pour 11 776 o) ; testé avec p=1.
- **Ce que ça donne / ne donne pas** : les octets lus hors du curseur sont la position-list
  libérée, mais la sortie de `highlight()` est construite à partir du **texte du document**
  (`target`) et des positions qui en dérivent : dans notre PoC, aucun octet brut de tas
  n'apparaît dans le résultat (texte 100 % ASCII `alpha [beta]…`). C'est au mieux un
  **oracle** (positions/markup dépendant d'octets libérés) ; pas une fuite directe de
  pointeur. De plus l'alignement `nRead == ID de curseur` dépend du nombre de blocs lus
  (cache de pages, état de la base) : fragile hors de notre configuration ; à re-tester sur
  iOS avant toute conclusion.
- CVE-2026-154742 (`fts5FlushOneHash`, sur-lecture via `secure-delete` + DML) : exige
  `INSERT/delete/COMMIT` → **non atteignable** par le SELECT smuggled ; une base pré-construite
  ne fuit que la mémoire du processus constructeur (pas la victime). CVE-2026-154739
  (over-read NEAR 1–8 o) n'est pas un canal de fuite d'adresse. Issues 1–6 : écritures
  courtes, pas des fuites d'adresses.

---

## 5. Appelants, processus, ordre d'exécution, ASLR

### 5.1 Acteurs (faits, rapports antérieurs)

- **Sauvegarde locale (`BackupAgent2`)** : launchd `com.apple.mobilebackup2`,
  `ProgramArguments = /usr/libexec/BackupAgent2 --lockdown --oneshot -v`, pas de `UserName`
  → **root** (`lab/backupd/env/RAPPORT.md` §2). `--oneshot` : un processus par session de
  sauvegarde ; `MBDriveBackupEngine` (`_scanAllDomains`, `_uploadInBatches`,
  `fileHandleWithPath:…`, `_compactSQLiteDatabaseAtPath:file:error:`) traite **tous** les
  fichiers SQLite de la sauvegarde dans ce même processus (rapport `agents/ios-sqlite` :
  `compactSQLiteDatabaseAtPath:toPath:error:` 0x100075e4c → `sqlite3_open_v2(READONLY)` +
  `_sqlite3_db_copy_compact`) ; les lots d'upload peuvent être concurrents
  (`dispatch_group`, `concurrentUploadBatchCount`), donc plusieurs compactions peuvent se
  chevaucher et l'ordre n'est pas garanti (confiance moyenne sur le parallélisme effectif).
- **Sauvegarde iCloud (`backupd`)** : launchd `com.apple.backupd` (root), `MachServices`
  `com.apple.backupd*`, `ProcessType Adaptive`, `EnablePressuredExit` — démon **persistant**
  (pas de `--oneshot`) ; mêmes méthodes de compaction via `MBCKFile`, `MBUploadAssets`,
  `MBDriveBackupEngine` ; 4 sites d'appel (rapport `prof`).
- Conséquence : dans une session locale, les différents fichiers SQLite voient le même
  processus (même slide de cache partagé — de toute façon par boot — et même tas, mais
  chaque fichier a sa propre connexion SQLite et l'allocateur évolue entre les deux).
  Dans iCloud, le démon peut survivre entre plusieurs sauvegardes (slide identique).

### 5.2 Ordre et état dans un VACUUM

- `execSql` exécute les lignes `sqlite_schema` (type `table`, `rootpage` non nul) **dans
  l'ordre des rowid** ; chaque ligne est préparée/exécutée via `VDBE` sur la **même
  connexion** ; l'état de connexion (`Fts3Hash` des tokenizers, `nRead` des index FTS5,
  IDs de curseurs) persiste d'une ligne à l'autre (cf. `leak2`, `leak4`→row2, `p923`).
- Après `execSql`, VACUUM recopie le contenu ; la table forgée doit avoir le même nombre de
  colonnes que l'objet `main` homonyme (la vue `pwn` : 1 colonne dans nos PoC).
- **Pas de rétroaction par la base de sortie** : le SQL exécuté dans VACUUM est un SELECT
  (dans `CREATE TABLE … AS SELECT`) ; `load_extension` est omis, `readfile`/`writefile` et
  `sqlite_dbpage` absents (`docs/mobilebackup.md` §5.3) ; `ATTACH` n'est pas un SELECT.
  Le fichier de sortie d'une base A n'est donc pas lisible par la base B traitée ensuite
  dans la même sauvegarde. Seule la **valeur calculée en SQL** (leak → arithmétique →
  `fts3_tokenizer`) permet d'utiliser le leak dans le même processus.
- **Exfiltration vers l'opérateur** : la table `pwn` de la base de sortie part dans la
  sauvegarde (fichier chiffré côté PC, déchiffrable avec le mot de passe — Test B). C'est un
  canal hors processus : l'opérateur lit le pointeur sur le PC après la sauvegarde, puis
  peut préparer une 2e base. Ce scénario « opérateur dans la boucle » n'est valable que pour
  les adresses **stables entre processus** = cache partagé (slide par boot). Pour le tas
  (par processus), il faut consommer le leak dans le même processus (cf. §3) ou dans le même
  démon persistant (backupd iCloud).

---

## 6. Pointeurs de données vs PAC — cibles réalistes pour le débordement

Cette section complète l'analyse de `agents/sqlite-stronger/RAPPORT.md` §6 et alimente
`agents/heap-prim` (autre sous-agent en cours sur le tas).

### 6.1 Ce que voit le débordement (fait, ASan reproduit)

- `fts5MergePrefixLists` : `out` est un `Fts5Buffer` local ; `sqlite3Fts5BufferSize`
  (sqlite3.c:246792) double `nSpace` jusqu'à ≥ `nOut` et fait `sqlite3_realloc64(pBuf->p,
  nNew)`. Pour `nOut` ≈ 16 Ko : allocation de 16 384 o via `sqlite3MemMalloc(16384)` =
  `malloc(16384+8)` avec en-tête de taille 8 o à `p-8` (sqlite3.c:28379-28420 ; pas de
  `SQLITE_MALLOCSIZE` dans notre build). ASan : région de **16 392 o** ; le `memcpy` fautif
  (`fts5BufferSafeAppendBlob(&out, pI->aPoslist, pI->nPoslist+pI->nSize)`, l. 258509) écrit
  272 o **à +0 après** cette région (`logs/asan_154740_q7.txt`).
- **Notre build Linux** alloue `16392` o (région ASan) parce que `sqlite3MemMalloc` prend la
  branche `#else` (pas de `SQLITE_MALLOCSIZE` : `malloc(nByte+8)` + en-tête de 8 o à `p-8`,
  sqlite3.c:28379-28420).
- **Sur le vrai binaire Apple, non** : `sqlite3MemMalloc` (0x19e792350) = `malloc_type_zone_malloc(zone,
  nByte, 0x1898841e)` **sans en-tête ni marge** (`SQLITE_MALLOCSIZE` défini par la branche
  `__APPLE__`, `mem1.c` lignes 28300-28520 ; désassemblage dans `agents/ios-sqlite/RAPPORT.md`
  §2.4). L'écriture commence donc juste après une allocation de 16 384 o exactement et
  atteint directement les **données** de l'allocation suivante (pas d'en-tête de taille à
  corrompre).
- **Effet réel du débordement (rapport `agents/heap-prim/RAPPORT.md`, même journée)** : le
  PoC public ne déborde que de **52 o** (le `memcpy` de 272 o commence à l'offset 16 164) et
  la taille est réglable jusqu'à ~1 580 o ; en scalable zone (zone par défaut), une demande
  de ~16 Kio est arrondie à 32 Kio → ~16 376 o de marge, donc **aucun voisin atteint** dans
  ce cas ; pistes restantes : XZone (XZM) ou classe « small » (marge 504 o, demande < 8 Kio).
  Voir leur rapport §6-7. Notre analyse ci-dessous ne traite donc que les cibles
  « données » et le JOP, pas une recette de voisinage.

### 6.2 Pointeurs de données (non PAC) vs pointeurs de code (PAC)

- Sur arm64e, PAC protège les pointeurs utilisés comme cibles de saut (clé IA, `blraaz`
  mod 0, diversité 0 dans les fixups) ; les **pointeurs de données** C sont de simples
  entiers 64 bits non signés : `Fts5Buffer { u8 *p; int n; int nSpace; }` (p = tampon),
  `Fts5Data { u8 *p; int nn; int szLeaf; }`, `Mem { char *z; int n; u16 flags; … }`,
  `sqlite3_str/StrAccum.zText`, listes chaînées, `Fts5Cursor.*`, etc.
- Un débordement qui écrase un `p` de `Fts5Buffer`/`Fts5Data` (ou `Mem.z`) avec une adresse
  connue donnerait écriture/lecture arbitraire **sans casser PAC** ; mais :
  - l'adresse à écrire doit être connue (leak ; seul le cache partagé est réutilisable
    entre processus, le tas est par processus) ;
  - ou n'écraser que les octets bas d'un pointeur (slide conservé) : hypothèse non testée
    (les pages arm64e iOS sont 16 Ko ; les bas bits d'un pointeur de tas dépendent de
    l'allocateur, pas seulement de la page) ;
  - les tampons de 16 Ko voisins ne contiennent pas de pointeurs en tête (ce sont des
    données : contenu de `Fts5Buffer`, `Mem.z`, `StrAccum`, page FTS5…) ; leur corruption
    n'a d'intérêt que si ces données sont ensuite interprétées comme structure ou longueur
    par SQLite (à établir par heap grooming).

### 6.3 Cible « en-tête de taille sqlite3MemMalloc » : NON applicable sur iOS (correction)

- Idée initiale (valable sur notre build Linux/ASan seulement) : les 8 premiers octets
  débordés = en-tête de taille `sqlite3MemMalloc` du bloc voisin → falsifier
  `sqlite3DbMallocSize` (sqlite3.c:32165, utilisé par `sqlite3VdbeMemGrow` l. 85427/85448,
  `StrAccum` l. 33572/33955, `Vdbe` l. 87641, `sqlite3DbRealloc` l. 58396) → réutilisation
  d'un tampon trop petit.
- **Sur Apple, c'est faux** : `SQLITE_MALLOCSIZE` est défini (branche `__APPLE__` de
  `mem1.c`), `sqlite3MemMalloc` n'a pas d'en-tête et `sqlite3MemSize` lit la taille réelle
  via `malloc_size`/`zone->size`. Un débordement de données ne peut pas falsifier cette
  taille. Cible **abandonnée pour iOS** (voir `agents/ios-sqlite/RAPPORT.md` §2.4).
- Ce qui reste : atteindre un bloc voisin de même classe (données d'un `Fts5Buffer`, page
  FTS5, `Mem.z`/`StrAccum`, etc.) ou exploiter une autre classe de taille (cf. `heap-prim`).
  Les tampons de 16 Ko ne commencent pas par des pointeurs utiles : leur contenu dépend de
  l'objet choisi par le heap grooming ; c'est le sujet de `heap-prim`.

### 6.4 Cible concrète n°2 : JOP via `fts3_tokenizer` (pointeurs signés existants)

- Détaillée en §3.4 : `R = leak + delta`, `[R+8]` doit être un pointeur signé de la dylib.
  Avantages : pas besoin d'écrire dans le tas ni de connaître une adresse de tas ; le leak
  est `stable par boot`. Contrainte forte : la fonction appelée reçoit `(int argc, char**
  argv, sqlite3_tokenizer **ppTok)` ; le code fait `(*ppTok)->pModule = m` si rc==0.
- À faire dès que `libsqlite3.dylib` 27.3 est disponible : lister toutes les entrées de
  fixup `auth=1, key=IA (0), addrDiv=0, diversity=0` (cibles de fonctions) et repérer
  celles dont l'emplacement `slot` permet `R = slot - 8` et dont la cible est appelable
  avec ces arguments. Regarder aussi les fonctions qui renvoient non-zéro (chemin d'erreur
  propre) ou écrivent `*ppTok`.

### 6.5 Ce que le débordement ne donne pas (pour l'instant)

- Pas de pointeur de code non signé : les tables `sqlite3_module`, `sqlite3_vfs`,
  `sqlite3_io_methods`, modules tokenizer, etc. sont en `__AUTH_CONST`/`__DATA_CONST`
  (lecture seule, pointeurs signés) ; un saut vers une adresse forgée échoue à PAC.
- Pas de GOT/ObjC à écraser dans `libsqlite3` (C pur, cache en lecture seule).
- Pas d'adresse fixe (ASLR) ; pas d'accès aux fichiers depuis le SQL smuggled.

---

## 7. Prochaines étapes proposées

1. **Test appareil bénin « leak »** (même procédure que Test B, sans corruption) : écrire
   `pocs/leak_tokenizer_trap.db` dans le conteneur (hotd0g ou équivalent), sauvegarde locale
   chiffrée, déchiffrer, lire `SELECT v FROM pwn` (PRAGMA writable_schema=ON). Attendu :
   hex 16 car. non nul (pointeur), à comparer à l'offset `0x459c46b8` ; confirme que
   `fts3_tokenizer` est actif dans BackupAgent2 et donne le slide réel. C'est un test sûr
   (aucune corruption ; le fichier `pwn` reste lisible).
2. **Trier les 881 candidats JOP** (tous dans `libsqlite3.dylib` 27.3, déjà extrait par
   `agents/ios-sqlite` dans `/tmp/ios-sqlite/out/libsqlite3.dylib`) : lister les 863 slots
   qui ciblent `__text`, désassembler les cibles, repérer celles compatibles avec
   `(int, const char**, void**)` (ou qui renvoient non nul / écrivent `*ppTok`), et vérifier
   `R = slot − 8` ; le script `pocs/apple_auth_scan.py` fournit la liste et vérifie déjà
   `simpleTokenizerModule` (0x1e41546b8) et `blraaz x8` à 0x19e8ccd28.
3. **Avec `heap-prim`** : suivre leurs pistes libmalloc (XZone, classe « small », autres
   classes) ; l'hypothèse « en-tête de taille sqlite3MemMalloc » est abandonnée pour iOS
   (pas d'en-tête sur le binaire Apple, cf. §6.3). Si un voisin est atteignable, viser ses
   champs de données/pointeurs non PAC.
4. **152923** : tenter d'en faire un oracle/leak (positions ↔ octets de la position-list
   libérée), ou un complément d'écriture ; vérifier la robustesse de l'alignement
   `nRead`/ID de curseur (dépend du cache de pages) sur une base plus grosse et sur iOS.
5. **154741** : chercher un heap grooming qui réutilise le bloc de 4 104 o libéré avec des
   données porteuses de pointeurs ; sinon classer comme oracle UAF (peu utile seul).

---

## 8. Fichiers livrés

```text
agents/sqlite-leak/
├── RAPPORT.md                              ce rapport
├── pocs/
│   ├── README.md                           mode d'emploi
│   ├── run_local.sh                        rejoue tous les PoC (logs/run_local.txt)
│   ├── leak_tokenizer_build.sql            + leak_tokenizer_trap.db (8 192 o)
│   ├── leak_tokenizer_trap_output.db        exemple de sortie (pwn = 60F24A23AE5C0000 + vue=1)
│   ├── leak2_two_rows_build.sql            deux lignes sqlite_schema, état Fts3Hash
│   ├── ptr_arith_plus_64.sql               arithmétique de pointeur en SQL
│   ├── leak4_overwrite_simple_crash_build.sql   écrasement + crash x86_64
│   ├── leak5_overwrite_simple_control_build.sql contrôle
│   ├── leak6_computed_ptr_build.sql        leak → calcul → écrasement → appel (rc=0)
│   ├── cve_2026_154741_build.sql           UAF highlight() external-content via VACUUM
│   ├── cve_2026_152923_vacuum_build.sql    UAF curseur épuisé, une requête smuggled
│   ├── p923_loop.py                        balayage p=0..5
│   └── apple_auth_scan.py                  libsqlite3 27.3 : modules tokenizer + 881 candidats [R+8]
└── logs/
    ├── run_local.txt                       transcript du rejeu complet
    ├── apple_auth_scan.txt                 sortie de apple_auth_scan.py (dont blraaz 0x19e8ccd28)
    ├── asan_154740_q7.txt                  WRITE 272 après région 16 392 o (réf. sqlite-stronger)
    ├── asan_154741.txt                     READ 4101 strlen ← fts5HighlightAppend ← … ← RunVacuum
    ├── asan_152923_p1.txt                  READ 1 PoslistNext64 ← highlight ← … ← RunVacuum
    └── 154741_widths.txt                   largeurs 200/400/1000/2000/4100/8200
```

Binaires de travail (non livrés) : `/tmp/sqlite-leak/sqlite3_354`, `sim`, `sim_asan`,
amalgame `sqlite-amalgamation-3540000/`.
