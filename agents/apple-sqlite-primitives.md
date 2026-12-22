> **Rapport d'agent archivé le 2026-12-22.** Version de travail : `lab/exploit/apple/RAPPORT.md`.

# libsqlite3 Apple (iOS 27.3 / 27.3.1) — primitives SQL et voies vers un contrôle du flot

Sous-agent « sqlite-apple », 22/12/2026. Périmètre : `lab/exploit/apple/`.
Analyse statique de `/tmp/sqlite/27.3/libsqlite3.dylib` (capstone/LIEF, scripts dans `tools/`)
et tests locaux sur SQLite 3.54.0 reconstruit (Linux x86_64, `/tmp/sqlite/amal354/sqlite3_354`,
build ASan `/tmp/sqlite/asan/sqlite3_354_asan`). **Aucun test sur iPhone, aucun exploit complet.**

## 0. Résumé

| Question | Réponse | Statut |
| --- | --- | --- |
| Le binaire Apple contient-il le même chemin que le test Linux (`open READONLY` + `VACUUM INTO` qui exécute `sqlite_schema.sql` en `CRE`/`INS`) ? | Oui : `_sqlite3_db_copy_compact` 0x19e820edc, `sqlite3RunVacuum` 0x19e84b738, `execSql` 0x19e854890, mêmes flags et mêmes comparaisons d'octets que le source 3.54.x | Confirmé (désassemblage) |
| Le code FTS5 est-il la version non corrigée (CVE-2026-154739) ? | Oui : `pgsz` accepté jusqu'à 65536 inclus, pas de plafond à 65515 ; fork source du 09/04/2026, 3.54.0 (09/10/2026), correctif du 16/12/2026 | Confirmé pour le plafond `pgsz` ; zéro-padding non localisé |
| `fts3_tokenizer` est-il actif et le leak utilisable en SQL ? | Oui (flag `SQLITE_Fts3Tokenizer` par défaut ; `unhex()` présent ; round-trip du pointeur réussi en SQL) | Confirmé (binaire + test local) |
| Le pointeur enregistré par `fts3_tokenizer(name, blob)` permet-il un saut arbitraire ? | Non directement : `m->xCreate` est appelé par `blraaz` (authentification PAC, clé IA, modificateur 0) ; un pointeur brut échoue. Seule la réutilisation de pointeurs signés existants (JOP) est envisageable | Confirmé (désassemblage) ; pas de chaîne démontrée |
| Autres bugs 3.54.0 utiles ? | CVE-2026-152923 (UAF **lecture** FTS5, corrigé le 15/12/2026) : reproduit sous ASan sur 3.54.0. CVE-2026-156329 (récursion VACUUM) : code non protégé, mais chemin d'accès incertain. CVE-2026-156335 absent (`ENABLE_HIDDEN_COLUMNS` non compilé) | Reproduit / partiel |

Binaire : 1 937 408 octets, sha256 `9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`,
**identique octet pour octet** en 27.3 (24C69) et 27.3.1 (24C101).
Version SQLite **3.54.0**, fork Apple `aapl` :
`SQLITE_SOURCE_ID = 2026-04-09 12:25:13 8fa8248e303219400c646a885e36dfc52eae33d83f4412e3f369b2be5373aapl`.
`LC_BUILD_VERSION` : platform IOS, min OS 27.3.0, SDK 27.3.0. Images de base : 0x19e790000.

## 1. `_sqlite3_db_copy_compact` et le SQL smuggling dans le binaire Apple

### 1.1 `_sqlite3_db_copy_compact` (0x19e820edc)

Extrait désassemblé : `dis_db_copy_compact.txt`.

- Signature observée : `x0` = chemin de sortie (`zTo`), `x1` = `sqlite3 *db`, `x2` = nom de schéma
  (0 → chaîne `"main"` à 0x19e939502).
- 0x19e820ff4–0x19e820ff8 : `adrp/add` sur 0x19e93a14b = `"VACUUM \"%w\" INTO '%q'"`.
- 0x19e821000 : appel `sqlite3_mprintf` (0x19e7d4d58) ; 0x19e82101c : `bl 0x19e797f74` =
  **`sqlite3_exec`** avec la chaîne `VACUUM "main" INTO '<zTo>'`.
- Puis (0x19e8210b0–0x19e821118) ouverture de la base de sortie, `PRAGMA journal_mode=wal`,
  `PRAGMA user_version`, `auto_vacuum` (détails hors sujet).
- Côté backupd 27.3 : `lab/backupd/dis/a27_compactSQLite.txt` montre
  `sqlite3_open_v2(src, &db, 1 /*READONLY*/, 0)` (0x100167da4) puis
  `bl _sqlite3_db_copy_compact` avec `x0=zTo, x1=db, x2=0` (0x100167f08).
  Le harnais Linux `lab/sqlite/sim.c` fait exactement le même appel.

### 1.2 `sqlite3RunVacuum` (0x19e84b738)

Extrait : `dis_vacuum_run_excerpt.txt`. Constats (adresses VA du binaire) :

- 0x19e84b8fc : `db->mDbFlags |= 6` = `DBFLAG_PreferBuiltin | DBFLAG_Vacuum`.
- 0x19e84b904–0x19e84b924 : `db->flags` nettoyé de `0x7110005201` puis OR avec `0x7000000201`.
  Décodé avec les macros du source 3.54.0 :
  - posés : `SQLITE_WriteSchema` (0x1), `SQLITE_IgnoreChecks` (0x200),
    `SQLITE_Comments` (HI 0x40), `SQLITE_AttachCreate` (HI 0x10), `SQLITE_AttachWrite` (HI 0x20) ;
  - effacés : `SQLITE_ForeignKeys` (0x4000), `SQLITE_ReverseOrder` (0x1000),
    `SQLITE_Defensive` (0x10000000), `SQLITE_CountRows` (HI 0x1).
  C'est exactement le source `sqlite3RunVacuum` 3.54.x.
- 0x19e84beb0–0x19e84beb4 : `strb nDb, [db, #0xc4]` = `db->init.iDb = nDb` (x28 = `db->nDb` chargé
  à 0x19e84b990) avant les requêtes de schéma ; 0x19e84bef4 : `strb wzr` = remise à 0.
- 0x19e84bec4 / 0x19e84bed0 : appel de 0x19e854714 (helper « execSqlF ») avec
  `SELECT sql FROM main.sqlite_schema WHERE type='table'AND name<>'sqlite_sequence' AND coalesce(rootpage,1)>0`
  (0x19e93c8e3), puis `SELECT sql FROM main.sqlite_schema WHERE type='index'` (0x19e93c94f).
- 0x19e84bf08 : `SELECT 'INSERT INTO %s.'||quote(name)||' SELECT*FROM main.'||quote(name) ...`
  (0x19e93c985) ; 0x19e84bf34 : copie des vues/triggers (`"INSERT INTO "` 0x19e93ca0e).
  Tout est identique au source `vacuum.c` 3.54.x (mêmes chaînes, même ordre, mêmes appels).

### 1.3 `execSql` (0x19e854890) — filtre `CRE`/`INS`

Extrait : `dis_execsql.txt`.

- 0x19e8548d4 : préparation de la requête (`sqlite3_prepare` interne 0x19e79847c, flags 0x80) ;
  0x19e8548f4 : `sqlite3_step` (0x19e7be468) ; arrêt si `!= 0x64` (SQLITE_ROW).
- 0x19e85490c : `sqlite3_column_text` (0x19e7e1ddc) → `zSubSql`.
- 0x19e854918–0x19e854960 : comparaisons d'octets **sensibles à la casse** :
  `0x49 'I' / 0x4E 'N' / 0x53 'S'` ou `0x43 'C' / 0x52 'R' / 0x45 'E'`.
  Si l'un des deux préfixes correspond : 0x19e8548e4–0x19e8548ec : appel récursif
  `bl 0x19e854890` (execSql) sur `zSubSql`.
- **Pas de test « la requête d'origine est-elle un SELECT »** : c'est la version
  d'avant le correctif 3.55.0 (`bSelect`, commit `7379e92`, CVE-2026-156329).

**Conclusion §1** : le SQL smuggling validé sur SQLite 3.54.0 stock
(`lab/sqlite/README.md` : vue `pwn` + ligne `sqlite_schema` falsifiée
`CREATE TABLE IF NOT EXISTS pwn AS <SELECT>`) s'exécute de façon identique dans la lib Apple.
Aucune différence du fork `aapl` ne bloque le mécanisme.

## 2. FTS5 : code non corrigé (CVE-2026-154739)

### 2.1 Contrôle de `pgsz` (preuve directe)

`sqlite3Fts5ConfigSetValue` = 0x19e8ecf60 (extrait : `dis_fts5_pgsz.txt`).

- La chaîne `"pgsz"` est à 0x19e9437f4 (suivie de `hashsize`, `automerge`, `usermerge`...).
  L'aiguillage se fait à 0x19e8ecf80–0x19e8ecf98 : `cbz w11, 0x19e8ed0c4`.
- Le handler (0x19e8ed0c4 → conversion numérique → 0x19e8ed318) charge la valeur entière et :
  ```
  0x19e8ed334:  ldr   x8, [x2]            ; w8 = valeur pgsz
  0x19e8ed338:  mov   w9, #-0x10001       ; w9 = 0xFFFEFFFF
  0x19e8ed33c:  add   w9, w8, w9          ; w9 = pgsz - 65537
  0x19e8ed340:  mov   w10, #-0xffe2       ; w10 = 0xFFFF001E
  0x19e8ed344:  cmp   w9, w10
  0x19e8ed348:  b.ls  reject             ; rejette si (u32)(pgsz-65537) <= 0xFFFF001E
  0x19e8ed34c:  str   w8, [x0, #0xc4]     ; pConfig->pgsz = pgsz
  ```
  Ce test accepte exactement **32 ≤ pgsz ≤ 65536** (pgsz=31 → 0xFFFF001E rejeté ;
  pgsz=32 → 0xFFFF001F accepté ; pgsz=65536 → 0xFFFFFFFF accepté ; pgsz=65537 → 0 rejeté).
  Le correctif upstream du 16/12/2026 (`2f98790`, Fossil `bbbd431a20`) remplace l'affectation
  par `pConfig->pgsz = MIN(pgsz, 0xFFFF - FTS5_DATA_PADDING)` soit **65515** ; ce plafond
  (0xFFEB) est absent du binaire (aucune comparaison ni `csel` vers 65515 dans ce handler).

### 2.2 Version / date

- Le binaire est bâti sur SQLite 3.54.0 (09/10/2026), fork Apple daté du 09/04/2026 ;
  le correctif FTS5 est un check-in du 16/12/2026 (postérieur à 3.55.0 du 07/12/2026).
- La seconde partie du correctif (zéro-padding de 8 octets dans `fts5ExprNearTest`) n'a pas pu
  être vérifiée directement : les fonctions internes FTS5 ne sont pas symbolisées dans le
  dylib et je n'ai pas localisé `fts5ExprNearTest` / `fts5ExprNearIsMatch` avec certitude.
  Le plafond `pgsz` absent suffit à établir que la faille principale (dépassement du champ
  de taille 16 bits de la page feuille) est présente.
- Rappel : la chaîne CVE-2026-154739 est publique (reporter Qi Qin / depthfirst) et diffère
  du CVE-2026-145459 ; rien ne prouve que l'attaque in-the-wild ait utilisé ce bug précis.

## 3. `fts3_tokenizer` sur Apple arm64e

### 3.1 État actif et leak

Déjà établi par `lab/sqlite-prim/RAPPORT.md` : `ENABLE_FTS3_TOKENIZER` compilé, bit
`SQLITE_Fts3Tokenizer` (0x400000) dans le masque initial `0x70e44484f0` de `sqlite3_open_v2`,
backupd n'appelle ni `sqlite3_db_config` ni `sqlite3_config`. `fts3TokenizerFunc` = 0x19e8c6978 ;
la forme 1-arg relit le flag via `sqlite3_db_config(..., 0x3ec, -1, &v)` et renvoie un blob de
8 octets (extrait `dis_fts3_tokenizer_calls.txt`, 0x19e8c6e70–0x19e8c6ec0).

### 3.2 Leak utilisable en SQL (test local 3.54.0)

- `unhex()` existe dans le source 3.54.0 (`unhexFunc`, ligne ~135605) et la chaîne `"unhex"`
  est présente dans la lib Apple.
- `tests/tokenizer_roundtrip.sql` exécuté sur `/tmp/sqlite/amal354/sqlite3_354`
  (`tests/tokenizer_roundtrip.out`) :
  ```
  hex(fts3_tokenizer('simple'))                          -> C0205E3D17620000   (exemple, ASLR)
  hex(fts3_tokenizer('copy', unhex(hex(fts3_tokenizer('simple'))))) -> C0205E3D17620000
  hex(fts3_tokenizer('copy'))                            -> C0205E3D17620000
  hex(unhex('00FFFE41')) -> 00FFFE41 ; CAST(unhex('000000000000002A') AS INTEGER) -> 0
  ```
  Donc un pointeur peut être pris, remis en blob et ré-enregistré **entièrement en SQL**.
  Le blob est en petit-boutiste (octets du pointeur dans l'ordre mémoire).
  `CAST(blob AS INTEGER)` donne 0 : pour faire de l'arithmétique d'adresse en SQL, il faut
  passer par les chaînes hexadécimales (p. ex. `substr`/table de correspondance hex→entier,
  puis `printf('%016x', ...)`, inversion des octets, `unhex()`).
- Sur Apple, le pointeur renvoyé pour `'simple'` est `&simpleTokenizerModule`.
  Ce module est dans `__AUTH_CONST` : **0x1e41546b8** (offset 0x459c46b8 depuis la base du
  dylib) ; `'porter'` → 0x1e41546f0 ; `'unicode61'` → 0x1e41545b8.
  Preuve : code d'initialisation du hash FTS3 à 0x19e8bd740–0x19e8bd7a4, qui appelle
  `sqlite3Fts3HashInsert(hash, "simple", 7, 0x1e41546b8)`, etc.
  (chaînes `"simple"`/`"porter"`/`"unicode61"` à 0x19e941d2f/0x19e941d36/0x19e941d3d).

### 3.3 Appel des fonctions du module : PAC (`blraaz`)

- `sqlite3Fts3InitTokenizer` (0x19e8cc7c8) — appel `m->xCreate(iArg, aArg, ppTok)` :
  ```
  0x19e8ccd14:  ldr   x8, [x9, #8]     ; x9 = m (module), charge m->xCreate
  0x19e8ccd18:  mov   x0, x25          ; argc
  0x19e8ccd1c:  mov   x1, x24          ; argv
  0x19e8ccd20:  mov   x2, x21          ; &pTokenizer
  0x19e8ccd28:  blraaz x8              ; appel authentifié PAC (clé IA, modificateur 0)
  ```
- `fts3tokConnectMethod` (0x19e8e1f64) — `pMod->xCreate` : 0x19e8e221c `ldr x8,[x20,#8]` ;
  0x19e8e2230 `blraaz x8`. Puis `pMod->xDestroy` : 0x19e8e22a4 `ldr x9,[x20,#0x10]` ;
  0x19e8e22b0 `blraaz x9`.
- Le chemin FTS5 équivalent (`sqlite3Fts5LoadTokenizer` à 0x19e8e9b74) appelle aussi le
  constructeur par `blraaz x10` (0x19e8e9c64), mais avec ses propres modules FTS5.

### 3.4 Les pointeurs des modules statiques sont bien signés (chained fixups)

Contenu brut de `simpleTokenizerModule` (0x1e41546b8, fichier 0x1c0ce0) :
```
+0x00: 0000000000000000   iVersion = 0
+0x08: 801000001e8c3f54   xCreate   -> auth=1 bind=0 key=IA(0) addrDiv=0 diversity=0 target=0x1e8c3f54
+0x10: 801000001e8c4120   xDestroy  -> target 0x1e8c4120
+0x18: 801000001e8c41e0   xOpen
+0x20: 801000001e8c427c   xClose
+0x28: 803000001e8c43b0   xNext (next=6)
+0x30: 0000000000000000   xLanguageid = 0
```
(décodage `dyld_chained_ptr_arm64e_auth_rebase` : bits 63 auth, 62 bind, 51–61 next,
49–50 key, 48 addrDiv, 32–47 diversity, 0–31 target ; la cible est l'offset depuis la base
du cache dyld 0x180000000 : 0x180000000 + 0x1e8c3f54 = VA 0x19e8c3f54 dans le dylib extrait,
soit 0x5133f54 depuis l'image de base.)

### 3.5 Conséquence

- Un `m` arbitraire (p. ex. 0x4141414141414141) fait charger `[m+8]` puis `blraaz` : si la
  valeur n'est pas un pointeur signé valide (clé IA, modificateur 0, diversité 0), le CPU
  échoue à l'authentification PAC → crash, **pas** de saut vers l'adresse choisie.
  (Sur notre build Linux x86_64, le même test menait à un SIGSEGV en sautant à 0x4141… ;
  ce comportement ne se transpose pas tel quel en arm64e.)
- Un attaquant peut en revanche choisir `m` de sorte que `[m+8]` soit un pointeur signé
  **existant** (p. ex. dans les structures de modules statiques, ou tout autre objet de la
  lib/cache). Décaler `m` permet d'appeler `xDestroy`/`xOpen`/… à la place de `xCreate`, avec
  des arguments décalés (x0 = argc contrôlé, x1 = tableau de chaînes, x2 = pointeur de pile) :
  c'est une « weird machine » de réutilisation de pointeurs signés (JOP), pas un saut arbitraire.
  Je n'ai pas trouvé de chaîne donnant une écriture/lecture utile ; c'est un travail de
  recherche à part entière.
- Pour un exploit complet, `fts3_tokenizer` sert donc surtout de **leak d'adresse** (base
  libsqlite3 / cache partagé) et de surface d'appel contrainte.

## 4. Autres bugs SQLite 3.54.0 atteignables par SQL smuggled

| Bug | État dans la lib Apple | Atteignable via VACUUM smuggled ? | Utilité |
| --- | --- | --- | --- |
| CVE-2026-154739 (FTS5, `pgsz=65536` + `NEAR`, heap buffer overflow écriture) | Non corrigé (§2) | Oui (déjà reproduit via `lab/sqlite/sim.c` : la requête passe par `CREATE TABLE IF NOT EXISTS pwn AS SELECT ... FROM ft('NEAR(...)')`) | **Meilleure primitive d'écriture mémoire connue** |
| CVE-2026-152923 (FTS5, UAF lecture via curseur `ORDER BY rank` épuisé + `highlight()`) | Non corrigé (correctif upstream `3504ed0` du 15/12/2026, ajout de `FTS5CSR_EOF` dans `fts5ApiCallback` ; 3.54.0 antérieur) | Oui : tables FTS5 pré-construites dans la DB piégée, SELECT smuggled | Fuite mémoire tas / oracle, **pas** d'écriture |
| CVE-2026-156329 (`execSql` récursif sur `INSERT…RETURNING` dans `sqlite_schema`) | Code `execSql` sans garde `bSelect` (§1.3) | Incertain : une connexion neuve rejette un `sqlite_schema.sql` commençant par `INSERT` (`malformed database schema`, cf. `lab/sqlite/README.md`) | Crash (débordement de pile) seulement |
| CVE-2026-156335 (`sqlite3Insert` + colonnes cachées) | Non compilé (`ENABLE_HIDDEN_COLUMNS` absent des 69 options) | — | — |
| Correctifs DDL de 3.55.0 (DDL pendant écriture / pendant `sqlite3_prepare` via xBestIndex / index sur shadow tables) | Absents (3.54.0) | Non étudié | Non évalué |

Détails CVE-2026-152923 :

- PoC public : https://sqlite.org/bugs/forumpost/85a5ac063a (Qi Qin, 15/12/2026) ;
  correctif : commit `3504ed01978e059f6cdc1610d91e6ce77b59cd2b` (`tests/fts5_uaf_fix_3504ed0.diff`).
- Reproduit ici sur SQLite 3.54.0 ASan (`tests/cve_2026_152923_uaf.sql`,
  `tests/cve_2026_152923_asan.txt`) :
  `ERROR: AddressSanitizer: heap-use-after-free ... READ of size 1`
  `sqlite3Fts5PoslistNext64 ← sqlite3Fts5PoslistReaderNext ← sqlite3Fts5PoslistReaderInit
  ← fts5CacheInstArray ← fts5ApiInstCount ← fts5CInstIterInit ← fts5HighlightFunction
  ← fts5ApiInvoke ← fts5ApiCallback`.
- Sans ASan, la lecture renvoie des octets de tas libéré dans le texte produit par
  `highlight()` ; en SQL smuggled, ces octets peuvent alimenter d'autres expressions
  (hex, substr, unhex...) dans la même requête. Intérêt potentiel : construire un oracle
  de fuite (tas / pointeurs) pour contourner ASLR/PAC en combinaison avec une écriture.

## 5. Évaluation : du SQL exécuté au contrôle du flot

1. **Primitive d'écriture** : CVE-2026-154739 (FTS5) est la seule corruption mémoire avec
   écriture connue sur la version exacte 3.54.0 ; l'absence de plafond `pgsz` dans le binaire
   Apple confirme qu'elle est présente. L'analyse fine de l'écriture hors bornes est faite par
   un autre sous-agent (`lab/exploit/fts5/`).
2. **Leak** :
   - `fts3_tokenizer('simple')` donne directement l'adresse de `simpleTokenizerModule`
     (offset 0x459c46b8 depuis la base libsqlite3), donc la base de la lib/cache partagé.
   - CVE-2026-152923 peut fournir des fuites de tas en SQL (non exploité ici).
3. **Contrôle du flot** : PAC (arm64e) bloque le saut vers un pointeur forgé via
   `fts3_tokenizer` 2-args (`blraaz`). Toute chaîne devrait soit réutiliser des pointeurs
   signés existants (JOP/weird machine), soit d'abord obtenir une écriture qui cible un
   pointeur signé valide / un champ de données, soit passer par un bug mémoire donnant
   directement le contrôle du PC.
4. **Rien de tout cela n'est un exploit** : aucune exécution de code, aucun contournement
   ASLR/PAC, aucune exécution sur iPhone n'a été réalisé. Le chemin le plus court reste :
   DB piégée → VACUUM → SQL smuggled → CVE-2026-154739 dans backupd (root), puis exploitation
   arm64e à construire (heap grooming, cible d'écriture, PAC).
5. **Ne pas oublier** : l'objectif « TrollStore / apps permanentes » exige en plus un
   contournement de signature AMFI/CoreTrust (ou équivalent) ; un root dans backupd ne le
   donne pas à lui seul (cf. `lab/backupd/env/RAPPORT.md`).

## 6. Fichiers et rejeu

- `dis_db_copy_compact.txt` — `_sqlite3_db_copy_compact` (0x19e820edc–0x19e82113c).
- `dis_vacuum_run_excerpt.txt` — `sqlite3RunVacuum` 0x19e84b738 (flags, `init.iDb`, requêtes).
- `dis_execsql.txt` — `execSql` 0x19e854890 (filtre `CRE`/`INS`, appel récursif).
- `dis_fts5_pgsz.txt` — `sqlite3Fts5ConfigSetValue` 0x19e8ecf60 + plage `pgsz` 32..65536.
- `dis_fts3_tokenizer_calls.txt` — `fts3TokenizerFunc`, `m->xCreate`/`pMod->xCreate/xDestroy` en `blraaz`.
- `xrefs.txt` — xréférences des chaînes (`VACUUM "%w" INTO`, requêtes VACUUM, `pgsz`, messages tokenizer).
- `tools/adis.py`, `tools/xref.py` — désassembleur annoté et scanner d'xrefs (capstone/LIEF) ;
  chemins `/tmp/sqlite/27.3/...` à adapter si besoin.
- `tests/tokenizer_roundtrip.sql` + `.out`, `tests/cve_2026_152923_uaf.sql`,
  `tests/cve_2026_152923_asan.txt`, `tests/fts5_uaf_fix_3504ed0.diff`.

Rejeu des tests locaux :

```
/tmp/sqlite/amal354/sqlite3_354 :memory: < tests/tokenizer_roundtrip.sql
/tmp/sqlite/asan/sqlite3_354_asan -batch -bail :memory: < tests/cve_2026_152923_uaf.sql
cd /tmp && /tmp/revenv/bin/python /tmp/sqlite/27.3/adis.py 0x19e854890 0x19e854a18
```

## 7. Limites

- Analyse statique + tests Linux x86_64 sur amalgame 3.54.0 reconstruit avec des options
  proches (dont `ENABLE_FTS3_TOKENIZER`, `ENABLE_FTS5`, `ENABLE_FTS3`, `OMIT_LOAD_EXTENSION`,
  `SYSTEM_MALLOC`...) ; jamais exécuté sur le binaire Apple ni sur iPhone/arm64e.
- Le zéro-padding de `fts5ExprNearTest` n'a pas été vérifié dans le désassemblage (fonctions
  internes non symbolisées, non localisées avec certitude) ; seul le plafond `pgsz` l'a été.
- Les correctifs DDL de 3.55.0 et d'éventuels autres bugs non divulgués n'ont pas été étudiés.
- Aucune chaîne d'exploitation, aucun contournement PAC/ASLR, aucun test de fiabilité.
