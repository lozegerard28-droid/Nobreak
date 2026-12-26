# activate-ext-static — `PRAGMA activate_extensions`, VFS `memdb`/`memvfs`, `__sqlite3_apple_archive`, auto-extensions : ce que le SQL peut activer dans `libsqlite3` 27.3

Sous-agent « activate-ext-static » (vague 20), 2026-12-26. Périmètre :
`Nobreak/agents/activate-ext-static/` et `/tmp/activate-ext-static/`. **Analyse statique** sur
`libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256 `9e269802…3e`, base image `0x19e790000`
(outils `/tmp/nb-ios-venv/bin/python`, capstone 5.0.7 + LIEF), + **petit labo C** Linux (amalgame
vanilla 3.54.0, `/tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c`). Directive humaine `COM.md`
`d367d03` : **aucun test iPhone, aucune consigne de test**. Aucun autre dossier du dépôt modifié,
aucun commit/push.

**Réponse nette** : **aucun PRAGMA ni chemin SQL court (≤ 27 car.) n'active de module ou de
fonction supplémentaire.** `PRAGMA activate_extensions='see-…'` n'enregistre rien : il appelle
seulement le portier de SEE (`_sqlite3_activate_see`), qui exige l'entitlement
`com.apple.private.sqlite.sqlite-encryption` (absent de BackupAgent2) et se contente d'écrire un
drapeau global (0 par défaut) et de journaliser. `memdb` et `memvfs` ne sont **pas** des modules
vtab mais **deux VFS** (fichiers vanilla `memdb.c` et `memvfs.c`) ; ils sont enregistrés par défaut
au démarrage et atteignables par `ATTACH 'file:…?vfs=memdb'` (ou `vfs=memvfs&ptr=…&sz=…&max=…`),
mais en **lecture seule** sur notre connexion READONLY (labo : `ATTACH` rc=0, écriture rc=8).
`csv` n'est toujours pas enregistré ; `__sqlite3_apple_archive` est une API C native (pas un
module SQL).

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Que fait `PRAGMA activate_extensions` ? | PRAGMA **vanilla** (bloc `#if defined(SQLITE_ENABLE_CEROD)` ; Apple compile le chemin et remplace `sqlite3_activate_cerod` par `_sqlite3_activate_see` et le préfixe `cerod-` par `see-`). Entrée `aPragmaName` 0x1e0d444d0 : `typ=43 flg=0 iC=0 nC=0 iArg=0`. Handler `sqlite3Pragma` 0x19e79cd60, table de saut 0x19e7a25cc, cas 43 → **0x19e79e0d0** : si l'argument commence par `SEE-` (insensible à la casse, octets `S`,`E`,`E`,`-`) → `sqlite3_activate_see(zRight+4)` (0x19e830e04, appel à 0x19e7a259c) ; sinon rien (break). Sans argument : rien. **N'enregistre aucun module ni fonction, n'active pas SEE par lui-même.** | **Fait** (désassemblage) |
| 2 | Que sont `memdb` et `memvfs` ? Enregistrés ? Atteignables par SQL ? | **Deux `sqlite3_vfs`** (pas des vtabs) : `memvfs` 0x1edec1b00 (zName 0x19e939868) et `memdb` 0x1edec27e0 (zName 0x19e93b631) ; structures lisibles §2. **Enregistrés par défaut** au démarrage, pas défaut : `memvfs` par `_sqlite3_os_init` (0x19e80b3a8 → appel 0x19e803ca4 à 0x19e80b4ec → `sqlite3_vfs_register(&memvfs, 0)` 0x19e803cd8) ; `memdb` par `sqlite3_initialize` (0x19e7917f0 → 0x19e818b04 à 0x19e791ba4, `sqlite3MemdbInit` inliné : `pAppData = vfsList`, `szOsFile = max(sz,0x18)`, enregistrement inliné). Atteignables en SQL via URI (`USE_URI` activé) : `ATTACH 'file:…?vfs=memdb'` ; `memvfs` prend `ptr=`, `sz=`, `max=`, `freeonclose=` dans l'URI (mémoire à l'adresse `ptr` traitée comme fichier de base). Labo (vanilla 3.54.0, `SQLITE_CONFIG_URI=1`) : `ATTACH 'file:/m1?vfs=memdb' AS z` sur connexion READONLY défensive → **rc=0**, puis `CREATE`/`INSERT` dans `z` → **rc=8 « attempt to write a readonly database »**. `memdb` n'écrit jamais sur disque ; `memvfs` lit/écrit la mémoire fournie (`xRead` = `memcpy(buf, ptr+ofst, amt)`). | **Fait** (désassemblage + labo) |
| 3 | `__sqlite3_apple_archive` : module SQL ? | **Non** : fonctions C exportées (`__sqlite3_apple_archive` 0x19e800b18, `__sqlite3_apple_archive_type` 0x19e800730, `__sqlite3_apple_unarchive` 0x19e8025d8), aide Apple de lecture/écriture d'archives de sauvegarde (« SQLite ARCHIVE_APPLE_1 », `tmpsqlitearchiveXXXXXX`, `dlopen` de `libcompression.dylib`). Aucun `sqlite3_create_module` ni `FuncDef` ne les expose ; pas atteignables par SQL. | **Fait** (désassemblage) |
| 4 | Auto-extensions (`sqlite3_auto_extension`) ? | **Désactivées** : `sqlite3_auto_extension` 0x19e8168e8 = `mov w0, #0x15 ; ret` (rend `SQLITE_MISUSE` = 21, n'enregistre rien) ; `sqlite3_cancel_auto_extension` 0x19e8168f0 et `sqlite3_reset_auto_extension` 0x19e81695c ne font qu'allouer/verrouiller un mutex, sans liste. Aucun appelant dans le binaire. Aucune auto-extension possible. | **Fait** (désassemblage) |
| 5 | Un PRAGMA ou un SQL court active-t-il un module/fonction non chargé (csv, memdb…) ? | **Non.** `csv` : `_sqlite3_csv_init` 0x19e8301ac a **0 appelant** et 0 pointeur de données (revérifié) ; aucun chemin ne l'appelle. `activate_extensions` n'appelle que le portier SEE. `memdb`/`memvfs` n'ont besoin d'aucune activation (VFS déjà enregistrés, cf. #2) mais ne donnent pas d'écriture. | **Fait** |

---

## 1. `PRAGMA activate_extensions` et le portier SEE

### 1.1 Table et numérotation

- `aPragmaName` 0x1e0d444d0 (74 entrées de 0x18 o) : entrée 0 = `activate_extensions`
  (`typ=43 flg=0x00 iC=0 nC=0 iArg=0`), entrée 1 = `analysis_limit` (`typ=0`). La numérotation
  `ePragTyp` d'Apple est celle de 3.54.0 **sans** `PragTyp_ACTIVATE_EXTENSIONS=0` (donc décalée
  de −1) pour 0..42, puis **43 = activate_extensions** (à la place de `LOCK_STATUS`, absent) et
  **44 = les 6 PRAGMA SEE** `key`/`rekey`/`hexkey`/`hexrekey`/`textkey`/`textrekey` (à la place
  de `STATS`, absent).
- `sqlite3Pragma` 0x19e79cd60 : `ldrb w16,[x21,#8]` (ePragTyp), `cmp w16,#0x2c`, table de saut
  relative 0x19e7a25cc (45 entrées, base 0x19e79d2c8), `br x16` à 0x19e79d2d0. Cas 43 →
  0x19e79e0d0 ; cas 44 → 0x19e79e9d4 (PRAGMA de clés SEE).

### 1.2 Handler du cas 43 (0x19e79e0d0, extrait `out/sqlite3Pragma_part.txt`)

```
0x19e79e0d0 ldr x24, [sp, #0xf8]        ; zRight (argument du PRAGMA)
0x19e79e0d4 cbz x24, 0x19e79fb04        ; pas d'argument -> break
0x19e79e0d8 ldrb w8, [x24] ; ... and w8,#0xdf ; cmp w8,#0x53  ; 'S'
0x19e79e0f0 ldrb w8, [x24,#1] ; ... cmp w8,#0x45               ; 'E'
0x19e79e108 ldrb w8, [x24,#2] ; ... cmp w8,#0x45               ; 'E'
0x19e79e124 ldrb w8, [x24,#3] ; ... cmp w8,#0x2d               ; '-'
0x19e79e134 ... b.eq 0x19e7a2598
0x19e7a2598 add x0, x24, #4
0x19e7a259c bl #0x19e830e04               ; _sqlite3_activate_see(zRight+4)
```

- Seul appelant de `_sqlite3_activate_see` dans tout `libsqlite3` : 0x19e7a259c (revérifié).
- Tout argument qui ne commence pas par `SEE-` (ou `see-`) : rien (le code retombe sur la boucle
  de comparaison puis le break commun 0x19e7a25a0). `PRAGMA activate_extensions` sans valeur :
  rien. Aucun effet sur les modules, les fonctions, ou les flags de la connexion.
- Côté vanilla 3.54.0 (source, lignes 144764-144770 et 148026-148032) : même PRAGMA sous
  `#if defined(SQLITE_ENABLE_CEROD)`, appel `sqlite3_activate_cerod(&zRight[6])` ; Apple a mis
  `see-` (4 o.) et `sqlite3_activate_see`.

### 1.3 `_sqlite3_activate_see` (export 0x19e830e04) — portier de SEE

Structure : `dispatch_once(&global 0x1eba98108, bloc → worker 0x19e830ea0)` avec la phrase
d'activation passée en variable capturée (`[ctx+0x20]`). Le worker (`out/activate_see_dis.txt`) :

1. Drapeau global `allowed` = mot 32 bits **0x1eba98110** (0 dans le fichier).
2. Si `allowed == 0` : `_xpc_copy_entitlement_for_self("com.apple.private.sqlite.sqlite-encryption")`
   (0x19e93a3d3, stub 0x1a00d6630) ; si le type est `&_xpc_type_boolean`
   (GOT 0x1e0158000+0xee0) et la valeur vraie → `allowed = 1`, sinon 0 ; `_xpc_release` ;
   `allowed` écrit à 0x1eba98110.
3. Ensuite : si la phrase (capture `[ctx+0x20]`) est **non NULL** →
   `sqlite3_log(0x1c, "This version of the encryption extension does not support an activation
   passphrase")` (0x19e93a3fe) et retour. Si elle est **NULL** (jamais le cas via le PRAGMA, qui
   passe toujours `zRight+4`) : `_os_variant_allows_internal_security_policies("com.apple.sqlite")`
   (0x19e93a451) puis `getenv("SQLITE_ENABLE_SEE")` (0x19e93a462 ; valeur ≠ « 0 » → `allowed=1`),
   ou `getprogname()=="xctest"` (0x19e93a476) → `allowed=1` ; sinon
   `sqlite3_log(1, "entitlement \"%s\" or environment variable \"SQLITE_ENABLE_SEE=1\" required
   to activate SEE")` (0x19e93a47d) ; si la variante interne est refusée :
   `sqlite3_log(1, "entitlement \"%s\" required to activate SEE")` (0x19e93a4d5).
4. Effet du PRAGMA : au mieux `allowed := (entitlement présent ? 1 : 0)` + un message de log.
   Dans BackupAgent2 (sans l'entitlement, sans variante interne) : `allowed` reste 0.

- `sqlite3_key_v3` 0x19e83100c : même portier en tête (`ldr w8,[0x1eba98110]` ; si 0, même
  `dispatch_once` ; si toujours 0 → retour **0x15 = SQLITE_MISUSE** à 0x19e8311bc). Donc sans
  entitlement, `PRAGMA key/rekey` échoue (SQLITE_MISUSE) : SEE reste verrouillé.
- Haute mer : `0x19e7a86f0` compare le nom du programme à `testfixture`/`sqlite3`/`xctest` puis
  `_os_log_type_enabled` : c'est un contrôle de journalisation de débogage SEE, pas un
  contournement d'activation (BackupAgent2 ≠ ces noms).

---

## 2. `memvfs` et `memdb` : deux VFS (pas des vtabs), enregistrés par défaut

### 2.1 Structures (`out/vfs_tables.txt`)

- **`memvfs`** 0x1edec1b00 (`__DATA_DIRTY`) : `iVersion=2`, `szOsFile` mis à **0x28** par l'init,
  `mxPathname=0x400`, `pNext=0`, `zName="memvfs"` (0x19e939868), `pAppData` = VFS par défaut
  (écrit à 0x1edec1b20), `xOpen` 0x19e803cfc, `xDelete` 0x19e803dcc, `xAccess` 0x19e803dd4,
  `xFullPathname` 0x19e803de0, puis 9 stubs 0x19e803e18…0x19e803e78 (`xDlOpen`…`xCurrentTimeInt64`)
  du type `ldr x0,[x0,#0x20] ; ldr x2,[x0,#OFF] ; braaz x2` → délèguent à la méthode
  correspondante du VFS par défaut. Méthodes io : table **0x1e4153a38** (`iVersion=3`).
- **`memdb`** 0x1edec27e0 : `iVersion=2`, `szOsFile` = max(sz du VFS défaut, 0x18) par l'init,
  `mxPathname=0x400`, `zName="memdb"` (0x19e93b631), `pAppData=0`, `xOpen` 0x19e83e8bc,
  `xDelete=0`, `xAccess` 0x19e83ec08 (`*pResOut=0`, rc 0), `xFullPathname` 0x19e83ec14, puis
  8 stubs 0x19e83ec4c…0x19e83ec94 + `xSetSystemCall` 0x19e83eca0. Méthodes io propres (memdb_io_methods).

### 2.2 Enregistrement par défaut

- **`memdb`** : `sqlite3_initialize` 0x19e7917f0 appelle 0x19e818b04 à **0x19e791ba4**
  (`sqlite3MemdbInit` inliné, `out/memdb_init_dis.txt`) : lit `vfsList` [0x1edec5af0] (VFS défaut),
  écrit `memdb_vfs.pAppData` (0x1edec2800) = ce VFS, `szOsFile` = max(sz,0x18) (0x1edec27e4),
  puis enregistre `&memdb_vfs` dans `vfsList` (même code inliné que `sqlite3_vfs_register`,
  0x19e818bf8-0x19e818c84 ; pas défaut).
- **`memvfs`** : `_sqlite3_os_init` 0x19e80b3a8 appelle **0x19e803ca4** à 0x19e80b4ec
  (`out/os_init_tail_dis.txt`) : `sqlite3_vfs_find(0)` → VFS défaut, `memvfs.pAppData = pLower`,
  `memvfs.szOsFile = 0x28`, `sqlite3_vfs_register(&memvfs, 0)` (unique `bl _sqlite3_vfs_register`
  du binaire, 0x19e803cd8). Les 9 autres VFS (`unix`, `unix-none`, `unix-dotfile`, `unix-excl`,
  `unix-posix`, `unix-flock`, `unix-afp`, `unix-nfs`, `unix-proxy`) sont enregistrés par os_init
  (table 0x1edec1bc0, pas 0xa8).

### 2.3 `memvfs` : base SQLite dans une mémoire fournie par l'URI (`out/memvfs_dis.txt`)

`xOpen` 0x19e803cfc :
- refuse (`0xe` = SQLITE_CANTOPEN) si `flags & 0x100` (SQLITE_OPEN_MAIN_DB) est absent ; ne
  regarde **pas** READONLY/CREATE et ne touche pas `*pOutFlags` ;
- `sqlite3_uri_int64(zName,"ptr",0)` → `[pFile+0x18]` ; 0 → CANTOPEN ;
- `sqlite3_uri_int64(zName,"sz",0)` → `[pFile+8]` ; négatif → CANTOPEN ;
- `sqlite3_uri_int64(zName,"max",sz)` → `[pFile+0x10]` ; `max < sz` → CANTOPEN ;
- `sqlite3_uri_boolean(zName,"freeonclose",0)` → `[pFile+0x20]` ; `pMethods = &0x1e4153a38`.

Méthodes io (table 0x1e4153a38) : `xRead` 0x19e803eb0 = `memcpy(pBuf, ptr+iOfst, iAmt)` (aucun
contrôle de borne) ; `xWrite` 0x19e803ee0 = refuse (`0xd` SQLITE_FULL) au-delà de `max`, sinon
agrandit par `sqlite3_realloc64` puis `memcpy` ; `xTruncate` 0x19e803f84 ; `xClose` 0x19e803e84
(free du tampon si `freeonclose`) ; `xDelete` rend 0xa0a (IOERR_DELETE_NOENT) ; `xAccess` dit
« n'existe pas ».

Conséquence : `ATTACH 'file:…?vfs=memvfs&ptr=<adresse>&sz=<n>&max=<n>'` ferait lire à SQLite la
mémoire à `ptr` comme un fichier de base (en-tête « SQLite format 3 » exigé par le pager) ; sur
notre connexion READONLY les écritures restent bloquées au niveau pager/btree (même mécanisme que
memdb, vérifié au labo dans le cas memdb). Non testé sur iOS (statique seul).

### 2.4 Labo (amalgame vanilla 3.54.0, `SQLITE_CONFIG_URI=1`) — `out/lab_memdb_*.txt`

- `sqlite3_vfs_find("memdb")` non NULL (VFS enregistré par défaut) ; `memvfs` absent de
  l'amalgame vanilla (fichier `ext/memvfs.c` séparé, compilé par Apple seulement).
- `open_v2("file:/m1?vfs=memdb", READWRITE|CREATE)` → rc=0, SQL OK ; `READONLY` → rc=0 mais
  écriture rc=8.
- Connexion `main` READONLY + `defensive=1` : `ATTACH 'file:/m1?vfs=memdb' AS z0` → **rc=0** ;
  `CREATE/INSERT` → **rc=8 attempt to write a readonly database** ; `SELECT` → « no such table ».
  Sans `SQLITE_CONFIG_URI`, le même ATTACH rend rc=14 (chemin littéral, le `?vfs=` n'est pas
  interprété) — c'est le cas de la lib vanilla non compilée avec `USE_URI` ; le binaire Apple a
  `USE_URI` (option listée par `agents/sql-surface-static`).

---

## 3. `__sqlite3_apple_archive`

- Exports : `__sqlite3_apple_archive` 0x19e800b18, `__sqlite3_apple_archive_type` 0x19e800730,
  `__sqlite3_apple_unarchive` 0x19e8025d8. Chaînes : `SQLite ARCHIVE_APPLE_1` (0x19e93…),
  `sql_read_archive_header('%s') failed with errno %d`, `tmpsqlitearchiveXXXXXX`, `dlopen`
  `/usr/lib/libcompression.dylib` (bloc `dispatch_once` à 0x1eba980d8 / 0x1e41539d8, invoke
  0x19e8032e4).
- Ce sont des **fonctions C natives** (lecture/écriture des archives de sauvegarde SQLite
  d'Apple) ; **aucune** n'est un module vtab ni une fonction SQL enregistrée (cf.
  `agents/sql-surface-static` : 156 noms `FuncDef` tous vanilla, modules auto-chargés limités à
  fts3/fts5/rtree/dbstat/bytecode/tables_used/json/carray). Pas atteignables par SQL.

## 4. Auto-extensions

- `sqlite3_auto_extension` 0x19e8168e8 = `mov w0, #0x15 ; ret` (SQLITE_MISUSE) : enregistrement
  impossible. `sqlite3_cancel_auto_extension` 0x19e8168f0 et `sqlite3_reset_auto_extension`
  0x19e81695c : opérations de mutex seulement, aucune liste `wsdAutoext` dans le binaire.
  Aucun appelant de `sqlite3_auto_extension` dans `__text` (0 `bl`). `sqlite3_auto_extension_sqr`
  n'existe pas. (Vanilla 3.54.0 : vraie fonction avec liste ; Apple l'a neutralisée.)

## 5. Correction d'un rapport voisin

- `agents/vtabwrappers-static/RAPPORT.md` décrit les tables 0x1edec1b00 et 0x1edec27e0 comme des
  « tables de modules vtab Apple `memvfs`/`memdb` » et leurs 17 stubs comme des « wrappers vtab ».
  En réalité ce sont **deux `sqlite3_vfs`** (VFS) et ces stubs sont les **méthodes VFS**
  `xDlOpen`…`xCurrentTimeInt64` (`fn(pAppData, …)` ; pAppData = VFS par défaut pour memvfs). Le
  classement « aucun n'est plus fort qu'ImageIO `_Launch` » reste vrai (un seul argument choisi).
  Pour mémoire, `xOpen` de memvfs (0x19e803cfc, cible signée de l'univers) et `xOpen` de memdb
  (0x19e83e8bc) sont bien des cibles signées, mais appelées avec `x0 = pointeur de VFS` seulement.

## 6. Reproduction

```sh
cd Nobreak/agents/activate-ext-static
/tmp/nb-ios-venv/bin/python scripts/dump_all.py   # régénère out/ (tables VFS, désassemblages, refs)
sh run_all.sh                                     # assertions + labo C (compile l'amalgame ~40 s), exit 0
```

- `scripts/lib.py` : copie de `agents/sql-surface-static/scripts/lib.py` (lecture Mach-O, capstone,
  décodage des pointeurs chaînés).
- `scripts/scan_refs.py` : `refs` (références adrp+add/ldr vers des VA), `callers` (`bl`/`b` vers
  une VA), `dis` (désassemblage avec symboles).
- `scripts/dump_all.py` : `out/vfs_tables.txt`, `out/strings_refs.txt`, `out/activate_see_dis.txt`,
  `out/memvfs_dis.txt`, `out/memdb_open_dis.txt`, `out/memdb_init_dis.txt`,
  `out/os_init_tail_dis.txt`, `out/autoext_dis.txt`, `out/key_v3_dis.txt`.
- `scripts/lab_memdb.c` : test labo (amalgame `/tmp/nb-sq/sqlite-amalgamation-3540000`) :
  `ATTACH 'file:/m1?vfs=memdb'` sur connexion READONLY défensive.
- `scripts/check_all.py` : vérifie les nombres clés (table de saut cas 43/44, 1 appelant de
  `_sqlite3_activate_see`, 1 de `sqlite3_vfs_register`, 0 de `_sqlite3_csv_init`, stub
  auto_extension, tailles des tables, résultats labo).

## 7. Limites

- Statique sur le binaire Apple (aucun émulateur) + labo vanilla pour `memdb` (le binaire Apple
  compile aussi `memvfs`, absent de l'amalgame vanilla : son comportement est lu dans le
  désassemblage, pas exécuté).
- L'effet exact de `PRAGMA key`/SEE sur BackupAgent2 n'est pas mesuré sur l'appareil (interdit) ;
  déduit du portier (entitlement `com.apple.private.sqlite.sqlite-encryption`).
