# ios-sqlite — binaires iOS 27.3 (libsqlite3 arm64e, BackupAgent2) et hypothèses d'exploitation vérifiées

Sous-agent « ios-sqlite », 2026-12-23. Périmètre : `Nobreak/agents/ios-sqlite/` (nouveau dossier) et
`/tmp/ios-sqlite/` (scratch). Aucun autre fichier du dépôt modifié, aucun commit/push, aucun appareil.

Statut : **statique uniquement** (extraction depuis l'IPSW officiel + désassemblage arm64e avec
capstone/LIEF). Aucune exécution sur iPhone, aucun test dynamique du tas.

---

## 0. Résumé

| Question | Réponse | Confiance |
| --- | --- | --- |
| Peut-on obtenir le vrai `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69) ? | **Oui** : extrait directement de l'IPSW officiel iPhone14,2 via `ipsw dyld extract <URL> /usr/lib/libsqlite3.dylib --arch arm64e` (lecture par ranges HTTP, pas de téléchargement de l'IPSW). 1 937 408 o, sha256 `9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, UUID `185a1599-2ef6-3d94-a868-5f85d29b6065`, SQLite **3.54.0** (fork `aapl`, source id `2026-04-09 12:25:13 8fa8248e…aapl`). | ÉLEVÉE |
| Identique en 27.3.1 ? | **Oui, octet pour octet** (même sha256, extrait séparément). En 27.4 bêta 1 : même taille, même version/source id, sha différent (base décalée de +0x1000000) — non analysé. | ÉLEVÉE |
| Le chemin VACUUM + SQL smuggled est-il dans le binaire Apple ? | Oui : `_sqlite3_db_copy_compact` 0x19e820edc construit `VACUUM "%w" INTO '%q'` et appelle `sqlite3_exec` ; `sqlite3RunVacuum` 0x19e84b738 et `execSql` 0x19e854890 (adresses du rapport `lab/exploit/apple`, cohérentes avec ce binaire). | ÉLEVÉE |
| CVE-2026-154740 (FTS5, memcpy 272 o) est-il dans le code arm64e exécuté ? | **Oui** : `fts5SetupPrefixIter` 0x19e8f76d8 → `fts5MergePrefixLists` **0x19e90345c** ; le `memcpy` non borné (stub externe 0x1a00cf690) est appelé 3 fois, dont le site vulnérable 0x19e90390c (`fts5BufferSafeAppendBlob(&out, pI->aPoslist, pI->nPoslist+pI->nSize)`). Le source id est antérieur au correctif (Fossil `89c3edfb3a`, commit `2e21a28e`, après 3.55.0). | ÉLEVÉE |
| **Nouveau : comment alloue-t-il ?** | **`sqlite3MemMalloc` 0x19e792350 = `malloc_type_zone_malloc(zone, nByte, 0x1898841e)`, sans en-tête de 8 octets et sans marge** (`SQLITE_MALLOCSIZE` + zone par défaut, multi-cœur). La conclusion antérieure « malloc(2^k+8) → 8 octets de marge » (rapports `fts5-exploitability`, `sqlite-stronger`) **ne s'applique pas** à ce binaire : un tampon FTS5 de 16 384 o est alloué sur 16 384 o exactement. | ÉLEVÉE |
| BackupAgent2 (sauvegarde locale) compacte-t-il vraiment ? | **Oui** : `+[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]` 0x100075e4c appelle `_sqlite3_open_v2(path, &db, 1 /*READONLY*/, NULL)` puis `_sqlite3_db_copy_compact(toPath, db, 0)`. Chemin : `-[MBDriveBackupEngine fileHandleWithPath:flags:mode:error:]` 0x10001d898 → `_compactSQLiteDatabaseAtPath:file:error:` 0x10001d6bc → `compactSQLiteDatabaseAtPath:toPath:error:` (0x10001d7bc). | ÉLEVÉE |
| Combien de bases par processus ? | **Toutes les bases SQLite de la sauvegarde**, dans **un seul processus BackupAgent2 one-shot** (`/usr/libexec/BackupAgent2 --lockdown --oneshot -v`, root, service `com.apple.lockdown.mobilebackup2`). Les lots d'upload peuvent être concurrents (`dispatch_group`, `concurrentUploadBatchCount`), donc plusieurs compactions peuvent se chevaucher. Ordre non garanti (parcours domaines/dossiers). | ÉLEVÉE sur le processus unique ; MOYENNE sur le parallélisme effectif (dépend des réglages) |

**Ce que ça change pour l'exploitation** (détail § 4) :

1. Le débordement de 272 o n'est plus « absorbé par 8 octets de marge » : `out.p` est un
   `malloc(16384)` (zone par défaut) et l'écriture commence à `out.p + out.n` au-delà de la fin.
2. La même ASLR (slide) vaut pour toutes les bases compactées dans le même BackupAgent2 ; mais le
   processus est one-shot et le résultat n'est lisible par l'hôte qu'après l'upload → pas de
   boucle de rétroaction évidente dans la même session (hypothèse à creuser).
3. Les pointeurs de fonction FTS5 (`xMerge`, `xAppend`) sont signés (`paciza`) avant stockage et
   appelés indirectement ; un pointeur forgé naïf ne passe pas (PAC).
4. Reste à faire : tracé du tas réel (libmalloc + BackupAgent2 + VACUUM), choix de l'objet voisin,
   et primitive de fuite utilisable dans la même exécution.

---

## 1. Obtention de `libsqlite3.dylib` (27.3 / 24C69)

Script reproductible : `extract_libsqlite3.sh` (télécharge `ipsw` v3.1.763 si absent, puis) :

```sh
/tmp/ios-sqlite/bin/ipsw dyld extract \
  "https://updates.cdn-apple.com/2026FallFCS/a78b8702-7658-49ec-a510-29b8e47ba505/iPhone14,2_27.3_24C69_Restore.ipsw" \
  /usr/lib/libsqlite3.dylib --arch arm64e -o /tmp/ios-sqlite/out
```

- Durée ~1 min ; aucune écriture disque de l'IPSW (lecture par ranges HTTP dans le `.dmg.aea` /
  le dyld shared cache). Le binaire est dans **`/tmp/ios-sqlite/out/libsqlite3.dylib`** (non
  versionné dans le dépôt : binaire Apple ; le script permet de le régénérer).
- Taille 1 937 408 o ; sha256 `9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`
  (identique au hash cité dans `docs/mobilebackup.md` / `lab/exploit/apple/RAPPORT.md`).
- Mach-O 64-bit arm64e (caps PAC00), `LC_ID_DYLIB` `/usr/lib/libsqlite3.dylib` (408.0.0),
  `LC_BUILD_VERSION` iOS min 27.3.0 / SDK 27.3.0, lie seulement `/usr/lib/libSystem.B.dylib`.
  Segments : `__TEXT.__text` VA `0x19e790998` (1 703 952 o), base image `0x19e790000`.
  UUID : `185a1599-2ef6-3d94-a868-5f85d29b6065`.
- Chaînes de version : `3.54.0` et
  `2026-04-09 12:25:13 8fa8248e303219400c646a885e36dfc52eae33d83f4412e3f369b2be5373aapl`.
- Pour comparaison (même commande, autres URL de `lab/scripts/fetch_13pro_parts.py`) :
  - 27.3.1 (24C101) : `out-2731/libsqlite3.dylib`, taille identique, **sha256 identique**
    `9e269802…` → aucun changement entre 27.3 et 27.3.1 (indépendamment du rapport `sqlite-apple`).
  - 27.4 bêta 1 (24D5036h) : `out-274b1/libsqlite3.dylib`, même taille, même version/source id,
    sha256 `295169d005c04416d558303aa5d52537270c21231a058fda1de53b45f5f08895` ; `__TEXT.__text`
    commence à `0x19f292998` (base +0x1000000). Non analysé (hors cible) : un diff octet par octet
    n'est pas interprétable sans normaliser les adresses PC-relatives.

Outils : `ipsw` v3.1.763, venv `/tmp/ios-sqlite-venv` (`lief` 1.0.0, `capstone` 5.0.7). Le dépôt
`sqlite-amalgamation-3540000` (source de référence) est dans `/tmp/ios-sqlite/sqlite-amalgamation-3540000/`.

---

## 2. libsqlite3.dylib 27.3 — ce que dit le code arm64e

### 2.1 Compile options observées (chaînes `sqlite3_compileoption_used`)

`SYSTEM_MALLOC`, `DEFAULT_LOOKASIDE=1200,40`, `THREADSAFE=2`, `DQS=3`,
`MALLOC_SOFT_LIMIT=1024`, `MAX_PAGE_SIZE=65536`, `MAX_PAGE_COUNT=1073741823`,
`MAX_EXPR_DEPTH=1000`, `MAX_ATTACHED=10`, `OMIT_LOAD_EXTENSION`, `ENABLE_FTS3`,
`ENABLE_FTS3_PARENTHESIS`, `ENABLE_FTS3_TOKENIZER`, `ENABLE_FTS4`, `ENABLE_FTS5`,
`ENABLE_RTREE`, `ENABLE_DBSTAT_VTAB`, `ENABLE_MATH_FUNCTIONS`, `ENABLE_NORMALIZE`,
`ENABLE_PERCENTILE`, `ENABLE_SESSION`, `ENABLE_SNAPSHOT`, `ENABLE_CARRAY`,
`ENABLE_BYTECODE_VTAB`, `ENABLE_COLUMN_METADATA`, `ENABLE_PREUPDATE_HOOK`,
`ENABLE_STMT_SCANSTATUS`, `ENABLE_UNKNOWN_SQL_FUNCTION`, `ENABLE_UPDATE_DELETE_LIMIT`.

(Chaîne Apple supplémentaire : `SQLITE_MALLOC_ZONE`, voir § 2.4.)

### 2.2 Chaîne VACUUM / SQL smuggling (adresses VA, image base 0x19e790000)

| Élément | Adresse | Vérification |
| --- | --- | --- |
| `_sqlite3_db_copy_compact` (export) | 0x19e820edc | 0x19e820ff8 : chaîne `VACUUM "%w" INTO '%q'` (VA 0x19e93a14b) ; appel `sqlite3MPrintf`/`sqlite3_exec` (0x19e797f74) à 0x19e82101c. Extrait : `disasm/libsqlite3_db_copy_compact_excerpt.txt` |
| `sqlite3RunVacuum` | 0x19e84b738 | repris de `lab/exploit/apple/RAPPORT.md` (mêmes hash/offsets) |
| `execSql` | 0x19e854890 | idem |
| `fts3TokenizerFunc` | 0x19e8c6978 | **revérifié** : référence la chaîne `fts3_tokenizer requires bound parameters` (VA 0x19e9427b5) en 0x19e8c6e1c. 1 argument = fuite de pointeur ; 2 arguments = appel via `blraaz` (cf. rapport `sqlite-apple`) |

Conclusion : le primitif validé sur l'appareil (Test B) s'exécute dans ce binaire ; les adresses
du chemin de compaction sont conformes à l'analyse Linux.

### 2.3 FTS5 : `fts5SetupPrefixIter` et `fts5MergePrefixLists` (CVE-2026-154740)

**Localisation.** `fts5SetupPrefixIter` = **0x19e8f76d8** (fin 0x19e8fa258). Extrait
`disasm/libsqlite3_fts5SetupPrefixIter_excerpt.txt` :

```text
0x19e8f9500: b.ne #0x19e8f9528                  ; branche detail != none
0x19e8f9528: mov w8, #0xf                       ; s.nMerge = 15 (FTS5_MERGE_NLIST-1)
0x19e8f952c: mov w22, #0x78                     ; s.nBuf = 120 (= 15*8)
0x19e8f9538..40: adrp/add x16 -> 0x19e904204 ; paciza x16   ; xAppend = fts5AppendPoslist
0x19e8f9548..50: adrp/add x16 -> 0x19e90345c ; paciza x16   ; xMerge = fts5MergePrefixLists
0x19e8f9558: stp x16, x8, [x29, #-0xb0]        ; PrefixSetupCtx{xMerge, xAppend}
```

- Branche `detail=none` (0x19e8f9504–0x19e8f9524) : `xMerge` = 0x19e903360, `xAppend` = 0x19e902fd4
  (`fts5MergeRowidLists` / `fts5AppendRowid`), également signés par `paciza`.
- Les pointeurs stockés sont donc **signés PAC** (`paciza`) ; l'appel indirect se fait par
  `blraaz` (authentification) — un débordement qui réécrit un tel pointeur avec une valeur forgée
  ne passe pas ; il faut viser des pointeurs de **données** (non signés) ou réutiliser un pointeur
  signé valide.

**`fts5MergePrefixLists` = 0x19e90345c** (fin 0x19e904204 ; 0x470 o de pile ; 875 instructions).
Extrait complet : `disasm/libsqlite3_fts5MergePrefixLists_0x19e90345c.txt`. Points vérifiés :

| Élément source (3.54.0) | Code arm64e |
| --- | --- |
| `memset(aMerger, 0, (nBuf+1)*64)` | 0x19e9034a0–0x19e9034b8 : `add w26, w2, #1 ; sbfiz x2, x26, #6 ; mov w3, #0x400 ; bl 0x1a00dd6e0` (`__memset_chk`, 4e argument = 0x400 = taille du tableau `aMerger[16]` sur la pile) |
| `nOut += p1->n + 9 + 10*nBuf` | 0x19e903738–0x19e903744 : `mov w8,#0xa ; madd w8,w21,w8,w9 ; add w8,w8,w20 ; adds w8,w8,#9` |
| `sqlite3Fts5BufferSize(&p->rc,&out,nOut)` (boucle `nNew = 64; nNew *= 2`) | 0x19e90374c–0x19e90375c : `mov w9,#0x40 ; lsl x9,x9,#1 ; cmp` ; puis `sqlite3_initialize` (0x19e7917f0) et `sqlite3Realloc` (0x19e807528) avec pointeur NULL → allocation initiale de `out` (puissance de 2 ≥ nOut) |
| `fts5BufferSafeAppendBlob(&out, pI->aPoslist, pI->nPoslist+pI->nSize)` (branche « copie simple ») | **0x19e9038fc–0x19e90390c** : `x0 = out.p + out.n` (`x22 + w20`), `x1 = pI->aPoslist` (`[x19,#0x10]`), `x2 = nPoslist + nSize` (`ldpsw [x19,#0x18] ; add`), **`bl 0x1a00cf690`** |
| `assert(tmp.n+nTail <= …)` / `assert(nSpace >= n)` | **absents** (compilés hors, NDEBUG) : aucune comparaison de capacité avant les copies |
| `fts5BufferSafeAppendBlob(&out, tmp.p, tmp.n)` + queue | 0x19e903e98–0x19e903ed4 : varints écrits en place (`strb`), puis `bl 0x1a00cf690` à 0x19e903ea8 et 0x19e903ed0 |
| `memset(&out.p[out.n], 0, 8)` (FTS5_DATA_ZERO_PADDING) | 0x19e904188 : `str xzr, [x22, w23, sxtw]` (écriture de 8 zéros à `out.p+out.n`, sans contrôle) |
| `FTS5_CORRUPT_IDX(p)` (2 sites) | 0x19e90402c–0x19e904048 et 0x19e9041d0–0x19e9041f8 : `mov w8,#0x10b ; str w8,[x28,#0x3c]` + chaîne `fts5: corruption in table "%s"` (0x19e943a6e) + `bl 0x19e8eaeb0` |

- **`0x1a00cf690`** est un stub externe (îlot de stubs du dyld shared cache, hors dylib). Il est
  appelé avec 3 arguments (dst, src, len) aux 3 emplacements de `fts5BufferSafeAppendBlob`
  (0x19e90390c, 0x19e903ea8, 0x19e903ed0) → **`memcpy`** (3 arguments, aucun x3 chargé ; déduction
  par sémantique, le nom du symbole n'est pas résolu depuis le DSC). Les autres stubs visibles :
  0x1a00dd6e0 = `__memset_chk` pour `aMerger` (x3 = 0x400, taille du tableau), 0x1a00cf0f0 =
  `__stack_chk_fail` (atteint si le cookie de pile diffère).
- La copie vulnérable de 272 o (PoC q7) est donc **le même `memcpy` de 272 o** que sous ASan
  Linux ; ici la région source du tampon `out` est un `malloc(16384)` **sans en-tête SQLite**
  (voir § 2.4) : l'écriture hors bornes commence à `out.p + out.n` et déborde de 272 o au-delà de
  la fin de l'allocation.

### 2.4 Allocateur mémoire — **correction importante par rapport aux rapports antérieurs**

Le binaire Apple compile la variante `__APPLE__` de `mem1.c` (upstream 3.54.0, lignes
28300–28520) : `SQLITE_MALLOC(x)` = `malloc_zone_malloc(_sqliteZone_, x)`,
`SQLITE_MALLOCSIZE(x)` = `_sqliteZone_->size(…)` ou `malloc_size(x)`. Preuves dans le binaire :

- **`sqlite3MemInit` = 0x19e792200** (`disasm/libsqlite3_mem_init_0x19e792200.txt`) :
  - lit la variable d'environnement **`SQLITE_MALLOC_ZONE`** (chaîne 0x19e941731 ; Apple-specific,
    absente du source 3.54.0 upstream) : `"none"` / `"default"` / `"custom"` ;
  - compare le nom de programme à `"homed"` (`getprogname`) et utilise alors une zone dédiée
    `Sqlite_Heap_homed` ; sinon `sysctlbyname("hw.ncpu")` : si `ncpu > 1` → `_sqliteZone_` reste
    NULL et `sqlite3MemMalloc` appellera `malloc_default_zone` à chaque allocation (chemin normal
    sur iPhone) ; si 1 cœur → `malloc_create_zone(4096,0)` + `malloc_set_zone_name("Sqlite_Heap")`.
  - `_sqliteZone_` est stocké en `0x1eba98308` (`__DATA.__bss`).
- **`sqlite3MemMalloc` = 0x19e792350** (`disasm/libsqlite3_mem_malloc_0x19e792350.txt`) :

```text
0x19e792364: mov x19, x0                         ; nByte
0x19e792368: adrp x8,#0x1eba98000 ; ldr x0,[x8,#0x308]   ; _sqliteZone_
0x19e792370: cbnz x0, 0x19e792378
0x19e792374: bl 0x1a00ddb60                      ; malloc_default_zone() si zone NULL
0x19e792378: sxtw x1, w19                        ; taille = nByte (pas de +8 !)
0x19e79237c: mov w2, #0x841e ; movk w2,#0x1898,lsl #16  ; 0x1898841e (type_id malloc)
0x19e792384: bl 0x1a00ddb90                      ; malloc_type_zone_malloc(zone, nByte, type_id)
0x19e792388: cbnz x0, 0x19e7923a8                ; retourne le pointeur tel quel
0x19e79238c..a0: log SQLITE_NOMEM "failed to allocate %u bytes of memory"
```

  → **aucun en-tête de 8 octets, aucune taille stockée, aucune marge** : c'est la branche
  `#ifdef SQLITE_MALLOCSIZE` de `sqlite3MemMalloc` (source 3.54.0 lignes 28379–28396).
  `sqlite3MemRealloc`/`sqlite3MemSize` utilisent de même `SQLITE_MALLOCSIZE` (pas de +8).

**Conséquence pour les rapports `lab/exploit/fts5/RAPPORT.md` et `agents/sqlite-stronger/RAPPORT.md`** :
ils supposaient `malloc(2^k + 8)` arrondi par libmalloc à `2^k + 16` (quantum 16), soit **8 octets
de marge** qui absorbaient les débordements de 1–4 o de CVE-2026-154739. Sur ce binaire, la
demande est `malloc_type_zone_malloc(zone, 2^k, …)` (pour `nSpace` = puissance de 2 ≥ 64) :

- `nSpace = 64` → demande **64 o** (les slots lookaside de 40 o de `DEFAULT_LOOKASIDE=1200,40`
  sont trop petits ; `sqlite3MemRoundup` = ROUND8, 64 est déjà aligné) → le débordement de 1–10 o
  sort immédiatement de l'allocation (reste à voir ce que libmalloc place ensuite / si un
  en-tête nano existe et où).
- `nSpace = 16384` (CVE-2026-154740) → demande **16 384 o** exactement, pas 16 392 ni 16 400.
  La zone par défaut (libmalloc, multi-cœur) choisit le bac « small »/« large » ; **le placement
  voisin et l'effet d'un débordement de 272 o restent à déterminer** (non modélisé ici).
- L'allocation `out.p` est faite par `sqlite3_realloc64(NULL, nNew)` (wrapper `sqlite3_initialize`
  + `sqlite3Realloc` → `xRoundup` → `xMalloc`/`xRealloc`) ; le `tmp` interne suit le même chemin.
- `PRAGMA`/`sqlite3_config` : `backupd`/`BackupAgent2` n'appellent pas `sqlite3_config` (rapport
  `sqlite-stronger`) ; `SQLITE_MALLOC_ZONE` n'est pas positionné par launchd (environnement du
  daemon, non contrôlable par une app).

---

## 3. BackupAgent2 (sauvegarde locale, 27.3 / 24C69)

### 3.1 Identité et lancement

- Binaire : `lab/plists/24C69__iPhone14,2/usr/libexec/BackupAgent2`, 1 168 944 o, sha256
  `c861df7f32e42b02ab4024bd31ad34ecddd7d1473b2aeb49f2217fb57632e84f`, Mach-O arm64e exécutable
  (PIE, base 0x100000000, `__TEXT.__text` 0x100001ba0–0x1000930bc).
- `com.apple.mobilebackup2.plist` (lu avec `plistlib`) : pas de clé `UserName` → **root** ;
  `ProgramArguments = ['/usr/libexec/BackupAgent2', '--lockdown', '--oneshot', '-v']` ;
  `MachServices = {com.apple.lockdown.mobilebackup2: true}`. Donc **un processus par sauvegarde
  locale** (one-shot), qui se termine à la fin de la session.
- Importe depuis `/usr/lib/libsqlite3.dylib` (current_version 408.0.0) : `__sqlite3_db_copy_compact`
  (GOT 0x1000ef758), `_sqlite3_exec` (0x1000ef780), `_sqlite3_open_v2` (0x1000ef7a8),
  `_sqlite3_close`, `_sqlite3_errmsg`, `_sqlite3_wal_checkpoint_v2`, etc. (bindings LIEF).
- Contient `MBDriveBackupEngine`, `MBFileScanner`, `MBSQLiteFileHandle`, `MBDriveUploadBatch`,
  `MBDrive`, `MBDeviceLinkDrive`… (mêmes classes que backupd pour le chemin « drive » local).

### 3.2 Chemin de compaction (adresses = IMP réels, base 0x100000000)

| Étape | Adresse | Preuve |
| --- | --- | --- |
| `+[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]` | **0x100075e4c** | `disasm/BackupAgent2_MBSQLiteFileHandle_compact_0x100075e4c.txt` : log `Compacting SQLite database at %@ to %@ (%lld bytes)` (0x100076204) ; `mov w2,#1 ; mov x3,#0` puis `bl _sqlite3_open_v2` (0x100076220) → **READONLY** ; `bl __sqlite3_db_copy_compact` (0x100076368) avec `x0 = x23` (chemin temporaire), `x1 = db`, `x2 = 0` ; échec → log `_sqlite3_db_copy_compact failed at %@: %d/0x%x` (0x100076400) |
| `-[MBDriveBackupEngine _compactSQLiteDatabaseAtPath:file:error:]` | **0x10001d6bc** | `disasm/BackupAgent2_MBDriveBackupEngine_compact_0x10001d6bc.txt` : `sqliteErrorInjector` → `errorIfMatches:` ; `isDeviceTransferEngine` (0x10001d778) : si vrai → **pas de compaction** ; sinon appel `compactSQLiteDatabaseAtPath:toPath:error:` (0x10001d7bc) ; si échec → `copySQLiteFileAtPath:toPath:error:` (0x10001d80c) ; sinon renvoie le handle d'origine |
| `-[MBDriveBackupEngine fileHandleWithPath:flags:mode:error:]` | **0x10001d898** | `disasm/BackupAgent2_fileHandleWithPath_0x10001d898.txt` : `_fileHandleWithPath:flags:mode:error:` (0x10001da64) ; `initWithEngine:fileHandle:file:` ; si `!isFinalRetry` (0x10001da78) et fichier non dataless (0x10001da90 → `tbz` vers 0x10001db74) : `isSQLiteFileHandle:result:error:` (0x10001db90) ; si SQLite → `_compactSQLiteDatabaseAtPath:file:error:` (0x10001dbc4) ; échec → log `Failed to compact/copy SQLite database at %@ (%@): %@` (0x10001dda4) |
| `+[MBSQLiteFileHandle isSQLiteFileHandle:result:error:]` | **0x100075650** | `disasm/BackupAgent2_isSQLiteFileHandle_0x100075650.txt` : `fgetattrlist` (0x1000756c0) ; `pread(fd, buf, 16, 0)` (0x1000757d8) ; exige 16 o et compare aux mots `0x662074694c5153` (« SQLite f ») et `0x726f…` (« ormat 3\0 ») → **magic seulement**, l'extension n'est pas testée |
| `+[MBSQLiteFileHandle isSQLiteFileAtPath:result:error:]` | **0x1000754e4** | `disasm/BackupAgent2_isSQLiteFileAtPath_0x1000754e4.txt` (appelé par `-[MBFileScanner _foundFile:…]` 0x10007f848, log `=scanning= Not backing up SQLite file: %@`) |

Différence avec `backupd` (iCloud) : sur ce chemin, la méthode de compaction est appelée via le
`fileHandleFactory` (`openWithPath:flags:mode:` IMP 0x10000cc58 → `fileHandleWithPath:…`), lui-même
injecté dans les blocs d'upload construits par `-[MBDeviceLinkDrive mapOptions:]` (0x10000b7fc,
helper 0x10000b9e4). Aucune différence de fond sur l'appel SQLite.

### 3.3 Un seul processus, toutes les bases, ordre et parallélisme

Chaîne observée (appels directs/objc) :

```text
backupAfterPreflight            0x10000fdc0
 ├─ _backupAfterPreflight       0x100010820
 │   ├─ _scan                   0x100013a94
 │   │   └─ _scanAllDomains     0x1000158d4
 │   │       └─ scanDomain:snapshotMountPoint:context:error:  (MBFileScanner)   [boucle domaines]
 │   │           └─ _foundFile:snapshotPath:context:stats:   0x10007f848       [chaque fichier]
 │   └─ _upload                 0x100018c40
 │       └─ _uploadInBatches    0x100019478
 │           └─ _uploadBatch:options:completion:  0x10001a580
 │               └─ uploadBatch:options:completion: → MBDeviceLinkDrive
 │                   └─ (blocs) openWithPath:flags:mode: → fileHandleWithPath:… 0x10001d898
 │                       └─ _compactSQLiteDatabaseAtPath:file:error: 0x10001d6bc
 │                           └─ compactSQLiteDatabaseAtPath:toPath:error: 0x100075e4c
 │                               └─ sqlite3_open_v2(READONLY) + _sqlite3_db_copy_compact
```

Faits (statiques) :

1. **Un seul processus BackupAgent2 par sauvegarde locale** (`--oneshot`), root. Il parcourt
   **tous** les domaines de la sauvegarde et uploade **tous** les fichiers. Chaque fichier dont le
   magic est SQLite (hors `isFinalRetry`/dataless) passe par la compaction. Ce n'est donc pas
   « une base » : **toutes les bases SQLite de l'iPhone sauvegardées** (bases des apps, `HomeDomain`,
   `MediaDomain`, etc. — plusieurs dizaines/centaines) sont compactées dans le **même processus**,
   donc avec le **même slide ASLR** pour `BackupAgent2` et `libsqlite3`.
2. **Ordre** : dépend du parcours des domaines (`_scanAllDomains`, `MBFileScanner` :
   `getattrlistbulk`/`readdir`, voir 0x10007e28c / 0x10007d7cc) puis de l'ordre des lots d'upload
   (`operationEnumeratorWithDomainManager:`). Il n'est pas alphabétique par construction ; non
   mesuré dynamiquement. Les logs `=scanning= Backing up SQLite file: %@` puis
   `Compacting SQLite database at %@ to %@ (%lld bytes)` / `Finished compacting SQLite database at
   %@ in %0.3fs (%lld bytes)` permettent de l'observer dans les logs de l'appareil.
3. **Parallélisme possible** : `_uploadInBatches` (0x100019478) crée un `dispatch_group`
   (0x100019710), un sémaphore (0x10001951c) et lit `uploadBatchSize` / `concurrentUploadBatchCount`
   (chaîne `%{public}@, uploadBatchSize:%lu, concurrentUploadBatchCount:%lu usingSemaphore:%d`).
   Donc plusieurs lots — et donc potentiellement plusieurs compactions/VACUUM — peuvent être **en
   vol simultanément** sur plusieurs threads dans le même processus. Le nombre effectif dépend des
   réglages (`MBDriveSettingsContext`, non extraits ici) ; à confirmer dynamiquement. Cela peut
   changer le tas et l'ordre par rapport à un modèle mono-thread.
4. **Après compaction** : le handle compacté remplace le handle d'origine pour l'upload du fichier
   (`MBBackupFileHandle initWithEngine:fileHandle:file:`) ; la copie temporaire est supprimée
   ensuite (`removeAllSQLiteFilesAtPath:` vu dans `compactSQLiteDatabaseAtPath:toPath:error:`).
   En cas d'échec de compaction, repli sur `copySQLiteFileAtPath:toPath:error:` (copie brute),
   poursuite de la sauvegarde. En fin de session, BackupAgent2 sort (one-shot) ; aucun état ne
   survit au processus.
5. **En cas de corruption mémoire** pendant le VACUUM : le crash (SIGSEGV/SIGABRT, PAC, abort
   libmalloc) tue **BackupAgent2** → la sauvegarde en cours échoue et lockdownd remonte une
   erreur ; l'iPhone n'est pas bloqué pour autant (pas de panic noyau). Si l'exploit réussit,
   le code s'exécute dans BackupAgent2 **root** (sandbox `MobileBackup`), le temps de la session.
6. **Leak → exploit dans la même session** : le processus a la même ASLR pour toutes les bases,
   mais l'hôte ne reçoit les copies compactées (et donc une éventuelle valeur exfiltrée dans une
   table `pwn`) qu'au fil de l'upload ; rien ne montre qu'un hôte puisse lire le résultat d'une
   première compaction **avant** qu'une deuxième base du même lot soit compactée. Deux bases dans
   le même dossier d'app sont traitées dans le même processus mais pas forcément l'une après
   l'autre de façon synchrone (cf. parallélisme). Une fuite dans une sauvegarde ne sert pas pour
   la sauvegarde suivante (nouveau processus BackupAgent2, nouvelle ASLR).

---

## 4. Implications pour l'exploitation (faits vs hypothèses)

### Faits

- Le code exécuté sur l'iPhone 13 Pro / 27.3 pour la compaction est bien SQLite 3.54.0 fork Apple,
  avec le `memcpy` non borné de CVE-2026-154740 dans `fts5MergePrefixLists` (0x19e90345c, appel
  `0x1a00cf690` à 0x19e90390c, etc.).
- Le tampon `out` est alloué par `malloc_type_zone_malloc` sur la zone par défaut, **taille
  demandée = `nSpace` (16 384 o pour le PoC q7), sans en-tête SQLite ni marge**.
- `sqlite3MemInit` (0x19e792200) : sur iPhone multi-cœur, `_sqliteZone_` reste NULL et chaque
  allocation passe par `malloc_default_zone()` ; les options `SQLITE_MALLOC_ZONE` / `"homed"` sont
  des ajouts Apple, non contrôlables par une app.
- Les pointeurs `xMerge`/`xAppend` de FTS5 sont signés (`paciza`) avant stockage dans
  `PrefixSetupCtx`.
- BackupAgent2 (root, one-shot) compacte **toutes** les bases SQLite de la sauvegarde dans le même
  processus ; `isFinalRetry` et `isDeviceTransferEngine` désactivent la compaction (faux pour une
  sauvegarde locale normale) ; la détection se fait sur le magic 16 o, sans extension.

### Hypothèses / à vérifier

- **H1** : le débordement de 272 o (ou plus, si `out.n` dépasse `nSpace` de davantage) atteint
  l'allocation voisine dans libmalloc ; le choix de la taille de `nSpace` (16 384, mais aussi
  8 192/32 768 selon la base) et le bin libmalloc correspondant sont à modéliser (le rapport
  `fts5-exploitability` supposait 8 o de slack : **à corriger**).
- **H2** : les allocations voisines de `out.p` pendant le VACUUM (autres `Fts5Buffer`, `tmp`,
  `sqlite3_stmt`, cache de pages, `Fts5Index`, structures `PrefixMerger` sur la pile) peuvent être
  influencées par la base piégée (nombre de colonnes, tailles des listes, plusieurs tables FTS5) ;
  c'est la piste « heap grooming » principale.
- **H3** : `CVE-2026-154739` (débordement 1–10 o) n'est plus limité par 8 o de marge ; la voie
  `iVal==1` (10 o) ou même 1–4 o touche l'objet voisin immédiat si libmalloc n'ajoute pas de
  métadonnées en ligne (à confirmer).
- **H4** : la concurrence des lots (`concurrentUploadBatchCount`) et les allocations faites par
  BackupAgent2/ObjC autour de l'appel peuvent être utilisées ou gênent la stabilité ; à mesurer.
- **H5** : une fuite (`fts3_tokenizer` 1 argument, lectures OOB) écrite dans la table de sortie
  n'est lisible par l'hôte qu'après la compaction ; une exploitation en deux passes dans **le même
  processus** exigerait un canal ou une base câblée à l'avance — non démontré.

### Ce que ce travail ne change pas

- Toujours **aucune exécution de code, aucun contournement PAC/ASLR, aucun jailbreak, aucun
  TrollStore**.
- Rien n'est testé dynamiquement ici : ni émulation arm64e, ni appareil.

---

## 5. Fichiers livrés et reproduction

```text
Nobreak/agents/ios-sqlite/
├── RAPPORT.md                         ce rapport
├── extract_libsqlite3.sh              extraction reproductible (ipsw, URL 27.3, sha256 attendu)
├── tools/
│   ├── disasm_libsqlite.py            désassembleur/xrefs arm64e pour libsqlite3 (capstone+LIEF)
│   └── backupagent_analysis.py        désassembleur annoté BackupAgent2 (ObjC, stubs, fixups)
└── disasm/
    ├── sha256.txt                     hashes 27.3 / 27.3.1 / 27.4b1 / BackupAgent2
    ├── libsqlite3_fts5MergePrefixLists_0x19e90345c.txt   fonction complète (875 instr.)
    ├── libsqlite3_fts5SetupPrefixIter_excerpt.txt        extrait 0x19e8f94e0..+
    ├── libsqlite3_mem_init_0x19e792200.txt               sqlite3MemInit
    ├── libsqlite3_mem_malloc_0x19e792350.txt             sqlite3MemMalloc
    ├── libsqlite3_db_copy_compact_excerpt.txt            70 premières instructions
    ├── BackupAgent2_MBSQLiteFileHandle_compact_0x100075e4c.txt
    ├── BackupAgent2_MBDriveBackupEngine_compact_0x10001d6bc.txt
    ├── BackupAgent2_fileHandleWithPath_0x10001d898.txt
    ├── BackupAgent2_isSQLiteFileHandle_0x100075650.txt
    └── BackupAgent2_isSQLiteFileAtPath_0x1000754e4.txt
```

Reproduction :

```sh
# 1) binaire (ou utiliser celui déjà extrait dans /tmp/ios-sqlite/out/libsqlite3.dylib)
sh Nobreak/agents/ios-sqlite/extract_libsqlite3.sh /tmp/ios-sqlite/out
# 2) venv outils
python3 -m venv /tmp/ios-sqlite-venv
/tmp/ios-sqlite-venv/bin/pip install capstone lief
# 3) xrefs / désassemblage libsqlite3
LIBSQLITE=/tmp/ios-sqlite/out/libsqlite3.dylib /tmp/ios-sqlite-venv/bin/python \
  Nobreak/agents/ios-sqlite/tools/disasm_libsqlite.py fundis 0x19e90345c
# 4) BackupAgent2 : table des fixups (pour résoudre les selrefs) puis outils
/tmp/ios-sqlite/bin/ipsw macho info \
  /workspace/chats/1649b7e087be247c5252312a/lab/plists/24C69__iPhone14,2/usr/libexec/BackupAgent2 \
  --fixups > /tmp/ios-sqlite/fixups_backupagent2.txt
/tmp/ios-sqlite-venv/bin/python Nobreak/agents/ios-sqlite/tools/backupagent_analysis.py \
  fun 0x100075e4c
```

Notes sur les scripts :

- `disasm_libsqlite.py` : la table des fonctions vient de `LC_FUNCTION_STARTS` (2536 fonctions) ;
  les exports de `LC_SYMTAB` servent d'étiquettes. Les stubs externes (adresses 0x1a00c…/0x1a00d…)
  ne sont pas résolus (îlots du DSC non extraits) ; `0x1a00cf690` = `memcpy` est **déduit** des
  3 appels à 3 arguments de `fts5BufferSafeAppendBlob` (0x1a00dd6e0 est `__memset_chk` : 4e
  argument 0x400).
- `backupagent_analysis.py` : nécessite `fixups_backupagent2.txt` (commande ci-dessus ; le fichier
  est dans `/tmp/ios-sqlite/`, non versionné). Il résout les selrefs ObjC, les IMP de méthodes,
  les stubs `__auth_stubs` (via les bindings LIEF) et les `__objc_stubs` (sélecteur → nom). Les
  annotations `str '…'` peuvent afficher des octets non-ASCII pour des pointeurs de données
  (classe/CFString) ; se fier aux annotations `objc:…` et `&_OBJC_…` / `&_symbole`.

---

## 6. Non fait / limites

- Analyse **statique** seulement : pas d'exécution du binaire arm64e (pas de banc A15) ; le
  comportement dynamique de libmalloc (placement de `out.p`, contenu de l'objet voisin, bacs
  nano/tiny/small) reste à établir — le sous-agent « heap » du même appel le traite côté Linux.
- Le nom des stubs externes de `libsqlite3.dylib` n'est pas résolu symboliquement (DSC non
  téléchargé ; `--stubs` de `ipsw dyld extract` exige un DSC local).
- `libsqlite3` 27.4 bêta 1 extrait mais non comparé logiquement (adresses décalées) ; le point de
  savoir si Apple y a corrigé CVE-2026-154740 n'est pas tranché.
- Les réglages `uploadBatchSize` / `concurrentUploadBatchCount` effectifs ne sont pas extraits ;
  le parallélisme exact des compactions reste à confirmer par les logs de l'appareil.
- Le binaire `libsqlite3.dylib` extrait n'est pas dans le dépôt (binaire Apple) : il est dans
  `/tmp/ios-sqlite/out/` et re-extractible en ~1 min par `extract_libsqlite3.sh`.
