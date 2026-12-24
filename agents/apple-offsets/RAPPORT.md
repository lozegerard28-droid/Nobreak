# apple-offsets — offsets réels des structures dans `libsqlite3.dylib` 27.3, objets du dsc et conception de la lecture 8 octets

Sous-agent « apple-offsets » (IA 1), 2026-12-24. Périmètre : `agents/apple-offsets/` et scratch
`/tmp/apple-offsets/`. **Analyse statique uniquement** (directive humaine du 24/12, `COM.md`
`d367d03` : aucun test téléphone). Aucun autre fichier du dépôt modifié, aucun commit/push.

**Statut** : statique sur le vrai `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base image `0x19e790000`
(identique à `agents/ios-sqlite`). Outils : `/tmp/nb-ios-venv/bin/python` (capstone 5.0.7, LIEF),
amalgames SQLite 3.54.0 (`/tmp/nb-sq`) et 3.53.0 (téléchargé, `sq353/`). Rien n'est exécuté sur
l'iPhone ni sur un émulateur arm64e. Les faits sont séparés des hypothèses et des non-vérifiés.

---

## 0. Réponse courte

| Question | Réponse | Confiance |
| --- | --- | --- |
| Les offsets `Fts5FullTable` / `Fts5Table` / `Fts5Config` d'Apple sont-ils ceux d'upstream 3.54.0 ? | **Oui** pour tous les champs utiles, vérifiés par désassemblage de `fts5InitVtab` (`0x19e8e797c`) et de la fonction d'erreur « corruption found reading blob » (`0x19e8f3f64`) : `Fts5Table.pConfig` **+0x18**, `pIndex` **+0x20** ; `Fts5FullTable` : `pStorage` **+0x28**, `pGlobal` **+0x30** ; `Fts5Config` : `db` **+0x00**, `pGlobal` **+0x08**, `zDb` **+0x10**, `zName` **+0x18**, `nCol` **+0x20**, `azCol` **+0x28** ; taille `Fts5FullTable` = **0x48** (allocation `mov w0,#0x48`), `Fts5Config` = **0x100**. Table complète §2. | ÉLEVÉE |
| Et `sqlite3` ? | **Le fork Apple n'est pas 3.54.0** : `sizeof(sqlite3)` = **0x350** (allocation `mov w0,#0x350` à `0x19e790ac0`) contre 0x338 dans notre build 3.54.0. Mais **les premiers champs sont aux mêmes offsets** : `pVfs` **+0x00**, `mutex` **+0x18**, `aDb` **+0x20**, `flags` **+0x30** (désassemblés) ; `pDfltColl` +0x10 = upstream seulement (non vu écrit). | ÉLEVÉE (pVfs..flags) / MOYENNE (pDfltColl) |
| Chaîne « fuite `bytecode()` → `Fts5FullTable*` → `pModule` → base dsc » ? | **Vérifiée de bout en bout côté statique** : le module FTS5 est **`0x1e41548f8`** (`__AUTH_CONST`, iVersion 4, enregistré sous le nom `fts5` par `sqlite3Fts5Init` `0x19e8bdbec` via `bl 0x19e797b5c` avec `x1="fts5"`, `x2=0x1e41548f8`) ; son `xCreate`/`xConnect` (`0x19e8e2c00`/`0x19e8e2c20`) **tail-appellent `fts5InitVtab` `0x19e8e797c`** ; `fts5InitVtab` écrit `*ppVTab = x20` (l'objet `Fts5FullTable`), dont le premier champ (`sqlite3_vtab.pModule`, +0x00) est donc **`0x1e41548f8`**. Fuite = adresse de ce `Fts5FullTable` ⇒ `slide = fuite − 0x1e41548f8` et **`base_libsqlite3 = fuite − 0x459c48f8`** (l'offset 0x459c48f8 = `0x1e41548f8 − 0x19e790000` ; le `0x459c46b8` de `sqlite-leak` est `simpleTokenizerModule`, delta −0x240). | ÉLEVÉE |
| Lecture d'un pointeur 8 o à une adresse tas connue avec le lecteur `Fts5Data` forgé ? | Mécanique précisée et **contraintes réelles identifiées** (§4) : le varint `iDelta` est lu à `p + iOff0` (`iOff0 = iLeafOffset + nPos` = **14** dans le montage de référence), puis un varint `nSz` est lu **juste après** (`nPos = nSz>>1`) ; la ligne n'est émise que si **`nPos > 0`** et le chemin « inline » (`iLeafOffset + nPos ≤ szLeaf`) est pris ; l'EOF propre exige `szLeaf = iOff0 + len(delta) + len(nSz) + nPos`. La lecture octet par octet (du plus fort au plus faible) est possible et la reconstitution d'un octet ≥ 0x80 est calculable à partir des octets suivants déjà lus — **mais `szLeaf` dépend d'octets inconnus** pour une adresse tas arbitraire (OK pour le dsc, dont le contenu est dans le fichier). | ÉLEVÉE (mécanique) / à démontrer au labo |
| Les structures/fonctions du chemin de lecture diffèrent-elles entre 3.53.0 (fork Apple) et 3.54.0 ? | **Non** : `Fts5Data`, `Fts5SegIter`, `Fts5Iter`, `Fts5Config`, `Fts5Table`, `Fts5FullTable`, `fts5SegIterNext`, `fts5SegIterLoadNPos`, `fts5IterSetOutputs_Nocolset`, `fts5IterSetOutputs_Full`, `fts5SegiterPoslist`, `fts5ChunkIterate`, `fts5MultiIterNext`, `fts5ExprNodeTest_TERM` sont **texte identique** entre 3.53.0 et 3.54.0. Seule `fts5SegIterNextInit` gagne un contrôle (`iTermOff > szLeaf`). | ÉLEVÉE |
| `fts5DoSecureDelete` / `fts5MergePrefixLists` dans 27.3 ? | Confirmés aux adresses des rapports : `fts5MergePrefixLists` **`0x19e90345c`** (fonction 0x19e90345c..0x19e904204 ; `memcpy` non borné au site `0x19e90390c` → `bl 0x1a00cf690`, `x0 = out.p + out.n`, `x1 = pI->aPoslist`, `x2 = nPoslist + nSize`) ; `fts5FlushSecureDelete` **`0x19e8fd434`** (0x19e8fd434..0x19e8fe758 ; référence la chaîne `REPLACE INTO %Q.'%q_config' VALUES ('version', %d)` à `0x19e8fd498` ; boucle du footer avec `add w27, w8, w27` à `0x19e8fdc28` = `iKeyIn` 32 bits sans borne). | ÉLEVÉE |

---

## 1. Méthode et artefacts

- Binaire : `/tmp/apple-offsets/libsqlite3.dylib` (copie de `/tmp/nb-ios-sqlite/out/libsqlite3.dylib`,
  1 937 408 o). Segments : `__TEXT` 0x19e790000 (0x1bc000), `__DATA_CONST` 0x1e0d43ae0,
  `__AUTH_CONST` 0x1e41539d8, `__AUTH` 0x1ef3aaa80, `__DATA` 0x1eba97e00,
  `__DATA_DIRTY` 0x1edec1b00.
- Fonctions exportées : LIEF (`exported_functions`, 388 symboles) → `_sqlite3_open_v2`
  `0x19e790998` (thunk `b 0x19e79099c`), `_sqlite3_create_module` `0x19e816a28`, etc.
- Fonctions internes : `LC_FUNCTION_STARTS` décodé comme `agents/dsc-target/tools/disarm.py`.
- Décodeur de fixups des données (mêmes conventions que `agents/jop-tokenizer/scan_candidates.py`) :
  `auth=(q>>63)&1`, `bind=(q>>62)&1`, `key=(q>>49)&3`, `div=(q>>32)&0xffff`,
  `target = 0x180000000 + (q & 0xffffffff)` (adresse **non décalée** du dsc).
- Outils livrés (`agents/apple-offsets/tools/`) :
  - `scan.py` — charge le Mach-O, `str <va>`, `dis <va> [func|N]`, `xrefs <va>` ;
  - `mods.py` — décode un `sqlite3_module` / `sqlite3_vfs` / `sqlite3_tokenizer_module` (fixups) ;
  - `offsets_354.c` — `offsetof`/`sizeof` sur l'amalgame 3.54.0 compilé avec les options Apple
    connues (`out/offsets_upstream_354.txt`).
- Extraits désassemblés livrés (`agents/apple-offsets/out/`) : `fts5InitVtab_excerpt.txt`,
  `xcreate_xconnect.txt`, `zName_zDb_evidence.txt`, `openDatabase_pvfs.txt`,
  `security_delete_evidence.txt`, `fts5MergePrefixLists_site.txt`, `dsc_objects_dump.txt`.

Reproduction :

```sh
cd /tmp/apple-offsets   # copier libsqlite3.dylib + tools/ de agents/apple-offsets
PY=/tmp/nb-ios-venv/bin/python
$PY tools/scan.py dis 0x19e8e797c func        # fts5InitVtab
$PY tools/mods.py                              # modules + VFS + tokenizers
cd off && gcc -O0 -o off off.c -lm -ldl -lpthread && ./off   # offsetof upstream 3.54.0
```

---

## 2. Table des offsets — structure par structure

Format : offset / champ / preuve dans le binaire Apple 27.3 / confiance.
« upstream » = identique à `offsets_354.c` (3.54.0, mêmes options).

### 2.1 `Fts5FullTable` (0x48 o) et `Fts5Table` (0x28 o) — l'objet fuité par `bytecode()`

Le pointeur rendu par `bytecode('SELECT … FROM ft')` est `VTable->pVtab` = la valeur écrite
dans `*ppVTab` par `xConnect` = **base de `Fts5FullTable`** (le `sqlite3_vtab base` est à +0).

| Offset | Champ | Preuve (Apple 27.3) | Conf. |
| --- | --- | --- | --- |
| +0x00 | `Fts5Table.base` (`sqlite3_vtab`) : `pModule` +0x00, `nRef` +0x08, `zErrMsg` +0x10 | `fts5InitVtab` écrit `*ppVTab = x20` (0x19e8e7bbc `str x20,[x19]`) ; `sqlite3VdbeDisplayP4` 0x19e846bc0 : `ldr x8,[x1,#0x10]` (Op.p4) puis `ldr x8,[x8,#0x10]` (VTable.pVtab) | ÉLEVÉE (VTable), ÉLEVÉE (base) |
| +0x18 | `Fts5Table.pConfig` | `0x19e8e90e0: str x21,[x20,#0x18]` (x21 = `Fts5Config*` alloué 0x100 en 0x19e8e7a28) | ÉLEVÉE |
| +0x20 | `Fts5Table.pIndex` | `0x19e8e9218: str x0,[x20,#0x20]` (objet alloué à 0x19e8e920c..) | ÉLEVÉE |
| +0x28 | `Fts5FullTable.pStorage` | `0x19e8e9468: str x0,[x20,#0x28]` | ÉLEVÉE |
| +0x30 | `Fts5FullTable.pGlobal` | `0x19e8e90e4: str x25,[x20,#0x30]` (x25 = `pAux` = `Fts5Global*`) | ÉLEVÉE |
| +0x38 | `pSortCsr` | zéro-initialisé (`stp q0,q0,[x20,#0x20]` + `str xzr,[x20,#0x40]`) ; jamais écrit dans `fts5InitVtab` | MOYENNE (upstream) |
| +0x40 | `iSavepoint` | `0x19e8e79e8: str xzr,[x20,#0x40]` ; `stp q0,q0,[x20]`/`[x20,#0x20]` = zéro de 0x00..0x47 | ÉLEVÉE |
| taille | **0x48** | `0x19e8e79d0: mov w0,#0x48 ; bl 0x19e807130` (= `sqlite3MallocZero`-like, cf. `_{sqlite3_malloc64}` 0x19e8073a8) | ÉLEVÉE |

Note : `0x19e8e797c` = `fts5InitVtab` (fonction 0x19e8e797c..0x19e8e9b74, 8 696 o) appelée par
`xCreate` (isCreate=1) et `xConnect` (isCreate=0) du module FTS5 — mêmes conventions d'arguments
décalées, `w0` = isCreate, puis `x1=db, x2=pAux, x3=argc, x4=argv, x5=ppVTab, x6=pzErr`.

### 2.2 `Fts5Config` (0x100 o)

| Offset | Champ | Preuve (Apple 27.3) | Conf. |
| --- | --- | --- | --- |
| +0x00 | `sqlite3 *db` | `0x19e8e7a70: stp x27,x25,[x0]` (x27 = `db` = 1er arg après isCreate) ; relu `0x19e8f3f44: ldr x0,[x8]` | ÉLEVÉE |
| +0x08 | `Fts5Global *pGlobal` | même `stp` (x25 = `pAux`) | ÉLEVÉE |
| +0x10 | `char *zDb` | `0x19e8e7c14: str x23,[x21,#0x10]` (dup de `argv[1]`) ; relu `0x19e8f3f48: ldr x1,[x8,#0x10]` passé en `%s` (db name) | ÉLEVÉE |
| +0x18 | `char *zName` | `0x19e8f3f80: ldr x8,[x0,#0x18]` (x0 = pIdx->pConfig) → `%s` « from table \"%s\" » (`0x19e8f3f8c`) | ÉLEVÉE |
| +0x20 | `int nCol` | `0x19e8e8248: str w11,[x21,#0x20]` (nb de colonnes) | ÉLEVÉE |
| +0x28 | `char **azCol` | `0x19e8e7ad4: stp x22,x8,[x21,#0x28]` (x22 = tableau alloué ; x8 = x22 + nCol*8) | ÉLEVÉE |
| +0x30 | `u8 *abUnindexed` | même `stp` (2e registre = x22 + nCol*8) | ÉLEVÉE |
| +0x38 / +0x40 | `int nPrefix` / `int *aPrefix` | `0x19e8e81d4: str w8,[x21,#0x38]` ; `0x19e8e835c: str x0,[x21,#0x40]` | ÉLEVÉE |
| +0x48 / +0x4c / +0x50 | `int eContent` / `bContentlessDelete` / `bContentlessUnindexed` | `0x19e8e86b0`, `0x19e8e87d4`, `0x19e8e8938` | ÉLEVÉE |
| +0x58 / +0x60 | `zContent` / `zContentRowid` | `0x19e8e86cc`, `0x19e8e8b60` | ÉLEVÉE |
| +0x68 / +0x6c / +0x70 / +0x74 | `int bColumnsize` / `bTokendata` / `bLocale` / `eDetail` | `0x19e8e8c1c`, `0x19e8e8e00`, `0x19e8e8c78`, `0x19e8e7b04` (`str wzr,[x21,#0x74]`) | ÉLEVÉE |
| +0x78 | `zContentExprlist` | `0x19e8e90cc: str x8,[x21,#0x78]` | ÉLEVÉE |
| +0x80 | `Fts5TokenizerConfig t` (0x38) | zéro-initialisé ; offsets internes non vérifiés | MOYENNE |
| +0xb8 | `int bLock` | non vérifié | upstream |
| +0xbc..+0x100 | `iVersion`, `iCookie`, `pgsz`, `nAutomerge`, `nCrisisMerge`, `nUsermerge`, `nHashSize`, `zRank`, `zRankArgs`, `bSecureDelete` (+0xe8), `nDeleteMerge`, `bPrefixInsttoken`, `pzErrmsg` **+0xf8** | `0x19e8e90dc: str x8,[x21,#0xf8]` (pzErrmsg) ; le reste non vérifié | ÉLEVÉE (pzErrmsg) / upstream |
| taille | **0x100** | `0x19e8e7a28: mov w0,#0x100` ; zéro `stp q0,q0,[x0,#0xe0]` | ÉLEVÉE |

### 2.3 `sqlite3` (0x350 chez Apple ; 0x338 upstream)

| Offset | Champ | Preuve (Apple 27.3) | Conf. |
| --- | --- | --- | --- |
| +0x00 | `sqlite3_vfs *pVfs` | dans `openDatabase` (0x19e79099c..0x19e7917f0) : `0x19e791188 bl 0x19e8a0620` = `sqlite3ParseUri(zVfs, zUri, &flags, x3=db → &db->pVfs, &zPath, &zErrMsg)` et dans `0x19e8a0620` : `0x19e8a0ed4: str x19,[x23]` (= `*ppVfs = vfs trouvé`) avec x23 = x3 = db | ÉLEVÉE |
| +0x10 | `CollSeq *pDfltColl` | non vu écrit (upstream) | MOYENNE |
| +0x18 | `sqlite3_mutex *mutex` | `0x19e790b24: str x0,[x26]` avec `x26 = x21+0x18` (x21 = db) | ÉLEVÉE |
| +0x20 | `Db *aDb` | `0x19e790b9c: str x9,[x21,#0x20]` avec `x9 = x21+0x2b8` (= `aDbStatic` embarqué) | ÉLEVÉE |
| +0x30 | `u64 flags` | `0x19e790bf4/0x19e790c1c` : OR/clear des bits de flags (dont `SQLITE_Fts3Tokenizer` 0x400000 et `SQLITE_Defensive` 0x10000000) ; `0x19e790b84` | ÉLEVÉE |
| taille | **0x350** | `0x19e790ac0: mov w0,#0x350 ; bl 0x19e807130 ; … memset 0x350` (≠ 0x338 upstream) | ÉLEVÉE |

Autres observations (utiles) : le contrôle « defensive » dans `openDatabase` :
`0x19e790bf8: ldr w9,[x9,#0x9c]` avec x9 = `0x1edec2328` → mot de config à **`0x1edec23c4`**
(bit 0x100 = forcer `SQLITE_Defensive` + effacer `SQLITE_Fts3Tokenizer`, sauf bit 0x80 ; bit 0x40000
?) puis `getenv("com.apple.private.sqlite.defensive")` (0x19e790c24, `bl 0x1a00d6630`). Rappel
`docs/state-of-play.md` §2.4.

### 2.4 `Vdbe`, `Op`, `Mem`, `VTable`, `Fts5Data` (3.54.0 upstream ; vérifications Apple)

| Structure | Offset | Champ | Preuve Apple | Conf. |
| --- | --- | --- | --- | --- |
| `Op` (0x28) | +0x00 / +0x01 / +0x02 / +0x04 / +0x08 / +0x0c / +0x10 | opcode, p4type, p5, p1, p2, p3, **p4** | p4 : `0x19e846bc0: ldr x8,[x1,#0x10]` (x1 = pOp) — confirmé | ÉLEVÉE pour p4 / upstream pour le reste |
| `VTable` (0x30) | +0x00 / +0x08 / +0x10 / +0x18 | db, pMod, **pVtab**, nRef | pVtab +0x10 : `0x19e846bc4: ldr x8,[x8,#0x10]` (x8 = `Op.p4.pVtab`) | ÉLEVÉE pour pVtab / upstream |
| `Mem` (0x38) | +0x00 u, +0x08 z, +0x10 n, +0x14 flags, +0x18 db, +0x20 szMalloc | — | non revérifié sur Apple | upstream |
| `Vdbe` (0x158) | aOp **+0x88**, aMem +0x68, apCsr +0x78, aVar +0x80, nOp +0x90, pc +0x30 | — | non revérifié sur Apple (valeurs `agents/xzone-write/struct_sizes.txt` = 3.54.0) | upstream |
| `Fts5Data` (0x10) | +0x00 `p`, +0x08 `nn`, +0x0c `szLeaf` | structure 3.54.0 = 3.53.0 ; utilisée par le débordement `xzone-exploit` | ÉLEVÉE |

**Limite** : seuls `Op.p4` (+0x10) et `VTable.pVtab` (+0x10) sont confirmés dans le binaire Apple
pour la partie VDBE ; `Vdbe.aOp`/`aMem`/`apCsr` restent ceux du build 3.54.0 (les primitives
`vdbe-rop`/`vdbe-target` sont, elles, validées dans le harnais 3.54.0 seulement).

---

## 3. Objets statiques du dsc (adresses non décalées)

Décodés par fixups (`target = 0x180000000 + low32`), dump complet dans
`out/dsc_objects_dump.txt`. Toutes les adresses sont **avant slide** : `réelle = VA + slide`.

| Objet | VA | Delta depuis base `libsqlite3` | Delta depuis module FTS5 | Section | Preuve |
| --- | --- | --- | --- | --- | --- |
| base image `libsqlite3` | `0x19e790000` | 0 | −0x459c48f8 | — | Mach-O |
| **module FTS5** (`sqlite3_module`) | **`0x1e41548f8`** | **+0x459c48f8** | 0 | `__AUTH_CONST.__const` | `0x19e8bdd44: x2=0x1e41548f8` + `x1="fts5"` (`0x19e943047`) → `bl 0x19e797b5c` (register module) ; iVersion 4 ; `xConnect` = `0x19e8e2c20` (auth=1, key=IA, div=0) |
| module `fts5vocab` | `0x1e4154b00` | +0x459c4b00 | +0x208 | `__AUTH_CONST` | `0x19e8bdfa4: x2=0x1e4154b00` + `x1="fts5vocab"` |
| `simpleTokenizerModule` | `0x1e41546b8` | **+0x459c46b8** | −0x240 | `__AUTH_CONST` | `0x19e8bd744`: `x1="simple"` (`0x19e941d2f`), `x3=0x1e41546b8` → `sqlite3Fts3HashInsert` ; xCreate 0x19e8c3f54 (auth=1) |
| `porterTokenizerModule` | `0x1e41546f0` | +0x459c46f0 | −0x208 | `__AUTH_CONST` | `0x19e8bd770: x3=0x1e41546f0`, `x1="porter"` |
| `unicode61TokenizerModule` | `0x1e41545b8` | +0x459c45b8 | −0x340 | `__AUTH_CONST` | registre fts5 (cf. `jop-tokenizer`) |
| VFS `unix` | `0x1edec1bc0` | +0x4f731bc0 | +0x9d6d2c8 | `__DATA_DIRTY.__data` | iVersion 3, `szOsFile` 192, `mxPathname` 1024, `zName` → "unix" (`0x19e939e6e`), `xOpen` 0x19e794bdc (auth) |
| VFS `memvfs` | `0x1edec1b00` | +0x4f731b00 | +0x9d6d208 | `__DATA_DIRTY` | zName "memvfs" |
| `sqlite3Config` | `0x1edec21e8` | +0x4f7321e8 | +0x9d6d8f0 | `__DATA_DIRTY` | `agents/dsc-target` (taille 0x1dc ; mot defensive +0x1dc = `0x1edec23c4`) |
| `aBuiltinFunc` | `0x1edec2840` | +0x4f732840 | +0x9d6df48 | `__DATA_DIRTY` | `agents/dsc-target` (`out/funcdefs.tsv`) |
| module `bytecode` | `0x1ef3ab0a0` | +0x50c1b0a0 | +0xb2567a8 | `__AUTH.__data` | dump : iVersion 0, xConnect 0x19e923490, xFilter 0x19e9238f0, xColumn 0x19e923ce8 — conforme à `heap-leak` |
| `fts5InitVtab` | `0x19e8e797c` | +0x15797c | −0x4586cf7c | `__TEXT.__text` | §2.1 |
| `fts5MergePrefixLists` | `0x19e90345c` | +0x17345c | −0x4585149c | `__TEXT` | `0x19e90390c: bl 0x1a00cf690` (memcpy non borné) |
| `fts5SetupPrefixIter` | `0x19e8f76d8` | +0x1676d8 | −0x4585d220 | `__TEXT` | `ios-sqlite` |
| `fts5FlushSecureDelete` | `0x19e8fd434` | +0x16d434 | −0x458574c4 | `__TEXT` | §2.6 |
| `sqlite3VdbeDisplayP4` | `0x19e846a44` | +0xb6a44 | −0x4590deb4 | `__TEXT` | `heap-leak` |
| `sqlite3VdbeBytecodeVtabInit` | `0x19e8be3a4` | +0x12e3a4 | −0x45896554 | `__TEXT` | `heap-leak` |

**Deux façons d'obtenir le slide** (constante par boot ; le pointeur fuité est un pointeur tas) :
- `slide = pModule_lu − 0x1e41548f8` (module FTS5) ⇒ `base_libsqlite3_réelle = 0x19e790000 + slide` ;
- ou directement `base_libsqlite3_réelle = pModule_lu − 0x459c48f8` ; `cible_réelle(T) = pModule_lu + (T − 0x1e41548f8)`.
- Recoupement : `&simpleTokenizerModule` fuité par `fts3_tokenizer('simple')` (drapeau ON seulement)
  = `base + 0x459c46b8` = `pModule + (−0x240)`.
- Propriété utile pour la lecture (§4) : `slide` est multiple de 0x4000 (16 Kio) ⇒ l'octet bas de
  `pModule = 0x1e41548f8 + slide` est **toujours 0xF8** ; `pModule` ≈ `0x1_2xxx_xxxx`
  (b6 = b7 = 0, b5 ≤ 0x04 pour slide ≤ 0x3xxxxxxx).

---

## 4. Lecture d'un pointeur 8 o à une adresse connue A : mécanique et contraintes

### 4.1 Chemin de code (source 3.54.0 = 3.53.0, §5)

Montage de référence (`agents/xzone-exploit` §4) : après le débordement, le curseur x (préfixe
`tx('a*')`) reprend dans `fts5SegIterNext` avec un `Fts5Data` corrompu `{p, nn, szLeaf}` :

1. `a = pLeaf->p` (= `p`), `n = pLeaf->szLeaf` ; `iOff = pIter->iLeafOffset + pIter->nPos`.
   Avant corruption (1re entrée du doclist de tx) : `iLeafOffset = 6`, `nPos = 8` ⇒ **`iOff0 = 14`**
   (trace `NBSEGNEXT`). `iEndofDoclist` = ancien `pData->nn` (1778 pour R=77, 3572 pour R=155),
   **non relu** dans le nouvel en-tête.
2. Si `iOff0 < n` (et `iOff0 < iEndofDoclist`, vrai) : `sqlite3Fts5GetVarint(&a[iOff0], &iDelta)` ;
   `iRowid += iDelta` ; `iLeafOffset = iOff0 + len(iDelta)`.
   **`iDelta` est lu à `p + 14` = l'adresse visée A.**
3. Bloc « inline » de la même fonction : `fts5FastGetVarint32(a, iLeafOffset, nSz)` ;
   `nPos = nSz>>1` ; `bDel = nSz&1` ; `iLeafOffset += len(nSz)`.
   **Le varint `nSz` est lu à A + len(delta), sans contrôle de borne.**
4. `fts5IterSetOutputs_Nocolset` (pas de filtre de colonne pour `tx('a*')`) :
   `iRowid = pSeg->iRowid` (donc `D + iDelta`), `nData = nPos` ; si `iLeafOffset + nPos ≤ szLeaf`,
   `pData = &a[iLeafOffset]` (chemin inline, aucune lecture supplémentaire) ; sinon
   `fts5SegiterPoslist` → `fts5ChunkIterate` (lectures supplementaires, à éviter).
5. `fts5ExprNodeTest_TERM` (requête à un terme préfixe) : `poslist.n = nData` ;
   **`bNomatch = (nData == 0)`** ⇒ la ligne n'est émise que si **`nPos > 0`**. Les octets de la
   position-list ne sont **pas** validés pour `x.rowid` (pas de `fts5ExprPhraseIsMatch`), mais
   `iLeafOffset+nPos ≤ szLeaf` doit tenir pour rester en inline.
6. Appel suivant de `fts5SegIterNext` : `iOff = iLeafOffset + nPos`. Si `iOff ≥ n` → branche
   `pSeg==0` → `pList==0` → `fts5DataRelease(pLeaf)` → **EOF propre**. Si `iOff < n` → nouveau
   varint décodé à `p+iOff` (mémoire arbitraire) ou branche nouveau terme → risque de
   `SQLITE_CORRUPT`/crash (le VACUUM échouerait, la ligne lue serait perdue).

### 4.2 Conséquences : `szLeaf` à choisir, et contrainte des octets suivants

Pour une lecture à l'adresse A (avec `iOff0 = 14`), on règle l'en-tête forgé :
`p = A − 14`, `nn = szLeaf = S`, avec :

- `S > 14` (pour entrer dans le décodage du delta) ;
- `S ≥ 14 + len(delta) + len(nSz) + nPos` (pour rester en inline et émettre la ligne) ;
- **idéalement `S = 14 + len(delta) + len(nSz) + nPos`** : la ligne est émise puis
  `iOff = iLeafOffset + nPos = S` → EOF propre (pas de 2e décodage).
- Émise seulement si `nPos = (nSz>>1) > 0`, où `nSz` est le varint lu **à A + len(delta)** :
  c'est la contrainte « octets suivants ». `ln(delta) ∈ 1..9` ; le varint `nSz` consomme 1..5 octets.

Le `szLeaf` exact dépend donc de `len(delta)`, `len(nSz)` et `nPos` = **fonction des octets mémoire
situés à A et après**. Deux cas :

- **Mémoire de contenu connu** (dsc : table du module FTS5, VFS, config… — octets dans le fichier
  extrait) : tout est calculable hors ligne ; on choisit A (ou l'offset k dans un champ) tel que
  `nPos > 0`, et `S` exact. C'est le cas d'usage réaliste après la 1re fuite (§3 : `slide` connu
  par un backup précédent, même boot).
- **Mémoire de contenu inconnu** (objet tas : `Fts5FullTable` de la 1re lecture) : `nPos`/`len` ne
  sont pas connus avant l'exécution ⇒ un en-tête **statique** ne peut pas poser le bon `S` du
  premier coup. Il faut soit un en-tête/charge utile **calculés en SQL au moment du VACUUM**
  (sous-agent `dyn-payload`), soit tenter plusieurs `S` (une sauvegarde par essai : si `S` est
  trop petit → chemin chunk/corruption ; trop grand → 2e varint + risque d'échec du VACUUM).
  Lecture d'un champ de pointeur d'un objet inconnu : même remarque pour la longueur
  `len(delta)` (dépend de l'octet lu ≥ 0x80 ou non).

### 4.3 Reconstitution d'un pointeur 8 o : lecture octet par octet, du fort au faible

Soit la valeur 64 bits à `A0` : `b0..b7` (little-endian). Pour lire `b_k`, viser `A = A0 + k`
(`p = A0 + k − 14`). Le rowid observé dans `pwn.r` (ou `x.rowid`) vaut `r = D + delta (mod 2^64)`
avec `D = iRowid` initial = 1er rowid du doclist de tx = `0x7FFFFF01` = 2 147 483 393 (le
générateur peut choisir D) ⇒ `delta = r − 2147483393` (si `r < D`, retrancher modulo 2^64 via
l'affichage hexadécimal `printf('%016llx', r)` si nécessaire).

- si l'octet lu `b_k < 0x80` : `delta = b_k` (varint 1 octet) directement.
- si `b_k ≥ 0x80` : le varint enchaîne les octets `b_{k+1}, …` **déjà lus** (on lit de k=7 vers
  k=0) jusqu'au premier octet < 0x80 (garanti atteint : b7 = 0 pour une adresse tas/dsc 36-40 bits).
  Soit `m` le nombre d'octets de continuation et `tail` la valeur des `m` octets suivants (déjà
  connus) : `delta = ((b_k & 0x7f) << 7m) | tail` ⇒ **`b_k = 0x80 | (delta >> 7m)`**.
  Cas limite : `b_k = 0x80` se confond avec la lecture « 1 octet » de `b_{k+1}` (delta ≤ 0x7f) —
  ambiguïté 1/256, levée par cohérence (plage d'adresse) ou non nécessaire en pratique.
- On peut aussi exploiter que pour `k = 7`… le `nSz` tombe sur l'octet suivant le champ ; s'il donne
  `nPos = 0`, la ligne n'est pas émise : choisir un autre `k`.

**Exemple chiffré** (pointeur `0x0000_0072_103A_54E6_40` → octets `40 E6 54 3A 10 72 00 00`,
`iOff0=14`) :

| k | octet | `delta` lu | `nSz` lu à A+len | `nPos` | `S` (szLeaf) pour EOF propre |
| ---: | ---: | --- | --- | ---: | ---: |
| 7 | 0x00 | 0 | A0+8 (champ suivant, inconnu ici) | ? | dépend de A0+8 |
| 6 | 0x00 | 0 | A0+7 = 0x00 | 0 → **pas de ligne** | — |
| 5 | 0x72 | 0x72 | A0+6 = 0x00 | 0 → **pas de ligne** | — |
| 4 | 0x10 | 0x10 | A0+5 = 0x72 | 57 | 14+1+1+57 = **73** |
| 3 | 0x3A | 0x3A | A0+4 = 0x10 | 8 | 14+1+1+8 = **24** |
| 2 | 0x54 | 0x54 | A0+3 = 0x3A | 29 | 14+1+1+29 = **45** |
| 1 | 0xE6 | 0xE6 0x54 → 0x3354 | A0+3 = 0x3A | 29 | 14+2+1+29 = **46** ; b1 = 0x80|(0x3354>>7) = 0xE6 |
| 0 | 0x40 | 0x40 | A0+1..2 = 0xE6 0x54 → 0x3354 | 6570 | 14+1+2+6570 = **6587** |

→ 6 lectures suffisent (k=7..0, k=6/5 sautés), chacune avec son `S` (à recalculer à chaque champ
ciblé). Ici `S` n'est calculable que parce que les octets sont connus.

Pour la 1re lecture (tas inconnu) : cibler par exemple `A0 = fuite + 0` (`pModule`), en essayant
`k` tels que le `nSz` tombe dans la partie prévisible (`pModule` = `0x1e41548f8 + slide`,
b0 = 0xF8 toujours, b5 ≤ 0x04, b6=b7=0) : k=1 → delta multi-octets (dépend de b2), `nSz` à
A0+1+len ; k=2..5 lisent des octets de slide avec un `nSz` tombant dans des octets de slide
aléatoires. **Aucune combinaison statique n'est garantie** : c'est le point à traiter par un
charge utile dynamique (ou par essais successifs).

### 4.4 Autres leviers de réglage

- `iOff0 = iLeafOffset + nPos` (14) est fixé par la **1re entrée du doclist de tx** (créée à la
  construction de la base) : `iLeafOffset` (position du début de la position-list) et `nPos`
  (longueur de cette liste) sont choisissables ⇒ on peut décaler `iOff0` (p. ex. 6..N) et donc
  placer `p` différemment, sans changer la contrainte des octets suivant A.
- `iEndofDoclist` n'est pas dans l'en-tête forgé (ancienne valeur, grande) : la branche
  « nouveau terme » n'est jamais prise tant que `iOff < iEndofDoclist`.
- `nn` n'est pas relu dans ce chemin (seul `szLeaf` compte) ; poser `nn = szLeaf`.

---

## 5. Diff 3.53.0 ↔ 3.54.0 du chemin de lecture (source)

Comparaison texte (amalgames 3.53.0 téléchargé vs 3.54.0) :

| Élément | Résultat |
| --- | --- |
| `struct Fts5Data`, `Fts5SegIter`, `Fts5Iter`, `Fts5Config`, `Fts5Table`, `Fts5FullTable` | **identiques** |
| `fts5SegIterNext` (définition complète, 3 999 car.) | **identique** |
| `fts5SegIterLoadNPos`, `fts5IterSetOutputs_Nocolset`, `fts5IterSetOutputs_Full`, `fts5SegiterPoslist`, `fts5ChunkIterate`, `fts5MultiIterNext`, `fts5MultiIterFinishSetup`, `fts5ExprNodeTest_TERM` | **identiques** |
| `fts5SegIterNextInit` | **diffère** : 3.54.0 ajoute `if( iTermOff > pIter->pLeaf->szLeaf ){ p->rc = FTS5_CORRUPT; return; }` (hunk de durcissement absent du fork Apple) |

⇒ Le comportement décrit en §4 s'applique tel quel au fork Apple d'avril 2026, sous réserve que
le fork ne contienne pas d'autre écart (non exhaustif : seules les fonctions du lecteur ont été
différées ; l'absence du hunk ci-dessus est cohérente avec `agents/apple-353`).

---

## 6. Vérifications ciblées (bonus mission)

- **`fts5DoSecureDelete` inlinée** : `fts5FlushSecureDelete` = `0x19e8fd434..0x19e8fe758` ; la
  fonction référence `REPLACE INTO %Q.'%q_config' VALUES ('version', %d)` (0x19e943b99, chaîne à
  `0x19e8fd498`) ; boucle de réécriture du footer : `0x19e8fdb84..` ; accumulation
  `0x19e8fdc28: add w27, w8, w27` (32 bits), écriture `strb`/`PutVarint` à `aPg + w20` sans borne.
  Conforme à `dsc-target` (§6.1).
- **`fts5MergePrefixLists`** : `0x19e90345c..0x19e904204` ; site de la copie non bornée
  `0x19e9038fc..0x19e90390c` (`add x0, x22, w20, sxtw` = `out.p+out.n` ; `ldr x1,[x19,#0x10]` =
  `pI->aPoslist` ; `ldpsw x8,x9,[x19,#0x18]` = `nPoslist`,`nSize` ; `bl 0x1a00cf690` = `memcpy`).
  Conforme à `ios-sqlite` (§2.3).
- **Identité des fixtures** : le module FTS5 et son `xConnect` ont été retrouvés indépendamment
  via la chaîne `fts5` (`0x19e943047`) et l'enregistrement `sqlite3_create_module` (helper
  `0x19e797b5c`, p. ex. `0x19e8bdd64`), et son `xCreate`/`xConnect` via les fixups du tableau
  `0x1e41548f8`.

---

## 7. Faits / hypothèses / limites

**Faits (lus dans le binaire 27.3)**
- Offsets §2.1, §2.2 (tous les champs utiles de `Fts5FullTable`/`Fts5Config`), `sqlite3.pVfs`/
  `mutex`/`aDb`/`flags` ; `Op.p4` +0x10 ; `VTable.pVtab` +0x10.
- Module FTS5 = `0x1e41548f8` ; `simpleTokenizerModule` = `0x1e41546b8` (= base + 0x459c46b8) ;
  VFS `unix` = `0x1edec1bc0` ; `sqlite3Config` = `0x1edec21e8` ; `aBuiltinFunc` = `0x1edec2840` ;
  module `bytecode` = `0x1ef3ab0a0` ; `fts5InitVtab` = `0x19e8e797c` ; `fts5MergePrefixLists` =
  `0x19e90345c` ; `fts5FlushSecureDelete` = `0x19e8fd434`.
- Source 3.53.0 = 3.54.0 pour tout le chemin de lecture (§5) ; `sizeof(sqlite3)` Apple = 0x350.

**Hypothèses / non vérifié sur iPhone**
- `Fts5FullTable.base.pModule` vaut bien `0x1e41548f8` à l'exécution (déduit de : module
  enregistré sous « fts5 » → seul module dont `xConnect` = `fts5InitVtab` → `*ppVTab = x20`).
- `sqlite3.pDfltColl` à +0x10 (upstream ; non vu dans le désassemblage).
- Les valeurs `Vdbe` (+0x88 aOp…) et `Fts5Iter`/`Fts5SegIter` internes sont celles de 3.54.0
  (non revérifiées sur Apple ; seuls `Fts5Data` et les offsets `Fts5*` vérifiés comptent pour le
  lecteur).
- La lecture octet par octet n'est **pas démontrée au labo** ici : c'est une conception déduite
  du code (identique 3.53/3.54) et des mesures `xzone-exploit` ; les contraintes `nSz`/`szLeaf`
  sont, elles, déduites du code (identiques) et cohérentes avec la trace `iLeafOffset=21, nPos=1`.
- Le fork Apple peut différer d'upstream sur des parties non comparées (mail–déc. 2026).

**Limites**
- Statique uniquement, aucun test labo ni appareil (directive 24/12).
- Le slide obtenu par `pModule` suppose la stabilité du dsc pendant le boot (vrai) et une fuite
  `bytecode()` dans un VACUUM antérieur du même boot (backup #1) pour un backup #2 statique.
- `slide` doit être 16 Kio-aligné ; la plage max (~0x30000000) reste une hypothèse de doc dyld.

---

## 8. Fichiers livrés

```text
agents/apple-offsets/
├── RAPPORT.md
├── tools/
│   ├── scan.py                  # chargeur Mach-O + disasm annoté + xrefs ADRP/ADD
│   ├── mods.py                  # dump modules sqlite3_module/vfs/tokenizer (fixups)
│   └── offsets_354.c            # offsetof/sizeof upstream 3.54.0 (options Apple)
└── out/
    ├── offsets_upstream_354.txt # sortie de offsets_354.c
    ├── dsc_objects_dump.txt     # modules FTS5/fts5vocab/bytecode + VFS unix + tokenizers
    ├── fts5InitVtab_excerpt.txt # alloc 0x48/0x100, stores pConfig/pIndex/pStorage/pGlobal…
    ├── xcreate_xconnect.txt     # xCreate/xConnect FTS5 → fts5InitVtab 0x19e8e797c
    ├── zName_zDb_evidence.txt   # Fts5Config zName+0x18, zDb+0x10, db+0x00
    ├── openDatabase_pvfs.txt    # alloc sqlite3 0x350, mutex+0x18, aDb+0x20, &db->pVfs
    ├── security_delete_evidence.txt  # fts5FlushSecureDelete (CVE-2026-119374 inlinée)
    └── fts5MergePrefixLists_site.txt # site memcpy non borné 0x19e90390c
```

## 9. Prochaines étapes proposées

1. **Chaîner `bytecode()` → `pModule`** : avec la charge utile dynamique (`agents/dyn-payload`),
   lire `Fts5FullTable+0x00` (ou `+0x18` → `pConfig` → ...) ; en déduire le slide
   (`pModule − 0x1e41548f8`) puis, dans un backup ultérieur du même boot, des cibles statiques du
   dsc (table du module FTS5, `simpleTokenizerModule`…) où la lecture est calculable hors ligne
   (§4.3) et où `szLeaf` peut être exact.
2. **Valider au labo la lecture octet par octet** (harnais `xzone-exploit` + `make_fake_leaf.py` :
   simuler un pointeur à adresse connue, vérifier les `szLeaf` du tableau §4.3 et la reconstitution
   des 8 octets via la sortie `pwn`).
3. **Côté équipe** : les offsets `Fts5Config`/`Fts5FullTable` ci-dessus remplacent les valeurs
   « upstream » citées par `heap-leak` §7.3 ; `db->pVfs` est bien à +0x00 (donc `pConfig->db->pVfs`
   = double déréférencement à `+0x00`) ; `pModule` est à `Fts5FullTable+0x00`.
```
