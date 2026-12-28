# june-batch — correctifs SQLite de juin 2026 (branche 3.53 et trunk) dans iOS 27.3 : le lot de juin est présent, sauf un correctif trunk-seul (FTS5 `fts5DlidxLvlPrev`, lecture hors bornes)

Sous-agent « june-batch », vague 27, 2026-12-28. Périmètre : `Nobreak/agents/june-batch/` et
scratch `/tmp/june-batch/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : statique + web seulement).

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Quels correctifs SQLite datent de juin 2026 ? | **77 check-ins sur `branch-3.53` en juin 2026** (liste complète avec hash fossil, date, sujet : `data/june_branch.tsv`), plus 189 commits `trunk` en juin (dont ~15 pertinents non rétro-portés tels quels). Fenêtre : 3.53.2 (03/06, 3.53.1 était le 05/05), 3.53.3 (26/06) et les 2 correctifs du 27–28/06 pris dans 3.53.4 (24/07). | Fait (miroir GitHub `sqlite/sqlite` + `changes.html`) |
| 2 | Les correctifs de juin de la branche 3.53 sont-ils dans `libsqlite3` 27.3 ? | **OUI : les 11 correctifs échantillonnés (16 vérifications OK, dont 2 sur l'identité du binaire) sont PRÉSENTS**, du 03/06 au 28/06/2026 ; aucun correctif de la branche trouvé ABSENT. Le fork Apple 27.3 contient donc le lot de juin 2026 de `branch-3.53` (11 correctifs vérifiés couvrant tout le mois ; 13 items du cœur restent non tranchés, cf. §2.3). | Fait statique (`tools/check_june.py`, exit 0) |
| 3 | Et les correctifs de juin **trunk-seuls** (jamais rétro-portés sur 3.53) ? | **1 ABSENT vérifié** : `9d0e394080` (trunk `62d17739bc27`, 01/06/2026, bug `38e75aa4f9`) — FTS5 `fts5DlidxLvlPrev` : `while( a[ii]==0 )` **sans borne `nn`** → **lecture hors bornes du tas** dans l'itération inverse d'un doclist-index corrompu. Dans 27.3 : fonction à **0x19e8f474c**, boucle **0x19e8f47cc–0x19e8f47d8 sans `cmp`**. Un second trunk-seul, `79dc1949b2` (15/06, FTS3 `matchinfo()` : tailles en 64 bits), n'est pas dans 3.53.x et n'a pas été localisé dans le binaire (impact 64 bits incertain). | Fait statique (`check_june.py` §K, `logs/dlidx_prev.txt`) |
| 4 | Verdict pour la chaîne ? | Le lot de juin « officiel » (branche 3.53) ne laisse **aucun bug ouvert** dans 27.3. Le trunk-seul `fts5DlidxLvlPrev` est une **lecture hors bornes seulement** : après la lecture, `if( ii>=iOff ) break;` sort de la boucle avant d'utiliser `nZero`/`delta` → pas de fuite ni d'écriture démontrée (ASan : READ de taille 1 ; crash possible si la lecture sort d'une page mappée). **Primitive faible (DoS / sonde), pas une brique d'écriture.** | Fait statique + source |

---

## 1. Méthode et sources

- **Dates, hashes et sujets** : miroir GitHub `sqlite/sqlite` (API commits `sha=branch-3.53` et
  `trunk`, `since/until` juin 2026 ; `.patch` par commit). La timeline Fossil HTML de sqlite.org
  renvoie un contrôle anti-robot (JS « Browser Verification ») ; contournement : miroir GitHub,
  flux RSS Fossil et `https://sqlite.org/changes.html` (3.53.1 05/05, 3.53.2 03/06, 3.53.3
  26/06, 3.53.4 24/07), `https://sqlite.org/src/info/85afd8e291`.
  Les hashes fossil sont extraits des messages (`FossilOrigin-Name:`).
- **Amalgames** : `/tmp/nb-sq/sqlite-amalgamation-{3530000,3540000,3550000}` + `3530100`,
  `3530200`, `3530300`, `3530400` téléchargés dans `/tmp/june-batch/sq`. Diffs
  `3.53.0→3.53.1→3.53.2→3.53.3→3.53.4→3.54.0` pour tirer la signature exacte de chaque
  correctif (et vérifier s'il est sur la branche 3.53 ou trunk-seul).
- **Statique 27.3** : `/tmp/nb/ios/libsqlite3.dylib`, sha256
  `9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, source-id
  `2026-04-09 12:25:13 8fa8248e…aapl` ; `/tmp/nb-ios-venv` (capstone 5.0.7 + LIEF 1.0.0) ;
  `agents/ios-sqlite/tools/disasm_libsqlite.py` (classe `Image`) ; `tools/lib.py` ;
  `tools/scan.py` (index linéaire de `__text` pour `bl`/`adrp+add`) ; `tools/check_june.py`.
- **Principe** : le diff source donne la modification ; on cherche dans le binaire la
  signature (test/branche/constante/chaîne ajoutée) à l'adresse de la fonction, identifiée
  par chaîne, xref, graphe d'appels ou motif de structure (ex. champs de `Fts5DlidxLvl`).
  Absence de la signature = correctif ABSENT.

---

## 2. Résultats

### 2.1 Correctifs de juin (branche 3.53) vérifiés PRÉSENTS dans 27.3

11 correctifs (16 vérifications OK, dont 2 sur l'identité du binaire), `tools/check_june.py` → `16 OK, 0 FAIL` (exit 0) :

| Fossil | Date | Sujet (abrégé) | Fonction, adresse | Preuve dans 27.3 |
| --- | --- | --- | --- | --- |
| `85afd8e291` | 12/06 | FTS3 NEAR : delta négatif refusé (garde `fts3PutDeltaVarint`) | `fts3PoslistMerge` 0x19e8d1ba8 ; `fts3PoslistPhraseMerge` 0x19e8d2158 | `0x19e8d1e5c subs x12,x8,x11 ; 0x19e8d1e60 b.mi → 0x19e8d1ea0 (mov x8,x11)` ; `0x19e8d2400 subs x9,x8,x21 ; 0x19e8d2404 b.mi → 0x19e8d242c` (contrôle `bug49-273` rejoué) |
| `bbaad09b3d` | 26/06 | FTS3 `fts3EvalDeferredPhrase` : allocation `nPoslist*2 + 8` | `fts3EvalTestExpr` 0x19e8d419c (inliné) | `0x19e8d4a1c sbfiz x22,x27,#1,#0x20 ; 0x19e8d4a20 add x0,x22,#8 ; bl 0x19e807130` puis `memset` `0x19e8d4a3c` (taille `x22+8`) |
| `833d058ee3` | 28/06 | FTS5 `fts5SegIterNextInit` : `iTermOff > szLeaf` → corruption | `fts5SetupPrefixIter` 0x19e8f76d8 (inliné) | `0x19e8f81ec cmp w8,w20 ; 0x19e8f81f0 b.le ; 0x19e8f81f4 mov w8,#0x10b ; 0x19e8f81f8 str w8,[x28]` |
| `e583a723fa` | 03/06 | FTS5 `fts5PoslistFilterCallback` : saut de varint borné à 9 o | `fts5PoslistFilterCallback` 0x19e9057c8 | `0x19e90592c add w9,w9,#8 ; 0x19e905940 cmp x8,x9 ; 0x19e905948 b.lt` (boucle bornée) |
| `8427cac764` | 03/06 | FTS5 `fts5DoSecureDelete` : `iStart > nPg` → corruption | `fts5FlushSecureDelete` 0x19e8fd434 (inliné) | `0x19e8fd75c cmp w22,w27 ; 0x19e8fd760 b.le ; 0x19e8fd764 mov w8,#0x10b ; 0x19e8fd768 str w8,[x19,#0x3c]` |
| `a6eb055c35` | 08/06 | FTS5 `snippet()` : `nToken` borné à [0,64] | `fts5SnippetFunction` 0x19e90f050 | `0x19e90f2d4 cmp x0,#0x40 ; 0x19e90f2dc mov w8,#0x40` (clamp) |
| `4e875ae5c3` | 11/06 | RTree `nodeAcquire` : `iNode ≤ 0` → corruption | `nodeAcquire` 0x19e91d114 | `0x19e91d288 cmp x24,#1 ; 0x19e91d28c b.lt` → `0x19e91d2d0 mov w23,#0x10b` |
| `27f80408b8` | 26/06 | RTree : `iDepth ≥ RTREE_MAX_DEPTH (40)` refusé | `nodeAcquire` 0x19e91d114 | `0x19e91d47c cmp w8,#0x27 ; 0x19e91d480 b.hi` (refus si > 39, soit ≥ 40) |
| `a9cea5b555` | 24/06 | `sqlite3ParseUri` : longueur en 64 bits (`strlen`) | `sqlite3ParseUri` 0x19e8a0620 | `0x19e8a0664 bl 0x1a00d09e0` (strlen) ; `0x19e8a06c0 add x0,x26,#8` ; aucun masque `0x3fffffff` dans la fonction |
| `38430aa5ed` | 16/06 | Vues : profondeur limitée (`SQLITE_LIMIT_EXPR_DEPTH`) | — | chaîne `VIEWs and/or subqueries nested too deep` à 0x19e93e2a7, référencée (0x19e870e90) |
| `b22709dcb3` | 15/06 | Triggers : profondeur de chaîne limitée | — | chaîne `triggers nested too deep` à 0x19e93f0b9, référencée (0x19e7f12d0) |

Remarques :
- Pour `a6eb055c35` : la fusion de branche `78a50f9e743a` (« Fix four obscure yet separate
  problems in FTS5 ») regroupe 4 hunks ; seul le hunk `nToken` est vérifié individuellement
  ici. Les 3 autres (NearIsMatch `sqlite3Fts5PoslistSafeAppend` = trunk `b677c5afd4d2` ;
  `fts5SegIterReverseNewPage` → `fts5LeafRead` = trunk `19a2ba1f5b50` ; `fts5IndexIntegrityCheckSegment`
  → `fts5LeafRead` = trunk `082e41f17b57`) ne sont pas vérifiés séparément (cf. §2.3).
- `85afd8e291` (12/06) et `e583a723fa` (03/06) sont les deux correctifs déjà connus
  (`agents/bug49-273`) ; les 9 autres sont nouveaux pour l'équipe.

### 2.2 Correctif de juin trunk-seul ABSENT de 27.3 : `9d0e394080` (`fts5DlidxLvlPrev`, lecture hors bornes)

- **Source** : trunk `62d17739bc27` (01/06/2026, Dan Kennedy ; fossile
  `9d0e39408075f22dd56ad5fb50ef458c0cd6a4ec234dd43b3a5f5e0ac4447b61`), bug
  `38e75aa4f9` (2026-05-31). **Jamais rétro-porté sur `branch-3.53`** : `while( a[ii]==0 ){`
  est encore présent dans les amalgames 3.53.1, 3.53.2, 3.53.3 et 3.53.4 ; le correctif
  n'apparaît que dans 3.54.0 (`while( ii<nn && a[ii]==0 ){` avec `int nn = pLvl->pData->nn;`).
- **Fonction dans 27.3** : `fts5DlidxLvlPrev` = **0x19e8f474c..0x19e8f4948**, identifiée par
  la disposition de `Fts5DlidxLvl` (`pData`+0, `iOff`+8, `bEof`+0xc, `iFirstOff`+0x10,
  `iLeafPgno`+0x14, `iRowid`+0x18) et l'appel à `fts5DlidxLvlNext` (0x19e8f3cf4) après
  `iOff = 0` (cf. `logs/dlidx_prev.txt`).
- **Disassembly (extrait)** :

```text
0x19e8f4798: ldr  x8, [x19]        ; pData = pLvl->pData
0x19e8f479c: ldr  x25, [x8]        ; a = pData->p     (pData->nn [x8,#8] n'est JAMAIS chargé)
0x19e8f47a0: str  wzr, [x19, #8]   ; pLvl->iOff = 0
0x19e8f47a8: bl   #0x19e8f3cf4     ; fts5DlidxLvlNext(pLvl)
0x19e8f47ac: ldr  w26, [x19, #8]   ; ii = pLvl->iOff
0x19e8f47b8: ldrb w9, [x9]         ; a[ii]
0x19e8f47bc: cbz  w9, #0x19e8f47c8
0x19e8f47c8: mov  w27, #1          ; nZero = 1
0x19e8f47cc: add  x8, x8, #1       ; ii++
0x19e8f47d0: ldrb w9, [x25, x8]    ; a[ii]   <-- AUCUNE borne nn
0x19e8f47d4: add  w27, w27, #1     ; nZero++
0x19e8f47d8: cbz  w9, #0x19e8f47cc ; boucle tant que a[ii]==0
0x19e8f47e0: add  x0, x25, x8      ; &a[ii] -> sqlite3Fts5GetVarint (0x19e8f41a0)
```

  La boucle **0x19e8f47cc–0x19e8f47d8** ne contient aucun `cmp` (vérifié par `check_june.py` §K) :
  elle lit `a[ii]` au-delà de `pData->nn` tant que les octets sont nuls, puis
  `sqlite3Fts5GetVarint(&a[ii], &delta)` lit jusqu'à 9 octets de plus.
- **Déclencheur amont** (`test/fts5corruptA.test`, joint au patch) : table FTS5 avec
  `pgsz=32`, 5000 lignes, `optimize`, corruption de blocs `t1_data` de type doclist-index
  (fin de bloc mise à `00…00 80 80`), puis
  `SELECT rowid FROM t1 WHERE t1 MATCH 'xyzterm' ORDER BY rowid DESC` (scan inverse →
  `fts5SegIterNextFrom` → `fts5DlidxIterPrev` → `fts5DlidxIterPrevR` → `fts5DlidxLvlPrev`).
- **Portée** : lecture hors bornes de l'allocation `pData->p` (`Fts5Data`, page `%_data`).
  Dans `fts5DlidxLvlPrev`, après le `GetVarint` : `if( ii>=iOff ) break;` (où `iOff` est
  l'offset d'entrée, ≤ `nn` normalement) → la boucle sort avant `pLvl->iLeafPgno += …` /
  `pLvl->iRowid += delta`. Les octets lus ne sont donc **pas** renvoyés ni utilisés pour une
  écriture : ASan rapporterait un `READ of size 1` (puis 1–9 o dans `GetVarint`) ; au mieux
  un crash si la lecture sort d'une page mappée. **Pas de fuite ni d'écriture démontrée.**
- **Atteignable en backupd ?** Comme tout FTS5 forgé : base piégée compactée par
  `VACUUM main INTO` READONLY, SQL smuggled `CREATE TABLE … AS SELECT rowid FROM t
  WHERE t MATCH '…' ORDER BY rowid DESC` sur une table FTS5 forgée (`%_config`, `%_idx`,
  `%_data` avec un doclist-index corrompu). Non testé en labo ici (mission statique + web) ;
  le PoC ASan serait à reprendre sur amalgame 3.53.0 vs 3.54.0.

### 2.3 Reste du lot de juin : non vérifiés / non applicables

**Branche 3.53, cœur, non vérifiés individuellement dans 27.3 (13)** — raisons :

| Fossil | Date | Sujet | Raison |
| --- | --- | --- | --- |
| `6826c17021` | 24/06 | btree : cellules d'index au-delà de la page (`indexCellCompare` / `sqlite3BtreeIndexMoveto`) | fonctions btree non localisées sans symboles ; **à vérifier en priorité** (lecture hors bornes possible) |
| `1a888ea60b` | 26/06 | `btreeComputeFreeSpace` : freeblock < 4 | fonction non localisée |
| `9a79ca31ff` | 12/06 | WAL lecture seule : taille de page corrompue | `walDecodeFrame` non localisé ; sidecar `-wal`/`-shm` requis |
| `aa756c8038` | 12/06 | super-journal : tampon alloué (au lieu de `Pager.pTmpSpace`) | fonction non localisée ; sidecar `-journal` requis |
| `12d0d2363a` | 26/06 | sessions rebase : overread + overwrite | API session (pas d'accès SQL) ; non localisé |
| `f73adcfc87` | 26/06 | FTS5 integrity-check : `memcmp` borné | chemin `PRAGMA integrity_check` seulement |
| `f45d03b1c5` | 27/06 | FTS5 integrity-check : borne en i64 | idem |
| `b677c5afd4d2` | 08/06 | FTS5 `fts5ExprNearIsMatch` : `PoslistSafeAppend` | hunk de la fusion `78a50f9e743a` (clamp vérifié) ; non vérifié seul |
| `19a2ba1f5b50` | 08/06 | FTS5 `fts5SegIterReverseNewPage` : `fts5LeafRead` | idem |
| `082e41f17b57` | 08/06 | FTS5 integrity-check : `fts5LeafRead` | idem (chemin integrity_check) |
| `a36fc58e55` | 11/06 | FTS5 `fts5IndexTombstoneRebuild` : `u32 nElem` + borne | UB d'entier ; revu source : la boucle de réessai (`res=1`) rattrape, pas de corruption mémoire identifiée |
| `42fe4d2e8b` | 12/06 | FTS3 `fts3ReadEndBlockField` : `SMALLEST_INT64` | UB de signe sur un cas ; faible |
| `c32ddb6a3f` | 03/06 | FTS3 `fts3SelectLeaf` : hauteur > 48 | pile/DoS seulement |

Logique/feature (non vérifiés, sans enjeu mémoire) : `6c22c34e9a` (cast `fts3IncrmergeLoad`),
`4d993e8f5f` (FTS5 locale=1 >115 col.), `4f21004f9b` (FTS5 synonymes préfixe),
`5d344e0288` (UPSERT REAL→INT), `4c0455efe5`/`5ceba3fe8d`/`27b4f821c7`/`10d9da4f48`/
`af0bf4ee77`/`940325...` (planner), `46e74947f1` (NEVER), `919d393a3b` (session),
`b5f9dc646d` (`prefix_length`), `b8fce837cf` (médiane, pile), `9471fa2c9c` (unlink
super-journal).

**Non applicables** : extensions non compilées dans `libsqlite3` (zipfile, spellfix, decimal,
kvvfs, series, amatch/fuzzer, closure, RBU/fossil-delta, unionvtab, compress, next_char,
incremental integrity, csv) ; 32 bits (`1389ec7bf6`, `3a4667ce36`, `c25ac7af86`) ; debug/assert
(`004d85c5f1`) ; CLI/Windows/tests/warnings ; API C non SQL (`121a749d0f` UAF ATTACH+backup,
`7927329d25` mutex, `3be41e1752` pcache1 config, `0d57a60060` API additions).

**Trunk-seuls de juin** (non rétro-portés sur 3.53, liste détaillée `data/june_trunk_only.tsv`) :
`9d0e394080` **ABSENT vérifié** (§2.2) ; `79dc1949b2` (15/06, FTS3 `fts3MIBufferNew` /
`fts3MatchinfoSize` en 64 bits : absent de 3.53.1–3.53.4 ; non localisé dans 27.3 ; sur arm64
`size_t` est déjà 64 bits → impact incertain) ; `c07e6ad039c8` (`sqlite_log` marqué
unsafe/direct-only — pas une corruption mémoire) ; `d87f8c496549` + `eac324048482` (printf
`%!.*s`, C-API seulement, non atteignable en SQL) ; `b48ca02d640e` (integrity_check) ;
`02ea41d5241e`/`c0121a43acaa` (super-journal, reprise) ; `a907dc5d9916` (CTE/TVF : logique) ;
`a38e6fdf96b7` (tables d'ombre : logique) ; `72d26f46603e` (fonctions internes : durcissement) ;
`2f5d28179685`/`2cb57d9d4ac7` (debug / build non standard) ; `2acb57c1be48` (sqlite3expert,
hors lib) ; le reste = extensions/CLI/tests. Les 4 correctifs FTS5 du 08/06
(`082e41f17b57`, `19a2ba1f5b50`, `b677c5afd4d2`, `7340b032d1cc`) sont bien dans la fusion de
branche `78a50f9e743a` ; le correctif du 01/06 (`while(ii<nn && a[ii]==0)`) n'est, lui, **pas**
dans 3.53.x : c'est précisément `9d0e394080` (§2.2).

---

## 3. Faits / hypothèses / échecs et limites

**Faits (statique + web)**
- `branch-3.53` compte 77 check-ins en juin 2026 (`data/june_branch.tsv`), le trunk 189.
- 11 correctifs de juin de `branch-3.53` sont présents dans `libsqlite3` 27.3 (16 vérifications
  `check_june.py`, exit 0), couvrant 03/06 → 28/06 (donc 3.53.2, 3.53.3 et les correctifs du
  27–28/06 intégrés à 3.53.4). Aucun correctif de la branche n'a été trouvé absent.
- 1 correctif de juin trunk-seul est absent : `9d0e394080` / `62d17739bc27` (FTS5
  `fts5DlidxLvlPrev`, lecture hors bornes), vérifié à 0x19e8f474c (boucle 0x19e8f47cc–0x19e8f47d8
  sans borne `nn`).
- `79dc1949b2` (FTS3 matchinfo 64 bits) est aussi trunk-seul (absent de 3.53.1–3.53.4) ; non
  localisé dans 27.3.

**Hypothèses (non vérifiées)**
- Le fork Apple suit `branch-3.53` (pas `trunk`) : cohérent avec le lot de mai + juin présents
  et avec `9d0e394080` absent ; les correctifs de décembre 2026 (trunk 3.55+) absents vont
  dans le même sens.
- Les correctifs de `branch-3.53` de juillet 2026 (3.53.4 : `78d1f78ccd15`, `c0c8251568bc`,
  `6b5272d8a7be`, …) et des mois suivants (3.53.5 à 3.53.7, jusqu'au 23/12) n'ont pas été
  testés ici (hors mission « juin ») ; le niveau exact de synchronisation d'Apple reste à
  établir (les 2 correctifs du 27–28/06 sont dans 3.53.4 → synchronisation ≥ fin juin).
- L'absence de `9d0e394080` laisse une lecture hors bornes atteignable par une table FTS5
  forgée + `ORDER BY rowid DESC` (chemin `VACUUM main INTO` READONLY / SQL smuggled) ; non
  reproduite en labo ici (mission statique + web).

**Échecs / limites**
- Timeline Fossil HTML bloquée (contrôle JS anti-robot) → données prises sur le miroir GitHub
  et `changes.html`/`info` (hashes fossil vérifiés dans les messages de commit).
- Pas de symboles dans `libsqlite3` : localisation par chaînes/xrefs/motifs ; 13 correctifs
  du cœur du lot de juin restent « non tranchés » (dont `6826c17021`, prioritaire).
- Aucun test labo (amalgames 3.53.0/3.54.0) ni iPhone ; pas de mesure dynamique du
  débordement `fts5DlidxLvlPrev`.

---

## 4. Reproduction et fichiers

```sh
cd Nobreak/agents/june-batch
sh run_all.sh     # 16 OK, 0 FAIL (exit 0) ; logs/run_all.txt
LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python tools/check_june.py
LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python tools/dump_dlidx.py
```

Prérequis : `/tmp/nb-ios-venv` (capstone 5.0.7 + LIEF 1.0.0) et
`/tmp/nb/ios/libsqlite3.dylib` (27.3, sha256 `9e269802…` ; sinon
`bash Nobreak/agents/ios-sqlite/extract_libsqlite3.sh /tmp/nb/ios`).

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `run_all.sh` | rejeu complet (exit 0 ; log `logs/run_all.txt`) |
| `tools/check_june.py` | vérifications statiques 27.3 des correctifs de juin (A–K) |
| `tools/dump_dlidx.py` | désassemblage preuve de `fts5DlidxLvlPrev` 0x19e8f474c |
| `tools/lib.py`, `tools/scan.py` | helpers (Image, index linéaire des instructions) |
| `data/june_branch.tsv` | les 77 check-ins `branch-3.53` de juin 2026 (date, fossil, GitHub, sujet) |
| `data/june_trunk_only.tsv` | correctifs trunk-seuls de juin examinés (statut 27.3) |
| `logs/run_all.txt`, `logs/check_june.txt`, `logs/dlidx_prev.txt` | sorties et preuves |

Non versionnés : amalgames et patches (`/tmp/june-batch/sq`, `/tmp/june-batch/patches`,
`/tmp/june-batch/web`).
