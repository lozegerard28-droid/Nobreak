# docsize-2712 — bug SQLite `251a6ce62e` (sur-lecture FTS5 sur varint `%_docsize` tronqué, correctif `7386ba0af6949` / git `624cd843d5`, 27/12/2026) : labo, atteignabilité, statique 27.3

Sous-agent « docsize-2712 », vague 26, 2026-12-27/28. Périmètre : `Nobreak/agents/docsize-2712/` et
scratch `/tmp/docsize-2712/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : labo Linux x86_64 + statique 27.3).

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Le bug se reproduit-il au labo ? | **Oui.** Reproducteur du forum (Q7 / LeoQ7_, 27/12/2026 07:50 UTC) : table FTS5 à 135 colonnes, `t_docsize` remplacée par une vue qui rend un enregistrement de 1208 o (1207 × `0x80` + `0x80`, dernier varint tronqué). 3.53.0, 3.54.0 et 3.55.0 ASan : `heap-buffer-overflow`, **`READ of size 1`** à 0 o après une région de **1216 o** (1208 + en-tête de 8 o du build), pile `sqlite3Fts5GetVarint32` ← `fts5StorageDecodeSizeArray` ← `sqlite3Fts5StorageDocsize` ← `fts5ApiColumnSize` ← `fts5Bm25Function`. Sans ASan (3.55.0) : `database disk image is malformed` (rc=1). | **Mesuré** (A) |
| 2 | Portée de la sur-lecture : combien d'octets, quelles valeurs ? | **1 à 8 octets hors de l'enregistrement.** Le varint tronqué est décodé par `sqlite3Fts5GetVarint32` (cas 1–3 octets en ligne, puis `sqlite3Fts5GetVarint` jusqu'à **9 octets**). Avec un allocateur « garde » (remplit de `p` les octets après chaque allocation) : si le 1er octet hors borne a le bit 7 clair → varint de 2 à 6 octets, **1 octet lu hors borne**, valeur = `p` (0..127) ; si le bit 7 est mis, le varint va jusqu'à 9 octets → **7 ou 8 octets lus hors borne**, valeur = 31 bits bas du varint (p. ex. `p=0x80` → 128, `0x81` → 541 098 369, `0xFF` → 2 147 483 647). Modèle Python du varint : **18/18 cas identiques**. La valeur atterrit dans `aCol[134]` (et dans la somme `iCol=-1`). | **Mesuré** (B, C, D) |
| 3 | Visible en SQL pur ? | **Non.** Seuls `bm25` (`xColumnSize(-1)`) et `snippet` (`xColumnSize(i)` par colonne) appellent `xColumnSize` ; `highlight` et `fts5_get_locale` non. `bm25` et `snippet` **propagent l'erreur** (`SQLITE_CORRUPT_VTAB` = 267 → « database disk image is malformed ») et la requête s'arrête : la valeur issue des octets hors borne n'est jamais renvoyée. La 1re `xColumnSize` remplit pourtant `*pnToken` avant de rendre 267, et `fts5ApiColumnSize` efface le drapeau `FTS5CSR_REQUIRE_DOCSIZE` : un **2e appel** rend `rc=0` avec la valeur en cache — mesuré avec une fonction auxiliaire **personnalisée** (`xCreateFunction`, `colsize_retry(t,134)` : `rc1=267 n1=56 | rc2=0 n2=56` en 3.55 non-ASan ; avec le correctif : `rc1=267 | rc2=267`). Aucune fonction intégrée ne fait ce 2e appel. | **Mesuré** (B, E, G) |
| 4 | Atteignable dans la chaîne ? | **Oui, mais sans gain.** La base forgée s'ouvre en READONLY sur connexion neuve. `VACUUM main INTO` simple : rc=0, aucune lecture (rien n'appelle `xColumnSize`). Avec une ligne de schéma smuggled (`CREATE TABLE IF NOT EXISTS pwn AS SELECT bm25(t) FROM main.t('abc')`, vue `pwn`, rootpage 2) : le SELECT tourne dans `vacuum_db` pendant `VACUUM main INTO` → **même `READ of size 1`** (3.53/3.55 ASan, pile … `fts5Bm25Function` ← `execSql` ← `sqlite3RunVacuum`) ; non-ASan : `VACUUM` **rc=11** `database disk image is malformed` (pas de fichier de sortie). Voie trigger forgé (`agents/dml-triggers`) : **refusée** (`trigger trsrc cannot reference objects in database main`). | **Mesuré** (F) |
| 5 | Correctif dans `libsqlite3` 27.3 ? | **Absent.** `sqlite3Fts5StorageDocsize` = **0x19e9090d8..0x19e909290** (110 instructions, `fts5StorageDecodeSizeArray` inlinée) ; entre le chargement de `nBlob` (`mov x21, x0` à 0x19e9091a4) et la tête de boucle (0x19e9091d4) il n'y a que `cmp w23,#1` (nCol<1) et l'init : **aucun test de `aBlob[nBlob-1] & 0x80`**. Source-id `2026-04-09 …aapl` (antérieur au correctif du 27/12/2026). | **Fait statique** (G) |
| 6 | Verdict | **Sur-lecture de 1 à 8 octets sans conséquence en SQL pur** : ni fuite (aucune fonction auxiliaire personnalisée dans BackupAgent2), ni écriture, ni contrôle. Le seul effet visible dans la chaîne est que `VACUUM` échoue (rc=11) après la lecture au lieu de réussir. Pas un nouveau primitif. | — |

---

## 1. Méthode et builds

- Amalgames officiels 3.53.0 / 3.54.0 / 3.55.0 (`/tmp/nb-sq/sqlite-amalgamation-{3530000,3540000,3550000}`),
  options proches d'Apple (FTS3/4/5, `FTS3_TOKENIZER`, RTREE, DBSTAT, BYTECODE, MATH, CARRAY,
  `DQS=3`, `RECURSIVE_TRIGGERS`, `MAX_PAGE_SIZE=65536`, `THREADSAFE=0`, `-O1 -g` ; `-fsanitize=address`
  pour les variantes ASan). `build.sh` → `/tmp/docsize-2712/bin/` : `sqlite3_{353,354,355}_asan`,
  `sqlite3_{353,355}`, `oracle_{353,354,355}` et `_asan` (harnais `tools/oracle.c`),
  `sim_{353,355}_asan` (`src/probe/vacuum_probe.c`, ouverture READONLY + `VACUUM main INTO`).
- `build_fix.sh` → contrôle : 3.55.0 + correctif amont (`tools/patch_fix.py` : test
  `if( nBlob>0 && (aBlob[nBlob-1] & 0x80) ) return 1;` dans `fts5StorageDecodeSizeArray`,
  `if( rc==SQLITE_OK ) CsrFlagClear(...)` dans `fts5ApiColumnSize`) → `sqlite3_355_fix`,
  `sqlite3_355_fix_asan`, `oracle_355_fix`.
- `tools/oracle.c` (harnais, sans ASan ou avec) :
  - `retry <db> <iCol>` : enregistre la fonction auxiliaire `colsize_retry(t, iCol)` via
    l'API publique (`SELECT fts5(?1)` + `sqlite3_bind_pointer(...,"fts5_api_ptr",...)` +
    `xCreateFunction`) qui appelle `xColumnSize()` **deux fois** sur la même ligne ;
  - `guard <octet> retry <db> <iCol>` : même chose avec un allocateur SQLite personnalisé
    (`sqlite3_config(SQLITE_CONFIG_MALLOC)`) qui remplit de `<octet>` **64 octets après chaque
    allocation** : la lecture hors borne devient déterministe et lisible sans ASan ;
  - `vac <db> <out>` : `VACUUM main INTO` sur connexion READONLY neuve ; `query <db> <sql>`.
  - Note : dans une fonction auxiliaire FTS5, `apVal[0]` est le **1er argument après le nom de
    table** (le cœur FTS5 retire la référence de table, passée comme identifiant de curseur).
- PoCs : `pocs/docsize.py` = générateur du forum verbatim ; `pocs/mkdb.py` (enregistrement
  arbitraire) ; `pocs/mkrec.py <N> [derniers octets]` (enregistrement de longueur N à varint
  final tronqué) ; `pocs/build_smug.sql` (ligne de schéma smuggled) ; `pocs/build_trig.sql`
  (trigger forgé) ; `tools/varint_model.py` (portage Python de `sqlite3Fts5GetVarint`).
- Statique : `/tmp/nb/ios/libsqlite3.dylib` (sha256 `9e269802…`), `/tmp/nb-ios-venv`
  (capstone 5.0.7 + LIEF), `agents/ios-sqlite/tools/disasm_libsqlite.py` ;
  `tools/check_apple_docsize.py`.
- Rien n'a été exécuté sur l'iPhone ; labo x86_64/glibc, pas de XZone réel.

---

## 2. Faits mesurés (labo)

### 2.1 A — reproducteur du forum

`pocs/docsize.py` : `.dbconfig defensive off` ; `CREATE VIRTUAL TABLE t USING fts5(c0,…,c134)` ;
`INSERT INTO t(c0) VALUES('abc')` ; `DROP TABLE t_docsize` ;
`CREATE VIEW t_docsize AS SELECT id, substr(x'<1207×80 + 80>', id) AS sz FROM t_content` (1208 o).

| Build | rc | Résultat (logs) |
| --- | --- | --- |
| `sqlite3_353_asan`, `_354_asan`, `_355_asan` (`--safe -readonly`, `SELECT bm25(t) FROM t('abc')`) | 1 | `heap-buffer-overflow`, `READ of size 1`, `0 bytes after 1216-byte region` ; `sqlite3Fts5GetVarint32` ← `fts5StorageDecodeSizeArray` ← `sqlite3Fts5StorageDocsize` ← `fts5ApiColumnSize` ← `fts5Bm25Function` ← `fts5ApiInvoke` ← `fts5ApiCallback` (`logs/forum_{353,354,355}_asan.txt`) |
| `sqlite3_355` non-ASan | 1 | `database disk image is malformed` (`logs/forum_355_nonasan.txt`) |

Décomposition : 135 variables à décoder ; les 134 premiers varints de `0x80` font 9 octets chacun
(1206 o) ; le 135e varint démarre à l'offset 1206 (2 octets dans l'enregistrement, `0x80 0x80`),
puis `sqlite3Fts5GetVarint` lit l'octet 1208 (hors borne) : `a` = `p0<<14 | p2` a le bit 7 mis
(`p2 = 0x80`) → chemin 64 bits → lecture jusqu'à 9 octets. Le décodage rend ensuite
`iOff != nBlob` (1206 + n ≠ 1208) → `bCorrupt = 1` → `rc = 0x10b = FTS5_CORRUPT` = 267.

### 2.2 B — oracle `xColumnSize()` doublé (fonction auxiliaire personnalisée)

`oracle_355 retry doc355.db 134` (`logs/oracle_retry_355.txt`) :

```
row: 1 | rc1=267 n1=56 | rc2=0 n2=56
```

1er appel : `SQLITE_CORRUPT_VTAB` (267), mais `*pnToken` contient déjà `aCol[134]` (56 = octet
du tas après l'enregistrement dans ce run) ; le drapeau `FTS5CSR_REQUIRE_DOCSIZE` est effacé
quand même ; 2e appel : `rc=0`, `n=56` (valeur en cache, issue des octets hors borne).
Avec le correctif (`oracle_355_fix retry doc355.db 134`) : `rc1=267 n1=0 | rc2=267 n2=0`
(le drapeau n'est plus effacé, `aCol` n'est pas rempli ; `logs/oracle_retry_355_fix.txt`).

### 2.3 C — matrice allocateur « garde » (longueur lue hors borne, valeur)

`tools/replay_matrix.py` (18 cas, `logs/guard_matrix.txt`), allocateur garde de `oracle_355`
(`guard <p> retry <db> 134`), le modèle `tools/varint_model.py` prédit la valeur :

| Enregistrement | octets du varint dans l'enregistrement | `p < 0x80` | `p ≥ 0x80` (bit 7 mis) |
| --- | --- | --- | --- |
| N=1207, `… 80` | 1 (`0x80`) | varint 2 o, **1 o hors borne**, valeur = `p` (0..127) | varint 9 o, **8 o hors borne**, p. ex. `p=0x80`→128, `p=0x81`→541 098 369, `p=0xC8`→304 367 816, `p=0xFF`→2 147 483 647 |
| N=1208, `… 80 80` | 2 (`0x80 0x80`) | varint 3 o, 1 o hors borne, valeur = `p` | varint 9 o, **7 o hors borne** (`p=0x80`→128, `p=0xFF`→2 147 483 647) |
| N=1204, `… 80×5` | 5 | varint 6 o, 1 o hors borne, valeur = `p` | varint 9 o, **4 o hors borne** (`p=0xFF`→536 870 911) |

→ **minimum 1 octet, maximum 8 octets** lus hors de l'enregistrement (varint de 9 octets qui
commence 1 octet avant la fin et dont les 8 octets suivants ont le bit 7 mis). Les 18 valeurs
observées = modèle. `aCol[134]` reçoit les 31 bits bas du varint (`& 0x7fffffff`).

### 2.4 D — seuil du lookaside

`SQLITE_DEFAULT_LOOKASIDE` = 1200 o par emplacement : un enregistrement ≤ 1200 o vient d'un
emplacement lookaside et l'octet lu après est le voisin de l'emplacement (pas le garde) ;
à partir de **1201 o** l'enregistrement vient de `sqlite3_malloc` et l'octet lu est le garde
(`logs/guard_N1200.txt` : `n1` ≠ 65 ; `logs/guard_N1201.txt` : `n1=65`). C'est pourquoi le
PoC du forum fait 1208 o (> 1200).

### 2.5 E — fonctions intégrées

| Requête sur `doc355.db` | ASan | non-ASan |
| --- | --- | --- |
| `SELECT bm25(t) FROM t('abc')` | `READ of size 1` (pile 2.1) | `database disk image is malformed` |
| `SELECT snippet(t,-1,'[',']','...',64) FROM t('abc')` | `READ of size 1`, `fts5SnippetFunction` (sqlite3.c:251479) | `database disk image is malformed` |
| `SELECT quote(highlight(t,0,'[',']')) FROM t('abc')` | aucun rapport ASan, rend `'[abc]'` | `'[abc]'` (pas de lecture du docsize) |

Fonctions auxiliaires FTS5 intégrées (3.55.0) : `snippet`, `highlight`, `bm25`,
`fts5_get_locale`. Seuls `snippet` et `bm25` appellent `xColumnSize`, une fois par ligne (le
2e appel de `snippet` — `if( rc==SQLITE_OK && nColSize==0 )` — n'a lieu que si `rc==OK`).
Les deux envoient l'erreur à SQL (`fts5AuxResultError`) : **aucune valeur n'est rendue en SQL pur**.

### 2.6 F — atteignabilité dans le chemin `VACUUM main INTO` (READONLY)

- `VACUUM main INTO` simple sur `doc355.db` : **rc=0**, aucun rapport ASan ; la sortie
  (`out_plain.db`, 28 672 o) garde `t, t_data, t_idx, t_content, t_config` et la vue `t_docsize`
  (`logs/plain_vac_355.txt`). VACUUM ne lit pas le docsize (aucun appel `xColumnSize`).
- Ligne de schéma smuggled (`pocs/build_smug.sql`) : vue `pwn` + ligne `type='table'`,
  `name='pwn'`, `rootpage=2`, `sql="CREATE TABLE IF NOT EXISTS pwn AS SELECT bm25(t) FROM
  main.t('abc')"`. `sim_355_asan run smug355.db out.db` :
  `READ of size 1` à 0 o après 1216 o, pile `… fts5Bm25Function` ← `fts5ApiInvoke` ←
  `fts5ApiCallback` ← `sqlite3VdbeExec` ← `execSql` ← `execSqlF` ← `sqlite3RunVacuum`
  (`logs/smug_vac_355_asan.txt`) ; même chose en 3.53.0 ASan (mesuré). Non-ASan 3.55 :
  `VACUUM main INTO '…': rc=11 extended=11 err=database disk image is malformed`
  (`logs/smug_vac_355_nonasan.txt`) ; pas de fichier de sortie.
- Trigger forgé (`pocs/build_trig.sql`, recette `agents/dml-triggers`) :
  `VACUUM … : rc=1 err=trigger trsrc cannot reference objects in database main`
  (`logs/trig_vac_355_asan.txt`) — un trigger de `vacuum_db` ne peut pas viser `main.t`.
- Contrôle avec le correctif : `VACUUM` rc=11 sans lecture ASan ; l'oracle garde-65 ne lit pas
  le garde (`n=0`).

---

## 3. Fait statique (27.3) — correctif absent

`tools/check_apple_docsize.py` (`logs/apple_check_docsize.txt`) suit le chemin sans symboles :

1. modèle SQL `SELECT sz%s FROM %Q.'%q_docsize' WHERE id=?` en `__cstring` : **0x19e9436d7** ;
2. table `azStmt[]` en `__DATA_CONST.__const` : **0x1e0d45560** (12 entrées, mots à fixup
   chaîné arm64e : 43 bits bas = cible − 0x180000000 ; entrée 9 `LOOKUP_DOCSIZE` à 0x1e0d455a8) ;
3. xréfs de la table → `fts5StorageGetStmt` = **0x19e8ecaa8** ;
4. appelants (`bl`) → celui qui appelle `fts5StorageGetStmt` avec `w1 = #9` puis
   `_sqlite3_step`, `_sqlite3_column_blob`, `_sqlite3_column_bytes`, `_sqlite3_reset` :
   **`sqlite3Fts5StorageDocsize` = 0x19e9090d8..0x19e909290** (110 instructions) ;
   contrôle par la table statique `sFts5Api` (0x1e41549c0, `__AUTH_CONST.__const`, `iVersion=4`) :
   entrée [12] `xColumnSize` = 0x19e906860 (`fts5ApiColumnSize`, 167 instructions), qui appelle
   0x19e9090d8 à 0x19e906a94 ;
5. la boucle de décodage (inlinée) : après `bl _sqlite3_column_bytes` (0x19e9091a0) :

```
0x19e9091a4: mov  x21, x0            ; nBlob
0x19e9091a8: cmp  w23, #1            ; nCol < 1 ?
0x19e9091ac: b.lt 0x19e90924c
0x19e9091b0: mov  x25, #0            ; i = 0
0x19e9091b4: mov  w24, #0            ; iOff = 0
0x19e9091b8: b    0x19e9091d4
0x19e9091d4: cmp  w24, w21           ; iOff >= nBlob -> corrupt
0x19e9091d8: b.ge 0x19e909244
0x19e9091dc: add  x0, x22, w24, uxtw
0x19e9091e0: ldrsb w9, [x0]  …       ; varint 1/2/3 octets en ligne
0x19e90922c: … bl 0x19e8f41a0        ; sqlite3Fts5GetVarint32 (chemin 64 bits, 0x19e909230)
```

**Aucun test `nBlob>0 && (aBlob[nBlob-1] & 0x80)`** entre 0x19e9091a4 et 0x19e9091d4 (ni ailleurs
dans la fonction) : entre le chargement de `nBlob` et la boucle il n'y a que le test `nCol<1` et
l'initialisation. Le correctif `7386ba0af6949` (27/12/2026) ajoute ce test en tête de
`fts5StorageDecodeSizeArray` ; le source-id du binaire (`2026-04-09 12:25:13 8fa8248e…aapl`)
lui est antérieur de 8 mois. **Verdict statique : correctif ABSENT en 27.3.**

Contrôle (labo) : `sqlite3_355_fix_asan` sur `doc355.db` → aucun rapport ASan, « malformed » ;
`oracle_355_fix` garde 65 → `n=0` ; `colsize_retry` → `rc1=267 rc2=267`.

---

## 4. Hypothèses, limites, échecs

**Hypothèses (non vérifiées)**
- Sur iOS, les 1 à 8 octets lus après l'enregistrement sont les octets voisins du bloc
  `sqlite3_malloc` (tas XZone de BackupAgent2) — valeur inconnue ; aucun crash attendu (lecture
  de tas ordinaire), aucune trace.
- Le comportement de 27.3 est celui de 3.53.0 + rétro-portages (le correctif est du 27/12/2026,
  soit postérieur à tous les amalgames testés).

**Limites / échecs**
- Le bug ne donne **aucune fuite en SQL pur** : la valeur n'est observable que par une fonction
  auxiliaire personnalisée (`xCreateFunction`), absente de la surface SQL d'Apple
  (`agents/sql-surface-static` : 156 fonctions vanilla, 4 auxiliaires FTS5 intégrées).
- La sur-lecture est toujours accompagnée de `SQLITE_CORRUPT_VTAB` : `iOff` après le varint
  tronqué vaut `début + 2..9` alors que `nBlob` vaut au plus `début + (longueur restante)` →
  jamais égal ; le décodage ne réussit jamais.
- Enregistrement ≤ 1200 o : l'octet lu reste dans l'emplacement lookaside (pas hors de
  l'allocation SQLite) ; il faut > 1200 o pour une vraie lecture hors allocation.
- Le déclenchement exige une vue à la place d'une table d'ombre `%_docsize` (base forgée avec
  `defensive off` à la construction ; s'ouvre ensuite normalement en READONLY, y compris avec
  `--safe`).
- Voie trigger forgé : bloquée (`cannot reference objects in database main`), mesuré.
- Non testé sur iPhone (`d367d03`) ; pas de PAC/XZone réel ; labo x86_64/glibc.

---

## 5. Reproduction et fichiers

```sh
cd Nobreak/agents/docsize-2712
sh build.sh                                   # /tmp/docsize-2712/bin (amalgames /tmp/nb-sq)
sh build_fix.sh                               # 3.55.0 + correctif 7386ba0af6949
sh run_all.sh                                 # rejeu complet, exit 0 (logs/ mis à jour)
LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python tools/check_apple_docsize.py
```

`run_all.sh` (vérifié, **exit 0** : `run_all OK`) couvre A (3 versions ASan + non-ASan),
B (oracle doublé, avant/après correctif), C (matrice garde, 18 cas = modèle), D (seuil 1200/1201),
E (`snippet`/`highlight`), F (`VACUUM` simple, smuggled, trigger), G (contrôle correctif + statique).

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `run_all.sh` | rejeu complet (exit 0) |
| `build.sh`, `build_fix.sh` | builds 3.53/3.54/3.55 (CLI, oracle, sim_vac) ; contrôle 3.55 + correctif |
| `tools/oracle.c` | harnais : `query`, `vac`, `retry`/`retry2` (aux `colsize_retry`/`colsize_once` via `fts5_api`), `guard <octet>` (allocateur garde) |
| `tools/varint_model.py` | portage Python de `sqlite3Fts5GetVarint` (prédiction de la valeur) |
| `tools/replay_matrix.py` | matrice garde (N=1207/1208/1204 × octets de garde), comparaison au modèle |
| `tools/check_apple_docsize.py` | statique 27.3 : `sqlite3Fts5StorageDocsize` 0x19e9090d8, garde ABSENTE |
| `tools/patch_fix.py` | application du correctif amont `7386ba0af6949` (contrôle) |
| `pocs/docsize.py` | générateur du forum (verbatim) |
| `pocs/mkdb.py`, `pocs/mkrec.py` | base forgée à enregistrement arbitraire ; enregistrement de longueur N à varint final tronqué |
| `pocs/build_smug.sql`, `pocs/build_trig.sql` | ligne de schéma smuggled (VACUUM) ; trigger forgé (refusé) |
| `logs/` | sorties : `forum_*`, `oracle_retry_*`, `guard_*`, `snippet_*`, `highlight_*`, `plain_vac_*`, `smug_vac_*`, `trig_vac_*`, `fix_*`, `apple_check_docsize.txt` |
