# report-1102 — second rapport SQLite du 01/12/2026 (« Six memory-safety issues under DEFENSIVE=ON ») dans iOS 27.3 : correctifs ABSENTS (statique : issues 1, 3, 4, 5 ; labo : les 8 PoC reproduisent sur 3.54.0 et sont corrigés sur 3.55.0)

Sous-agent « report-1102 », vague 29, 2026-12-28. Périmètre : `Nobreak/agents/report-1102/` et
scratch `/tmp/report-1102/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : statique + web + labo Linux).

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Quel est le second rapport du 01/12/2026 ? | « Six memory-safety issues under DEFENSIVE=ON » (Dominik Maier, `sqlite.org/bugs/info/2026-12-01T11:02:31Z`), vérifié sur 3.55.0 trunk `2aa730c28e` (30/11) : 6 problèmes (5 UAF + 1 récursion mutuelle) : FTS5 rank (`zRank`), finalisation réentrante FTS5 (`FTS5_STMT_LOOKUP`), DBSTAT après `DETACH`, Bytecode VTab (p4 statique / sous-programmes), Bytecode/Tables-Used (reset de schéma en cours de ligne), FTS5 `fts5StructureMakeWritable`. | Fait (web, `report2.txt`) |
| 2 | Quels correctifs upstream ? | Tous sur **trunk**, du 01/12 20:10 UTC au 02/12 10:49 UTC : Issue 1 `dc06bbfff869d601` = GitHub `915a0dbc03f3564b` (02/12 10:13) ; Issue 2 `f2e67e70c1e0f7c2` = `985af5eeda7660bd` (02/12 10:31) ; Issue 3 `f39db0687e78bd8b` = `5af112c82714899a` (01/12 22:23) ; Issues 4+5 `21cb1f9f9895670f` = `617b87343334a032` (01/12 20:10) ; Issue 6 `5c25524df0e232aa` = `eca6b005729662f6` (02/12 10:49). Patches GitHub dans `/tmp/report-1102/patches/`. `branch-3.53` (rétro-portée par Apple) n'a que 3 commits depuis le 20/11 (`agents/batch-0112`) → cohérent avec des correctifs trunk-seuls, non rétro-portés (non revérifié ici sur la branche). | Fait (web + patches) |
| 3 | Statique `libsqlite3` 27.3 (`9e269802…`) : présents ou absents ? | **ABSENTS pour les issues 1, 3, 4, 5** (preuves d'instructions ci-dessous, `tools/check_1102.py` : 12 ok / 0 FAIL). **Issues 2 et 6 : non tranchées statiquement** (fonctions FTS5 `static` non localisées dans le binaire strippé à ce stade). | Fait statique (1, 3, 4, 5) ; non tranché (2, 6) |
| 4 | Labo 3.54.0 (source du fork Apple) / 3.55.0 (corrigé) ? | **Les 8 PoC (6 issues, 2A/2B pour l'issue 2) déclenchent ASan sur 3.54.0** : heap-use-after-free ×7, stack-overflow ×1 (`logs/lab_matrix.txt`). **Aucune erreur ASan sur 3.55.0** ; les messages 3.55 confirment les correctifs (`database schema has changed` = test `expired` d'issue 5 ; `no such database: s_aaa…` = `statFilter` par nom d'issue 3 ; `SQL logic error` = verrou de récursion `bLock` d'issue 2). | Mesuré (`logs/lab_matrix.txt`) |
| 5 | La fuite `vtab:%p` de `bytecode()` (notre chaîne) est-elle touchée ? | **Non : elle reste valide.** Le correctif d'issue 4 ne change que la durée de vie du texte P4 (copie `SQLITE_TRANSIENT`/`sqlite3_free` au lieu d'un cache `pCur->zP4` rendu en `SQLITE_STATIC`) ; issue 5 ajoute un test `Vdbe.expired` en tête de `bytecodevtabColumn`. 27.3 a **l'ancien code** (cache `pCur->zP4` à `+0x28`, `SQLITE_STATIC`, aucun test `expired`) ; `sqlite3VdbeDisplayP4` 0x19e846a44 référence toujours `vtab:%p` → le texte `vtab:%p` est produit de la même façon. Le durcissement upstream ne supprime pas `vtab:%p`. | Fait statique |
| 6 | Verdict pour la chaîne ? | 27.3 (fork avril 2026) est vulnérable aux 6 issues du second rapport du 01/12 (mêmes raisons que le premier lot : correctifs trunk-seuls de décembre, absents). **Nouvelles pistes labo** : (a) issue 4 = **UAF en lecture dans `sqlite3VdbeExec` (memcpy)** atteignable par un simple `SELECT DISTINCT` sur `bytecode()` — à tester dans le contexte `VACUUM` READONLY (SQL smuggled) et pour une éventuelle fuite de tas ; (b) issue 5B = `sqlite3VdbeDisplayP4` sur un `Table` libéré (lecture de `zName`) — même famille ; (c) issue 1 = UAF `pConfig->zRank` via trigger `AFTER UPDATE` + `ON CONFLICT DO UPDATE` (DML/trigger possible dans le VACUUM par la ligne `type='index'`, cf. vague 28). Aucune exploitation, aucune exécution de code démontrée ici. | Fait statique + labo ; pistes |

---

## 1. Sources et méthode

- **Rapport** : `https://sqlite.org/bugs/info/2026-12-01T11:02:31Z` (copie texte
  `report2.txt`, HTML `report2.html` dans `/tmp/report-1102/`), réponse de drh le 02/12
  (statut Resolved) donnant les 5 check-ins Fossil : `dc06bbfff869d601`, `f2e67e70c1e0f7c2`,
  `f39db0687e78bd8b`, `21cb1f9f9895670f`, `5c25524df0e232aa`.
- **Patches** : miroir GitHub `sqlite/sqlite` (branche `master`), commits `.patch` du
  02/12/2026 : `915a0dbc03f3564b` (issue 1), `985af5eeda7660bd` (issue 2),
  `5af112c82714899a` (issue 3), `eca6b005729662f6` (issue 6), et `617b87343334a032`
  (issues 4+5, déjà dans `/tmp/batch-0112/patches/`). Le patch `01c844d7bc43.patch`
  (fossile `607dffbe`, « DDL interdit pendant un prepare ») est un durcissement associé du
  même jour, hors des 6 issues.
- **Statique 27.3** : `/tmp/nb/ios/libsqlite3.dylib` (sha256
  `9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base 0x19e790000),
  `/tmp/nb-ios-venv/bin/python` (capstone 5.0.7 + LIEF 1.0.0), `agents/ios-sqlite/tools/disasm_libsqlite.py`.
  Les structures `sqlite3_module` sont lues dans le dsc (pointeurs chainés : low48 +
  0x180000000), comme dans `agents/batch-0112`.
- **Labo** : amalgames `/tmp/nb-sq/sqlite-amalgamation-{3540000,3550000}`, `gcc -O1 -g
  -fsanitize=address`, options `FTS5 FTS3 FTS3_PARENTHESIS FTS4 RTREE DBSTAT_VTAB
  MATH_FUNCTIONS BYTECODE_VTAB STMT_SCANSTATUS DQS=3 THREADSAFE=0` (`build.sh`,
  binaires `/tmp/report-1102/sq354_asan`, `sq355_asan`). PoC : `pocs/issue{1,2a,2b,3,4,5a,5b,6}.sql`
  (générés par `tools/mk_pocs.py` d'après le forum ; l'issue 3 utilise un nom de schéma de
  1502 caractères). `tools/run_lab.sh` → `logs/lab_matrix.txt` + `logs/issue*_{354,355}.{err,out}`.

---

## 2. Les 6 issues, ce que fait chaque correctif

| Issue | Fonction (source 3.54.0) | Correctif (01–02/12/2026) | Effet du correctif |
| --- | --- | --- | --- |
| 1 | `fts5CursorParseRank` (`fts5_main.c`) : `pCsr->zRank = pConfig->zRank` (pointeurs nus) | `915a0dbc` / `dc06bbfff` | copie possédée par curseur (`sqlite3Fts5Strndup(&rc, pConfig->zRank, -1)` et `zRankArgs`, + `FTS5CSR_FREE_ZRANK`) |
| 2 | `fts5StorageDeleteFromIndex`, `sqlite3Fts5StorageFindDeleteRow` (`fts5_storage.c`) : `sqlite3_step(pSeek)` direct | `985af5ee` / `f2e67e70` | nouveau helper `fts5StorageStepContent` : `p->pConfig->bLock++` avant `sqlite3_step`, `bLock--` après (verrou de récursion FTS5) |
| 3 | `statConnect` / `statFilter` (`dbstat.c`) : `StatTable.iDb` (entier) + `pCsr->iDb = pTab->iDb` | `5af112c8` / `f39db068` | `StatTable.zDb` (copie du nom, `strlen+1`, `memcpy`, allocation `sizeof(StatTable)+nDb`) ; `statFilter` résout par `sqlite3FindDbName(pTab->db, pTab->zDb)` et renvoie `no such database: %s` |
| 4 | `bytecodevtabColumn` (`vdbevtab.c`) : `pCur->zP4` mis en cache, `sqlite3_result_text(..., SQLITE_STATIC)` ; `tables_used.type/schema/name` en `SQLITE_STATIC` | `617b8734` / `21cb1f9f` | plus de champ `zP4` : `sqlite3VdbeDisplayP4` appelé à chaque colonne, résultat rendu avec `sqlite3_free` comme destructeur (propriété transférée) ; `SQLITE_TRANSIENT` pour type/schema/name et pour `subprog` |
| 5 | `bytecodevtabColumn` : pas de verrou de schéma | `617b8734` / `21cb1f9f` | en tête de `bytecodevtabColumn` : `if( ((Vdbe*)pCur->pStmt)->expired==1 ){ result_text("schema change"); return SQLITE_SCHEMA; }` ; `nSchemaLock` dans `bytecodevtabFilter` (hors binaire, non vérifié) |
| 6 | `fts5StructureMakeWritable` (`fts5_index.c`) : niveau vide (`nSeg==0`) → `sqlite3Fts5MallocZero(pRc, 0)` = NULL → libère `pNew` et sort avec `*pp = NULL` | `eca6b005` / `5c25524d` | `if( nByte==0 ) continue;` et `*pp = pNew;` déplacé dans `if( pNew )` |

---

## 3. Statique 27.3 (`tools/check_1102.py`, `logs/check_1102.txt`)

### 3.1 Issues 4 et 5 — Bytecode/Tables-Used VTab (**ABSENTES**)

- Chaîne : `sqlite3VdbeBytecodeVtabInit` **0x19e8be3a4** (chaîne `bytecode` 0x19e944ebc,
  `tables_used` 0x19e944ec7) enregistre le module **0x1ef3ab0a0** (même module pour les deux,
  `pAux = &db` pour `tables_used`) : xConnect 0x19e923490, xBestIndex 0x19e923534,
  xDisconnect 0x19e923600, xOpen 0x19e9236c0, xClose 0x19e92374c, xFilter 0x19e9238f0,
  xNext 0x19e923ba8, xEof 0x19e923cd8, **xColumn 0x19e923ce8**.
- **xColumn 0x19e923ce8..0x19e923fb0 = ancien code 3.54.0** :
  - cache `pCur->zP4` : `0x19e923df4 ldr x9,[x0,#0x28] ; 0x19e923df8 cbnz x9,#0x19e923e28` ;
    sinon `0x19e923e14 bl 0x19e846a44` (`sqlite3VdbeDisplayP4`) puis `0x19e923e24 str x0,[x21,#0x28]` ;
    `0x19e923e34 mov x0,x1 ; mov x1,x9 ; b 0x19e923ed8` → `mov w2,#-1 ; mov w3,#1 ; mov x4,#0 ;
    bl 0x19e80fb74` (x4 = 0 = `SQLITE_STATIC`) ;
  - `xNext` 0x19e923ba8 : `0x19e923bc8 ldr x20,[x0,#0x28] ; cbz` puis libération via
    `sqlite3Config.xFree` (`[0x1edec2218+0x10]`, `blraaz`) et `0x19e923c58 str xzr,[x19,#0x28]` —
    le champ `zP4` existe dans le curseur ;
  - `tables_used` cases 20–22 : `0x19e923e5c/e74/e8c` chargent `[x0,#0x40]` (`zName`),
    `[x0,#0x38]` (`zSchema`), `[x0,#0x30]` (`zType`) et passent par `0x19e923ed0` (`w2=-1,
    x4=0`) → `SQLITE_STATIC` (le correctif mettrait `SQLITE_TRANSIENT` = -2) ;
  - **aucun** `x4 = sqlite3_free` dans la fonction (seul `x4 = 0`).
- **Issue 5** : pas de test `Vdbe.expired` en tête (0x19e923ce8..0x19e923d10), chaîne
  `schema change` absente du binaire → le correctif (retour `SQLITE_SCHEMA`) est **ABSENT**.
- **Fuite `vtab:%p`** : `sqlite3VdbeDisplayP4` **0x19e846a44** référence toujours la chaîne
  `vtab:%p` (xref) → notre fuite par `bytecode()` (colonne `p4`, `OP_VOpen`, `P4_VTAB`) reste
  produite par le même code. Le correctif d'issue 4 n'aurait changé que la durée de vie du
  texte ; celui d'issue 5 ajouterait `expired` (non présent ici).

### 3.2 Issue 1 — FTS5 rank (**ABSENTE**)

- `fts5CursorParseRank` est inliné dans la fonction **0x19e8e366c..0x19e8e44f0** (référence de
  la chaîne `parse error in rank function: %s` 0x19e943d08 à 0x19e8e42c0 ; `fts5FindRankFunction`
  inliné dans 0x19e8e4840..0x19e8e52a0, chaîne `no such function: %s` 0x19e943d65 à 0x19e8e527c).
- Branche `pRank == 0` (code 3.54.0, `x9 = pConfig`, `x21 = pCsr`) :
  `0x19e8e4268 ldr x8,[x9,#0xd8]` (`pConfig->zRank`) ; `0x19e8e426c cbz x8,#0x19e8e44b4`
  (défaut `bm25`) ; `0x19e8e4270 str x8,[x21,#0x60]` (`pCsr->zRank`) ;
  `0x19e8e4274 ldr x8,[x9,#0xe0]` (`zRankArgs`) ; `0x19e8e4278 str x8,[x21,#0x68]` ;
  `0x19e8e427c b #0x19e8e44c0`. **Aucun appel** (pas de `sqlite3Fts5Strndup`) entre
  0x19e8e4268 et 0x19e8e427c → copie nue = code vulnérable → **correctif ABSENT**.

### 3.3 Issue 3 — DBSTAT (**ABSENTE**)

- Chaîne : `sqlite3DbstatRegister` **0x19e8be2d8** (chaîne `dbstat` 0x19e944dca) enregistre le
  module **0x1ef3aafd8** : xConnect **0x19e9210ec**, xBestIndex 0x19e921208, xDisconnect
  0x19e921378, xOpen 0x19e921438, xClose 0x19e9214b0, xFilter **0x19e921868**, xNext 0x19e921f98,
  xEof 0x19e9231c0, xColumn 0x19e9231c8, xRowid 0x19e923334.
- **statConnect 0x19e9210ec** : appelle `sqlite3FindDbName` (0x19e87026c) → `w21` ; alloue
  `0x28` o (`mov w0,#0x28 ; bl 0x19e807130`) ; `0x19e9211e4 stp x20,xzr,[x8,#0x18]` ;
  `0x19e9211e8 str w21,[x8,#0x20]` → **`StatTable.iDb` entier à +0x20**, pas de copie de
  chaîne (`strlen`/`memcpy` de zDb absents). Le correctif allouerait `0x28+nDb` et copierait
  `zDb` → **ABSENT**.
- **statFilter 0x19e921868** : `0x19e921ba8 mov w8,#0` ; `0x19e921bac ldr x9,[sp,#0x28]`
  (pTab) ; `0x19e921bb0 ldr w9,[x9,#0x20]` (`pTab->iDb`) ; `0x19e921bb4 str w9,[x24,#0x14]`
  (`pCsr->iDb`) ; **aucun** appel à `sqlite3FindDbName` dans la fonction → ancien code →
  **ABSENT** (le correctif lirait `pTab->zDb` et appellerait `sqlite3FindDbName`).

### 3.4 Issues 2 et 6 — non tranchées statiquement

Les fonctions concernées (`fts5StorageDeleteFromIndex`, `fts5StorageStepContent`,
`fts5StructureMakeWritable`/`fts5StructureAddLevel`) sont `static` dans `fts5_storage.c`/
`fts5_index.c` et inlinées dans de grosses fonctions FTS5 ; elles n'ont été ni retrouvées par
chaîne, ni par appel direct (aucun appelant `bl` trouvé), ni par motif court dans le temps
imparti. **Non tranchées** (ni « présent » ni « absent » affirmé). Éléments indirects :
`branch-3.53` n'a aucun de ces correctifs (lot trunk-seul, `agents/batch-0112`), et les 8 PoC
reproduisent sur 3.54.0 (source du fork Apple) — cohérent avec une absence, sans preuve
binaire directe.

---

## 4. Labo (Linux x86_64, ASan) — `logs/lab_matrix.txt`

| PoC | 3.54.0 ASan (1re erreur + pile) | 3.55.0 ASan (contrôle) |
| --- | --- | --- |
| issue1 | `heap-use-after-free` ; `strlen` ← `sqlite3_str_vappendf` ← `sqlite3_vmprintf` ← `sqlite3Fts5Mprintf` ← `fts5FindRankFunction` ← `fts5ColumnMethod` | rc=0, aucune erreur |
| issue2a | `heap-use-after-free` ; `setResultStrOrError` ← `sqlite3_result_text` ← `rtreecheck` | `SQL logic error` (rc=1, pas d'ASan) |
| issue2b | `stack-overflow` ; `sqlite3VdbeHalt` ← `sqlite3VdbeReset` ← `sqlite3_finalize` | `SQL logic error` (rc=1, pas d'ASan) |
| issue3 | `heap-use-after-free` ; `sqlite3_str_vappendf` ← `sqlite3_str_appendf` ← `statFilter` | `no such database: s_aaa…` (nouveau message du correctif), pas d'ASan |
| issue4 | `heap-use-after-free` ; `memcpy` ← `sqlite3VdbeExec` (l. 100149) | rc=0, aucune erreur |
| issue5a | `heap-use-after-free` ; `strlen` ← `sqlite3VdbeMemSetText` ← `setResultStrOrError` ← `sqlite3_result_text` ← `bytecodevtabColumn` | `database schema has changed` (test `expired` du correctif), pas d'ASan |
| issue5b | `heap-use-after-free` ; `sqlite3VdbeDisplayP4` ← `bytecodevtabColumn` ← `sqlite3VdbeExec` | `database schema has changed`, pas d'ASan |
| issue6 | `heap-use-after-free` ; `fts5StructureRelease` ← `sqlite3Fts5StructureRelease` ← `fts5VocabResetCursor` ← `fts5VocabCloseMethod` | rc=0, aucune erreur |

- Commande : `sh tools/run_lab.sh logs` (binaires `build.sh`, timeout 60 s par PoC).
- Tous les PoC sont les textes du forum ; aucun n'a eu besoin d'être reconstruit.
- 3.54.0 = source du fork Apple (`2026-04-09 …aapl`), 3.55.0 = corrigé (07/12/2026).

---

## 5. Hypothèses : ce que ces issues pourraient apporter à la chaîne (non testé ici)

- **Issue 4 (UAF lecture, `sqlite3VdbeExec` memcpy)** : c'est une lecture de tas *dans
  l'exécution VDBE* (accumulateur d'agrégat `count(*)` + `DISTINCT` qui garde un pointeur vers
  le `zP4` libéré par `xNext`). Le PoC n'utilise que des SELECT (`bytecode(...)`), donc
  potentiellement exécutable depuis le SQL smuggled d'un `VACUUM main INTO` READONLY (comme
  notre fuite `bytecode()`). Si le tampon libéré (chaîne P4, ~20–60 o) est recyclé par des
  données choisies ou un objet à pointeurs avant le `memcpy`, la valeur copiée dans
  l'enregistrement pourrait devenir **lisible en SQL** → piste de fuite de tas ; à tester en
  labo (XZone) et dans le contexte VACUUM. Non démontré.
- **Issue 5B (lecture de `Table->zName` via `p4`)** : nécessite `PRAGMA writable_schema=RESET`
  en sous-requête au milieu d'une ligne de `bytecode()`. Le contexte backupd pose déjà
  `SQLITE_WriteSchema` pendant le VACUUM ; à vérifier si un `bytecode('PRAGMA
  writable_schema=RESET')` imbriqué est possible. Piste de lecture de schéma libéré.
- **Issue 1 (UAF `zRank`)** : nécessite un trigger `AFTER UPDATE` qui fait
  `INSERT INTO ft(ft, rank) ...` pendant un `INSERT … ON CONFLICT DO UPDATE` sur une table
  lue depuis FTS5. Le trigger `type='index'` de la repro publique (vague 28) exécute INSERT/
  UPDATE pendant le VACUUM → montage possible avec une base pré-construite (tables/triggers
  déjà dans la base forgée, SQL smuggled = le seul INSERT…SELECT).
- **Issue 3 (UAF DBSTAT)** : nécessite `ATTACH`/`DETACH` de bases avec un nom de schéma
  > 1200 o (hors lookaside) ; le SQL smuggled du VACUUM READONLY peut faire `ATTACH` d'une
  base existante (`sqlexec-surface-lab`) mais probablement pas `DETACH`/`CREATE VIRTUAL TABLE
  temp`. Atteignabilité faible dans backupd.
- **Issue 2** : 2A exige `trusted_schema=ON` (défaut backupd) et une vue `content=` externe
  + `rtreecheck` + `DELETE … MATCH` ; 2B exige `trusted_schema=0`. Nécessite DML (DELETE).
- **Issue 6** : nécessite une base FTS5 déjà construite (`td1` avec options, `fts5vocab`,
  trigger) et une requête finale `INSERT OR IGNORE INTO sk SELECT term FROM vc LIMIT 4` —
  montable dans une base forgée si le trigger `type='index'`/`type='table'` exécute ce SELECT.
- **Statut** : hypothèses seulement ; rien de testé dans le contexte VACUUM/XZone, aucune
  fuite ni écriture démontrée.

---

## 6. Limites et échecs

- Issues 2 et 6 **non tranchées statiquement** (fonctions FTS5 `static` non localisées).
- Le binaire 27.3 n'est pas le binaire 3.54.0 : la correspondance de source est supposée
  (fork `aapl` du 09/04/2026, source-id `2026-04-09 …`, 3.54.0) ; seules les issues 1, 3, 4, 5
  sont prouvées absentes dans le binaire Apple.
- Aucun test de l'atteignabilité dans `VACUUM main INTO` READONLY ni sous XZone (sous-agent
  suivant).
- Aucun test iPhone (directive `d367d03`).
- `01c844d7bc43.patch` (DDL interdit pendant un prepare, fossile `607dffbe`) : non vérifié
  dans 27.3 (hors des 6 issues ; durcissement associé).

---

## 7. Reproduction et fichiers

```sh
cd Nobreak/agents/report-1102
sh build.sh                       # /tmp/report-1102/sq354_asan, sq355_asan (ASan)
sh run_all.sh                     # exit 0 : regenere les PoC, 12 verifs statiques, 8+8 labo
LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python tools/check_1102.py
sh tools/run_lab.sh logs          # logs/lab_matrix.txt + logs/issue*_{354,355}.{err,out}
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `run_all.sh` | rejeu complet (exit 0, 24 vérifications : 12 statiques + 16 labo) |
| `build.sh` | binaires ASan 3.54.0 / 3.55.0 (`/tmp/report-1102`) |
| `tools/mk_pocs.py` | génère `pocs/issue{1,2a,2b,3,4,5a,5b,6}.sql` |
| `tools/check_1102.py` | 12 vérifications statiques dans `libsqlite3` 27.3 (issues 1, 3, 4, 5 + fuite `vtab:%p`) |
| `tools/run_lab.sh` | passe les 8 PoC sur 3.54.0 et 3.55.0 ASan → `logs/lab_matrix.txt` |
| `logs/run_all.txt` | sortie du rejeu |
| `logs/check_1102.txt` | sortie statique |
| `logs/lab_matrix.txt`, `logs/issue*_{354,355}.{err,out}` | sorties ASan et shell |

Non versionné (`/tmp/report-1102/`) : binaires, `report2.txt`/`report2.html`,
`patches/*.patch` (GitHub), `gh_1202.json`.
