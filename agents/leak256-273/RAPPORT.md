# leak256-273 — fuites 27.3, graphe `Fts5Table*→pConfig→db→pVdbe→aOp`, et **allocateurs SQL de classe 256 (et 80) hors lookaside** : `concat`/`group_concat`/`upper`/`hex`/`replace` reprennent un bloc libéré avec un contenu choisi (labo)

Sous-agent « leak256-273 », vague 31, 2026-12-31. Périmètre : `Nobreak/agents/leak256-273/` et
scratch `/tmp/leak256-273/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : labo Linux x86_64 + statique seulement).

Statut : **analyse statique de `libsqlite3.dylib` 27.3** (sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base `0x19e790000`) +
**laboratoire Linux x86_64**, SQLite 3.54.0, modèle XZone « arène » à base fixe
(`xz_arena.c` repris d'`arbwrite-xz`), `-DNDEBUG`, `-DSQLITE_DEFAULT_MEMSTATUS=0` (option Apple).
Rien n'est exécuté sur iPhone ; aucun exploit arm64e.

---

## 0. Réponse courte

| # | Question de la mission | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Quelles fuites SQL-visible de pointeurs d'objets vivants existent sur 27.3 ? | **Une seule dans BackupAgent2 : `bytecode()` → colonne `p4` d'un opcode `P4_VTAB` → `vtab:%p` = `Fts5Table*`** (= base de `Fts5FullTable`, tas, ASLR par processus ; aussi pour les vtabs `dbstat`, `rtree`, `bytecode`, `tables_used`, `fts5vocab`…). C'est le seul type P4 qui imprime un pointeur : `P4_SUBPROGRAM` → `program`, `P4_MEM` blob → `(blob)`, `P4_FUNCCTX`/`FUNCDEF` → `nom(nArg)`, `P4_KEYINFO/COLLSEQ/TABLE/INDEX` → noms. La colonne `comment` ré-affiche le même `zP4` (pas d'autre `%p`). `fts3_tokenizer('simple')` (pointeur **dsc**, pas tas) est OFF dans BackupAgent2 (Test C1) ; `parseuri`, `sqlite_filestat`, `sqlite_walstat`, `soundex`, `sqlite_dbpage`, `dbdata`… sont absents du binaire (`agents/sql-surface-static`). **Aucune fuite SQL de `Vdbe*`, `aOp*`, `sqlite3*`, `Fts5Config*`.** | **Fait** (source 3.54 + statique 27.3 + rapports antérieurs) |
| 2 | Le graphe de pointeurs `Fts5Table*` → `Vdbe*`/`aOp*` existe-t-il à offsets fixes ? | **Oui** : `vtab+0x18` → `Fts5Config*` (`str x21,[x20,#0x18]` dans `fts5InitVtab`, 0x19e8e90e0) ; `Fts5Config+0x00` → `sqlite3* db` ; **`db+0x08` → `pVdbe`** (tête de la liste des Vdbe actifs : `ldr x22,[x19,#8]` puis `ldr x22,[x22,#0x10]` dans le boucle `sqlite3VdbeClearObject` de 0x19e805f94) ; `Vdbe+0x88` → `aOp` (layout 3.54.0 ; préfixe corroboré par `aColName` à **+0x98** mesuré dans le binaire Apple par `memxdel-273` ; confirmation finale attendue du sous-agent `vdbe-layout-273`). Labo : la chaîne se lit en mémoire (`pConfig.db=0x600000004000`, `db.pVdbe=0x600000048000`, `db.pVdbe.aOp=0x60000004c000`, `nOp=7 nOpAlloc=25`). | **Fait** (statique 27.3 partiel + labo) |
| 3 | Le primitif `dyn-read` existe-t-il ? Permet-il de lire `pConfig` (+0x18) et de suivre un pointeur **tas** ? | **Le primitif existe** (`agents/dyn-read`) : dans un même `VACUUM`, SQL lit `vtab:%p` (`bytecode()`), fabrique une feuille FTS5 forgée dont le pointeur est `leak+K−14`, et la requête du trigger renvoie un `rowid` dont le **delta est le varint** situé à `vtab+K` (1 lecture = 1 VACUUM, même processus). **K=24 est mécaniquement supporté**, mais la valeur lue est un **varint** (pas 8 octets bruts) d'un pointeur **tas** qui change à chaque processus : impossible d'assembler `pConfig` sur plusieurs sauvegardes. De plus `Fts5Config` est dans un bloc XZone de 256 o, aligné 256 → octet bas toujours `0x00` : `K=24` renvoie `delta=0` (1 octet), `K=25` donne `b1` (+`b2` si `b1≥0x80`) de **ce run seulement**. `dyn-read` reste utile pour le **dsc** (`pModule` à `vtab+0` = `0x1e41548f8+slide`, stable par boot), pas pour suivre `vtab→pConfig→db→pVdbe→aOp` (aucune lecture chaînée en un seul VACUUM démontrée ; il faudrait reporter la valeur lue dans une 2ᵉ feuille forgée dans le même processus). | **Fait** (rapport `dyn-read` + analyse) / chaînage non démontré |
| 4 | Que contient `Fts5Config` et que donnerait son écrasement ? | Taille **0x100 = 256 o**, **classe 256**, alloué par `sqlite3Malloc` (statique : `0x19e8e7a28: mov w0,#0x100 ; bl 0x19e807130`) → **hors lookaside**. Champs : `db` +0x00, `pGlobal` +0x08, `zDb` +0x10, `zName` +0x18, `nCol` +0x20, `azCol` +0x28, `abUnindexed` +0x30, `nPrefix` +0x38, `aPrefix` +0x40, `eContent` +0x48…, `zRank`/`zRankArgs` (0xd0/0xd8), `pzErrmsg` +0xf8, et **`t` (`Fts5TokenizerConfig`) à +0x80** : `pTok` +0x80, `pApi2` +0x88, `pApi1` +0x90, `azArg` +0x98, `nArg` +0xa0, `ePattern` +0xa4, `pLocale` +0xa8, `nLocale` +0xb0 (layout 3.54.0 ; `t` non revérifié champ par champ dans Apple). Écraser `t.pTok`/`t.pApi1`/`t.pApi2` → au prochain jetonnage `pApi1->xTokenize(pTok, …)` (pointeur de fonction **signé PAC**, même famille `fn(x0)` que `xLog`/`xDel`) ou, à la fermeture, `pApi1->xDelete(pTok)` ; `db` forgé → même piste faux `db` que `memxdel-lab` (add 32 bits / écriture 8 o). **Démontré au labo** : `free(pConfig)` puis `SELECT concat(X'<250 o>')` reprend le bloc 256, et `db`, `zName`, `t.pTok`, `t.pApi1` valent les octets choisis (`before_t=c080020000600000` → `after_t=b1b8bfc6cdd4dbe2`). | **Fait** (statique + labo) |
| 5 | Existe-t-il un **allocateur SQL de classe 256 hors lookaside** (le maillon manquant d'`arbwrite-xz`) ? | **OUI — maillon trouvé et mesuré.** `concat(X'<250 o>')` : `concatFuncCore` fait `sqlite3_malloc64(n+1)` = 251 → **classe 256** ; contenu = 250 octets choisis + NUL (`reg[2]` : `xz=1 req=251 block=256 alive=1`, `xDel=sqlite3_free`). `concat(X'<255 o>')` → requête 256 → 255 octets + NUL. `concat_ws` (240 o → req 241), `upper`, `lower`, `hex`, `replace` appellent aussi `sqlite3Malloc` (statique 27.3) et donnent un bloc classe 256 en XZone au labo. `group_concat` : `StrAccum.db=0` (contexte agrégat zéroé) → `sqlite3Realloc` global → classe 256, contenu choisi (p. ex. 100 o + sép. 50 o + 100 o → 250 o). **Réutilisation mesurée** : bloc 256 libéré → `concat` (`same_block=1`, 250 o choisis, NUL) ; idem `group_concat`. `printf('%s', …)` et `X'…'||''` restent dans le lookaside (`StrAccum.db≠0`, `sqlite3VdbeMemGrow→sqlite3DbMallocRawNN`). | **Fait** (statique 27.3 + labo) |
| 6 | Le lookaside 27.3 est-il bien `1200,40` à deux tailles ? | **Oui** : `sqlite3Config` (0x1edec21e8) : `szLookaside` (+0x14) = **1200**, `nLookaside` (+0x18) = **40**. `sqlite3DbMallocRawNN` (0x19e83226c) lit `lookaside.sz` à `db+0x1b4` (base lookaside `db+0x1b0`), traite `n≤0x80` par `pSmallFree@+0x1e8`/`pSmallInit@+0x1e0` (deux tailles actif), puis `pFree@+0x1d8`/`pInit@+0x1d0`, et ne retombe sur le tas global (`sqlite3Malloc`, 0x19e807130) que si `bDisable` ou slots épuisés. D'où `setupLookaside` : `nBig = 48000/(3·128+1200) = 30` slots de 1200 o + `nSm = (48000−36000)/128 = 93` slots de 128 o = **123 slots** (identique au labo : `sz=1200 szTrue=1200 nSlot=123`). Conséquence : **tant que les 30 grands slots ne sont pas pleins, aucune requête 129..1200 via `sqlite3DbMallocRawNN` ne va en XZone classe 256** ; après épuisement (labo : 24 slots tenus en plus des 6 déjà occupés), `OP_Concat` 250 → `req=252 block=256` en XZone (`reg[1]`, `look=0`). | **Fait** (statique 27.3 + labo) |
| 7 | Verdict pour la chaîne `arbwrite-xz` | Le verrou « **pas d'allocateur SQL de classe 256 hors lookaside** » est **levé** (`concat`, `group_concat`, `upper/lower/hex/replace`). Pour la victime `Fts5Config` il reste le verrou « **adresse inconnue** » (`pConfig` n'est pas fuité ; `dyn-read` ne suit pas un pointeur tas). **Nouveauté** : la cible **`Fts5FullTable` (le `vtab` lui-même)** a une adresse **connue** (c'est la fuite `vtab:%p`), est en **classe 80** (`0x48` o, `req=72`, `xz=1 block=80`) et un allocateur SQL de classe 80 à contenu choisi existe : `concat(X'<79 o>')` → `sqlite3_malloc64(80)` → 79 octets + NUL ; labo : `free(vtab)` → `concat` reprend le bloc, `pConfig` (+0x18) et `pIndex` (+0x20) = octets choisis. Restent à démontrer : l'ordre `free(vtab)` **puis** allocation SQL dans le **même processus** (côté `BackupAgent2`, pas de 2ᵉ statement externe comme au labo), et le portage dynamique du payload (`zMalloc = vtab` calculé depuis la fuite). | — |

---

## 1. Méthode et builds

### 1.1 Statique (`tools/static_check.py`, 18 vérifications, exit 0)

- `libsqlite3.dylib` 27.3 (`/tmp/nb/ios/libsqlite3.dylib`, sha256 `9e269802…`), venv
  `/tmp/nb-ios-venv` (capstone 5.0.7 + LIEF 1.0.0), outil `agents/ios-sqlite/tools/disasm_libsqlite.py`.
- Vérifications : `sqlite3Config` 1200/40 et arithmétique two-size (30+93) ; offsets lookaside
  dans `sqlite3DbMallocRawNN` 0x19e83226c (`sz` +0x1b4, `pSmallFree` +0x1e8, `pSmallInit` +0x1e0,
  `pFree` +0x1d8, `pInit` +0x1d0) et dans le helper `0x19e83233c` (`pStart` +0x1f8, `pTrueEnd`
  +0x208, `pMiddle` +0x1f0, `szTrue` +0x1b6) ; `sqlite3_str_new` 0x19e80b1b0 (`stp xzr,xzr,[x0]`
  = `db=0`, `mxAlloc` = `db->aLimit[LENGTH]` via `ldr w8,[x19,#0x88]`) ; `concat` thunk
  0x19e8a6cf0 → cœur 0x19e8abc80 (`bl 0x19e807130` = `sqlite3Malloc` ; `b 0x19e80ff94` =
  `sqlite3_result_text64`) ; `upper` 0x19e8a5fd4, `lower` 0x19e8a62ac, `hex` 0x19e8a6578,
  `replace` 0x19e8a833c → `bl sqlite3Malloc` ; `fts5InitVtab` 0x19e8e797c : `0x19e8e79d0
  mov w0,#0x48 ; bl sqlite3Malloc` (Fts5FullTable, **classe 80**), `0x19e8e7a28 mov w0,#0x100 ;
  bl sqlite3Malloc` (Fts5Config, **classe 256**), `str x21,[x20,#0x18]` (`pConfig`) ;
  `0x19e805f94` : `ldr x22,[x19,#8]` / `ldr x22,[x22,#0x10]` / `bl 0x19e806648`
  (`db->pVdbe` = `db+0x08`, `Vdbe.pVNext` = `+0x10`) ; `sqlite3VdbeMemGrow` 0x19e7bde10 appelle
  `sqlite3DbMallocRawNN` 0x19e83226c.

Rappel : `sqlite3Malloc` (0x19e807130) est l'allocateur global appelé par `sqlite3_malloc64` ;
`sqlite3MemMalloc` (0x19e792350) = `malloc_type_zone_malloc(zone, nByte, 0x1898841e)` exact
(rapport `ios-sqlite`) → XZone, **sans lookaside**.

### 1.2 Laboratoire (`sim_l256`, 27 vérifications dans `tools/checks.py`, exit 0)

- `tools/sim_l256.c` inclut l'amalgame 3.54.0 patché `sqlite3_xz.c` (`SQLITE_MALLOC/FREE/
  REALLOC/MALLOCSIZE` → `nb_malloc/nb_free/nb_realloc/nb_size` = modèle XZone, arène à base fixe
  `0x600000000000`) et `xz_arena.c` (copie d'`arbwrite-xz`). Le driver a accès aux internes
  (`sqlite3`, `Vdbe`, `Mem`, `Fts5Table`, `Fts5Config`) : il inspecte les **registres** `aMem[]`
  après `sqlite3_step` (le pointeur renvoyé par `sqlite3_column_text` est une **copie
  lookaside** faite par `OP_Copy`/`Deephemeralize` : `reg[1]` ; l'allocation XZone est dans le
  registre résultat de la fonction, `reg[2]`/`reg[3]`).
- `-DSQLITE_DEFAULT_MEMSTATUS=0` ajouté aux flags Apple : sans lui, `sqlite3Malloc` passe par
  `mallocWithAlarm`/`xRoundup` (`ROUND8`) et `sqlite3_malloc64(251)` devient `nb_malloc(256)`
  (même classe 256, `req` différent). Avec l'option Apple : `req=251`, `msize=251`.
- Deux modes : `sim_l256` (tout sauf overlap) et `sim_l256 vtab-overlap` (démonstration
  `Fts5FullTable`), tous deux `_exit(0)` après la démo (le `pConfig`/`vtab` libéré est laissé
  pendouillant volontairement).
- Rejeu : `sh build.sh` (~20 s) puis `sh run_all.sh` → **exit 0** ; `logs/run_all.txt` :
  18 « ok » statiques + 27 « ok » labo, 0 FAIL. Logs : `logs/sim_main.txt`, `logs/sim_vtab.txt`.

---

## 2. Faits mesurés (labo, 3.54.0, `-DNDEBUG`, modèle XZone)

### 2.1 Provenance des allocations de 225..256 o (`logs/sim_main.txt`)

| Expression SQL | Registre XZone (classe 256) | `req` | Résultat visible (`sqlite3_column_text`) | Contenu |
| --- | --- | ---: | --- | --- |
| `SELECT concat(X'<250 o>')` | `reg[2]`, `xDel=sqlite3_free` | 251 | copie lookaside `reg[1]` | 250 o choisis + NUL |
| `SELECT concat(X'<255 o>')` | `reg[2]` | 256 | copie lookaside | 255 o choisis + NUL |
| `SELECT concat_ws('', X'<120>', X'<120>')` | `reg[2]` | 241 | copie lookaside | 240 o choisis |
| `SELECT hex(zeroblob(125))` | `reg[2]` (250 car. hex) | 251 | `reg[1]` | `'0'*250` |
| `SELECT upper(X'<250 o>')` | `reg[2]` | 251 | copie lookaside | 250 o |
| `SELECT replace(X'<250 o>', 'z', 'y')` | `reg[2]` | 251 | copie lookaside | 250 o |
| `SELECT group_concat(X'<250 o>')` | `reg[3]` (StrAccum `db=0`) | 251 | copies lookaside | 250 o choisis |
| `SELECT group_concat(v, s) FROM gc` (100 + sép. 50 + 100) | `reg[3]` | 256 | copie lookaside | 250 o choisis (validé) |
| `SELECT printf('%s', X'<250 o>')` | — | — | lookaside | `%s` s'arrête au 1er NUL (144 o ici) |
| `SELECT X'<250 o>' \|\| ''` | — (sauf épuisement) | — | lookaside `reg[1]`/`reg[2]` | 250 o |
| idem après épuisement des grands slots | `reg[1]` `look=0` | 252 | `reg[1]` | 250 o |

Notes : `printf` utilise `StrAccum` avec `db` → `sqlite3DbRealloc(db,…)` → lookaside pour
≤1200 o ; `quote()` de même (`sqlite3StrAccumInit(&str, db, …)`). `sqlite3_str_new(db)` et le
contexte agrégat de `group_concat` ont en revanche `StrAccum.db = 0` → `sqlite3Realloc` global.

### 2.2 Épuisement du lookaside (`logs/sim_main.txt`)

```text
L256 lookaside_exhaust held=24 anStat0=599 anStat2=1
L256 concatop_exhaust_result reg[1] rc=100 z=0x60000003c200 look=0 req=252 block=256 alive=1 n=250
```

24 grands slots tenus par le harnais en plus des 6 déjà occupés par la connexion (Vdbe, etc.) :
le 25ᵉ `OP_Concat` (250+2 o) passe par `dbMallocRawFallback` → `sqlite3Malloc(252)` → XZone
classe 256. Depuis SQL pur, remplir 30 grands slots en un VACUUM n'est pas démontré.

### 2.3 Réutilisation d'un bloc 256 libéré (`logs/sim_main.txt`)

```text
L256 reuse_concat victim_alloc ptr=0x60000003c200 req=256 block=256 alive=1
L256 reuse_concat victim_free  ptr=0x60000003c200 req=256 block=256 alive=0
L256 reuse_concat rc=100 reg=2 same_block=1 req=251 block=256 alive=1 content_match=1 nul=1
L256 reuse_gc rc=100 reg=3 same_block=1 req=256 block=256 alive=1 content_match=1
```

### 2.4 FTS5 : `vtab`, `pConfig`, chaîne et écrasements (`logs/sim_main.txt`, `logs/sim_vtab.txt`)

```text
L256 fts5_vtab_obj ptr=0x600000010320 xz=1 req=72 block=80 alive=1
L256 fts5_vtab=0x600000010320 pConfig=0x60000003c200 xz=1 req=256 block=256 alive=1 db_ok=1 nCol=1
L256 fts5_cfg t.pTok=0x6000000280c0 pApi1=0x600000040088 pApi2=(nil) zDb=0x6000000001b0 zName=0x6000000001c0 azCol=0x60000000c7e0 zRank=(nil) pzErrmsg=(nil)
L256 chain pConfig.db=0x600000004000 db.pVdbe=0x600000048000 db.pVdbe.aOp=0x60000004c000 nOp=7 nOpAlloc=25
L256 fts5_pTab pIndex=0x600000028180 pStorage=0x6000000140a0 pGlobal=0x600000040000
L256 fts5_overlap rc=100 reg=2 same_block=1 content_match=1
L256 fts5_overlap Fts5Config.db_chosen=1 t.pTok_chosen=1 t.pApi1_chosen=1 zName_chosen=1
L256 fts5_overlap before_t=c080020000600000 after_t=b1b8bfc6cdd4dbe2
```

- Le `vtab` fuité par `bytecode()` est un bloc **classe 80** (`req=72` = `0x48`) ; `pConfig` est
  un bloc **classe 256** (`req=256`).
- `fts5_overlap` : `sqlite3_free(pConfig)` (équivalent du `free(victim)` fourni par un `Mem`
  `aColName` corrompu) puis `SELECT concat(X'<250 o>')` → le bloc `pConfig` est repris par
  `concat` (`reg[2]`), les champs `db` (+0x00), `zName` (+0x18), `t.pTok` (+0x80), `t.pApi1`
  (+0x90) contiennent les octets choisis.
- `vtab-overlap` : même chose avec **le `vtab` lui-même** (`sqlite3_free(vtab)` puis
  `SELECT concat(X'<79 o>')` = `sqlite3_malloc64(80)` → classe 80) : `same_block=1`,
  `content_match=1`, `pModule` (+0x00), `pConfig` (+0x18), `pIndex` (+0x20) = octets choisis
  (`pConfig=0910171e252c333a` == `expect_pConfig`).

---

## 3. Fuites et graphe de pointeurs (analyse)

### 3.1 Ce que `bytecode()` peut afficher

Source 3.54.0 (`sqlite3VdbeDisplayP4`, 89372..) : un seul `%p`, dans `case P4_VTAB`
(`sqlite3_str_appendf(&x, "vtab:%p", pVtab)`). Les autres cas : `P4_KEYINFO` (`k(nCol…)`),
`P4_COLLSEQ` (`nom-enc`), `P4_FUNCDEF`/`P4_FUNCCTX` (`nom(nArg)`), `P4_INT32`, `P4_MEM`
(`%lld`/`%.16g`/texte/`NULL`/`(blob)`), `P4_INTARRAY`, `P4_SUBPROGRAM` (**`"program"`**, pas
d'adresse), `P4_TABLE`/`P4_INDEX` (noms), `P4_SUBRTNSIG`, sinon `p4.z`. La colonne `comment`
(`sqlite3VdbeDisplayComment`) ré-affiche `zP4` et le synopsis ; aucun autre `%p`.

Conséquence : `bytecode('SELECT … FROM ft')` → `vtab:%p` = `VTable->pVtab` = **base de
`Fts5FullTable`** ; pour un vtab `dbstat`/`rtree`/`bytecode`/`tables_used`, l'objet vtab
correspondant. Tous sont des pointeurs **tas**, ASLR par processus (non réutilisables d'une
sauvegarde à l'autre), consommables en SQL **dans le même VACUUM** ((`${...}`/
`dyn-payload`/`dyn-read`).

### 3.2 Ce que `dyn-read` permet, et ne permet pas

- Primitif existant (`agents/dyn-read`) : `p = leak + K − 14` injecté par SQL dans une feuille
  FTS5 forgée (`pdyn`), requête du trigger `… LIMIT 1 OFFSET 266`, `rowid = D + delta` où
  `delta = varint(mémoire à vtab+K)`. Une lecture = un VACUUM ; `K` libre.
- Sur 27.3, `vtab+K` pour `K=0..4` donne `pModule` (dsc, `0x1e41548f8 + slide`) : le slide est
  **stable par boot** → 1 à 3 sauvegardes suffisent (décodeur `agents/dyn-read/tools/decode_slide.py`).
- Pour `pConfig` (`vtab+0x18`) : la lecture renvoie un **varint**, pas les 8 octets du pointeur,
  et la valeur (adresse tas) **change à chaque processus**. En XZone, un bloc de 256 o est
  aligné 256 → l'octet bas est `0x00` : `K=24` donne `delta=0` (1 octet, sans information) ;
  `K=25` donne `b1` (`b2` si `b1≥0x80`) de ce run. **Suivre `pConfig` demande donc une lecture
  chaînée dans le même processus** : reporter `delta` (rowid) dans une 2ᵉ feuille forgée
  (`pdyn2`, même mécanique que `pdyn`, avec le pointeur `valeur_lue − 14`) puis relire — non
  construit. (Piste : le trigger peut enchaîner plusieurs `INSERT … SELECT` ; le résultat de la
  1ʳᵉ lecture est un rowid donc une valeur SQL.)
- Ce que `dyn-read` ne donne pas : ni `Vdbe*`, ni `aOp*`, ni `sqlite3*` directement (aucun
  `vtab+K` ne mène à ces pointeurs en un saut).

### 3.3 Le graphe de pointeurs (offsets)

```text
Fts5Table* / Fts5FullTable* (fuite vtab:%p)
  +0x00 base.pModule (dsc)      +0x18 pConfig (Fts5Config*, classe 256)   +0x20 pIndex
  +0x28 pStorage                +0x30 pGlobal
Fts5Config*
  +0x00 db (sqlite3*)           +0x08 pGlobal   +0x10 zDb   +0x18 zName   +0x20 nCol
  +0x28 azCol   +0x40 aPrefix   +0x80 t.pTok / +0x88 t.pApi2 / +0x90 t.pApi1 / +0x98 t.azArg
  +0xd0 zRank / +0xd8 zRankArgs +0xf8 pzErrmsg
sqlite3*  (struct Apple 0x350)
  +0x00 pVfs  +0x08 pVdbe  +0x10 pDfltColl  +0x18 mutex  +0x20 aDb  +0x30 flags  +0x88 aLimit
  lookaside à +0x1b0 (bDisable +0x1b0, sz +0x1b4, szTrue +0x1b6, pSmallInit +0x1e0,
  pSmallFree +0x1e8, pMiddle +0x1f0, pStart +0x1f8, pEnd +0x200, pTrueEnd +0x208)
Vdbe*
  +0x08 ppVPrev  +0x10 pVNext  +0x20 nVar  +0x68 aMem  +0x78 apCsr  +0x80 aVar
  +0x88 aOp  +0x90 nOp  +0x94 nOpAlloc  +0x98 aColName   (layout 3.54.0)
```

Faits Apple 27.3 : `db+0x08`→`pVdbe`, `pVNext` +0x10 (`0x19e805f94`, boucle
`VdbeClearObject`) ; `lookaside` +0x1b0 et ses champs (désassemblage `DbMallocRawNN` et helper
`0x19e83233c`) ; `pConfig` +0x18 (`fts5InitVtab`) ; `aColName` +0x98 (`memxdel-273`) ;
À confirmer : `Vdbe+0x88` = `aOp` et `Fts5Config.t` à +0x80 sont le layout 3.54.0 (à confirmer par
`vdbe-layout-273` pour le premier).

---

## 4. Ce que ça change pour la chaîne (analyse)

1. **Maillon classe 256 comblé** : `concat`/`group_concat`/`upper`/`lower`/`hex`/`replace`
   donnent un bloc XZone de classe 256 à contenu choisi (hors lookaside) ; après libération d'un
   bloc 256 (p. ex. `Fts5Config`), la première de ces allocations le reprend (LIFO du bac) avec
   les octets choisis. Le rapport `arbwrite-xz` §4 demandait cet allocateur : il existe, en SQL
   pur, avec le code Apple 27.3 correspondant.
2. **Victime dont l'adresse est connue : `Fts5FullTable` (le `vtab`)** — classe 80, adresse =
   `vtab:%p` déjà fuité ; allocation SQL de classe 80 à contenu choisi : `concat(X'<79 o>')`
   (79 octets + NUL, `pConfig` +0x18 et `pIndex` +0x20 contrôlés). Libération possible par le
   même `Mem` `aColName` corrompu (`zMalloc=vtab`, `szMalloc≠0`, `flags` sans `MEM_Dyn`) que
   `memxdel-lab`/`acolname-lab`. Attention : `Fts5FullTable` fait 0x48 o ; un bloc classe 80
   en fait 0x50 → les 8 derniers octets seront le NUL + reste.
3. **Ce qui manque encore** : (a) le **moment** — au labo, `free(victime)` et l'allocation SQL
   repreneuse sont deux statements distincts (harnais) ; côté `BackupAgent2`, le `free` arrive
   au rollback (`releaseMemArray` ← `sqlite3VdbeDelete` ← `Fts5StorageClose`), après quoi il
   n'y a plus de SQL attaquant dans la même connexion. Il faut soit un `free` plus tôt (p. ex.
   reset d'un statement FTS5 en cache pendant le VACUUM) suivi d'un trigger qui exécute
   `concat(X'<79>')`, soit une allocation SQLite de classe 80 contrôlable après le `free` ;
   (b) le **payload dynamique** : `zMalloc = vtab` doit être écrit dans la feuille qui déclenche
   le débordement 57 o de `17ca6256`, à partir de la fuite `bytecode()` du même VACUUM
   (`pdyn`/`dyn-read` montrent le patron `unhex(hex(substr(...)) || <ptr>)` ; non assemblé ici) ;
   (c) `pConfig` (classe 256) reste sans adresse fuitée : piste offset déterministe
   `vtab→pConfig` (non vérifiable sans appareil) ou lecture chaînée `dyn-read`.
4. **Limites inchangées** : aucun contournement PAC/AMFI ; `t.pApi1->xTokenize`/`xDelete` sont
   des pointeurs signés (appel possible seulement via un slot signé valide) ; pas de `dlopen`,
   pas d'écriture root à contenu choisi, pas de persistance ; `xSFunc` signé.

---

## 5. Hypothèses, échecs, limites

**Faits (mesurés / statiques)**
- Statique 27.3 : `szLookaside=1200`, `nLookaside=40`, two-size actif → 30+93 slots ;
  `DbMallocRawNN` (0x19e83226c) et helper 0x19e83233c (offsets lookaside) ;
  `sqlite3_str_new` `db=0` ; `concat`/`upper`/`lower`/`hex`/`replace` → `sqlite3Malloc` ;
  `fts5InitVtab` : `0x48` (vtab) et `0x100` (Fts5Config) via `sqlite3Malloc`, `pConfig` +0x18 ;
  `db->pVdbe` +0x08 (`0x19e805f94`) ; `VdbeMemGrow` → `DbMallocRawNN`.
- Labo (3.54.0, XZone arène) : provenance des allocations (tableau §2.1) ; épuisement du
  lookaside ; réutilisation des blocs 256 (concat, group_concat) et 80 (vtab) ; chaîne
  `pConfig→db→pVdbe→aOp` ; écrasement de `Fts5Config` et de `Fts5FullTable` par `concat`.
- `bytecode()` : seul `P4_VTAB` imprime un pointeur (source 3.54.0).

**Hypothèses (non vérifiées)**
- Les offsets `Fts5Config.t` (+0x80) et `Vdbe.aOp` (+0x88) sont ceux de 3.54.0 (le reste du
  préfixe Vdbe est corroboré par `aColName+0x98` côté Apple ; `t` est "MOYENNE" dans
  `apple-offsets`).
- Le géométrie XZone réelle de BackupAgent2 27.3 (arène, ordre des allocations, occupation du
  lookaside) est inconnue (directive `d367d03` : pas de mesure appareil) ; au labo, la
  réutilisation LIFO du bac et l'arène fixe sont des propriétés du modèle.
- Un enchaînement `free(vtab)` puis allocation SQL classe 80 dans le même processus existe côté
  backupd (non démontré) ; le payload dynamique `zMalloc=vtab` est constructible par la
  mécanique `pdyn`.

**Échecs / pièges**
- Premier test : `sqlite3_column_text()` renvoie une **copie lookaside** (`OP_Copy`/
  `Deephemeralize`) et non le tampon XZone de la fonction → lecture erronée (« concat en
  lookaside »). Corrigé en inspectant les registres `aMem[]` du `Vdbe` (`reg[2]`, `xDel=sqlite3_free`).
- Flags sans `-DSQLITE_DEFAULT_MEMSTATUS=0` : `sqlite3Malloc(251)` arrondi à 256 par
  `xRoundup` (`ROUND8`) → `req=256` au lieu de 251 (classe inchangée). Option Apple ajoutée.
- `printf('%s', …)` tronque au premier NUL (144 o pour le motif de 250 o) → ne pas utiliser
  pour un contenu binaire ; `concat(X'…')` conserve les NUL.
- `rank` FTS5 : `INSERT INTO ft(ft, rank) VALUES('rank', '…')` a échoué (`SQL logic error`
  dans le harnais) → `zRank` resté NULL ; non nécessaire ici.
- `sim_l256` appelle `_exit(0)` après les démos overlap (le `pConfig`/`vtab` libéré est
  volontairement pendouillant ; `sqlite3_close` planterait).

**Limites**
- Aucun test iPhone ; pas de source Apple ; les nombres de binaire (offsets) sont statiques.
- Pas de chaîne complète `free→alloc` dans un VACUUM ; pas de lecture chaînée `dyn-read`.
- Le modèle XZone est mono-thread, à arène fixe ; les adresses du labo ne se transposent pas.

---

## 6. Reproduction et fichiers

```sh
cd Nobreak/agents/leak256-273
sh build.sh                 # /tmp/leak256-273/work/sim_l256 (~20 s)
sh run_all.sh               # statique 18 ok + labo 27 ok, exit 0 -> logs/run_all.txt
# detail :
LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python tools/static_check.py
/tmp/leak256-273/work/sim_l256              # provenance / reutilisation / Fts5Config
/tmp/leak256-273/work/sim_l256 vtab-overlap # Fts5FullTable (vtab) free -> concat(X'79')
python3 tools/checks.py                     # verifie logs/sim_main.txt + logs/sim_vtab.txt
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | construit `sim_l256` (amalgame 3.54.0 patché + `xz_arena.c`, `-DNDEBUG -no-pie`) |
| `run_all.sh` | rejeu complet (statique + labo + checks), exit 0 |
| `tools/sim_l256.c` | pilote labo (7 modes de test, scan des registres `aMem`, démos overlap) |
| `tools/static_check.py` | 18 vérifications statiques dans `libsqlite3.dylib` 27.3 |
| `tools/checks.py` | 27 vérifications des sorties labo (`logs/sim_main.txt`, `logs/sim_vtab.txt`) |
| `tools/xz_arena.c`, `xz_sim.h`, `patch_sim_xz.py`, `flags.txt` | modèle XZone + patch amalgame (copies d'`arbwrite-xz` ; `flags.txt` = + `-DSQLITE_DEFAULT_MEMSTATUS=0`) |
| `logs/run_all.txt`, `logs/sim_main.txt`, `logs/sim_vtab.txt` | sorties du rejeu |

Non versionné (`/tmp/leak256-273/`, `/tmp/leak256-273/work/`) : amalgame copié, `sqlite3_xz.c`
généré, binaire, logs bruts.
