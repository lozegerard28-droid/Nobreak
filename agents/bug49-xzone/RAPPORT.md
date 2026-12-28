# bug49-xzone — bug 49 (`d829805113`, FTS3/FTS4 NEAR) sous XZone simulé : le débordement « aa » → tampon du terme « bb » (ou bloc frais/libre), jamais un aOp

Sous-agent « bug49-xzone », vague 27, 2026-12-28. Périmètre : `Nobreak/agents/bug49-xzone/` et
scratch `/tmp/bug49-xzone/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : labo Linux x86_64 + statique).

**Statut : laboratoire Linux x86_64, SQLite 3.54.0, allocateur XZone *simulé* (modèle mono-thread
de `agents/fts5-filter`), binaire `-no-pie` sans PAC.** Rien n'est testé sur iPhone.

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | PoC bug 49 porté dans le harnais XZone simulé ? | **Oui** : `sim49` (SQLite 3.54.0 + `nb_*` + marqueurs bug 49 + `NB_DBG`), mode `run` = `VACUUM main INTO` sur connexion READONLY (même chemin que backupd) et mode `match` = `SELECT … MATCH` READONLY simple. La même base `vac_N300.db` donne **`WRITE of size 323`** sous ASan 3.54.0, pile `fts3ColumnlistCopy` ← `fts3PoslistMerge` ← … ← `sqlite3RunVacuum` (rc=134). | **Mesuré** |
| 2 | Requête d'allocation, bac, position du tampon ? | `fts3TermSelectMerge` alloue `nDoclist + 11` → arrondi SQLite `ROUND8` (`req`). Pour la racine forgée à 2 termes : `nDoclist(aa) = N+43`, `nDoclist(bb) = N+46` ; `req(aa) = ROUND8(N+54)`. Le bac XZone est la plus petite taille ≥ `req` (tiny ≤ 4096, small 8192–32768, large = multiple de 16 Kio). Le tampon « aa » est le **1er** tampon alloué (terme gauche de la requête). Débordement : `dst = base + N+33`, copie `N+23` o, fin `2N+56` → **hors du bloc : `2N+56 − block`** (≈ N−4 hors de la requête, jamais plus que le bloc suivant). | **Mesuré** |
| 3 | Quel voisin au moment du `memcpy` ? | Toujours l'un des trois cas : (a) **même taille** (N pair courant) → le **2e tampon `aaOutput[0]` (« bb »)** au bloc suivant du même chunk (**260/320** cas du balayage des bornes de bac) ; (b) tailles mixtes / borne de bac → **bloc frais** (**48/320**) ; (c) petit bac « small » → **bloc libre** sans métadonnées inline (**12/320**). **Jamais un objet vivant autre que `aaOut` (0/320)** ; idem en 3 termes NEAR, boucle CROSS JOIN, MATCH simple. | **Mesuré** (XZone simulé) |
| 4 | Un `aOp` est-il atteint (grooming) ? | **Non** dans tous les montages testés. Des `aOp` vivants du même bac existent bien — `aOp` 2000 o de l'instruction FTS3 en cache `SELECT idx, … FROM t2_segdir …` (bac 2048), `aOp` 4000 o de l'instruction smuggled `CREATE TABLE … AS SELECT …` (bac 4096), `aOp` 1000/2000/4000 d'autres Vdbe — mais ils sont **toujours dans les blocs avant `aaOut1`** (alloués avant la requête). Aucune allocation non-FTS n'a lieu entre `aaOut1` et la copie. | **Mesuré** (échec documenté) |
| 5 | Conclusion | Sous XZone, dans le flux `VACUUM` smugglé, bug 49 est une écriture de ≈ N−4 octets (varints) **dans le tampon du terme « bb »** (ou un bloc frais/libre), pas dans un objet à pointeurs. Le VACUUM rend `rc=0`, le résultat (`rowid 1`) est inchangé, la liste « bb » corrompue n'est pas re-parsée (EOF immédiat + `memset`). **Pas de nouveau chemin vers un `aOp`/`Vdbe` dans ce flux.** | — |

---

## 1. Harnais et builds

- Amalgame 3.54.0 (`/tmp/nb-sq/sqlite-amalgamation-3540000`), mêmes options que
  `agents/fce5-aop` (`FTS3/4/5`, `FTS3_TOKENIZER`, `RTREE`, `STMT_SCANSTATUS`, `BYTECODE_VTAB`,
  `CARRAY`, `DQS=0`…) et `-O1 -g -no-pie -rdynamic` (adresses stables pour `addr2line`).
- `xz_sim.c/h` : copie du modèle XZone de `agents/fts5-filter` (mêmes tailles de bacs, chunks
  tiny 16 Kio / small 64 Kio / large 4 Mio, freelist tiny LIFO avec cookie+lien, bitmap small,
  `malloc` exact sans en-tête). Ajouts :
  - `Rec.tag` + `nb_tag()` (étiquettes `aaOut`, `aTmp`, `aOp`) ;
  - `nb_report_write(tag, dst, len, src)` : journalise toute copie qui tombe dans une allocation —
    propriétaire (`seq`, `tag`, `req`, `block`, `zone`, `chunk`, `bidx`), `off`, `end`,
    `end_minus_req`, `beyond_block`, tête de source, **toutes** les allocations vivantes du même
    bin (`NBWRITE bin_live`), du même chunk (`NBWRITE chunk_live`) et l'état des 8 blocs suivants
    (`NBWRITE after_blocks` : `live`/`free`/`fresh`).
- `patch_xz.py` : route `SQLITE_MALLOC/REALLOC/FREE` vers `nb_*` (`SQLITE_MALLOCSIZE` défini,
  comme le build Apple) ; marqueurs `NB49 alloc aaOutput0` (taille `nDoclist+11`),
  `NB49 alloc aTmp`, `NB49 nearTrim IN/OUT`, `NB49 nearMerge`, `nb_report_write("colcopy", …)`
  avant le `memcpy` de `fts3ColumnlistCopy`, `NB49 aOp` + `nb_tag("aOp")` dans `growOpArray`.
- `tools/patch_dbg_vdbe.py` : copie de `agents/fce5-aop/dbg_patch.py` (`NB_DBG=1` →
  `NBREADY`/`NBEXEC` avec liste d'opcodes et `zSql`).
- `sim49.c` : `run <db> <out>` = `sqlite3_open_v2(READONLY)` + `VACUUM main INTO '<out>'` ;
  `match <db> <SQL>` = `sqlite3_open_v2(READONLY)` + `sqlite3_exec(SQL)`.
- `build.sh` → `/tmp/bug49-xzone/` : `sim49`, `sqlite3_354` (CLI vanilla pour fabriquer les bases),
  `sqlite3_354_asan` (CLI ASan, référence `WRITE`).
- `tools/build_pocs.py` : copie de `agents/bug49-273/tools/build_pocs.py` (racines forgées
  `build_root`, `fts3varint`, `D1_HEAD`).
- `tools/gen_vac.py` : écrit le SQL de la base source « VACUUM smuggled » (t2 FTS4 forgée,
  table `n` optionnelle, vue `pwn` + ligne `sqlite_schema` forgée) ; options `--n2`, `--n3`,
  `--nrows`, `--query`, `--fts`, `--plain`.
- `exp.py` : construit une base (`sqlite3_354`), lance `sim49` (`NB_TRACE=1`), résume la 1re
  écriture `colcopy` ; commandes `case`, `plain`, `sweep`. `tools/nscan.py` : balayage de N.
- `run_all.sh` : rejeu complet → **exit 0** (« ALL OK », 15 vérifications, ~30 s), log
  `logs/run_cases.txt` (les sorties brutes des cas sont dans `logs/*.err`).

Reconstruire : `sh build.sh` (~1 min 30, 3 gcc en parallèle) puis `sh run_all.sh`.

---

## 2. Faits mesurés (XZone simulé, 3.54.0)

### 2.1 Base « VACUUM smugglé », requête par défaut (`aa* NEAR bb*`), N = 300…60 000

Racine forgée de `build_root(N, N)` : doclist « aa » = `D1_HEAD` (42 o) + N×`0x07` + `0x00` ;
doclist « bb » = `D2_HEAD` (45 o) + N×`0x07` + `0x00` + 1 ; requête smuggled
`CREATE TABLE IF NOT EXISTS pwn AS SELECT rowid FROM t2 WHERE t2 MATCH 'aa* NEAR bb*'`,
connexion READONLY, `VACUUM main INTO`.

| N | nDoclist aa / bb | req aa (ROUND8) | bloc (bac) | zone, chunk | bidx | off | len | end | hors bloc | voisin (bloc suivant) |
| ---: | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | ---: | --- |
| 300 | 343 / 346 | 360 | 384 | tiny 16 | 2 | 333 | 323 | 656 | 272 | `aaOut` « bb » (budget 360) |
| 950 | 993 / 996 | 1008 | 1024 | tiny 17 | 2 | 983 | 973 | 1956 | 932 | `aaOut` « bb » (1008) |
| 1000 | 1043 / 1046 | 1056 | 1280 | tiny 6 | 0 | 1033 | 1023 | 2056 | 776 | `aaOut` « bb » (1064) |
| 1800 | 1843 / 1846 | 1856 | 2048 | tiny 9 | 3 | 1833 | 1823 | 3656 | 1608 | `aaOut` « bb » (1864) |
| 4000 | 4043 / 4046 | 4056 | 4096 | tiny 21 | 2 | 4033 | 4023 | 8056 | 3960 | `aaOut` « bb » (4064) |
| 8000 | 8043 / 8046 | 8056 | 8192 | small 26 | 0 | 8033 | 8023 | 16056 | 7864 | `aaOut` « bb » (8064) |
| 16000 | 16043 / 16046 | 16056 | 16384 | small 28 | 0 | 16033 | 16023 | 32056 | 15672 | `aaOut` « bb » (16064) |
| 60000 | 60043 / 60046 | 60056 | 65536 | large | — | 60033 | 60023 | 120056 | 54520 | `aaOut` « bb » (60064, bloc suivant du slab) |

Constantes de cette famille de racines : `req = ROUND8(N+54)` (aa), `ROUND8(N+57)` (bb) ;
`off = N+33` ; `len = N+23` ; `end = 2N+56`. La fin d'écriture est **toujours ≤ 2×bloc** : le
débordement n'atteint jamais plus que le **bloc suivant**. Le tampon est donc dans le même chunk
que les allocations du même bac faites avant ; `off` tombe à `req − 27` (N=300 : 333 vs 360),
c.-à-d. 27 o encore dans la requête, `end − req` ≈ N octets hors requête, `end − bloc` hors bloc.

Référence ASan (3.54.0, même base `vac_N300.db`) : `WRITE of size 323` dans `fts3ColumnlistCopy`
← `fts3PoslistMerge` ← `fts3PoslistNearMerge` ← `fts3EvalNearTrim` ← … ← `sqlite3RunVacuum` ;
`0 bytes after 368-byte region` ; rc=134 (`logs/asan_vac300.err`).

#### Tailles mixtes et bornes

- **N1=300, N2=950** (aa petit, bb grand) : `aaOut1` bac 384 chunk 16 bidx 2 ; `aaOut2` va dans le
  bac 1024 ; la copie (323 o, `end=656`) écrit 272 o dans le bloc 3 **frais** (`NBWRITE after_blocks
  owner_bidx=2: [3=fresh] …`). VACUUM rc=0.
- **N1=950, N2=300** : **pas de débordement** : la sortie ne fait que 658 o (`end=658 < req 1008`).
  La taille de sortie suit `min(N1,N2)` : `≈ min+33` pour le 1er `fts3EvalNearTrim` (terme droit),
  `≈ 2·min+56` pour le 2e (terme gauche). Conséquence : le débordement n'existe que si
  `2·min+56 > req(aa)`, c.-à-d. `min ≳ N1/2`.
- **N=200** (borne 256/320) : `aaOut1` bac 256 chunk 13 **bidx 4** (après 4 objets vivants req 240
  du même chunk), `bb` bascule dans le bac 320 → voisin **frais** (bidx 5).
- **N=5066** (bac 5120, small) : `aaOut1` chunk 7 bidx 2, `req=5120`, `end=10188` → 5068 o dans le
  bloc 3 **libre** (bitmap small, aucune métadonnée inline). Idem N=6088–6090 (bac 6144), 7112–7114
  (7168), 8136–8138 (8192) : `after_blocks [1=free] …`.

### 2.2 Objets vivants du même bac au moment de la copie (identités par `addr2line`)

| N (bac) | avant `aaOut1` (bidx croissant) | après `aaOut1` |
| --- | --- | --- |
| 300 (384, tiny 16) | bidx 0 : Vdbe 344 o (`sqlite3VdbeCreate`) ; bidx 1 : Vdbe 344 o | `aaOut` « bb » (bidx 3) |
| 950 (1024, tiny 17) | bidx 0 : Pager 904 o (`sqlite3PagerOpen` ← `attachFunc`) ; bidx 1 : bloc `sqlite3VdbeMakeReady` 928 o (aMem/apCsr) | `aaOut` « bb » (bidx 3) |
| 1800 (2048, tiny 9) | bidx 0, 1 : tables de hachage `pcache1` 2048 o (`pcache1ResizeHash`) ; **bidx 2 : `aOp` 2000 o (tag `aOp`, seq 1235)** = instruction FTS3 en cache `SELECT idx, start_block, leaves_end_block, end_block, root FROM 'main'.'t2_segdir' WHERE level BETWEEN ? AND ? ORDER BY level DESC, idx ASC` (nOp=47, nOpAlloc=50, `fts3SqlStmt`/`SQL_SELECT_LEVEL_RANGE`) | `aaOut` « bb » (bidx 4) |
| 4000 (4096, tiny 21) | bidx 0 : page cache temp 4096 o (`pcache1Alloc` ← `allocateTempSpace` ← `btreeCursor`) ; **bidx 1 : `aOp` 4000 o (tag `aOp`, seq 1127)** = instruction smuggled `CREATE TABLE IF NOT EXISTS pwn AS SELECT …` (nOp=51, nOpAlloc=100, `growOpArray`) | `aaOut` « bb » (bidx 3) |
| 5066 (5120, small 7) | bidx 0, 1 : page cache 4104 o (`pcache1Alloc` ← `sqlite3PagerOpen`) | bloc **libre** (bidx 3) |

Dans **tous** les cas, les objets à pointeurs (Vdbe, Pager, `aOp`, bloc MakeReady) sont dans les
blocs **inférieurs** (alloués plus tôt) ; ils ne sont jamais dans le bloc suivant `aaOut1`.

### 2.3 Pourquoi : la fenêtre `aaOut1` → copie ne contient que `aaOut2`

Trace complète N=300 (`NB_LOG=1 NB_LOG_MIN=0 NB_BT=1`, extrait ; allocations/frees dans l'ordre) :

```
seq 1296 M 360   fts3TermSelectMerge   -> aaOut1 (terme "aa")
seq 1297..1301 F 16, 896, 128, 768, 96   (restes du seg-reader "aa")
seq 1302 M 16    fts3SegReaderNext
seq 1303 M 736   fts3GrowSegReaderBuffer  (≈ 2N+40 ; bac 768 pour N=300)
seq 1304 M 360   fts3TermSelectMerge   -> aaOut2 (terme "bb")  [même bac 384, bloc suivant]
seq 1305..1309 F 16, 896, 128, 768, 96
seq 1310 M 1384  fts3EvalNearTest (aTmp = nTmp*2 + 10, bac 1536)
seq 1311 F 1384, 1312 F aaOut1, 1314 F aaOut2, ...
NBWRITE (copie 323 o) : entre 1296 et la copie, la seule allocation du bac 384 est aaOut2.
```

- Les instructions FTS3 internes sont **mises en cache** (`fts3SqlStmt` → `p->aStmt[]`) et
  préparées **en phase 1** de `xFilter` (`fts3EvalStart` → `fts3EvalAllocateReaders` →
  `fts3TermSegReaderCursor` → `sqlite3Fts3SegReaderCursor` → `sqlite3Fts3AllSegdirs`), donc
  **avant** le chargement des doclists : `fts3EvalSelectDeferred` (le moins cher des tokens d'abord)
  charge le 1er tampon, puis `fts3EvalStartReaders` (parcours gauche→droite) charge le 2e.
- L'instruction smuggled est préparée par `execSql` **avant** son exécution (donc avant `aaOut1`).
- Aucune préparation d'instruction n'a lieu entre `aaOut1` et la copie : contrairement à
  `fce5-aop` (où l'`aOp` de `ty_idx` était préparé après `pBuf`), il n'y a pas d'instruction
  « paresseuse » à placer dans cet intervalle ; la seule allocation du même bac est `aaOut2`.

### 2.4 Variantes

- **3 termes** (`aa* NEAR bb* NEAR cc*`, N=300, racine « aa »/« bb »/« cc ») : 3 tampons aux bidx
  2, 3, 4 (chunk 16). `fts3EvalNearTrim` s'exécute 4 fois ; 2 débordements :
  1. `cc` (bidx 4) → bloc **frais** bidx 5 (`written=656`) ;
  2. `aa` (bidx 2) → `bb` vivant bidx 3 (`[3=live seq=1317 tag=aaOut req=360]`).
  VACUUM rc=0. Toujours des tampons FTS ou du frais.
- **Boucle CROSS JOIN** (`SELECT count(*) FROM n CROSS JOIN t2 WHERE t2 MATCH 'aa* NEAR bb*'`,
  table `n` à 3 lignes ; `nrows=3`) : 3 évaluations, 3 débordements :
  run 1 : `aaOut1` bidx 2 → `aaOut2` bidx 3 ; run 2 : `aaOut1` **bidx 3** (bloc de l'ancien `bb`,
  réutilisé par la freelist LIFO) → bloc **frais** bidx 4 ; run 3 : `aaOut1` bidx 2 → `aaOut2`
  bidx 3. Les rôles des blocs 2/3 s'échangent (LIFO). VACUUM rc=0, `pwn` = `count(*)` = 3.
- **MATCH simple READONLY** (sans VACUUM ; base FTS4 + racine forgée, `sim49 match`) : même
  schéma. N=300 : chunk 17 `[bidx 0 Vdbe 344] [bidx 1 aaOut1 360] [bidx 2 aaOut2 360]` ;
  N=950 : chunk 18 `[bidx 0 VdbeMakeReady 928] [aaOut1] [aaOut2]` ; N=1800 : chunk 9
  `[bidx 0 hash pcache 2048] [bidx 1 aOp 2000 (tag aOp)] [bidx 2 aaOut1] [bidx 3 aaOut2]` ;
  N=4000 : chunk 20 `[bidx 0 aaOut1] [bidx 1 aaOut2]` (aucun aOp dans le bac 4096 : l'instruction
  SELECT est petite). Requête rc=0.

### 2.5 Balayage des bornes de bac (320 valeurs de N)

`tools/nscan.py` sur N = B−60…B−45 pour les 20 bornes B de la table XZone (320 à 8192) →
`logs/nscan_bounds.txt` : **260** cas `after = aaOut vivant`, **48** `fresh`, **12** `free`
(tous small), **0** cas de voisin vivant non-`aaOut`. `logs/nscan_200_1100.txt` : plage
200…1100 (pas de 50) : même constat (seule exception de voisin : N=200 → frais, cf. §2.1).

### 2.6 Après le débordement

- VACUUM `rc=0` dans **tous** les cas (y compris N=60 000) ; `pwn` reçoit `rowid 1` (ou `count(*)`).
- L'allocateur simulé ne signale rien : en tiny le bloc voisin est alloué (`aaOut2`, pas de
  cookie/lien); en small le bloc touché est libre (bitmap hors bande, aucune métadonnée inline).
  Aucun `XZSIM ABORT`.
- La liste « bb » corrompue n'est **pas re-parsée** : `pNextDocid` du terme « bb » avait été
  calculé avant la retouche (`= aAll + nAll`) → `fts3EvalDlPhraseNext` voit `pIter >= pEnd` → EOF ;
  au nettoyage de fin de NEAR, `memset(pDl->pList, 0, pDl->nList)` (nList = 332 après le 1er trim)
  remet la zone à zéro (source 3.54.0 : `fts3EvalNextRow`, cas `FTSQUERY_NEAR && bEof`).
  C'est cohérent avec le `rc=0` observé.
- Le contenu écrit est celui de `aTmp+7` (varints ré-encodés) — mêmes limites que `bug49-273`
  (pas de `0x00`), étudié par le sous-agent `bug49-codec`.

---

## 3. Échecs, limites, hypothèses

**Échecs (mesurés)**
- **Aucun `aOp` (ni Vdbe/Pager/bloc MakeReady) n'est placé après `aaOut1`** : dans le flux VACUUM
  smugglé comme en MATCH simple, les objets à pointeurs du même bac sont alloués avant `aaOut1`
  et occupent les blocs inférieurs.
- Grooming tenté sans succès : tailles mixtes (voisin frais/libre), bornes de bac (320 N),
  3 termes NEAR (tampons FTS ou frais), boucle CROSS JOIN (échange LIFO + frais), variante
  `CREATE TABLE pwn AS SELECT` sans `IF NOT EXISTS` (refusée : `rc=11 database disk image is
  malformed`), MATCH simple.
- Pas de « trou avant objet vivant » (bloc k libre, k+1 vivant) dans les chunks rencontrés :
  l'historique est séquentiel (objets longue durée d'abord, puis `aaOut` sur des blocs frais ou
  des blocs libérés par des aOps/seg-readers antérieurs, sans objet vivant après).
- Le débordement ne dépasse jamais le bloc suivant (`end = 2N+56 ≤ 2×bloc`), donc pas d'atteinte
  d'un 2e voisin.

**Limites**
- Modèle XZone mono-thread, sans magazines ni pages de garde ; ordre d'allocation déterministe
  pour une base donnée. Le vrai `BackupAgent2` (multi-thread, plusieurs compactions, tas déjà
  peuplé, lookaside) peut donner d'autres états de chunk — non observable ici.
- Famille de racines limitée (en-têtes `D1_HEAD`/`D2_HEAD` de `bug49-273`, 2 ou 3 termes) ; d'autres
  formes de racines changeraient `off`/`len` (mais la structure « 2e tampon dans le bac voisin »
  reste : `fts3TermSelectMerge` alloue le tampon du 2e terme juste après celui du 1er).
- L'exploitabilité du contenu (varints) et l'effet d'un écrasement de « bb » (p.ex. via
  `matchinfo`/`offsets`) ne sont pas traités ici ; le devenir d'un bloc libre small écrit (réutilisé
  plus tard ?) non plus — dans les cas testés, aucune allocation ultérieure du même bac ne l'a
  repris (N=8138, 6090 : seul un `free` suit).

**Hypothèses (non vérifiées)**
- Sur 27.3 / `BackupAgent2` réel, la même séquence (`VACUUM INTO` READONLY, `execSql` du `CREATE`
  smuggled, MATCH FTS4 NEAR) donnerait le même ordre relatif, les allocations XZone étant
  déterministes hors concurrence.
- Un chunk où existerait un bloc libre juste avant un objet vivant (aOp, Vdbe, bloc MakeReady)
  donnerait l'écrasement de cet objet ; ce flux n'en produit pas dans le modèle.
- Écrire un programme VDBE dans un `aOp` par ce débordement exigerait en plus que les octets
  varints (grammaire sans `0x00`) représentent des `VdbeOp` valides — hors périmètre ici
  (sous-agent `bug49-codec`).

---

## 4. Réponses numérotées (mission)

1. **PoC porté sous XZone** : `sim49` (3.54.0 patché) ; `run` = VACUUM smuggled READONLY ;
   `match` = MATCH simple ; ASan 3.54.0 sur la même base = `WRITE of size 323` ←
   `sqlite3RunVacuum`. Oui.
2. **Taille / bac / voisins** : `req = ROUND8(nDoclist+11)` ; bac = table XZone ;
   `off = N+33`, `len = N+23`, `end = 2N+56`, `end − bloc` = 272 (N=300, bloc 384) à 54 520
   (N=60 000, bloc 65 536) ; voisins : `aaOut` « bb » (même taille), frais, ou libre small.
   Tableau §2.1, objets vivants §2.2.
3. **Grooming** : tout essayé (tailles mixtes, 320 bornes, 3 termes, CROSS JOIN 3 lignes,
   MATCH simple) → jamais d'objet non-FTS après `aaOut1` : les `aOp` du bac (2000 o FTS3 en
   cache, 4000 o instruction smuggled, 1000 o) sont **avant**. §2.2–§2.4.
4. **aOp atteint ?** Non. Obstacles mesurés : (i) préparation des instructions FTS3 en phase 1
   avant les tampons, pas de préparation paresseuse dans la fenêtre ; (ii) seule allocation du
   même bac dans la fenêtre = `aaOut2` ; (iii) pas de trou-avant-vivant dans les chunks du flux.
5. **Conclusion** : bug 49 sous XZone = écriture varint dans le tampon « bb » ou un bloc
   frais/libre ; pas d'écriture dans un objet à pointeurs par ce flux ; RC=0, résultat inchangé.

---

## 5. Reproduction et fichiers

```sh
cd Nobreak/agents/bug49-xzone
sh build.sh      # /tmp/bug49-xzone : sim49, sqlite3_354, sqlite3_354_asan (~1 min 30)
sh run_all.sh    # exit 0 : ALL OK (~30 s, logs/run_cases.txt)
python3 exp.py case vac_N300 300
python3 exp.py plain plain_300 300
python3 tools/nscan.py logs/nscan_bounds.txt 300:400:25
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | construit `sim49`, `sqlite3_354`, `sqlite3_354_asan` dans `/tmp/bug49-xzone` |
| `run_all.sh` | rejeu complet (15 vérifications, exit 0) |
| `patch_xz.py` | patch 3.54.0 : allocateur `nb_*`, marqueurs `NB49`, `nb_report_write`, tag `aOp` |
| `xz_sim.c`, `xz_sim.h` | modèle XZone (copie `agents/fts5-filter`) + `nb_tag`, `nb_report_write` (bin_live, chunk_live, after_blocks) |
| `sim49.c` | pilote `run` (VACUUM INTO READONLY) / `match` (MATCH simple) |
| `exp.py` | construction des bases + exécution + résumé (`case`, `plain`, `sweep`) |
| `tools/gen_vac.py` | SQL de la base « VACUUM smuggled » paramétrée (N, n2, n3, nrows, query, plain) |
| `tools/build_pocs.py` | racines forgées (copie `agents/bug49-273/tools/build_pocs.py`) |
| `tools/nscan.py` | balayage de N et résumé des écritures |
| `tools/patch_dbg_vdbe.py` | `NB_DBG` (`NBREADY`/`NBEXEC` + opcodes) — copie `agents/fce5-aop/dbg_patch.py` |
| `logs/run_cases.txt` | résumés des 10 cas de `run_all.sh` |
| `logs/vac_N*.err`, `logs/plain_*.err`, `logs/vac_*.err`, `logs/vac3_300.err`, `logs/vac_n3.err` | journaux bruts des cas (NB49, NBWRITE, bin_live…) |
| `logs/asan_vac300.err` | ASan 3.54.0 : WRITE 323, `sqlite3RunVacuum` |
| `logs/nscan_bounds.txt` | balayage 320 bornes de bac (260 aaOut / 48 fresh / 12 free / 0 autre vivant) |
| `logs/nscan_200_1100.txt` | balayage N=200…1100 (pas 50) |

Non versionné (`/tmp/bug49-xzone/`) : binaires, amalgame copié, bases `cases/*.db`.
