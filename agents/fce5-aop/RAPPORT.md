# fce5-aop — `fce5d43893` en bac 1024 : écrasement complet d'un `aOp` (21 opcodes VDBE) et capacités mesurées

Sous-agent « fce5-aop », 2026-12-24. Périmètre : `Nobreak/agents/fce5-aop/` et scratch
`/tmp/fce5-aop/`. Aucun autre fichier du dépôt modifié, aucun commit/push, aucun appareil touché
(directive humaine du 24/12 respectée : labo Linux + statique seulement).

**Statut : laboratoire Linux x86_64, SQLite 3.54.0, allocateur XZone *simulé* (harnais
`agents/fts5-filter`), binaire de labo `-no-pie` sans PAC.** Rien n'est testé sur iPhone ; aucun
exploit arm64e. Faits mesurés, hypothèses et échecs sont séparés (§6).

---

## 0. Résumé

Point de départ : `agents/fts5-filter/RAPPORT.md` (débordement `fce5d43893` de
`fts5PoslistFilterCallback` jusqu'à 16 Ko, contenu contrôlé, en bac 4096 sur `Fts5Data`) et
`agents/vdbe-target/RAPPORT.md` (en bac 1024, le tampon `out` précède un `aOp` vivant ; 102 o
écrits → 2 opcodes + 22 o). Mission : transposer en **bac 1024 avec `nSpace = 1024`** pour écraser
**tout** le tableau `aOp` (18 opcodes) et mesurer ce qu'un programme complet permet.

Résultats :

1. **Écrasement complet obtenu** : `nPos = 1016` → `pBuf` (`Fts5Iter.poslist`) en bac 1024
   (chunk tiny 16 blocs) ; 115 octets déclarés de remplissage (page 1 + 113 pages « tiny » + 1
   page ajustée) amènent `pBuf->n` à exactement 1024, puis un chunk de **901 octets** de contenu
   choisi est écrit à `pBuf + 1024` = **bloc voisin** — qui est, dans le montage retenu, le
   `aOp` (1000 o) du statement FTS5 interne **`ty_idx`** (`SELECT pgno FROM 'main'.'ty_idx'
   WHERE segid=? AND term<=? ORDER BY term DESC LIMIT 1`, nOp=18, nOpAlloc=25). Le statement est
   ré-exécuté 2 fois après l'écriture (3 xFilter de `ty`, une par ligne de `n`) : le programme
   écrasé **s'exécute**, mesuré par `NBEXEC`.
2. **Capacité** : 901 octets = 22 slots + 21 o ; slots 0–20 utilisables = **21 opcodes**
   (18 natifs + 3 via `OP_Goto`, contrainte `apCsr` ci-dessous). Démonstrations mesurées :
   - `OP_Halt` → `VACUUM rc=0`, `pwn = 381` (contrôle propre vs payload zéro → `rc=5`) ;
   - `Integer`+`ResultRow` → la valeur retournée pilote le `iPg` lu par FTS5 (effet visible) ;
   - `OP_SqlExec` avec chaîne statique (`SELECT 1` → `rc=0` ; DDL/DML imbriqués refusés dans ce
     contexte : rc=1/rc=4 — limite mesurée) ;
   - **19 `OP_SetCookie` enchaînés en 21 opcodes** (`Goto` vers les slots 18–20) : 8 offsets de la
     page 1 de `vacuum_db` portent la valeur finale exacte dans le fichier de sortie, `rc=0` ;
   - **`OP_Function` avec `sqlite3_context`/`FuncDef` forgés dans le buffer de labo à adresse
     connue (`xz_fake_leaf`) → appel natif arbitraire** `nb_native_probe(pCtx, 3, argv)` avec les
     3 registres VDBE en arguments (`u = {0x4142, 0x4344, 0x4546}`), `rc=0`. **Labo x86_64
     seulement** : sur arm64e/iOS, `xSFunc` est un pointeur signé PAC et le buffer forgé devrait
     être à adresse connue *et inscriptible* (le dsc est en lecture seule).
3. **Contraintes de contenu** documentées : le flux d'octets du payload traverse
   `fts5PoslistFilterCallback` (scan de varints) ; un `0x01` en début de varint n'est transparent
   que s'il est suivi de `0x00` (colonne 0 dans le colset) ; sinon les octets suivants sont perdus.
   Émulateur Python validé (`mkprog.simulate_filter`) ; les opcodes usuels passent (`01 00 00 00`
   pour `p1/p2=1`).

---

## 1. Harnais et reproduction

```sh
cd Nobreak/agents/fce5-aop
WORK=/tmp/fce5-aop sh run_all.sh        # build + 5 expériences (halt, result, sqlexec, chain, func)
```

- `build.sh` : préparé depuis `agents/fts5-filter/build.sh` (amalgame SQLite 3.54.0, patch
  `patch_sim_xz.py` + `patch_f.py`, allocateur XZone simulé `xz_sim.c`, pilote `sim_xz.c` =
  `sqlite3_open_v2(READONLY)` + `VACUUM main INTO`). Produit :
  - `sim_f` (`$WORK/sim_f`) : harnais fts5-filter (trace `NBFILT`) ;
  - `sim_dbg` : + `dbg_patch.py` (sonde `NB_DBG=1` : `NBREADY`/`NBEXEC` + dump des opcodes ;
    permet de relier un `aOp` à son `zSql`) ;
  - `sim_fc` : + sonde native de labo `nb_native_probe(a,b,c)` (cible pour `OP_Function`).
- `gen_pw.py` (dérivé de `gen_over.py`) : construit la base piégée (voir §2).
- `mkprog.py` : assemble un payload de 901 o à partir d'opcodes `VdbeOp` (layout 3.54.0 :
  `opcode u8; p4type i8; p5 u16; p1,p2,p3 int; p4 u64; nExec u64; nCycle u64` = 40 o), force
  `apCsr` à 0, et vérifie le « framing » (émulateur de `fts5PoslistFilterCallback`).
- `exps.py` : construit et exécute chaque expérience, inspecte la base de sortie.

---

## 2. Mécanique bin 1024 (`gen_pw.py`)

Base `tx` (FTS5, index forgé) + `ty` (FTS5, `R=42`, poslists d'un octet → `0x01`) + table `n`
(3 lignes) + ligne `sqlite_schema` forgée exécutant, pendant le `VACUUM` :

```sql
CREATE TABLE IF NOT EXISTS pwn AS
  SELECT count(*) FROM n CROSS JOIN ty('a*') AS y CROSS JOIN tx('c0 : a') AS x
```

- **`tx`** : `SELECT pgno FROM 'main'.'tx_idx' …` → `tx('c0 : a')` : entrée forgée déclarant
  `nPos = 1016` (varint `8F 70`). `fts5SegiterPoslist` appelle
  `fts5BufferGrow(pBuf, nPos + FTS5_DATA_ZERO_PADDING(8) = 1024)` → `nSpace = 1024` (bac 1024).
  Pages (`tx_data`, segid 42) :
  | page | rôle | taille déclarée | octets ajoutés à `pBuf` |
  |---|---|---:|---:|
  | 1 | en-tête + terme `0a`, rowid 1, `nSz=2032`, 1 octet de chunk ; `szLeaf=11` | 1 | **2** (`80 04`) |
  | 2–114 | 113 pages « tiny » (`szLeaf=5`, `[x, 80×7, 00]`) | 1 ×113 | 9 ×113 = 1017 |
  | 115 | page tiny ajustée (`[80×3, 00]`) | 1 | 5 |
  | 116 | page payload : chunk de **901 o** de contenu choisi | 901 | 901 |
  Total déclaré = 1016 ; ajouté = 2+1017+5+901 = **1925** → **901 octets hors `pBuf`**.
- **Détail page 1** : `a[szLeaf=11] = 0x04` est le varint `iTermOff=4` exigé par `fts5LeafSeek` ;
  il sert aussi de 2e octet de chunk au callback (`80 04` → 2 octets ajoutés). Le reste des pages
  est identique aux pages « tiny » de `agents/fts5-filter`.
- **`ty`** : `R=42` → merge `out` (`Fts5MergePrefixLists`) de `nSpace=1024` (`out_n=973`),
  `pData` (Fts5Data) en bac 1024. `n` (3 lignes) force `ty` en boucle intermédiaire : `ty` est
  **re-filtré 3 fois** (le statement `ty_idx` est donc exécuté 3 fois : 1 fois avant l'écriture,
  2 fois après).
- **Layout XZone mesuré (chunk tiny 18, bac 1024, 16 blocs)** au moment de l'écriture
  (`logs/trace_overflow.txt`) :
  `b0` seq 522 req 1024 · `b1` aOp 1000 · `b2` aOp 1000 · **`b3` pBuf (réutilise le bloc `out`
  de `ty`, libéré en LIFO)** · **`b4` aOp 1000 seq 2274 = statement `ty_idx`** · `b5` Fts5Expr
  1000 · `b6` aOp 1000 · `b7` 944 · `b8..b15` libres.
  `XZOVERFLOW … out.n=1024 nSpace=1024 block=1024 chunk=18 bidx=3 len=901 write_end=1925
  beyond_block=901` ; `XZREPORT next seq=2274 … delta=1024`.
  L'identité de `b4` est établie par `NBREADY`/`NBEXEC` (`logs/aop_identity.txt`) :
  `aOp=0x…8000 nOp=18 nOpAlloc=25 nMem=7 nVar=2 nCursor=3`, `zSql=SELECT pgno FROM
  'main'.'ty_idx' …`.

---

## 3. Le `aOp` écrasé et ses contraintes

`aOp` = allocation de **1000 o** (25 slots × 40 o) ; le reste du bloc contient `apCsr` et `aVar` :

| offsets | contenu | état au 2e `step` (après overflow) |
|---|---|---|
| 0–719 | slots 0–17 (18 opcodes du programme) | **payload** |
| 720–839 | slots 18–20 (inutilisés par le programme d'origine) | **payload** (atteints par `OP_Goto`) |
| 840–863 | fin du slot 21 (p4) | **payload** |
| 864–887 | `apCsr[0..2]` (3 pointeurs) | **payload** — doit rester **0** |
| 888–999 | `aVar[0]` (888) et `aVar[1]` (944), `Mem` de 56 o | réécrits par `sqlite3_bind_int64`/`bind_blob` **avant** le 2e `step` |

- Pourquoi `apCsr` doit rester 0 : le `sqlite3_reset` qui suit la 1re exécution (avant
  l'overflow) a remis `apCsr[0..2]` à 0 ; il n'y a **pas** de reset entre l'overflow et le 2e
  `step` → les octets 864–887 écrits par l'overflow sont les `apCsr` vus par le programme. Un
  pointeur non nul y serait libéré/interprété comme `VdbeCursor*`.
- `aVar[0..1]` : `bind` réécrit `u.i` (segid), `z` (blob terme), `n`, `flags` ; l'octet 888–900
  du payload est donc sans effet.
- **Conséquence** : 21 opcodes utilisables (slots 0–17 puis 18, 19, 20 via `OP_Goto p2=18`) ;
  le slot 21 ne doit **pas** être exécuté (`pOp->nExec++` écrirait dans `apCsr[0]`, offsets
  864–871) ; le slot 22 (880+) commence par `apCsr[2]` (doit rester 0). Au-delà de 901 o il n'y
  a rien d'exploitable (888–900 = `aVar[0]` réécrit par le bind).
- `op()` (cf. `mkprog.py`) écrit `p1/p2/p3` en 32 bits non signés (bit pattern), tout le reste à 0.

---

## 4. Contrainte de contenu (framing du callback)

Le payload traverse `fts5PoslistFilterCallback` (mode `'c0 : a'`, `eState=1` initial) : le
scanner saute des varints (max 9 o) ; un octet **`0x01` en début de varint** déclenche la logique
de colonne : lecture du varint `iCol` suivant, `eState = colsetTest(iCol)`.
- `0x01` suivi de `0x00` (iCol=0, dans le colset) → **transparent** : `0x01 0x00` est recopié et
  le scan reprend après — c'est le cas des champs int `p1=1`/`p2=1` (`01 00 00 00`).
  Les octets ne sont pas altérés ; `NBFILT1 over` montre la découpe (`iStart=130`, `len=771`
  pour un payload de 901 o dans `func.db`), total ajouté = 901.
- `0x01` suivi d'un iCol hors colset (ex. `01 05`) → `eState=0` → les octets suivants sont
  **perdus** (payload tronqué). Démontré par l'émulateur (`mkprog.check_framing` : `01 00` →
  `True`, `01 05` → `False`, sortie 8 o au lieu de 400).
- Un payload doit donc passer `check_framing` avant usage ; sinon il suffit d'ajuster un
  opérande (les opcodes utilisés passent tous tels quels).

---

## 5. Programmes et capacités mesurés

Tous les cas : `framing=True`, base `gen_pw.py` (`R=42`, `nPos=1016`, `page_size=1024`),
sortie lue dans le fichier produit. `logs/run_all.txt` (sorties complètes).

| Cas | Programme (opcodes) | Résultat mesuré |
|---|---|---|
| zéro (contrôle) | 901 octets à 0 | 2e exéc : `op0=0` (`Savepoint`), `VACUUM rc=5 database is locked`, pas de sortie |
| `halt` | `Halt` | `VACUUM rc=0` ; `NBEXEC` ×3 pour `ty_idx` : 1 normale (`op0=8 Init`), 2 avec `xop0=71` ; `pwn=(381,), (1,)` |
| `result` | `Integer(0x1337,r1)` ; `ResultRow(r1,1)` ; `Halt` | `rc=0` ; la valeur retournée est lue par FTS5 (`iPg=0x99b, bDlidx=1`) → `ty` ne rend plus que 127 lignes → `pwn=(127,),(1,)` |
| `sqlexec` | `SqlExec(p4=chaîne statique, p4type=P4_STATIC)` ; `Halt` | SQL `SELECT 1` → `rc=0`, `pwn=381` ; DDL/DML imbriqués testés : `CREATE TABLE IF NOT EXISTS zz(v)` → `rc=1 no such table: main.zz` ; `INSERT INTO zz…`/`INSERT INTO vacuum_db.pwn…` → `rc=1 SQL logic error` ; `CREATE TEMP TABLE…; INSERT…` → `rc=4 abort due to ROLLBACK` |
| `chain` | 17 `SetCookie` (slots 0–16) ; `Goto(18)` (slot 17) ; 2 `SetCookie` (slots 18,19) ; `Halt` (slot 20) | **21 opcodes exécutés**, `rc=0` ; 8 offsets de la page 1 de sortie = valeur finale exacte (voir ci-dessous) |
| `func` | `Integer`×3 (r1,r2,r3) ; `Function(p2=1,p3=4,p4type=P4_FUNCCTX(-14),p4=xz_fake_leaf)` ; `Halt` | `rc=0` ; `NBPROBE called: a=0x5353e0 b=3 c=0x535410 argv0=0x… u={16706,17220,17734}` (×2 = 2 execs corrompues) |

**`chain` — écritures 4 o répétées (`OP_SetCookie P1=2` = `vacuum_db`, page 1)** : `put4byte`
écrit les 4 octets **big-endian** de `P3` à `aData_page1 + 36 + 4*P2`. P2 mesurés (valeur
`0x01020304`/`0xa1b2…` dans cet ordre) :

| P2 | offset | résultat |
|---:|---:|---|
| 0 | 36 | **`rc=11` database malformed** (pas de sortie) |
| 1 | 40 | rc=0, valeur écrasée par la finalisation (`0000000e`) |
| 2 | 44 | rc=0, **persiste** (mais formate la base « unsupported file format ») |
| 3 | 48 | rc=0, écrasée (`00000000`) |
| 4 | 52 | rc=0, **persiste** |
| 5 | 56 | rc=0, écrasée (`00000001`) |
| 6 | 60 | rc=0, écrasée (`00000000`) |
| 7 | 64 | rc=0, **persiste** |
| 8 | 68 | rc=0, écrasée (`00000000`) |
| 9–13 | 72–88 | rc=0, **persistent** |
| 14 | 92 | rc=0, écrasée (`00000001`) |
| 15 | 96 | rc=0, écrasée (`002e99b0`) |

`chain` : dernier écrit par offset = `a1b2000f` (44), `a1b20010` (52), `a1b20011` (64),
`a1b20012` (72), `a1b2000b` (76), `a1b2000c` (80), `a1b2000d` (84), `a1b2000e` (88) — tous
vérifiés dans le fichier de sortie → les slots 18 et 19 ont bien été exécutés après le `Goto`.

**`func` — appel natif par `OP_Function`** : `struct sqlite3_context` (`pOut@0 pFunc@8 pMem@16
pVdbe@24 iOp@32 isError@36 enc@40 skipFlag@41 argc@42 argv@48`, 48 o) et `FuncDef` (`nArg@0
funcFlags@4 pUserData@8 pNext@16 xSFunc@24 …`, 72 o) forgés dans `xz_fake_leaf` (buffer global
de labo, `-no-pie`, contenu chargé par `XZ_FAKE_FILE`) ; `ctx.pFunc = leaf+0x100`,
`ctx.argc = 3`, `FuncDef.xSFunc = &nb_native_probe`. Le handler `OP_Function` remplit
`pCtx->pOut/pVdbe/enc/argv[]` puis appelle `(*pCtx->pFunc->xSFunc)(pCtx, argc, argv)` ; les
registres `r[1..3]` (`p2=1`) sont passés en `argv[0..2]` → mesuré `u={16706,17220,17734}`.

---

## 6. Faits / hypothèses / échecs / limites

**Faits (mesurés, labo x86_64, SQLite 3.54.0, XZone simulé)**
- `nPos=1016` → `nSpace=1024` ; remplissage exact 2+113×9+5=1024 ; chunk payload 901 o ;
  `XZOVERFLOW … beyond_block=901` ; voisin = `aOp` 1000 o du statement `ty_idx`.
- Le statement `ty_idx` est exécuté 3 fois ; les 2 dernières exécutions exécutent le programme
  écrasé (pwn=381 avec `Halt`, rc=0 ; rc=5 avec payload zéro ; rc=0 avec `result`, `chain`,
  `func`).
- 21 opcodes exécutés (slots 0–20 via `Goto`) ; `chain` : 8 offsets persistants vérifiés.
- `OP_SqlExec` : `SELECT 1` OK ; DDL/DML imbriqués refusés dans ce contexte.
- `OP_Function` forgé : appel natif avec 3 arguments = registres VDBE.
- Framing : `01 00` transparent, `01 05` casse le flux ; émulateur validé.

**Échecs / pièges**
- Page 1 du poslist forgé : `a[szLeaf]` doit être le varint `iTermOff=4` (pgidx) → le chunk de la
  page 1 ne peut pas faire 9 o (seulement `80 04` = 2 o) ; d'où 115 octets déclarés de
  remplissage et 901 o de payload (et non 1016).
- Payload zéro → `op0=0` (`Savepoint`) → `rc=5` : toute écriture « propre » doit commencer par un
  opcode valide.
- `chain` avec P2=0 (offset 36) → `rc=11` ; plusieurs offsets sont écrasés à la fin du VACUUM
  (tableau §5) ; seuls {2,4,7,9–13} persistent.
- `OP_SqlExec` DDL/DML : `CREATE TABLE` va dans `vacuum_db` (via `db->init.iDb`) mais la
  résolution suivante (« main.zz ») échoue ; `INSERT INTO vacuum_db.pwn` → `SQL logic error` ;
  `CREATE TEMP` → rollback (rc=4). Seul le SQL de lecture passe.
- `OP_Function` sans `XZ_FAKE_FILE` (buffer zéro) → `pFunc=NULL` → SIGSEGV (attendu).
- Slot 21 inutilisable (`nExec++` → `apCsr[0]=1` → `free(1)` au reset).

**Hypothèses / non démontré**
- Applicabilité iOS 27.3 : le code 3.53.0 de `fts5PoslistFilterCallback` est supposé présent
  (source-id avril 2026 ; `agents/apple-353`) ; la séquence d'allocation XZone réelle
  (mono-thread) est supposée suivre le modèle. Aucun test iPhone.
- `OP_Function` sur arm64e : `pCtx->pFunc->xSFunc` est appelé indirectement (probablement
  `blraaz`) → un pointeur forgé échouerait l'authentification PAC ; il faudrait un pointeur signé
  valide (réutilisation/JOP) **et** un buffer forgé à adresse connue **et inscriptible** (le
  handler écrit `pCtx->pOut`, `pVdbe`, `enc`, `argv[]`) — sur iOS, seul le dsc est à adresse
  connue et il est en lecture seule. Non démontré.
- Les opcodes/opérandes du payload sont **statiques** : pas d'adresse dynamique (ASLR tas/dsc)
  dans le programme. La combinaison avec une source d'adresses au runtime (fuite `bytecode()` /
  payload dynamique, autres agents) n'est pas testée ici.
- `OP_SetCookie` + pivot `aData` low32 (`agents/vdbe-rop`, mesuré en pgsz=4096 avec P2=1069) :
  non re-mesuré ici (notre base est en `page_size=1024`, le buffer pcache1 de `vacuum_db` fait
  25 920 o = 20×1 296 → autre constante) ; avec 21 opcodes, 2 opcodes par écriture 4 o absolue
  → ~10 écritures absolues par statement exécuté.
- SQLite 3.55.0 / binaire Apple : non testés ici (le correctif `fce5d43893` rejette la base sur
  3.55.0, cf. `agents/fts5-filter`).

**Limites**
- Modèle XZone simulé mono-thread ; binaire `-no-pie` sans PAC/ASLR ; la valeur exacte des
  adresses ne se transpose pas.
- Un seul type de voisin (`aOp` 1000 o) ; le placement dépend de `R=42`, `page_size=1024` et de
  l'ordre `n → ty → x` (`CROSS JOIN`).
- `ty_idx` : 2 exécutions corrompues par VACUUM (3 xFilter) ; `tx_idx` (127 xFilter) n'est pas
  le voisin dans ce montage.

---

## 7. Pistes suivantes

1. **Chaîner avec une adresse au runtime** (fuite `bytecode()` → payload dynamique) : le
   programme de 21 opcodes devient un « interpréteur » d'adresses réelles (`OP_Function`,
   `OP_SqlExec` avec chaîne forgée, `OP_SetCookie` pivot ×N).
2. **`OP_Function` sous PAC** : chercher des `FuncDef.xSFunc`/pointeurs signés réutilisables
   (JOP) et un buffer inscriptible à adresse dérivable ; sinon classer comme labo-only.
3. **Pivot en pgsz=1024** : mesurer `P2` du champ `MemPage.aData` dans le buffer pcache1 de
   `vacuum_db` (20×1296 o ; page 1 = slot 19 → `aData` à 24 624+1 240 = 25 864 → P2=(25864−36)/4
   = 6 457, à vérifier) pour obtenir l'écriture 4 o absolue avec ce montage et la répéter.
4. `OP_Function`/`OP_SqlExec` avec une chaîne forgée dans un buffer contrôlé (si un jour une
   adresse inscriptible connue existe) ; tester `OP_OpenRead`/`OP_Column`/`OP_Insert` (curseur 0
   sur `vacuum_db.sqlite_schema`, rootpage 1) pour insérer des lignes de schéma arbitraires dans
   la base de sortie.

---

## 8. Fichiers livrés

| Fichier | Rôle |
|---|---|
| `RAPPORT.md` | ce rapport |
| `build.sh` | reconstruit `sim_f`, `sim_dbg`, `sim_fc` (harnais `agents/fts5-filter` + `dbg_patch.py` + `sim_fc.c`) |
| `run_all.sh` | build + exécute `exps.py halt result sqlexec chain func` |
| `gen_pw.py` | générateur de la base bin 1024 (pages forgées, `nPos=1016`, fill 115 + payload 901) |
| `mkprog.py` | assembleur de payload `VdbeOp` (901 o), `apCsr=0`, émulateur `fts5PoslistFilterCallback` (`check_framing`) |
| `exps.py` | 5 expériences + inspection des sorties |
| `dbg_patch.py` | sonde `NB_DBG` (`NBREADY`/`NBEXEC`/dump opcodes) sur `sqlite3_f.c` |
| `sim_fc.c` | copie de `sim_xz.c` + sonde native `nb_native_probe` (labo) |
| `logs/run_all.txt` | sorties des 5 expériences (dernier run) |
| `logs/trace_overflow.txt` | extrait de trace : chunk payload 901 o, `XZOVERFLOW beyond_block=901`, voisin `seq=2274` et blocs vivants du chunk 18 |
| `logs/aop_identity.txt` | `aOp` voisin (seq 2274) ↔ `NBREADY`/`NBEXEC` `SELECT pgno FROM 'main'.'ty_idx' …` |
| `logs/newexec_ty_idx_halt.txt` | 3 exécutions de `ty_idx` : `xop0=8 Init` puis `xop0=71 Halt` ×2 |

Non versionné (`/tmp/fce5-aop/`) : binaires, bases, traces complètes.
