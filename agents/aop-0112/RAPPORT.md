# aop-0112 — Issues 3 et 4 du lot SQLite du 01/12/2026 en bac 1024 : le `aOp` écrasé est le statement FTS5 interne `pIdxSelect` (nOp=18), **jamais ré-exécuté** dans le montage PoC ; le crash vient de `releaseMemArray(aVar)` ; cadrage du motif : **aucun programme VDBE utile encodable** (Issue 3) ; variante à 2 `MATCH` : la Vdbe corrompue est **ré-utilisée** (`sqlite3_bind_blob` → crash)

Sous-agent « aop-0112 », vague 30, 2026-12-28. Périmètre : `Nobreak/agents/aop-0112/` et
scratch `/tmp/aop-0112/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : labo Linux x86_64 + statique seulement).

Statut : **laboratoire Linux x86_64**, SQLite 3.54.0 (source du fork Apple 27.3 ; contrôle 3.55.0),
allocateur **XZone simulé** (`tools/xz_sim.c`, repris de `agents/nday-0112-prims`), binaire
`-no-pie` sans PAC. Rien n'est exécuté sur iPhone ; aucun exploit arm64e.

---

## 0. Réponse courte

| # | Question de la mission | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Quel statement possède l'`aOp` (1000 o, 25 slots × 40 o) écrasé en bac 1024 par l'Issue 3 (`i3_252`) et l'Issue 4 (`i4_338`) ? | **Le statement FTS5 interne `pIdxSelect`** : `SELECT pgno FROM 'main'.'ft_564_idx' WHERE segid=? AND term<=? ORDER BY term DESC LIMIT 1` (Issue 3) / `'ft_off_idx'` (Issue 4) ; `nOp=18 nOpAlloc=25 nMem=7 nVar=2 nCursor=3`, `aVar = aOp+0x378` (offsets 888–999 du bloc, `apCsr[0..2]` à 864–887). Même profil que `ty_idx` de `agents/fce5-aop`. Le bloc voisin de `out` (1024 o) est l'**autre** copie du même statement : le premier Vdbe (re-préparé) est jeté avant l'overflow, son bloc est **réutilisé par `out`** ; le Vdbe vivant garde le bloc d'après. | **Fait** (NBREADY/NBEXEC/NBCLEAR, `logs/i3_252_dbg.txt`, `logs/i4_338_dbg.txt`) |
| 2 | Le programme écrasé est-il ré-exécuté après l'écrasement ? | **NON dans le montage PoC** : le statement a été exécuté **1 fois avant** (`NBEXEC no=43`, seek initial) ; après `XZOVERFLOW` aucun `NBEXEC` de ce `aOp`. Le VACUUM poursuit (copie de `sqlite_schema`), puis à la fermeture `sqlite3Fts5IndexClose` → `sqlite3_finalize(pIdxSelect)` → `sqlite3VdbeClearObject` → **`releaseMemArray(p->aVar, 2)`** : `db = aVar[0].db` (octets du motif) → lecture `db->pnBytesFreed` à `db+0x320` → **SIGSEGV**. Issue 3 : `db=0x8001020202808080` ; Issue 4 : `db=0xffffff05ffffffff`. | **Mesuré** (2 cas, `logs/`) |
| 3 | Peut-on forcer la ré-exécution du programme corrompu ? | **Oui pour l'accès, pas encore pour le `step`** : variante `i3_union` (requête smuggled = `SELECT … MATCH '{a c} : apple' UNION ALL SELECT … MATCH '{a c} : apple'`) → le 2e `MATCH` refait un seek sur le même `Fts5Index` → `fts5SegIterSeekInit` reprend le `pIdxSelect` en cache (corrompu) et appelle `sqlite3_bind_int`/`sqlite3_bind_blob` → `vdbeUnbind` → `sqlite3VdbeMemRelease(aVar[1])` → `sqlite3DbFreeNN(db=0x8001…, zMalloc=0x8001…)` → **SIGSEGV dans `sqlite3DbFreeNN` avant tout `step`**. Si `aVar` était cohérente, le `sqlite3_step` suivant exécuterait le `aOp` corrompu. | **Mesuré** (`logs/i3_union_dbg.txt`) |
| 4 | Quels octets le motif Issue 3 écrit-il réellement ? | Unité de 8 o **`[b0 b1 01 80 80 80 80 c]`** par page standard : `b0 b1` = 2 octets du chunk (libres, ≠ 0x01) ; `01` marqueur de colonne ; `80` = chunk[3] + `80 80 80` = pgidx[0..2] (varint de colonne **forcé à 0x80** pour décoder < 128) ; `c` = pgidx[3] = **indice de colonne du colset** (0x00..0x7f). **2 octets libres sur 8**, 5 fixes, 1 semi-libre. (Précision vs vague 29 : les 4 o du pgidx ne sont pas libres ; seul `c` l'est.) | **Mesuré + émulé** (`tools/framing.py`) |
| 5 | Le motif Issue 3 permet-il d'encoder un programme VDBE utile ? | **NON.** 40 = 5×8 → les 25 slots et les 5 unités d'un slot sont identiques ; 8 phases possibles (décalage réglable par la longueur émise avant). Opcode = `b0` (P0), `b1` (P1), `0x01` (P2), `0x80` = `OP_NewRowid` (P3–P6), `c` (P7). Même en P0 (opcode et `p4type` libres) : `p5=0x8001` fixe, `p2<0` toujours, `p1=p3≥0x808080` toujours, `p4` jamais une adresse plausible (non canonique ou ≥ `0x8080808001`). `OP_Halt` ne peut pas sortir proprement (branche d'erreur : `p3>0` → `sqlite3ValueText(&aMem[p3])` hors bornes, ou `p5=0x8001` → `azType[0x8000]`) ; `OP_Noop` (0xBC) enchaîne 25 slots identiques puis lit hors du tableau à l'offset 1000 (octets non écrits). | **Mesuré/analyse** (table des 8 phases, `framing.py`, 640 combinaisons-test) |
| 6 | Et le motif Issue 4 (PoC) ? | Unité de 10 o **`[05 ff×9]`** (`nrep=338` → 3380 o) ; 40 = 4×10 → slots identiques ; 10 phases. Opcode = `0x05` (`OP_Vacuum`, P0) ou `0xFF` (> 190, opcode invalide) ; P0 : `p4type=-1`, `p5=0xffff`, `p1=p3=-1`, `p2=0xff05ffff`… : **aucun opcode utile**. | **Mesuré + émulé** |
| 7 | Le motif Issue 4 **généralisé** (poslist forgée autre que `05 00 01`) peut-il encoder un slot VDBE ? | **Oui en principe pour les opcodes 0x00..0x7f**, sous réserve d'assez de colonnes : le flux émis est une suite de varints `d = w_k + 2 − w_{k−1}` avec `w ∈ colset ⊆ [0, nCol−1]` (donc octets 1-byte `0x00..0x7f` de moyenne 2, ou varints 2 o `0x80..` / 9 o négatifs `ff×8 x`). Faisabilité (DP `framing.can_emit_issue4`) : `OP_Halt` p1=0 → **nCol ≥ 79** ; `OP_Goto` p2=20 → 79 ; `OP_Integer` → 79 ; `OP_ResultRow` → 100 ; `OP_SetCookie` p1=2 p2=4 p3=0x11223344 → 260 ; opcodes ≥ 0x80 (ex. `Noop` 188) **non** émetables (il faudrait un varint 2 o de valeur ≥ 7680). Reste **théorique** : il faut aussi que la même trame fournisse un `aVar` sain (db lisible) pour survivre au `bind`/`finalize`, et forcer le `step` (cf. ligne 3). | **Analyse + DP** (non construit en base) |
| 8 | Contrôle 3.55.0 | PoC nus : 3.54.0 → abort glibc (`double free`/`invalid next size`) ; 3.55.0 → `fts5: corruption in table "ft_564"` / `"ft_off"` (rc=1). | **Mesuré** (`logs/control_354_355.txt`) |
| 9 | Verdict pour la chaîne | Issue 3 et Issue 4 écrasent un `aOp` vivant **et** la queue `aVar` de sa Vdbe : en l'état c'est un **crash contrôlé** (lecture à une adresse issue du motif) → DoS. La voie « exécuter un programme » demande le motif Issue 4 généralisé (contenu souple, ≥ 79 colonnes) + une requête qui refait un seek après l'overflow (2e `MATCH`) + un `aVar` sain : **piste ouverte**, pas démontrée. Issue 3 seule : fermée pour l'exécution (motif trop rigide). | — |

---

## 1. Méthode et builds

- **Amalgames** `/tmp/nb-sq/sqlite-amalgamation-3540000` (source du fork Apple) et `-3550000`
  (corrigé, contrôle). Options proches d'Apple (FTS3/4/5, RTREE, DBSTAT, BYTECODE, DQS=3,
  MAX_PAGE_SIZE=65536, THREADSAFE=0, STMT_SCANSTATUS, `-O1 -g`).
- `build.sh` → `/tmp/aop-0112/` :
  - `sq354`, `sq355` : CLI 3.54.0 / 3.55.0 ;
  - `sim_dbg` : 3.54.0 patché par `tools/patch_trace.py` (traces `[T3]`/`[T34]`),
    `tools/patch_sim_xz.py` (XZone simulé `tools/xz_sim.c`), `tools/patch_xz_extra.py`
    (`nb_report_overflow` en fin de `fts5SegiterPoslist`), **`dbg_patch.py`** :
    - `NBREADY p=… aOp=… aVar=… aMem=… pFree=… nOp=… nOpAlloc=… nMem=… nVar=… nCursor=… zSql=…`
      (fin de `sqlite3VdbeMakeReady`) ;
    - `NBEXEC no=… p=… aOp=… nOp=… nOpAlloc=… pc=… zSql=…` (entrée de `sqlite3VdbeExec`) ;
    - `NBWATCH` (trace opcode par opcode si `aOp == strtoull($NB_WATCH)`) ;
    - `NBCLEAR p=… aOp=… aVar=… aVar0db=… aColName=… nRes=… eVdbeState=… zSql=…`
      (entrée de `sqlite3VdbeClearObject`).
    - `tools/sim_vac.c` = pilote `READONLY` + `VACUUM main INTO` (celui de `nday-0112-prims`)
      + gestionnaire `SIGSEGV/SIGBUS/SIGABRT` (`SIMSEGV sig=… addr=… rip=…` + backtrace).
  - `-no-pie -rdynamic` : symboles `nm`/`addr2line` exploitables.
- **Rejeu** : `sh run_all.sh` → `build.sh` + `tools/analyze.py` → **exit 0, 44 « ok », 0 FAIL**
  (`logs/run_all.txt`).

---

## 2. Le `aOp` écrasé : propriétaire, séquence, crash (faits)

### 2.1 Géométrie XZone (bac 1024, chunk tiny 17)

| Cas | `out` | voisin écrasé | débordement | crash |
| --- | --- | --- | --- | --- |
| `i3_252` (Issue 3, 252 pages) | bloc 1024, chunk 17 bidx=1 (réutilise l'ancien `aOp` 0x400) | chunk 17 **bidx=2**, `req=1000 block=1024 alive=1` = `aOp` du Vdbe vivant (0x800) | `len=996 beyond_block=996` (bloc entier 0..995) | `releaseMemArray` (`aVar[0].db = 0x8001020202808080`) |
| `i4_338` (Issue 4, `nrep=338`) | idem (bidx=1) | idem (bidx=2, `req=1000`) | `len=2356 beyond_block=2356` (bloc entier + 1332 o dans le bloc suivant, non vivant) | `releaseMemArray` (`aVar[0].db = 0xffffff05ffffffff`, faute à `db+0x320 = 0xffffff060000031f`) |

### 2.2 Séquence mesurée (`logs/i3_252_dbg.txt`, lignes 84–87, 340–342, 388–389)

```text
84: NBREADY p=…d480 aOp=…5400 aVar=…5778 … nOp=18 nOpAlloc=25 nMem=7 nVar=2 nCursor=3
85: NBREADY p=…d600 aOp=…5800 aVar=…5b78 … nOp=18 nOpAlloc=25 nMem=7 nVar=2 nCursor=3
86: NBCLEAR p=…d600 aOp=…5400 aVar0db=<db valide> … zSql=SELECT pgno FROM 'main'.'ft_564_idx' … term<=? … DESC LIMIT 1
87: NBEXEC no=43 p=…d480 aOp=…5800 … zSql=SELECT pgno FROM 'main'.'ft_564_idx' … term<=? … DESC LIMIT 1
340: XZOVERFLOW out.p=…5400 out.n=1024 nSpace=1024 block=1024 chunk=17 bidx=1 len=996 beyond_block=996 src_head=8080800202020180…
342: XZREPORT next seq=1381 alive=1 ptr=…5800 req=1000 block=1024 chunk=17 bidx=2 delta=1024
388: NBCLEAR p=…d480 aOp=…5800 aVar=…5b78 aVar0db=0x8001020202808080 … zSql=SELECT pgno FROM 'main'.'ft_564_idx' … DESC LIMIT 1
389: SIMSEGV sig=11 addr=(nil) rip=0x421588   (= releaseMemArray+0x33, cmpq $0,0x320(%r13))
```

- Les deux statements FTS5 préparés (re-préparation : l'ancien Vdbe `p=…d600` est finalisé,
  bloc `0x400` libéré puis **réutilisé comme tampon `out`** ; le Vdbe vivant `p=…d480` a
  `aOp=0x800`). C'est `pIdxSelect` (seek `term<=? ORDER BY term DESC LIMIT 1`) qui reste vivant.
- Le `aOp` (1000 o = 25 slots de 40 o) est suivi, **dans le même bloc**, par `apCsr[0..2]`
  (offsets 864–887) et `aVar[0..1]` (offsets 888–999 ; `sqlite3VdbeMakeReady` réutilise la
  queue libre du tableau d'opcodes : `n = 18×40 = 720`, `nFree = 7×40 = 280`, `aVar` =
  2×56 = 112 o pris à `720 + (280−112) = 888`). Même disposition que `agents/fce5-aop` §3.
- L'overflow Issue 3 (996 o) remplit **tout** le bloc sauf ses 4 derniers octets (996–999 =
  fin de `aVar[1].xDel`) ; Issue 4 (2356 o) remplit tout le bloc et 308 o du suivant.
- Après l'overflow : le VACUUM continue (copie de `sqlite_schema`, `NBEXEC no=313`), puis
  `sqlite3ResetAllSchemasOfConnection` → `sqlite3VtabUnlockList` → `fts5FreeVtab` →
  `sqlite3Fts5IndexClose` → `sqlite3_finalize(pIdxSelect)` → `sqlite3VdbeClearObject` →
  `releaseMemArray(p->aVar, 2)` (ligne `if(db->pnBytesFreed)` de `sqlite3.c`) → SEGV.
  **Aucun `NBEXEC` du `aOp` écrasé entre l'overflow et le crash.**

### 2.3 Champs `Mem` corrompus (vanilla 56 o ; offsets 888 et 944)

| champ | offset | Issue 3 (P=4) | Issue 4 (P=4 du motif 10 o) |
| --- | ---: | --- | --- |
| `u` | +0 | `0x8001020202808080` | — |
| `z` | +8 | `0x8001020202808080` | — |
| `n` | +16 | `0x02808080` | — |
| `flags` | +20 | `0x0202` (`MEM_Str|MEM_Term`) | `0xffff` |
| `db` | +24 | `0x8001020202808080` | `0xffffff05ffffffff` |
| `szMalloc` | +32 | `0x02808080` | `0xffffffff` |
| `zMalloc` | +40 | `0x8001020202808080` | — |
| `xDel` | +48 | `0x8001020202808080` | — |

`releaseMemArray` lit d'abord `p->aVar[0].db` puis `db->pnBytesFreed` (offset 0x320) : c'est
**ce premier déréférencement** qui tue le processus (adresse issue du motif). Sans lui
(`db` lisible, `pnBytesFreed`=0), la boucle testerait `flags & (MEM_Agg|MEM_Dyn)` (non) puis
`szMalloc` → `sqlite3DbFree(db, zMalloc)` — même famille `fn(z)` que `agents/memxdel-273`.

### 2.4 Variante `i3_union` : la Vdbe corrompue est ré-utilisée (fait)

Requête smuggled : `SELECT rowid FROM ft_564 WHERE ft_564 MATCH '{a c} : apple' UNION ALL
SELECT rowid FROM ft_564 WHERE ft_564 MATCH '{a c} : apple'` (`tools/analyze.py:build_union`).
Le 1er bras déclenche l'overflow (identique : `beyond_block=996`) ; le 2e bras refait un seek :

```text
XZOVERFLOW … beyond_block=996
SIMSEGV sig=11 addr=(nil) rip=0x4201f1
  sqlite3DbFreeNN (sqlite3.c:32236 : ((uptr)p) < (uptr)(db->lookaside.pEnd))
  vdbeMemClear ← sqlite3VdbeMemRelease ← vdbeUnbind ← bindText ← sqlite3_bind_blob
  ← fts5SegIterSeekInit ← fts5MultiIterNew ← sqlite3Fts5IndexQuery ← sqlite3Fts5ExprFirst
  ← fts5FilterMethod ← … ← execSql ← sqlite3RunVacuum
```

- Toujours **aucun `NBEXEC`** du `aOp` corrompu : le crash arrive dans `sqlite3_bind_blob`
  (liberation de l'ancienne valeur de `aVar[1]` : `flags=0x0202` sans `MEM_Dyn`, `szMalloc`
  non nul → `sqlite3DbFree(db=0x8001…, zMalloc=0x8001…)`).
- Conséquence : si `aVar[0..1]` étaient cohérentes (db lisible, `flags`/`szMalloc` à 0), le
  `bind` réussirait et le `sqlite3_step(pIdxSelect)` suivant — appelé par `fts5SegIterSeekInit`
  `sqlite3_step(pIdxSelect)` — **exécuterait** le `aOp` écrasé. C'est la seule voie identifiée
  vers l'exécution d'un programme VDBE par ces deux Issues.

---

## 3. Cadrage Issue 3 : 8 phases, aucun opcode utile

### 3.1 L'unité émise par page standard

Pages forgées de `gen_steer.issue3` : `00000008 02020180 80808002` = `szLeaf=8`, chunk de 4 o
`b0 b1 01 80`, pgidx `80 80 80 02`. Le callback recopie `appA = p[0:2] = b0 b1` puis
`appB = p[2:8] = 01 80 80 80 80 c` (le varint de colonne, commencé dans le chunk, finit dans
le pgidx). Pour que `eState` reste à 1 (`appB` recopié et pas seulement `appA`), le varint
`iCol` doit valoir une colonne du colset : valeur < 128 → `chunk[3] = pgidx[0..2] = 0x80`
imposés, `pgidx[3] = c ∈ colset` (0..0x7f). D'où l'unité :

```text
U = [ b0 b1 | 01 80 80 80 80 | c ]      b0,b1 ∈ 0x00..0xFF (≠ 0x01) ; c = n° de colonne du colset
     libre x2   fixes x5        semi-libre
```

Le flux total est `12 o (page 1) + 251 × U` = 2020 o (`nPos=1016`, `nSpace=1024`) ; l'octet
écrit à `out+1024` (début du voisin) est `U[4]` : c'est la **phase 4** du PoC
(`src_head = 80808002 02020180 …`, vérifié octet pour octet par `framing.emit_issue3`).
La phase est réglable 0..7 (longueur émise par la page 1 ou une page d'accord ; `nChunk`
déclaré et octets émis peuvent différer de 1..3).

### 3.2 Champs d'un slot (40 o = 5 unités identiques) selon la phase

`R = rotation de U à la phase P` ; `opcode=R0`, `p4type=R1`, `p5=LE16(R2,R3)`,
`p1=p3=LE32(R4..R7)`, `p2=LE32(R0..R3)`, `p4=nExec=nCycle=LE64(R0..R7)`.
Exemple `b0=0x47, b1=0x00, c=0x00` (`tools/framing.py` imprime les 8 lignes) :

| P | rotation (8 o) | opcode | p4type | p5 | p1 = p3 | p2 | p4 |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | `47 00 01 80 80 80 80 00` | `b0` (libre) | `b1` (libre) | `0x8001` | `c<<24\|0x808080` (>0) | `0x8001{b1}{b0}` (<0) | `0x0080808080010047` |
| 1 | `00 01 80 80 80 80 00 47` | `b1` | `1` | `0x8080` | `0x8080\|c<<16\|b0<<24` | `0x808001{b1}` (<0) | `0x47…008080800100` |
| 2 | `01 80 80 80 80 00 47 00` | `0x01` | `-128` | `0x8080` | `b1<<24\|b0<<16\|c<<8\|0x80` | `0x80808001` | — |
| 3 | `80 80 80 80 00 47 00 01` | `0x80` | `-128` | `0x8080` | — | `0x80808080` (<0) | — |
| 4 | `80 80 80 00 47 00 01 80` | `0x80` | `-128` | `0x0080` | — | `0x808080` (>0) | — |
| 5 | `80 80 00 47 00 01 80 80` | `0x80` | `-128` | `0x4700` | — | `0x47008080` | — |
| 6 | `80 00 47 00 01 80 80 80` | `0x80` | `0` | `0x0047` | — | `0x470080` | — |
| 7 | `00 47 00 01 80 80 80 80` | `c` (colset) | `b0` | `0x0100+b1` | `0x80808080` (<0) | `0x01{b1}{b0}{c}` | — |

Invariants vérifiés sur 640 combinaisons `(b0,b1,c)` × 8 phases (`tools/analyze.py`) :

- `p4` n'est **jamais** une adresse plausible : non canonique x86-64, ou (seulement P2 avec
  `b0=b1=0`) canonique mais `≥ 0x8080808001` (551 Go, jamais mappé) ;
- P0 : `p5=0x8001`, `p2<0`, `p1=p3>0` — toujours ;
- opcodes fixés : P2 → `0x01`, P3–P6 → `0x80` (`OP_NewRowid`), P7 → `c` ; seuls P0/P1
  offrent un octet d'opcode libre (`b0`/`b1`, et `p4type` libre seulement en P0).

### 3.3 Pourquoi aucun programme utile n'est encodable

- **P0, seul cas où `opcode` et `p4type` sont libres** : pour tout opcode qui lit un registre,
  un curseur ou une base via `p1`/`p2`, la valeur est hors bornes (`p1 ≥ 0x808080`, `p2 < 0`,
  avec `nMem=7`, `nCursor=3`, `nDb` petit) → accès hors tableau immédiat. `OP_Halt` :
  `p1 ≠ 0` toujours (branche d'erreur), et alors soit `p3 > 0` (≥ 8 388 608) avec `p4type=0`
  → `sqlite3VdbeError` lit `sqlite3ValueText(&aMem[p3])` hors bornes, soit `p4type ≠ 0` et
  `p5=0x8001 ≠ 0` → `azType[p5-1]` hors bornes puis `p4.z` non canonique. `OP_Noop` (0xBC) :
  les 25 slots du bloc (40 ≡ 0 mod 8 → même phase) sont des Noop identiques ; après les 18
  slots de `nOp`, le programme continue dans les slots 18–24 (même motif) puis lit à l'offset
  1000 les 4 octets non écrits + 20 octets anciens → pas de sortie contrôlée.
- **P1** : `p4type=1` (valeur positive : aucun type P4 valide en 3.54.0, tous ≤ 0), `p5=0x8080`,
  `p2<0` ; **P2–P7** : opcodes figés (`0x01`, `0x80`, `c`) ou champs aussi contraints.
- Conclusion : **le motif Issue 3 ne peut pas porter de programme VDBE utile**. (Et dans le
  flux VACUUM il n'est de toute façon jamais exécuté, §2.2.)

---

## 4. Cadrage Issue 4

### 4.1 Motif du PoC (`nrep=338`, `05 00 01` × 338 → `3380` o)

Unité de 10 o `[05 ff×9]` (varint `05` = delta 5, puis varint 9 o de −1 : `w` alterne 3→0).
`40 = 4×10` → tous les slots identiques ; 10 phases. `framing.emit_issue4` reproduit
`src_head` (phase 4 : `ff ff ff ff ff ff 05 ff…`) et `aVar[0].db = 0xffffff05ffffffff`
(mesuré). Table : P0 → `opcode=0x05` (`OP_Vacuum`), `p4type=-1 (P4_STATIC)`, `p5=0xffff`,
`p1=p3=-1`, `p2=0xff05ffff`… ; P1–P9 → `opcode=0xff` (> 190 : opcode invalide),
`p4type=-1`. **Aucun opcode utile.**

### 4.2 Modèle général du flux (poslist forgée librement)

Le callback `fts5PoslistOffsetsCallback` (detail=column) recode chaque varint d'entrée `v` en
un varint de sortie `d = w_k + 2 − w_{k−1}` lorsque `w_k = iVal_k ∈ colset ⊆ [0, nCol−1]`
(`nCol` = nombre de colonnes FTS5) ; les étapes hors colset ne produisent rien. Donc :

- octets de sortie `0x00..0x7f` : varints 1 o, la valeur `b` fait varier `w` de `b − 2`
  (moyenne 2 obligatoire, `w` reste dans `[0, nCol−1]` → il faut « pomper » `w` avant) ;
- octets `0x80..0xfe` : seulement en tête de varint 2 o `[0x80|hi, lo]` (valeur ≤ `nCol+1`)
  ou dans les varints 9 o négatifs `[ff×8, x]` ; `0xff` : seulement par paquets de 8 ;
- conséquence : **opcodes 0x00..0x7f émetables** si `nCol` suffit ; opcodes ≥ 0x80 non
  (ex. `Noop` 188 exigerait un varint 2 o de valeur ≥ 7680 > `nCol+1`).

DP `framing.can_emit_issue4` (état `w` dans `[0, nCol−1]`, colset = toutes les colonnes) :

| slot voulu | `nCol` minimal | `w` avant le slot |
| --- | ---: | ---: |
| `OP_Halt` (71) p1=0 | **79** | 9 |
| `OP_Goto` (9) p2=20 | 79 | 51 |
| `OP_Integer` (72) p1=5 p2=1 | 79 | 2 |
| `OP_ResultRow` (85) p1=1 p2=1 | 100 | 0 |
| `OP_Function` (67) p4=0 | 79 | 13 |
| `OP_SetCookie` (101) p1=2 p2=0 p3=0x12345678 | ≥ 500 | 0 |
| `OP_SetCookie` (101) p1=2 p2=4 p3=0x11223344 | 260 | 0 |
| `OP_Noop` (188) | impossible (nCol ≤ 2000) | — |

**Limites de cette voie** : (a) c'est un modèle de sortie, non construit en base ni exécuté ;
(b) la **même** trame écrit `aOp` **et** `aVar` (offsets 888–999) : il faudrait y mettre un
`Mem` cohérent (`db` = adresse lisible avec `pnBytesFreed`=0, `flags`/`szMalloc`=0) pour
survivre au `bind` puis au `finalize` ; (c) il faut la requête à 2 `MATCH` (§2.4) pour que le
`sqlite3_step` du statement corrompu soit appelé ; (d) `nCol ≥ 79` colonnes FTS5 (colset =
toutes les colonnes dans le `MATCH`).

---

## 5. Faits / hypothèses / échecs / limites

**Faits (mesurés, labo x86_64, SQLite 3.54.0, XZone simulé)**
- `i3_252` et `i4_338` : voisin écrasé = `aOp` (req 1000, `nOp=18 nOpAlloc=25 nMem=7 nVar=2
  nCursor=3`) du statement FTS5 interne `pIdxSelect` (`term<=? ORDER BY term DESC LIMIT 1`) ;
  `aVar = aOp+0x378` ; 1 exécution avant l'overflow ; aucune après ; SIGSEGV dans
  `releaseMemArray` (`aVar[0].db` = octets du motif).
- `i3_union` : après l'overflow, la 2e occurrence du `MATCH` réutilise la Vdbe corrompue →
  `sqlite3_bind_blob` → `vdbeUnbind` → `sqlite3VdbeMemRelease` → `sqlite3DbFreeNN` → SEGV ;
  pas de `NBEXEC` du `aOp`.
- Émulateurs `framing.py` : flux Issue 3 (2020 o) et Issue 4 PoC (3380 o) identiques aux
  octets mesurés (`src_head`, `aVar[0].db`) ; tables de phases ; DP de faisabilité Issue 4.
- Contrôle 3.55.0 : PoC rejetés (`fts5: corruption in table`), 3.54.0 abort glibc.
- 44 vérifications `run_all.sh` exit 0 (`logs/run_all.txt`).

**Hypothèses (non vérifiées)**
- Disposition Apple 27.3 identique à 3.54.0 (Op 40 o, `aVar` dans la queue du `aOp`) :
  héritée de `agents/fce5-aop` et de la source 3.54.0 ; **non re-vérifiée** dans
  `libsqlite3.dylib` ici (pas de démontage fait dans ce sous-agent).
- La géométrie XZone réelle de BackupAgent2 27.3 diffère du modèle (mono-thread, état initial).
- La trame Issue 4 généralisée peut effectivement être construite (inverse varint → entrée)
  et survivre au `bind` : non testé.
- La 2e exécution (`sqlite3_step`) du `pIdxSelect` corrompu suit bien le `bind` dans
  `fts5SegIterSeekInit` (l'ordre du code le dit ; non atteint à cause du crash du bind).

**Échecs / pièges**
- Premier jet de `i3_union` : le `sq354` de construction exécutait la requête finale → SEGV
  pendant le build ; corrigé (le SELECT est retiré de la construction, comme `mkdb.py`).
- `p4` de l'Issue 3 n'est pas toujours non canonique (P2 avec `b0=b1=0` → `0x8080808001`…,
  canonique mais ≥ 551 Go) : critère corrigé en « non canonique ou ≥ `0x8080808001` ».
- Le varint de colonne de l'Issue 3 n'offre pas 4 octets libres (contrairement à la lecture
  de la vague 29) : `g0..g2` = `0x80` forcés, seul `g3` = n° de colonne.
- `NB_WATCH` (trace opcode par opcode) est en place mais n'a jamais servi : le `aOp` corrompu
  n'atteint jamais `sqlite3VdbeExec` dans les montages rejoués.

**Limites**
- Pas de test iPhone (`d367d03`) ; pas de source Apple ; pas de construction d'une trame
  Issue 4 généralisée en base ; pas de variante `i4_union` rejouée.

---

## 6. Reproduction et fichiers

```sh
cd Nobreak/agents/aop-0112
sh build.sh                 # /tmp/aop-0112 : sq354, sq355, sim_dbg (~1-2 min)
sh run_all.sh               # rejeu complet, exit 0 (44 ok) -> logs/run_all.txt
WORK=/tmp/aop-0112 python3 tools/analyze.py     # detail
python3 tools/framing.py    # auto-test emulateur + tables de phases
NB_DBG=1 NB_REPORT=1 /tmp/aop-0112/sim_dbg run /tmp/aop-0112/run/i3_252.db_vac.db /tmp/o.db
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | builds `sq354`, `sq355`, `sim_dbg` (patchs + `dbg_patch.py` + `tools/sim_vac.c`) |
| `run_all.sh` | rejeu complet (exit 0, 44 ok) |
| `dbg_patch.py` | instrumente 3.54.0 : `NBREADY`, `NBEXEC`, `NBWATCH`, `NBCLEAR` |
| `tools/framing.py` | émulateur des callbacks Issue 3/4, varints, cadre `VdbeOp`/`Mem`, tables de phases, DP `can_emit_issue4` |
| `tools/analyze.py` | 44 vérifications (cas, union, cadrage, contrôle 3.55.0) |
| `tools/mkdb.py`, `tools/gen_steer.py` | copies de `agents/nday-0112-prims/tools/` (bases forgées) |
| `tools/patch_trace.py`, `patch_sim_xz.py`, `patch_xz_extra.py`, `xz_sim.c`, `xz_sim.h` | harnais XZone + traces (copies de `nday-0112-prims`) |
| `tools/sim_vac.c` | pilote VACUUM READONLY + gestionnaire `SIGSEGV` (copie modifiée) |
| `logs/run_all.txt` | sortie du rejeu (44 ok) |
| `logs/i3_252_dbg.txt`, `logs/i4_338_dbg.txt`, `logs/i3_union_dbg.txt` | logs filtrés (NB*/XZ*/SIMSEGV) des 3 expériences |
| `logs/control_354_355.txt` | contrôle PoC nus 3.54.0 / 3.55.0 |

Non versionné (`/tmp/aop-0112/`) : binaires, amalgames copiés, bases, logs bruts complets.
