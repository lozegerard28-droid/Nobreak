# nday-0112-prims — Issues 2–6 du lot SQLite du 01/12/2026 (3.54.0 = source de 27.3) : tailles réelles et primitives ; **Issue 3 (996 o / 4068 o) et Issue 4 (2 356 o / 9 504 o) atteignent un `aOp` vivant en bac 1024** ; Issues 7/8 non atteignables par le VACUUM READONLY

Sous-agent « nday-0112-prims », vague 29, 2026-12-28. Périmètre : `Nobreak/agents/nday-0112-prims/`
et scratch `/tmp/nday-0112-prims/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : labo Linux x86_64 seulement).

Statut : **laboratoire Linux x86_64** (amalgames SQLite 3.54.0 et 3.55.0 + ASan ; modèle
XZone simulé `xz_sim.c` repris de `agents/pub145459-lab` = copie de `agents/fts5-filter`).
Rien n'est exécuté sur iPhone ; pas de source Apple.

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Issues 2–6 : quelles tailles réelles (au-delà du 1er octet ASan) et lesquelles sont pilotables ? | **Issue 3** : `out = 2·nPos − 12`, `nSpace = pow2 ≥ nPos+8` → débordement **996 o** (nPos 1016, bac 1024) et **4 068 o** (nPos 4088, bac 4096). **Issue 4** : `out ≈ (10/3)·nPos` → **2 356 o** (bac 1024) et **9 504 o** (bac 4096). **Issue 5** : `out = nList = k+2` → max **116 o** (k=126 ; k≥127 = `malformed` avant la fusion). **Issue 6A** : out ≈ 1,27·nList → **≤ ~21 o** (m=16 ; m≥18 = erreur). **Issue 2** : **1 o** (nData=65 pour cap 64). | Mesuré (traces `[T2]`..`[T6]`, non-ASan) |
| 2 | Y a-t-il une fuite SQL-visible (Issue 2 notamment) ? | **Non démontrée.** Issue 2 : l'octet lu au-delà de `pEnd` n'est copié que s'il vaut 0 ou 1 (colonne du colset `{c0 c1}`) → aucune valeur secrète codée ; `offsets()` refuse ce contexte (`unable to use function offsets in the requested context`), `highlight()` fonctionne. Issue 3/4/5/6A : le contenu écrit reste des varints recodés (pas de lecture de tas recopiée en clair). | Mesuré / analyse |
| 3 | Atteignables par le VACUUM READONLY (chemin backupd) ? | **Oui pour 3 et 4 (prouvé ASan + pile `execSql ← sqlite3RunVacuum`)** avec la ligne smuggled `CREATE TABLE IF NOT EXISTS pwn AS SELECT … MATCH …` ; 5 et 6A déjà prouvés par `agents/sqlite-stronger` ; 2 par `sqlite-stronger` aussi (non rejoué ici en VACUUM). | Mesuré |
| 4 | Sous XZone simulé (bac 1024), que touche le débordement ? | **Un `aOp` VDBE vivant de 1 000 o** (`req=1000, block=1024` : `growOpArray` ← `growOp3` ← `sqlite3VdbeAddOp3`, 25 slots de 40 o) : Issue 3 (996 o écrits) le remplit entièrement ; Issue 4 (2 356 o) le remplit + 1 356 o au-delà → **SIGSEGV (rc=139/-11)** dans les deux cas. En bac 4096, le voisin est `fresh` → VACUUM `rc=0` (corruption silencieuse). | Mesuré (sim_vac + NB_REPORT/NB_LOG/NB_BT) |
| 5 | Issues 7 et 8 atteignables via le « trigger smuggling » `type='index'` ? | **Non (voies testées).** Issue 7 : trigger non qualifié → `no such table: vacuum_xxx.rt` (le vtab n'est pas dans vacuum_db pendant la copie) ; `main.rt` → rc=11 sans ASan ; vtab `rootpage=1` → schéma main « malformed ». Issue 8 : schéma `sqlite_stat1` piégé → `table sqlite_stat1 may not be indexed` ; ligne `DROP TABLE` → ignorée par `execSql` (qui n'exécute que les SQL `CRE…`/`INS…`) ; `DROP TABLE` en trigger → erreur ; `CREATE INDEX … sqlite_drop_column(…)` → `no such function`. Témoin hors VACUUM : les deux PoC ASan déclenchent (READ 4 `nodeRelease`, READ 8 `dropColumnFunc`). | Mesuré (9 montages) |
| 6 | Verdict pour la chaîne | **Issue 3 et Issue 4 sont de nouvelles primitives d'écriture fortes** : taille ? jusqu'à 9 504 o, contenu partiellement piloté, atteignent un `aOp` vivant en bac 1024 comme `fce5-aop` (mais autre fonction, autre déclencheur `MATCH` + filtre de colonnes, sans le garde du 12/06). Issue 2/5/6A : faibles (≤ 116 o). Issues 7/8 : fermées pour le VACUUM READONLY. | — |

---

## 1. Méthode et builds

- **Amalgames** `/tmp/nb-sq/sqlite-amalgamation-3540000` (3.54.0, source du fork Apple 27.3) et
  `-3550000` (3.55.0, corrigé, contrôle) ; options proches d'Apple (FTS3/4/5, RTREE, DBSTAT,
  BYTECODE, DQS=3, MAX_PAGE_SIZE=65536, THREADSAFE=0, `-O1 -g` ; `-fsanitize=address` pour ASan).
- `build.sh` → `/tmp/nday-0112-prims/` : `sq354`/`sq354_asan`/`sq355_asan` (shell),
  `sq354_trace`/`sq354_trace_asan` (3.54.0 + traces `[T2]`..`[T6]`, `tools/patch_trace.py`),
  `ro_vac`/`ro_vac_trace`/`ro_vac_trace_asan` (pilote `tools/ro_vac.c` : `sqlite3_open_v2(READONLY)`
  + `VACUUM main INTO <out>`, **aucun PRAGMA**, comme BackupAgent2), et `sim_vac` (3.54.0 + traces +
  XZone simulé + `nb_report_overflow` ajouté en fin de `fts5SegiterPoslist`, `tools/patch_xz_extra.py`,
  `-no-pie`).
- **Traces** : `patch_trace.py` imprime sur stderr les tailles réelles demandées (`out.n`, `nSpace`,
  `nAlloc`, `nList`, `aTmp cap`, longueur de sortie de `fts3PoslistPhraseMerge`/`fts3PoslistMerge`)
  **avant** que ASan ne s'arrête au premier octet hors bornes ; le binaire non-ASan va au bout et
  imprime la longueur totale (puis peut planter : `double free`, `SIGSEGV`).
- **XZone** : `tools/xz_sim.c`, `xz_sim.h`, `patch_sim_xz.py`, `tools/sim_vac.c` sont des copies de
  `agents/pub145459-lab/` (elles-mêmes issues de `agents/fts5-filter/`) ; `sim_vac run <db> <out>`
  = READONLY + VACUUM INTO sous le modèle XZone (bacs 16..32768 exacts, chunks tiny/small, tiny
  16 Kio, blocs contigus). `NB_BT=1` capture les piles d'allocation (résolues par `addr2line`).
- **Chargement** : `.dbconfig defensive off` pour forger les tables d'ombre (comme les PoC publics) ;
  les rejeux de VACUUM utilisent `ro_vac` sur une base piégée (`*_vac.db` : vue `pwn` + ligne
  `sqlite_schema` `type='table' name='pwn' rootpage=2 sql='CREATE TABLE IF NOT EXISTS pwn AS <SELECT>'`,
  méthode `agents/sqlite-stronger`), ouverte **READONLY**, sans PRAGMA.
- **Générateurs** : `tools/gen_steer.py` (variantes pilotées `issue{3,4,5,6a}_<n>.sql`),
  `tools/gen_trig.py` (montages Issues 7/8 `t7*.sql`, `t8*.sql`), `tools/mkdb.py` (base + base piégée
  VACUUM depuis un CLI), `tools/checks.py` (rejeu, 42 vérifications).
- **Rejeu** : `sh run_all.sh` → **exit 0** (« ALL OK », 42 « ok » ; `logs/run_all.txt`).

---

## 2. Issues 2–6 : faits mesurés

Rappel (agents/batch-0112) : les 9 items du rapport du 01/12/2026 sont absents de 27.3 (correctifs
trunk-seul) ; les PoC de base reproduisent tous sous ASan 3.54.0 et pas sous 3.55.0.

### 2.1 Issue 2 — `fts5IndexExtractColset` (eba1538fb9)

- **PoC** (`issue2.sql`) : ASan `WRITE of size 2` à +0 après un bloc malloc de 72 o (capacité utile
  **64** = `nSpace`, +8 o d'en-tête SQLite dans ce build) ; pile `memcpy` ← `fts5IndexExtractColset`
  ← `fts5IterSetOutputs_Full` ← `fts5MultiIterFinishSetup`.
- **Trace** : `[T2] col iCurrent=1 overshoot=1 colptr_off=0` puis
  `[T2] out nPos=64 nData=65 cap=64` → le marqueur `0x01` final (pEnd-1) fait lire 1 octet au-delà
  de pEnd (`iCurrent=1`), puis copie `0x01` + ce byte (2 o) alors que n=63 : **nData = 65 pour une
  capacité de 64 → 1 octet hors bornes**.
- **Pilotage** : quasi nul. Pour que l'ajout ait lieu, le byte lu doit égaler une colonne du colset
  (`{c0,c1}` → 0 ou 1) ; s'il est ≥ 0x80 (continuation) ou hors colset, `i` dépasse `nCol` et la
  fonction sort sans copier. Max ≈ 1–2 o.
- **Fuite** : l'octet copié est la **colonne** lue (0/1) ; aucune valeur secrète n'est exposée.
  `offsets(ft)` refuse ce contexte (`unable to use function offsets in the requested context`) ;
  `highlight()` fonctionne (PoC).
- **Verdict : fermée (1–2 o, pas de fuite).**

### 2.2 Issue 3 — `fts5PoslistFilterCallback` (9241f6f281) : **996 o / 4 068 o**

- **Mécanique** : chaque page forgée a un chunk de 4 o (`02 02 01 80`) suivi de 4 o de pgidx
  (`80 80 80 02`) ; le callback ajoute `appA` (2 o : `02 02`) puis `appB` (6 o : `01 80` + le pgidx
  lu au-delà de `nChunk` par `fts5FastGetVarint32(&pChunk[i], iCol)` qui avance `i` à 8) = **8 o
  ajoutés pour 4 o de chunk** (net +4 o/page ; traces `[T3] appA/appB`).
- **Formule** (N pages, N−1 pages de 4 o après la page 1 de 12 o) : `nPos = 12 + 4(N−1)`,
  `out.n = 12 + 8(N−1) = 2·nPos − 12`, `nSpace = pow2 ≥ nPos+8`.

| N pages | nPos | out.n (trace `[T34]`) | nSpace | hors bornes |
| ---: | ---: | ---: | ---: | ---: |
| 13 | 60 | 108 | 128 | 0 (pas de déb.) |
| 60 | 248 | 484 | 256 | **228** |
| 120 | 488 | 964 | 512 | **452** |
| 251 | 1 012 | 2 012 | 1 024 | **988** |
| 252 | 1 016 | 2 020 | 1 024 | **996** |
| 1 020 | 4 088 | 8 164 | 4 096 | **4 068** |

  Maximum pour un bac donné : `nPos = nSpace − 8` → **hors bornes = nSpace − 28** ; croît avec la
  classe de taille choisie (testé jusqu'à 4 096 ; au-delà la même formule s'applique).
- **VACUUM READONLY** : `ro_vac_trace_asan` sur `i3_252.db_vac.db` → ASan `WRITE of size 6`,
  `fts5PoslistFilterCallback` ← `fts5ChunkIterate` ← `fts5SegiterPoslist` ← `fts5IterSetOutputs_Full`
  ← … ← **`execSql` (sqlite3.c:162146) ← `execSqlF` ← `sqlite3RunVacuum` (sqlite3.c:162405)**
  (`logs/rovac_i3_252.txt`) ; idem `i3_1020` (4 068 o cumulés d'après la trace). Non-ASan glibc :
  `double free or corruption (out)` / `corrupted unsorted chunks`.
- **Contenu** : motif de 8 o `[b0 b1 01 80 | g0 g1 g2 g3]` par page = 2 o du chunk (`b0 b1`,
  libres hors sémantique varint), `01` (marqueur de colonne), un octet de continuation (`0x80` dans
  le PoC), et **4 o du pgidx forgé** (`g0..g3`) → **6 octets sur 8 viennent du bloc forgé**.
- **XZone (bac 1024, `sim_vac`)** : `out.p` = `req=1024, block=1024, zone=tiny, chunk 8 bidx=3` ;
  `XZOVERFLOW … out.n=1024 nSpace=1024 block=1024 len=996 write_end=2020 beyond_block=996` ;
  le bloc suivant (`bidx=4`) est une allocation **vivante `req=1000 block=1024`** dont la pile
  d'allocation est `growOpArray` ← `growOp3` ← `sqlite3VdbeAddOp3` = **tableau `aOp` d'un VDBE**
  (25 slots × 40 o = 1000 o) ; son en-tête est remplacé par le motif du débordement → **SIGSEGV
  (rc=139/-11)**. En bac 4096 (`i3_1020`) : voisin `fresh (never used)` → **VACUUM rc=0**.
  (Identité du statement propriétaire de l'`aOp` : **non établie** ici ; à comparer à `ty_idx`
  dans `agents/fce5-aop`.)

### 2.3 Issue 4 — `fts5PoslistOffsetsCallback` (`detail=column`, 6ed662e2d3) : **2 356 o / 9 504 o**

- **Mécanique** : avec `detail=column`, un delta de colonne < 2 rend `iVal` négatif/non monotone ;
  `fts5BufferSafeAppendVarint` n'a **aucun contrôle de capacité** (macro sans `grow`, sqlite3.c:253607)
  et écrit un varint de **9 octets** quand `iVal + 2 - iWrite` est négatif. Motif testé
  `05 00 01` (3 o) → 1 varint de 1 o (`05`) + 1 varint de 9 o (delta −1) = **10 o / 3 o** (×3,33).
- **Formule** (motif `05 00 01` répété, nPos = 3·nrep) : `out.n = 10·nrep = (10/3)·nPos`,
  `nSpace = pow2 ≥ nPos+8`.

| nrep | nPos | out.n (trace `[T34]`) | nSpace | hors bornes |
| ---: | ---: | ---: | ---: | ---: |
| 9 | 27 | 90 | 64 | **26** |
| 60 | 180 | 600 | 256 | **344** |
| 338 | 1 014 | 3 380 | 1 024 | **2 356** |
| 340 | 1 020 | 3 400 | 2 048 | 1 352 (nSpace a doublé) |
| 1 360 | 4 080 | 13 600 | 4 096 | **9 504** |

  → à `nPos = nSpace − 8`, hors bornes ≈ **2,33 × nSpace** (2 356 o en bac 1024 ; 9 504 o en bac
  4096) ; peut croître encore avec la classe de taille.
- **VACUUM READONLY** : `i4_340.db_vac.db` → ASan `WRITE of size 1`, `fts5PoslistOffsetsCallback`
  ← `fts5ChunkIterate` ← `fts5SegiterPoslist` ← `fts5IterSetOutputs_Col` ←
  `fts5IterSetOutputs_Col100` ← … ← **`execSql` (sqlite3.c:162146) ← `sqlite3RunVacuum`
  (sqlite3.c:162405)** (`logs/rovac_i4_340.txt`) ; idem `i4_1360`.
- **Contenu** : très contraint par le varint : motif répété `[05][varint 9 o ≈ ff…]`
  (`src_head = ffffffffffff05ffffffffffffffffff05…`) — pas d'octets libres comme Issue 3.
- **XZone (bac 1024, nrep=338)** : `out` en `chunk 8 bidx=3` ; voisin vivant `req=1000 block=1024`
  (`growOpArray`/`sqlite3VdbeAddOp3` = `aOp`), `beyond_block=2356` → l'`aOp` (1 000 o) est écrasé
  et 1 356 o vont au-delà → **SIGSEGV (rc=139/-11)**. En bac 4096 (nrep=1360) : voisin `fresh`,
  **VACUUM rc=0**.

### 2.4 Issue 5 — `fts3EvalDeferredPhrase` (ae0ebc20d2) : **≤ 116 o**

- **PoC** (k=63) : ASan `WRITE of size 1` à +0 après une région de 24 o (`nAlloc=12` + 8 o
  d'en-tête) ; trace : `[T5] deferred nPoslist=2 nAlloc=12 nList=65 nDistance=1`, puis
  `[T5] out=65 cap=12` → **53 o hors bornes**.
- **Pilotage** : doclist non différée `01 03 02×k 00` (nList = k+2, nDoclist = k+3), liste différée
  de 2 o (`02 00`) → `out = k+2`. k=100 → out=102 (**90 o**) ; k=126 → out=128 (**116 o**) ;
  **k ≥ 127 → `database disk image is malformed` avant la fusion** (pas de ligne `[T5] out=`) :
  limite empirique `nList ≤ 128`.
- **Contenu** : varints recodés par `fts3PoslistPhraseMerge` (isExact=1) sur des deltas 0x02.
- **XZone** : non mesuré (nAlloc=12 → bac 16 ; 116 o couvriraient ~7 blocs de 16 o) — faible priorité.
- **Verdict : faible.**

### 2.5 Issue 6A — `fts3EvalNearTrim` / `fts3PoslistMerge` non monotone (46a9868f78) : **≤ ~21 o**

- **PoC** (m=12) : ASan `WRITE of size 1` à +0 après une région de **336 o** = allocation
  `Fts3SegReader` (`sizeof(Fts3SegReader) + nRoot + FTS3_NODE_PADDING`, pile `sqlite3Fts3SegReaderNew`
  ← `fts3SegReaderCursor`) ; trace : `[T6] aTmp nTmp=156 cap=322` ; deux fusions de phrase dans
  `aTmp` : 73 + 37 o ; puis `[T6] nearTrim res=1 out=109 nList=84` → la liste droite (nList=84,
  capacité = nList + 1 terminateur + 8 padding = 93) reçoit **109 o** → **16 o hors bornes**.
- **Pilotage** : m copies des motifs de colonnes non monotones (a : 7 o, b : 6 o) :
  m=14 → out=124, nList=98 (hors bornes 17) ; m=16 → out=142, nList=112 (**21 o**) ;
  **m ≥ 18 → requête en erreur `malformed`** (conséquence de la corruption hors ASan).
  Ratio ≈ 1,27·nList : croissance lente.
- **Contenu** : varints FTS3 (colonnes/positions), écriture en place dans le nœud racine.
- **Verdict : faible.**

---

## 3. Issues 7 et 8 : reachabilité par le VACUUM READONLY (9 montages, `tools/gen_trig.py`)

Méthode : base forgée + lignes `sqlite_schema` (`type='index'`, `rootpage=0`) dont le SQL est exécuté
par `execSql` de `sqlite3RunVacuum` (mécanique de la repro publique CVE-2026-145459 : `type='index'`
→ `CREATE TRIGGER` créé dans `vacuum_db`, tiré pendant `INSERT INTO vacuum_db.x SELECT * FROM main.x`)
ou ligne `type='table'`/`'index'` forgée ; exécution par `ro_vac_trace_asan` (READONLY + VACUUM INTO).

| Montage | Contenu | Résultat VACUUM READONLY | ASan |
| --- | --- | --- | --- |
| `t7_trigger` | Issue 7 : trigger `AFTER INSERT ON t` → `UPDATE OR REPLACE rt …` (non qualifié) | rc=1 **`no such table: vacuum_xxx.rt`** (le vtab `rt`, rootpage 0, n'est pas dans vacuum_db pendant la copie ; il n'est copié qu'à la fin) | non |
| `t7b_mainrt` | idem avec `main.rt` | rc=11 `malformed` | non |
| `t7c_rootpage1` | ligne vtab `rt` forcée `rootpage=1` (pour exécuter `CREATE VIRTUAL TABLE rt` dans vacuum_db) | le schéma de main devient **`malformed database schema (rt)`** (un vtab rootpage≠0 est refusé) → rc=11 | non |
| `t8_plain` | schéma `sqlite_stat1` + index `sqlite_drop_column(100,…)` (PoC 8) seul | rc=1 **`table sqlite_stat1 may not be indexed`** (VACUUM rejoue la ligne `type='index'` avant la copie) | non |
| `t8_drop_row` | + ligne `type='index'` SQL `DROP TABLE t_drop` | rc=11 `malformed` ; le SQL n'est pas exécuté : **`execSql` n'exécute que les SQL commençant par `CRE` ou `INS`** (sqlite3.c:162144-162150) | non |
| `t8_drop_trig` | `DROP TABLE` dans un trigger | rc=11 `malformed` (DDL interdit dans un trigger) | non |
| `t8_idx` | ligne `type='index'` SQL `CREATE INDEX zz ON t_drop(sqlite_drop_column(100,'CREATE TABLE x(a, b)',0))` | rc=1 **`no such function: sqlite_drop_column`** (fonction interne introuvable dans un parse normal ; un `SELECT sqlite_drop_column(…)` direct donne le même message) | non |
| `t8_idx2` | ligne `type='table' rootpage=0` avec le même SQL | rc=0 (ligne non exécutée : copiée verbatim en fin de VACUUM) | non |
| témoin 8 | `DROP TABLE t_drop` sur `t8_plain.db` (chemin normal) | — | **READ 8 `dropColumnFunc`** (PoC reproduit) |
| témoin 7 | `UPDATE OR REPLACE rt …` sur `issue7.sql` | — | **UAF READ 4 `nodeRelease`** (PoC reproduit) |

Conclusion : **Issue 7 et Issue 8 ne sont pas atteignables par les voies testées dans le VACUUM
READONLY** (le DML/DDL requis n'est pas exécutable par `execSql`, et le vtab R-Tree n'existe pas
dans `vacuum_db` pendant la copie). Pour Issue 7, une construction plus élaborée (créer le vtab et
ses tables d'ombre dans `vacuum_db` avant le tirage) n'est pas démontrée ; de toute façon l'UAF
R-Tree de ce lot est de la même famille que CVE-2026-119378 (`agents/rtree-119378`) : **0
réutilisation, DoS au mieux**. Issue 8 exigerait un `DROP TABLE` exécuté avec le schéma piégé
(`OP_SqlExec` le refuse, rc=6 dans `agents/trig2-lab` ; un trigger ne peut pas faire de DDL) :
**fermée**.

---

## 4. Comparaison des primitives (labo 3.54.0, XZone simulé)

| Bug | Fonction | Taille hors bornes mesurée | Pilotable ? | Contenu | XZone bac 1024 | VACUUM READONLY |
| --- | --- | --- | --- | --- | --- | --- |
| Issue 2 | `fts5IndexExtractColset` | 1 o (PoC) | non (≤ 1–2 o) | `01` + byte colonne | non testé | oui (`sqlite-stronger`) |
| **Issue 3** | `fts5PoslistFilterCallback` | **996 o** (bac 1024) ; **4 068 o** (4096) ; max = nSpace−28 | **oui** (N pages de 4 o) | motif 8 o, **6 o forgés** | **`aOp` vivant 1 000 o → SEGV** | **oui (ASan, pile `execSql ← sqlite3RunVacuum`)** |
| **Issue 4** | `fts5PoslistOffsetsCallback` (`detail=column`) | **2 356 o** (1024) ; **9 504 o** (4096) ; max ≈ 2,33·nSpace | **oui** (nrep) | `[05][varint 9 o ≈ ff…]` (contraint) | **`aOp` vivant 1 000 o (+1 356 o) → SEGV** | **oui (ASan, pile `execSql ← sqlite3RunVacuum`)** |
| Issue 5 | `fts3EvalDeferredPhrase` | 90 o (k=100) ; **116 o** (k=126) ; k≥127 = malformed | oui jusqu'à nList=128 | varints recodés | non testé (bac 16) | oui (`sqlite-stronger`) |
| Issue 6A | `fts3EvalNearTrim`/`fts3PoslistMerge` | **21 o** (m=16) ; m≥18 = erreur | oui, croissance lente | varints FTS3 | non testé | oui (`sqlite-stronger`) |
| 17ca6256 (Issue 1, repro publique) | `fts5MergePrefixLists` (nTail<0) | 57 o (public) ; 15 o cumul `sqlite-stronger` | oui (public) | payload 49 o | dépend du montage (non refait) | oui (public) |
| `fce5d43893` (16/12) | `fts5PoslistFilterCallback`/`fts5MergePrefixLists` | 901 o (bac 1024) | oui | 901 o très libres | `aOp` (fce5-aop) | oui |

**Ce que Issue 3 et Issue 4 apportent** : deux écritures bien plus grandes que 17ca6256 (57 o) et
que `fce5d43893` (901 o) ; en bac 1024 elles tombent sur le **même type de cible** qu'`fce5-aop`
(`aOp` VDBE vivant de 1 000 o, 25 slots × 40 o) avec un déclencheur plus simple (un `MATCH` avec
filtre de colonnes + un SELECT smuggled, pas besoin du montage `tx/ty/n` ni de `OP_Function`).
Limites à instruire : (a) l'identité du statement dont l'`aOp` est écrasé (non identifiée) ;
(b) l'encodage d'opcodes utiles avec un motif de 8 o (Issue 3, 6/8 octets libres) ou un motif
`05`+9×`ff` (Issue 4, très contraint) — à comparer au framing de `fce5d43893` ; (c) la géométrie
réelle du tas XZone de BackupAgent2 (non mesurable ici, `d367d03`).

---

## 5. Faits / hypothèses / échecs / limites

**Faits (mesurés, labo x86_64, SQLite 3.54.0 ; contrôle 3.55.0 sans erreur)**
- Les 7 PoC de base (Issues 2, 3, 4, 5, 6A, 7, 8) déclenchent sous ASan 3.54.0 (`logs/asan_*.txt`).
- Tailles réelles (traces `[T2]`..`[T6]`) et formules du tableau §4 ; 42 vérifications `run_all.sh`
  exit 0 (`logs/run_all.txt`).
- VACUUM READONLY + SELECT smuggled : Issue 3 et Issue 4 déclenchent l'ASan avec la pile
  `execSql ← sqlite3RunVacuum` (`logs/rovac_*.txt`).
- XZone simulé : bac 1024 → voisin vivant `req=1000 block=1024` (aOp via `growOpArray`),
  écrasement complet (996 o ; 2 356 o) → SIGSEGV ; bac 4096 → voisin `fresh`, VACUUM rc=0.
- Issues 7/8 : 8 montages VACUUM négatifs, témoins hors VACUUM positifs (`logs/trig_*.txt`).

**Hypothèses (non vérifiées)**
- L'`aOp` écrasé sous XZone appartient probablement au statement smuggled (`CREATE TABLE … AS
  SELECT …`) ou à un statement interne préparé pendant le VACUUM ; son exécution après corruption
  (comme `ty_idx` dans `fce5-aop`) n'est pas démontrée.
- Transposition iOS 27.3 : les motifs vulnérables sont absents-corrigés dans 27.3 d'après
  `agents/batch-0112` (adresses : `fts5PoslistFilterCallback` 0x19e9057c8, `fts5PoslistOffsetsCallback`
  0x19e905abc, etc.) ; non re-vérifié ici. La géométrie XZone réelle (multi-thread, historique
  BackupAgent2) reste inconnue.
- Issue 5 : la limite `nList=128` (k≥127) vient probablement d'un contrôle de taille de doclist
  FTS3 ; non identifié.
- Issue 6A : l'échec à m≥18 est une conséquence de la corruption (non-ASan), pas une borne
  structurelle démontrée.

**Échecs / limites**
- ASan s'arrête au premier accès hors bornes : les tailles totales viennent du build de trace
  (non-ASan), qui peut planter après (c'est le cas pour Issue 3/4 aux grandes tailles).
- Issue 5 : XZone non mesuré. Issue 6A : ASan non poussé au-delà de m=16 (m=40 échoue avant).
- Issue 7 : seules 3 variantes simples ont été testées (pas de recherche exhaustive d'un montage
  vacuum_db avec vtab + ombres forgées).
- Issue 8 : non atteignable dans le VACUUM READONLY ; le 2e temps RW (`kvs.sqlitedb`) n'a pas été
  testé pour l'Issue 8 (DROP TABLE refusé par `OP_SqlExec` selon `agents/trig2-lab`).
- Pas de test iPhone (`d367d03`) ; pas de source Apple ; modèle XZone mono-thread.

---

## 6. Reproduction et fichiers

```sh
cd Nobreak/agents/nday-0112-prims
sh build.sh                      # /tmp/nday-0112-prims : sq354*, ro_vac*, sim_vac (~3 min)
sh run_all.sh                    # rejeu complet, exit 0 (42 ok) -> logs/run_all.txt
python3 tools/gen_steer.py pocs  # regenere les variantes issue3_*/issue4_*/issue5_*/issue6a_*
python3 tools/mkdb.py 4 338 /tmp/nday-0112-prims/x.db /tmp/nday-0112-prims/sq354
NB_REPORT=1 WORK=/tmp/nday-0112-prims /tmp/nday-0112-prims/sim_vac run <x>_vac.db out.db
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | builds 3.54/3.55 ASan, traces, `ro_vac*`, `sim_vac` (XZone) |
| `run_all.sh` | rejeu complet (exit 0) |
| `tools/patch_trace.py` | traces `[T2]`..`[T6]` dans 3.54.0 |
| `tools/patch_xz_extra.py` | `nb_report_overflow` en fin de `fts5SegiterPoslist` (harnais XZone) |
| `tools/patch_sim_xz.py`, `xz_sim.c`, `xz_sim.h`, `sim_vac.c` | harnais XZone (copie de `agents/pub145459-lab`, origine `fts5-filter`) ; `sim_vac.c` = copie de `sim_pub.c` |
| `tools/ro_vac.c` | pilote READONLY + `VACUUM main INTO` (chemin backupd) |
| `tools/gen_steer.py`, `gen_trig.py`, `mkdb.py` | générateurs (variantes pilotées, montages 7/8, bases piégées VACUUM) |
| `tools/checks.py` | 42 vérifications |
| `pocs/issue{1,2,3,4,5,6a,6b,7,8}.sql` | PoC de base (copie de `agents/batch-0112/pocs`, domaine public) |
| `pocs/issue{3,4,5,6a}_<n>.sql` | variantes pilotées générées |
| `logs/run_all.txt` | sortie du rejeu (42 ok) |
| `logs/asan_*.txt`, `logs/rovac_*.txt`, `logs/xz_*.txt`, `logs/trig_*.txt` | extraits des expériences |

Non versionné (`/tmp/nday-0112-prims/`) : binaires, amalgames copiés, bases, sorties complètes.
