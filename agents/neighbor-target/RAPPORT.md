# neighbor-target — CVE-2026-154740 : objet voisin de `out` dans le VACUUM et usage après corruption

Sous-agent « neighbor-target », 2026-12-23. Périmètre : `Nobreak/agents/neighbor-target/`
(nouveau dossier) et `/tmp/neighbor-target/` (scratch). Aucun autre fichier du dépôt modifié,
aucun commit/push, aucun appareil touché.

**Statut : laboratoire Linux x86_64, SQLite 3.54.0, allocateur simulé (deux modèles). Rien n'a été
testé sur iPhone ; aucun exploit n'est écrit ; aucun débordement réel à petite capacité n'a été
produit ici (c'est la mission d'`agents/overflow-max`).** Les faits mesurés, les hypothèses et les
émulations sont séparés.

---

## 0. Résumé

- `out` (Fts5Buffer de `fts5MergePrefixLists`) est alloué par `sqlite3Fts5BufferSize` →
  `sqlite3_realloc64(NULL, nSpace)` → `malloc_zone_malloc(zone, nSpace)` **avec la taille exacte**
  `nSpace` (puissance de 2 ≥ 64). Sur le binaire Apple 27.3, `SQLITE_MALLOCSIZE` est défini :
  pas d'en-tête de 8 octets, pas de marge (cf. `agents/ios-sqlite/RAPPORT.md` §2.4). Les classes
  visées sont donc : tiny ≤ 1008 (quantum 16), small 1024–15360 (quantum 512), large ≥ 16 Kio
  (pages de 16 Kio).
- **Famille q7 (N = 8…1745)** : au premier merge, `out` est presque toujours alloué **juste après**
  un buffer `aBuf` de même capacité (données de position-list d'une autre liste d'entrée, vivant
  pendant le merge), et le bloc **immédiatement après** `out` est de la mémoire fraîche
  (au-delà du bump) dans le modèle par classes — sauf N = 32 où c'est un autre bloc `aBuf` vivant.
  Les écritures hors bornes de q7 (52 à 1580 octets) tombent donc surtout dans de l'espace non
  alloué dans ce modèle ; le VACUUM réussit (rc = 0, `pwn` = 218 pour N = 216, 34 pour N = 32, etc.).
- **Objets vivants de même classe au moment du merge** (cibles possibles) : `aBuf` (données),
  tableau `s.aBuf[120]` de `Fts5Buffer` (1920 o → classe 2048), `Fts5Config` (2000 o), `Fts5Storage`
  (1888 o), tables de hachage `pcache1ResizeHash` (2048 o, pointeurs `PgHdr1*`), `Vdbe aOp`
  (1784/4000 o → 2048/4096, opcodes), `allocateTempSpace` (4096 o), pages du cache pager
  (`pcache1AllocPage`, 4368 o → bloc 4608 pour `page_size=4096`, `PgHdr1` dans le même bloc à
  l'offset `page_size`), etc. (tableau §2.3).
- **Scénario le plus prometteur (démontré par émulation)** : une requête **jointe à deux curseurs
  FTS5** sur la même table (`FROM ft('a*') AS x, ft('a*') AS y`) avec une base q7 à N = 48
  (`nOut=3896`, `nSpace=4096`, `out.n=3780`) place, au 4e appel de `fts5MergePrefixLists`,
  **`out` juste avant le `Fts5Data` (pData) du curseur x** (même classe 4096). Le pData est
  `{u8 *p; int nn; int szLeaf;} suivi du doclist`. Une écriture émulée à `out + nSpace`
  (`NB_SIM_POKE_MERGE=4`) écrase cet en-tête :
  - `p = 0x4141414141414141` → **SIGSEGV** (rc 139) ;
  - `nn = szLeaf = 0x7ffffff0` → **SIGSEGV** (rc 139) ;
  - 16 zéros → VACUUM rc = 0 (curseur x en EOF, silencieux).
  Les champs sont donc **consommés après le merge** : `fts5SegIterNext` relit `pLeaf->p` et
  `pLeaf->szLeaf` à chaque pas (`sqlite3.c:254495+`). Il reste à produire un débordement réel
  `final > 4096` (N = 48 laisse 316 o de marge ; mission `overflow-max`) pour que les octets du
  débordement atterrissent sur cet en-tête. Les 16 octets écrits sont choisis par la base ; un
  pointeur `p` vers une adresse connue (base `libsqlite3` du leak `fts3_tokenizer`, stable par
  boot) et des `nn/szLeaf` choisis donnent une lecture de doclist à une adresse arbitraire, piste
  vers une fuite/lecture (non transformée ici en écriture ni en contrôle de flux).
- **Limite majeure** : l'allocateur réel d'iOS 27.3 (`libsystem_malloc`, XZM/xzone : symboles
  `_xzm_*`, `malloc_type_zone_malloc`) n'est pas modélisé ici ; l'agent `agents/allocator-273`
  l'analyse en parallèle. L'adjacence exacte (bucket, ordre, pages de garde) dépend de cet
  allocateur. Les résultats ci-dessous sont des faits **sur les deux modèles** et des
  **hypothèses** pour iOS.

---

## 1. Outil et méthode

### 1.1 `sim_nb` : SQLite 3.54.0 à tailles exactes + allocateur simulé

- `patch_sim.py` transforme l'amalgame 3.54.0 :
  - route `SQLITE_MALLOC/REALLOC/FREE/MALLOCSIZE` vers `nb_malloc/nb_realloc/nb_free/nb_size`
    et **définit `SQLITE_MALLOCSIZE`** → `sqlite3MemMalloc(n)` demande exactement `n` octets
    (pas de `+8`, comme le binaire Apple ; le build Linux habituel de `heap-prim` gardait le
    `+8` de la branche `#else`).
  - ajoute `NB_TR` dans `fts5MergePrefixLists` (start/end, détection d'OVERFLOW et appel de
    `nb_report_overflow`) et `fts5SetupPrefixIter` (aBuf, merges, pData).
  - ajoute un crochet de **laboratoire** `NB_SIM_POKE_MERGE=<n>` + `NB_SIM_POKE_PAT=ptr|len|zero`
    qui émule une écriture de 16 octets à `out.p + out.nSpace` à la fin du n-ième merge
    (uniquement pour tester l'usage de l'objet voisin ; ce n'est pas le bug).
- `nb_sim.c` : allocateur simulé + journal :
  - **modèle « classes » (défaut)** : une arène distincte par taille de bloc (tiny 16…1008,
    small 1024…15360 pas de 512, large pages de 16 Kio) ; liste libre LIFO par classe ; bump.
  - **modèle « mixed »** (`NB_MODEL=mixed`) : une seule arène pour tous les blocs small
    1024–15360 (blocs de tailles mêlées, quantum 512), réutilisation exacte LIFO ; tiny et large
    restent séparés. Approximation de l'allocateur « small region » moderne (région 8 Mio avec
    métadonnées par quantum, blocs de tailles mêlées — cf. source publique
    `libmalloc/src/magazine_small.c`).
  - chaque allocation/free/realloc est journalisée : `NBALLOC seq= op= ptr= arena= off= req=
    block= zone= cid= bt=…` (backtrace résolue par `addr2line -e sim_nb`, binaire compilé
    `-O1 -g -fno-omit-frame-pointer -no-pie`).
  - `NBREPORT` : au moment d'un débordement (ou au merge end si `NB_REPORT=1`), imprime le bloc
    `out`, le **bloc suivant** (`ptr + block`) et son état (vivant / libéré / frais), puis tous
    les blocs vivants de la même classe. En mode mixed, imprime aussi le **premier bloc vivant
    après `out`** quelle que soit sa taille.
- `sim_nb.c` : pilote minimal `VACUUM main INTO '<out>'` sur `sqlite3_open_v2(READONLY)`.
- `analyze.py` : agrège une trace (allocs vivantes au premier merge par classe + rôle, rapport
  voisin, rôles par classe).

### 1.2 Commandes

```sh
# prérequis : /tmp/neighbor-target/amal/sqlite3.c (amalgame 3.54.0) ou /tmp/heap-prim/...
cd Nobreak/agents/neighbor-target && ./build.sh     # construit /tmp/neighbor-target/sim_nb

NB_LOG=1 NB_TRACE=1 NB_BT=1 NB_LOG_ALL=1 NB_LOG_MIN=1 NB_REPORT=1 \
  /tmp/neighbor-target/sim_nb run /tmp/heap-prim/q7_vac.db /tmp/neighbor-target/out/q7_out.db \
  2> /tmp/neighbor-target/out/q7_full.err

python3 analyze.py /tmp/neighbor-target/out/q7_full.err

# variantes N=16/32/48/64/96/128/216 (fichiers vn_N_vac.db de heap-prim)
NB_MODEL=mixed NB_LOG=1 NB_TRACE=1 NB_BT=1 NB_LOG_ALL=1 NB_LOG_MIN=1 NB_REPORT=1 \
  /tmp/neighbor-target/sim_nb run /tmp/heap-prim/vars/vn_48_vac.db out.db 2> trace.err

# scénario deux curseurs FTS5 (base N=48)
python3 make_join_db.py /tmp/heap-prim/vars/vn_48_vac.db /tmp/neighbor-target/db/join48.db
NB_LOG=1 NB_TRACE=1 NB_BT=1 NB_LOG_ALL=1 NB_LOG_MIN=1 NB_REPORT=1 \
  /tmp/neighbor-target/sim_nb run /tmp/neighbor-target/db/join48.db /tmp/neighbor-target/out/join48_out.db \
  2> /tmp/neighbor-target/out/join48.err

# émulation de l'écriture hors bornes sur l'en-tête pData (4e merge)
NB_SIM_POKE_MERGE=4 NB_SIM_POKE_PAT=ptr  /tmp/neighbor-target/sim_nb run ... # rc 139
NB_SIM_POKE_MERGE=4 NB_SIM_POKE_PAT=len  /tmp/neighbor-target/sim_nb run ... # rc 139
NB_SIM_POKE_MERGE=4 NB_SIM_POKE_PAT=zero /tmp/neighbor-target/sim_nb run ... # rc 0
```

Contrôle de vraisemblance : le VACUUM simulé de `q7_vac.db` (N=216) se termine rc = 0 et la base
de sortie contient `table pwn("count(*)")` avec `(218,)` + la vue `pwn` `(1,)` ; N=32 donne `(34,)`.
Cohérent avec `heap-prim` (`sim_ios` : `pwn` = 218/436/873/1747 pour N = 216/434/871/1745).

---

## 2. Cartographie des allocations (faits, traces)

### 2.1 q7, premier merge (N=216, `nOut=16384`) — blocs vivants ≥ 1024 o

Classes et rôles (résolus par backtrace ; tailles = requête `req` → taille de bloc simulée) :

| Bloc | req (o) | Rôle (fonction d'allocation) | Adresse / offset dans la trace | Vivant au merge ? |
|---|---|---|---|---|
| 1536 | 1056 | `fts5OpenMethod` (curseur FTS5) | seq 1861, off 0 | oui |
| 2048 | 2048 ×2 | `pcache1ResizeHash` (tables de hachage `apHash` de `pcache1`, pointeurs `PgHdr1*`) | seq 21 off 0 ; 695 off 4096 | oui |
| 2048 | 1784 | `dbReallocFinish` (tableau `aOp` d'un Vdbe) | seq 578 off 2048 | oui |
| 2048 | 2000 | `sqlite3Fts5ConfigParse` (`azCol`/config) | seq 1077 off 6144 | oui |
| 2048 | 1888 | `sqlite3Fts5StorageOpen` | seq 1306 off 8192 | oui |
| 2048 | 1920 | `fts5SetupPrefixIter` → tableau `s.aBuf[120]` de `Fts5Buffer` (p/n/nSpace) | seq 1877 off 10240 | oui |
| 2048 | 2048 | `fts5AppendPoslist` → données d'un `aBuf[i]` | seq 2107 off 12288 | oui (libéré après le merge) |
| 3584 | 3520 | `dbReallocFinish` (aOp) | seq 1758 off 0 | oui |
| 4096 | 4096 | `allocateTempSpace` (`pBt->pTmpSpace` du btree, tampon de cellules) | seq 763 off 0 | oui |
| 4096 | 4000 | `dbReallocFinish` → `growOpArray` (Vdbe `aOp`) | seq 1850 off 4096 | oui |
| 4096 | 4088 ×10 | `fts5DataRead` (blocs feuilles `ft_data`, `Fts5Data` + données) | transitoires | non (libérés après copie dans `aBuf`) |
| 4096 | 4096 | `fts5AppendPoslist` (`aBuf[i]` données) | seq 2094 M/F, 2107… | selon variante |
| 4608 | 4104 ×2 | `sqlite3PagerOpen` (`pTmpSpace` du pager = pageSize+8) | seq 19, 693 | oui |
| 4608 | 4368 ×24 | `pcache1AllocPage` → **page du cache pager** (pageSize 4096 + `PgHdr1` à l'offset 4096) | pendant la requête | oui (cache) |
| 16384 | 16384 ×2 | `fts5AppendPoslist` (`aBuf[1]`, off 0) puis `fts5MergePrefixLists` (`out`, off 16384) | seq 2100, 2116 | oui |
| 32768 | 16464 | **pData** après le merge (`fts5IdxMalloc`, ROUND8(16 + doclist.n + 8)) → `Fts5Data` + doclist | seq 2119 (après merge) | alloué après le débordement |
| 49152 | 48000 | `setupLookaside` (pool lookaside de la connexion) | seq 117 | oui |
| 81920 | 65544 | `memjrnlWrite` (chunks du journal mémoire de `vacuum_db`) | seq 762 M/F | transitoire |
| 98304 | 87360 ×2 | `pcache1InitBulk` (20 pages pager en bloc, `pBulk`) | seq 132, 711 | oui |

Faits associés :
- `out` (seq 2116, `req=16384`) est placé **juste après** `aBuf[1]` (seq 2100, `req=16384`,
  off 0) dans l'arène de la classe 16384 ; rien n'est alloué après `out` (bump).
- Débordement : `NBMERGE copy OVERFLOW rowid=1000000 out.n=16164 nSpace=16384 len=272` →
  `out.n` final 16436, soit **52 o hors bloc** (+ `memset` de 8 zéros à 16436..16443), comme
  `heap-prim`. `NBOVERFLOW` montre que le bloc suivant (`out + 16384`) est « fresh arena memory
  (beyond bump) ». `live_same_class block=16384 count=2` (aBuf[1] + out).
- Après le merge : `pData` (req 16464 → bloc 32768) est alloué, puis `memcpy(pData->p,
  out.p, 16436)` lit les 52 o hors bornes ; `out` est libéré ensuite (`fts5SetupPrefixIter`
  ligne `fts5BufferFree(&s.doclist)`).

### 2.2 Variantes q7 : premier merge par N (modèle « classes »)

Fichiers `vn_N_vac.db` (`T=270`) et `vx_434_304`, `vy_871_297`, `vy_1745_283` :

| N | nOut | nSpace | out.n final | excédent hors bloc | Voisin après `out` (modèle classes) | Blocs vivants même classe |
|---|---|---|---|---|---|---|
| 8 | 1016 | 1024 | 860 | 0 | frais | 2 : aBuf (off 0), out |
| 16 | 1592 | 2048 | 1444 | 0 | frais | 5 : hash ×2, aBuf[120] (1920), aBuf (off 6144), out |
| 32 | 2744 | 4096 | 2612 | 0 | **aBuf vivant** (seq 1172, off 12288, req 4096) | 4 : tempSpace, aOp, aBuf, out (off 8192) |
| 48 | 3896 | 4096 | 3780 | 0 | frais | 4 : tempSpace, aOp, aBuf (off 12288), out (off 16384) |
| 64 | 5048 | 8192 | 4948 | 0 | frais | 2 : aBuf (off 0), out (off 8192) |
| 96 | 7352 | 8192 | 7284 | 0 | frais | 2 : aBuf, out |
| 128 | 9784 | 16384 | 9748 | 0 | frais | 2 : aBuf, out |
| 160 | 12184 | 16384 | 12180 | 0 | frais | 2 : aBuf, out |
| 192 | 14584 | 16384 | 14612 | 0 (28 < marge) | frais | 2 : aBuf, out |
| 216 | 16384 | 16384 | 16436 | **52** | frais | 2 : aBuf, out |
| 434 | 32768 | 32768 | 33038 | **270** | frais | 2 : aBuf (off 0), out (off 32768) |
| 871 | 65536 | 65536 | 66243 | **707** | frais | 2 : aBuf, out |
| 1745 | 131072 | 131072 | 132652 | **1580** | frais | 2 : aBuf, out |

(Dans le modèle « classes », N=8, 16, 48, 64… : `out` est le dernier bloc bump de sa classe ;
N=32 : `out` réutilise un trou de 4096 libéré par un `Fts5Data` juste avant (seq 1037, off 8192),
son voisin suivant est un `aBuf` vivant à off 12288.)

### 2.3 Modèle « mixed » (blocs small 1024–15360 mêlés)

Mêmes variantes (`NB_MODEL=mixed`, traces `out/m*_full.err`) :

| N | nSpace | out (offset dans la région) | Bloc juste après `out` | 1er bloc vivant small après `out` |
|---|---|---|---|---|
| 16 | 2048 | 0x95e0 (hors zone des autres blocs) | frais | aucun (le plus proche est dans une autre arène tiny) |
| 32 | 4096 | 0x7ee0 | bloc **libéré** de 1024 (seq 1170, delta +4096) | `aBuf` vivant à **+7168** (seq 1172) |
| 48 | 4096 | 0xcde0 | frais | aucun |
| 64 | 8192 | 0xe0e0 | frais | aucun |
| 96 | 8192 | 0xfae0 | frais | aucun |
| 128 | 16384 | (large) | frais | — |
| 216 | 16384 | (large) | frais | — |

Autrement dit, dans les deux modèles, **aucun objet porteur de pointeur n'est immédiatement
après `out`** pour la famille q7 ; le débordement tombe soit dans un espace libre/frais, soit
(dans un cas) dans les données brutes d'un `aBuf`.

---

## 3. Objets voisins candidats : ce que leur corruption donnerait

Classés par intérêt (le voisin doit être dans la même classe/bucket que `out`, ou adjacent dans
une région small mêlée) :

1. **`pData` d'un autre curseur FTS5 (`Fts5Data {u8 *p; int nn; int szLeaf;}` + doclist)** —
   classe 4096 pour N=48 (`req 3808`), 16384/32768 pour N=216… **Cible démontrée adjacente dans
   le scénario deux curseurs (§4).** Champs : `p` pointeur de données non signé (pas de PAC),
   `nn`/`szLeaf` bornes 32 bits. Consommés après le merge par `fts5SegIterNext`
   (`a = pLeaf->p; n = pLeaf->szLeaf; iOff = iLeafOffset + nPos; …`) et `fts5SegIterLoadNPos`.
   Effet mesuré (émulation) : `p` invalide → SIGSEGV ; `nn/szLeaf` énormes → SIGSEGV ; zéros →
   EOF silencieux. Avec `p` vers une adresse connue (base `libsqlite3` = leak `fts3_tokenizer`,
   slide par boot) et `nn/szLeaf` choisis → lecture de doclist à une adresse arbitraire, à
   transformer en fuite/écriture (non fait ici).
2. **`aBuf[i]` (données de doclist d'une liste d'entrée)** — même classe que `out` (4096, 8192,
   16384…) ; **seul voisin vivant observé pour la famille q7 (N=32)**. Corruption = réécriture
   d'entrées de doclist restant à fusionner. `fts5DoclistIterNext` borne `nPoslist` par
   `aEof = &aBuf.p[aBuf.n]` ; `nPoslist` est positif (le varint 32 bits est masqué à 0x7FFFFFFF
   dans `sqlite3Fts5GetVarint32`). On peut donc changer rowids/positions/ghosts des lignes
   suivantes, pas créer directement un memcpy géant. Intérêt : fabriquer plus de positions
   fantômes (agrandir le débordement) ou fausser la fusion ; **pas de chemin évident vers
   lecture/écriture arbitraire seule**.
3. **`Vdbe aOp` (`growOpArray`, `req 1784/4000` → classes 2048/4096)** — tableau d'opcodes
   (`VdbeOp` : opcode, p1..p3, p4) du programme VDBE qui exécute le `CREATE TABLE … AS SELECT`.
   Voisin jamais adjacente à `out` dans nos essais (alloué avant, avant-dernier bloc). Si une
   corruption l'atteint : modifier des opcodes/opérandes entiers **sans adresse** (p. ex. changer
   une opération sur registre/curseur) ; piste à explorer (complexe, aucun PoC).
4. **`s.aBuf[120]` (tableau de `Fts5Buffer` : `{u8 *p; int n; int nSpace}` ×120, req 1920 →
   classe 2048)** — pointeurs de données non signés + longueurs. Écraser un `p`/`n`/`nSpace`
   donnerait lecture/écriture via les buffers `aBuf[i]` ; nécessite une adresse pour `p` (ou
   écraser seulement `n`/`nSpace` : `nSpace` énorme → écritures suivantes hors bornes dans
   `fts5AppendPoslist`/`fts5BufferSet`). Dans q7, il est à l'offset 10240 (classe 2048), jamais
   juste avant/après `out` (classe 16384).
5. **`Fts5Config` (`azCol`, req 2000), `Fts5Storage` (req 1888), `pcache1ResizeHash`
   (req 2048, `apHash` de `PgHdr1*`)** — classe 2048, riches en pointeurs (hébreu pour une
   exploitation avec fuite d'adresse tas ; sans fuite tas, nécessite overwrite partiel). Non
   adjacents à `out` dans nos variantes ; à viser par façonnage (N, colonnes, curseurs).
6. **Pages du cache pager (`pcache1AllocPage`, req 4368 → bloc 4608 pour `page_size=4096` ;
   req 8464 → bloc 8704 pour `page_size=8192` ; req 16656 → bloc 32768 pour `page_size=16384`)** —
   le bloc contient la page (0..szPage-1) puis `PgHdr1` (à partir de l'offset `szPage`). Les
   tailles de requête ne sont jamais une puissance de 2 (pageSize + ~272) : dans le modèle par
   classes, jamais la même classe que `out`. En région small mêlée ou bucket XZM grossier, une
   page pourrait être adjacente : écraser son contenu = page B-tree forgée (parsing B-tree,
   cellules), ou atteindre `PgHdr1` si le débordement dépasse `szPage` (p. ex. `page_size=512` :
   bloc 1024, `PgHdr1` à +512). Non démontré.
7. **`allocateTempSpace` (req 4096, classe 4096)** — `pBt->pTmpSpace` du btree de `vacuum_db`
   (tampon de cellules avant insertion ; `fillInCell`). Voisin jamais après `out` ; corruption =
   contenu de cellules écrites dans la base de sortie.
8. **`pData` du même curseur ?** Non : `pData` est alloué **après** le merge (donc jamais voisin
   au moment du débordement dans un même scan), et sa taille (ROUND8(16 + n + 8) → arrondi 512) est en
   général la classe au-dessus de `nSpace` (ex. N=216 : out 16384 → pData 16464 → bloc 32768).
   Le scénario deux curseurs contourne ce point en gardant le pData d'un **autre** curseur vivant.

---

## 4. Scénario le plus prometteur : pData du curseur x corrompu par le merge du curseur y

### 4.1 Montage

- Base : `vn_48_vac.db` (N=48, T=270 ; `nOut=3896`, `nSpace=4096`, `out.n=3780`, marge 316 o).
- `make_join_db.py` remplace la ligne falsifiée `sqlite_schema` par :
  `CREATE TABLE IF NOT EXISTS pwn AS SELECT count(*) FROM ft('a*') AS x, ft('a*') AS y`.
- Le VDBE ouvre les deux curseurs FTS5 ; `xFilter` du curseur y refait un `fts5SetupPrefixIter`
  → `fts5MergePrefixLists` (plusieurs fois : le filtre de y est relancé pour chaque ligne de x ;
  la trace montre des dizaines de merges). Le curseur x conserve son `pData` (`Fts5Data` +
  doclist, req 3808 → bloc 4096) pendant ce temps.

### 4.2 Adjacence observée (modèle « classes », trace `out/join48.err`)

- 1er merge : `out` off 16384 ; `pData` x alloué ensuite : `NBITER pData=0x…803000` (off 12288,
  seq 1290, req 3808, `nn=3780`), reste vivant (`seq=1290 alive=1` à chaque rapport).
- 4e merge (`NBMERGE start … out=0x75801f802000 nSpace=4096`, off 8192) :
  ```
  NBREPORT tag=merge_end ptr=0x75801f802000 req=4096 block=4096 zone=small cid=71 out_n=3780 nSpace=4096 block_end=0x75801f803000
  NBREPORT next seq=1290 alive=1 ptr=0x75801f803000 req=3808 block=4096 zone=small cid=71 delta=4096 head=1030801f80750000c40e0000c40e00000204020303810c03
  ```
  `head` = `p = 0x75801f803010` (pData+16), `nn = szLeaf = 0xec4 = 3780`, puis doclist
  `02 04 02 03 03 81 0c…`.
- Blocs vivants classe 4096 à ce moment : tempSpace (off 0), aOp (off 4096), **out (off 8192)**,
  **pData x (off 12288)**, plus un bloc à off 16384. `out` est donc immédiatement suivi du pData.
- Les autres merges ont `out` suivi de frais ou de trous ; c'est le 4e qui donne l'adjacence
  (rotation des trous LIFO entre off 8192/16384/20480).
- **Modèle mixed** (`NB_MODEL=mixed`, trace `out/join48_mixed.err`) : pas d'adjacence dans ce
  montage — `out` reste en fin de bump (off 0xe640) suivi de mémoire fraîche à chaque merge, et
  `pData` réutilise le bloc de `out` libéré au merge précédent (off 0xd640). L'adjacence dépend
  donc du modèle d'allocateur : le modèle « classes » (liste libre par taille, LIFO) est
  représentatif d'un allocateur à **buckets par taille** (XZM/XZone en 27.3), le modèle mixed
  d'une région small mêlée. À trancher avec `agents/allocator-273`.

### 4.3 Émulation de l'écriture hors bornes (crochet `NB_SIM_POKE_MERGE=4`)

Écriture de 16 octets à `out.p + nSpace` (= adresse du pData) à la fin du 4e merge :

| Motif (`NB_SIM_POKE_PAT`) | Ce qui est écrit dans `pData` | Résultat du VACUUM |
|---|---|---|
| `ptr` | `p = 0x4141414141414141` (8 o) | **SIGSEGV, rc 139** |
| `len` | `nn = szLeaf = 0x7ffffff0` (offsets +8, +12) | **SIGSEGV, rc 139** |
| `zero` | 16 octets nuls (`p=0`, `nn=szLeaf=0`) | **rc = 0** (VACUUM réussit ; curseur x en EOF silencieux) |

- Les trois cas prouvent que l'en-tête pData est **réellement utilisé après le merge** : le
  curseur x reprend la main après le `xFilter` de y et `fts5SegIterNext` lit `pLeaf->p` /
  `pLeaf->szLeaf` (source `sqlite3.c:254495-254590` : `a = pLeaf->p; n = pLeaf->szLeaf;
  iOff = iLeafOffset + pPos; …` ; `fts5SegIterLoadNPos` lit `a[...]`).
- `zero` : `szLeaf=0` → plus d'entrée → `pList==0` → `fts5DataRelease(pLeaf)` → EOF ; le
  VACUUM va au bout. `len` : `n` énorme → lecture hors du bloc pData (`a[iOff]` au-delà) →
  crash. `ptr` : déréférence `0x4141…` → crash.
- Ce n'est **pas** une reproduction du bug : c'est une écriture injectée à l'endroit exact où un
  débordement réel de `out` atterrirait. Le débordement réel commence à `out.p + out.n` ; dès que
  `final = out.n > nSpace`, les premiers octets hors bornes tombent sur `pData+0`. Ici la marge
  est 316 o (`nSpace - out.n = 4096-3780`) ; il faut donc un débordement réel > 316 o à
  `nSpace=4096` (ou une variante N/T où la marge est plus petite), ce que `agents/overflow-max`
  cherche à produire. Les octets du débordement sont **contrôlés par la base** (position-list
  copiée par `memcpy` — cf. `heap-prim` §3) : on peut donc placer `p`, `nn`, `szLeaf` voulus
  dans les 16 premiers octets hors bornes.

### 4.4 Suite à explorer

- Obtenir une base q7-like à `nSpace=4096` avec `final > 4096` (débordement réel) et la passer
  dans `make_join_db.py` : vérifier que l'`out` du merge concerné est bien suivi du pData (le
  tracé `sim_nb` le dira) et que le surplus écrit écrase l'en-tête.
- Choisir `p` : la base `libsqlite3` est connue par le leak `fts3_tokenizer('simple')`
  (`&simpleTokenizerModule` = base + 0x459c46b8, slide stable par boot — `agents/sqlite-leak`) ;
  il n'y a pas de fuite tas à ce stade. Avec `p = base + offset` et `nn/szLeaf` choisis, le
  curseur x lit un pseudo-doclist dans `libsqlite3` ; le `rowid` (delta varint) et les positions
  sont influencés par les octets lus. Si la requête smuggled sélectionne `x.rowid`, la valeur
  peut partir dans la table `pwn` de la sortie (donc dans la sauvegarde) → piste de fuite
  mémoire/lecture arbitraire. À démontrer (nécessite de choisir un offset utile et de gérer
  `iLeafOffset`/`nPos` hérités).
- Alternative sans adresse : n'écraser que `nn`/`szLeaf` (garder `p` intact) pour une lecture hors
  bornes du bloc pData (tas voisin) — la valeur lue influence rowids/positions ; crash si
  invalide (mesuré avec `len`).
- Adapter le même montage à d'autres N/classes : pData block = arrondi 512 de `ROUND8(16+n+8)` ; pour
  N=216 (doclist 16436) pData = bloc 32768 tandis que `out` = 16384 : il faudrait un `out` de
  classe 32768 (N=434) et un premier curseur dont le doclist fait ~32 Kio (N≈420) pour que les
  deux soient dans la classe 32768.

---

## 5. Faits / hypothèses / échecs

### Faits (mesurés ici)
- `sim_nb` (tailles exactes) : q7 N=216 → `out` req 16384, `nSpace=16384`, `out.n=16436`,
  52 o hors bloc, bloc suivant frais (modèle classes), VACUUM rc=0, `pwn` = 218.
- Variantes : nSpace = 1024 (N=8), 2048 (16), 4096 (32/48), 8192 (64/96), 16384 (128/160/192/216),
  32768 (434), 65536 (871), 131072 (1745) ; excédents 52/270/707/1580 pour 216/434/871/1745.
- Classes/roles vivants au premier merge (tables §2.1) ; seul voisin vivant observé : aBuf (N=32,
  modèle classes) ; en mixed : au mieux un trou libéré puis aBuf à +7168.
- pData de q7 N=216 : req 16464 (bloc 32768), alloué après le merge ; `memcpy` de 16436 o depuis
  `out.p` (lit les 52 o hors bornes).
- Join à deux curseurs (N=48) : au 4e merge, `out` (off 8192, bloc 4096) est immédiatement suivi
  du pData du curseur x (seq 1290, off 12288, req 3808, `nn=3780`) ; vérifié par `NBREPORT`.
- Émulation d'écriture 16 o à `out+nSpace` sur ce pData : `ptr` → SIGSEGV (139) ; `len` →
  SIGSEGV (139) ; `zero` → VACUUM rc=0.

### Hypothèses (non démontrées)
- Sur iOS 27.3, l'allocateur (XZM/xzone) peut modifier les adjacences ; le scénario join reste
  plausible si `out` et `pData` partagent le même XZone/bucket (même `type_id` 0x1898841e pour
  toutes les allocations SQLite) et si le trou LIFO est réutilisé de façon comparable (le modèle
  « classes » donne l'adjacence au 4e merge ; le modèle mixed non). À croiser avec
  `agents/allocator-273`.
- Le débordement réel à `nSpace=4096` est atteignable (marge 316 o pour N=48, T=270 ; en
  augmentant T on peut réduire la marge jusqu'à ~0 ; il faut alors un excédent > marge ;
  `overflow-max` travaille sur une construction à petite capacité).
- `p` vers la base `libsqlite3` (leak par boot) + `nn/szLeaf` choisis donnent une lecture de
  doclist arbitraire exploitable en fuite (rowids) ou en corruption secondaire. Non testé.
- Un `Vdbe aOp` ou un `s.aBuf` adjacent serait plus directement exploitable (opcodes / pointeurs)
  mais n'a pas été obtenu adjacent dans les variantes testées.

### Échecs / limites
- Aucun débordement réel à petite capacité produit ici ; l'émulation `NB_SIM_POKE_MERGE` n'est
  pas le bug.
- Modèle d'allocateur simplifié : arènes par classe ou small mêlée avec réutilisation exacte
  LIFO ; pas de nano, pas de magazines, pas de XZone/XZM, pas de pages de garde, mono-thread,
  pas de cohabitation tiny/small, pas de métadonnées de région. Les offsets exacts ne prédisent
  pas iOS ; seuls les rôles, tailles et ordres d'allocation sont des faits SQLite.
- Le hash de `nb_sim` ne retrouve que les blocs dont l'adresse de début est connue (pas les
  pointeurs intérieurs) ; le rapport « next » ne voit qu'un bloc commençant exactement à
  `ptr+block`.
- `sqlite3MemMalloc` Apple = `malloc_type_zone_malloc(zone, nByte, 0x1898841e)` : le `type_id`
  et le routage XZM ne sont pas modélisés (voir `agents/allocator-273`).
- Aucun test iPhone, aucun essai réel de la base jointe sur l'appareil.

---

## 6. Fichiers livrés (tous dans `agents/neighbor-target/`)

| Fichier | Rôle |
|---|---|
| `RAPPORT.md` | ce rapport |
| `nb_sim.h`, `nb_sim.c` | allocateur simulé (classes / mixed), journalisation, rapports de voisinage |
| `patch_sim.py` | fabrique `sqlite3_nb.c` : `SQLITE_MALLOCSIZE` → `nb_*`, marqueurs NB_TR, crochet `NB_SIM_POKE_MERGE` |
| `sim_nb.c` | pilote `VACUUM main INTO` (READONLY → sortie) |
| `build.sh` | compilation (gcc, SQLite 3.54.0, `-no-pie`, flags FTS3/4/5, tokenizer, etc.) |
| `analyze.py` | agrégation d'une trace (`<trace.err> [sim_nb]`) |
| `make_join_db.py` | crée la base à deux curseurs FTS5 depuis une `*_vac.db` |

Scratch non versionné : `/tmp/neighbor-target/` (amalgame, `sim_nb`, bases `db/join48.db`,
traces `out/*.err`).
