# uaf-reuse-lab — deux UAF du fork 27.3 (bug 28 R-Tree/Btree, `e6289517ea` autoindex) : réutilisation du bloc libéré avec un contenu choisi ?

Sous-agent « uaf-reuse-lab », vague 25, 2026-12-27. Périmètre : `Nobreak/agents/uaf-reuse-lab/` et
scratch `/tmp/uaf-reuse-lab/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `d367d03`).

**Statut** : laboratoire Linux x86_64 (SQLite 3.53.0, amalgame officiel, `SQLITE_THREADSAFE=1`,
options proches d'Apple ; harnais `harness.c` avec allocateur journalisé et **simulateur XZone**).
Rien n'a été exécuté sur l'iPhone ; les offsets arm64 sont supposés identiques (LP64, voir §5).

---

## 0. Réponse courte

| UAF | bloc libéré (demande → bac XZone) | fenêtre | allocations SQLite **dans** la fenêtre | allocation attaquant même classe | octets relus | gain |
| --- | --- | --- | --- | --- | --- | --- |
| **bug 28** (VACUUM + trigger forgé) | `BtShared` 152 o → bac **160** ; `Btree` 72 o → bac **80** | free dans `sqlite3RunVacuum` → `rtreeRollback` → `sqlite3BtreeCloseCursor` | **A=0, R=0** (46 `free`) ; idem avec un vtab FTS5 ou FTS4 en transaction avant le R-Tree | **0** (aucune) | `Btree.sharable` (+17)=0, `BtShared.pCursor` (+16)=0, puis `pPrev->pNext` à l'adresse **0x28** | **crash déterministe 0x28** sous XZone (= crash iPhone de duper-cves) ; rien d'autre : ni fuite, ni écriture, ni appel |
| **`e6289517ea`** (collision `sqlite_autoindex_*`) | `Index`+queue 176 o → bac **192** | `sqlite3FreeIndex` → `deleteTable` (`sqlite3HashInsert` du 8ᵉ index) | **A=0, R=0** (19 `free`) | **0** : `sqlite3OomFault` a posé `mallocFailed=1` et `lookaside.sz=0` **avant** la libération | `Index.zName` (+144) → zéros sous XZone | **rien** : `SQLITE_NOMEM` « out of memory (7) », pas de crash, pas de fuite |

**Conclusion (question posée)** : **ni l'un ni l'autre ne donne une copie ou une libération
contrôlée**, ni un pointeur choisi, ni une fuite utilisable.
- bug 28 : la fenêtre entre la libération et la relecture ne contient **aucune** allocation SQLite
  (0 `A`, 0 `R`, seulement des `free`) ; l'attaquant ne peut pas recouvrir le bloc. Sous XZone, le
  `free` remet les blocs à zéro (bacs ≤ 1024) et écrit cookie + lien dans les 16 premiers octets :
  la relecture tombe sur `pBt->pCursor == 0`, donc `pPrev == 0`, donc lecture de
  `pPrev->pNext` à `0x28` → SIGSEGV (le crash `0x28` déjà observé sur iPhone). C'est un oracle de
  crash (DoS), pas un primitif.
- `e6289517ea` : la collision d'index appelle `sqlite3OomFault()` **avant** de libérer le nouvel
  `Index` ; l'état OOM (`mallocFailed=1`, lookaside désactivée `sz=0`) fait que
  `sqlite3DbMallocRawNN` renvoie 0 sans allouer. Le bloc de 176 o (bac 192) n'est jamais recouvert
  avant la relecture (`sqlite3StrICmp` sur le nom libéré, 144 o dans le bloc). Sous XZone le nom
  est à zéro → comparaison avec `""` → pas de crash ; la requête rend « out of memory » et le
  schéma est remis à zéro (aucun pointeur mort ne survit).

---

## 1. Méthode et outillage

Tout est reproductible par `sh run_all.sh` (voir §6).

- `build.sh` : compile dans `$WORK` (défaut `/tmp/uaf-reuse-lab`) :
  - `sqlite3_353_cli`, `sqlite3_354_cli`, `sqlite3_355_cli` : CLI officiels (amalgames 3.53.0 /
    3.54.0 / 3.55.0 de `/tmp/nb-sq`) pour fabriquer les bases piégées ;
  - `harness_log` (non-ASan) et `harness_asan` (`-fsanitize=address`) : harnais `harness.c` +
    `sqlite3_marks.c` (3.53.0 patché par `patch_marks.py`).
  - `probe_layout` : tailles/offsets des structures internes de 3.53.0 (mêmes options).
- `patch_marks.py` : copie instrumentée de `sqlite3.c` 3.53.0. Ajoute `nb_mark(tag, ptr)` à
  ~30 endroits : `sqlite3RunVacuum` (entrée, avant/après `sqlite3BtreeClose(pDb->pBt)`,
  avant/après `sqlite3ResetAllSchemasOfConnection`), `sqlite3BtreeClose` (free `BtShared`,
  free `Btree`), `sqlite3BtreeEnter`, `sqlite3BtreeCloseCursor` (avant/après `Enter`),
  `rtreeEndTransaction`, `nodeBlobReset`, `sqlite3_blob_close`, `sqlite3_finalize`,
  `callFinaliser` (avant/après `x(p)`), `sqlite3VtabRollback/Commit/Sync`,
  `fts3RollbackMethod`, `fts5RollbackMethod`, `sqlite3RollbackAll`, `sqlite3VdbeHalt`,
  `sqlite3VdbeError`, `sqlite3FreeIndex` (entrée/free), `deleteTable` (entrée, lookup
  `idxHash`), `sqlite3CreateIndex` (`exit_create_index`, insertion `idxHash`, collision),
  `sqlite3OomFault`, `sqlite3InitOne`, `sqlite3RunParser`, `sqlite3ResetAllSchemasOfConnection`.
  Le harnais implémente `nb_mark()` et journalise chaque `alloc/free/realloc` SQLite avec un
  numéro de séquence : `A <seq> <taille> <ptr>`, `F <seq> <ptr>`, `R <seq> <old> <taille> <new>`,
  `@@ <seq> <marqueur> <ptr>`.
- `harness.c` : modes `vac <alloc> <db> <out>` (= `PRAGMA page_count` puis
  `VACUUM main INTO`, comme BackupAgent2 : ouverture `SQLITE_OPEN_READONLY`) et
  `sel <alloc> <db> <sql>` (prepare + step + finalize). Allocateurs (`SQLITE_CONFIG_MALLOC`) :
  - `log` : `malloc/free/realloc` libc journalisés ;
  - **`xz` : simulateur XZone** d'après `agents/allocator-273/RAPPORT.md` : bacs exacts
    `16 32 48 64 80 96 112 128 160 192 224 256 320 384 448 512 640 … 32768` (plus petit bac
    ≥ demande), listes libres LIFO par bac, **à la libération : `bzero(bloc)` si bac ≤ 1024 puis
    cookie + lien factice dans les 16 premiers octets ; à l'allocation : 16 premiers octets à
    zéro** ; blocs > 32768 hors simulation ;
  - `xzk` : mêmes bacs + LIFO mais contenu conservé à la libération (style tcache glibc : seuls
    les 16 premiers octets sont écrasés) — sert de contrôle « sans le zéro XZone ».
  Limite : mono-thread, cookie/lien factices (pas de PAC), x86_64.
- `mkdbs.sh` : fabrique `o1.db` (bug 28, recette OSS-Scanner bug 28 / duper-cves, sha256
  `76b72496…` identique à `agents/rtree-trigger`), `ai.db` (`e6289517ea`, recette
  `agents/apple-353/pocs/02…`), et deux variantes `o1_fts5.db` / `o1_fts4.db` (vtab FTS5/FTS4 en
  transaction **avant** le R-Tree, voir §2.3).
- `exp.py` : rejoue tout, compte les `A/R/F` dans chaque fenêtre, écrit `logs/summary.txt`.

Options de compilation : mêmes que `agents/apple-353/build.sh` (`FTS3/4/5`,
`FTS3_TOKENIZER`, `RTREE`, `DBSTAT`, `BYTECODE`, `MATH`, `CARRAY`, `DQS=3`,
`RECURSIVE_TRIGGERS`, `MAX_PAGE_SIZE=65536`, `MAX_ATTACHED=10`, `THREADSAFE=1`), sans
`SQLITE_SYSTEM_MALLOC` (l'allocateur est fourni par le harnais). `probe_layout` donne
(`logs/layout.out`) :

```
sizeof(Btree)=72 sharable=17 pBt=8 pNext=32
sizeof(BtShared)=152 pCursor=16
sizeof(BtCursor)=296 pNext=40 pBt=32
sizeof(Index)=112 zName=0 pNext=40
sizeof(Table)=120 pIndex=16 ; sizeof(HashElem)=40 ; sizeof(VTable)=48 ; sizeof(Rtree)=968
```

→ demandes réelles : `Btree` 72 o (bac 80), `BtShared` 152 o (bac 160), `Index`+queue du nom
144+29=173 arrondi 176 o (bac 192 ; `zName` pointe à +144 dans le bloc).

---

## 2. Bug 28 — VACUUM + trigger forgé → UAF `Btree`/`BtShared`

### 2.1 Chemin et fenêtre (fait mesuré)

`sources` 3.53.0 : `sqlite3RunVacuum` finit par
`sqlite3BtreeClose(pDb->pBt)` (libère `BtShared` puis `Btree`), puis
`sqlite3ResetAllSchemasOfConnection(db)` (que des `free`), puis `return rc` (rc=1, erreur du
trigger « no such table: main.r_rowid », message déjà alloué avant par `execSql` →
`sqlite3SetString`, donc `sqlite3VdbeError` n'est pas appelé dans `abort_due_to_error`).
Ensuite `OP_Vacuum` → `sqlite3VdbeHalt` → `sqlite3RollbackAll` → `sqlite3VtabRollback` →
`callFinaliser(xRollback)` → `rtreeRollback` → `rtreeEndTransaction` → `nodeBlobReset` →
`sqlite3_blob_close` → `sqlite3_finalize` → `sqlite3VdbeHalt` (VDBE du blob) → `closeAllCursors`
→ `sqlite3BtreeCloseCursor` → **`sqlite3BtreeEnter(pBtree libéré)`**.

Journal `logs/bug28_asan_std.log` (ASan, alloc=`log`) :
`@@ 1624 btree:close:freed_Btree 0x5070000008e0` → `@@ 1691 closecursor:enter` (le site UAF
relit bien `pBtree=0x5070000008e0`) : **A=0, R=0, F=46**. ASan (`logs/bug28_asan_std.err`) :
`heap-use-after-free READ of size 1 … 17 bytes inside of 72-byte region` dans
`sqlite3BtreeEnter` ← `sqlite3BtreeCloseCursor` ← … ← `rtreeRollback` ← `callFinaliser` ←
`sqlite3VtabRollback` ← `sqlite3RollbackAll` ← `sqlite3VdbeHalt`.

### 2.2 Simulateur XZone : le crash `0x28` de l'iPhone, expliqué (fait mesuré)

`logs/bug28_asan_xz.log` / `.err` (alloc=`xz`, ASan) :
`AddressSanitizer: SEGV on unknown address 0x000000000028` dans `sqlite3BtreeCloseCursor`
(`sqlite3_marks.c:77943`, `if( pPrev->pNext==pCur )`). Fenêtre seq 1617 → 1684 : **A=0, R=0,
F=46**. Déroulé (marqueurs) : `vac:before_BtreeClose` … `btree:close:freed_Btree` →
`resetallschemas` → `rollbackall` → `vtab:rollback` → `finaliser:call` → `rtree:endtx` →
`rtree:nodeBlobReset` → `blob:close` → `finalize` → `vdbehalt` → `closecursor:enter` →
`btree:enter` → `closecursor:after_enter` → SEGV.

Mécanique (XZone, `agents/allocator-273/RAPPORT.md` §4.2 : pour un bac ≤ 1024, le `free` fait
`bzero(bloc, taille_bac)` puis écrit cookie + lien signé dans les 16 premiers octets ; les
`Btree`/`BtShared` sont dans les bacs 80 et 160) :

1. `sqlite3BtreeEnter(pBtree)`, THREADSAFE>0 : lit `p->sharable` (offset **17** du `Btree`) = 0
   → `return` immédiat, `pBt` (offset 8 = lien/cookie) **n'est pas déréférencé** ;
2. `sqlite3BtreeCloseCursor` : `pBt = pCur->pBt` (le `BtShared` libéré) ;
   `pBt->pCursor` (offset **16**) = 0 (les 16 premiers octets sont le cookie + le lien, le reste
   est à zéro) → `pBt->pCursor != pCur` → `pPrev = pBt->pCursor = 0` ;
3. `if( pPrev->pNext==pCur )` → lecture `*(0 + 0x28)` = `offsetof(BtCursor,pNext)` = **0x28**
   (vérifié par `probe_layout`) → SIGSEGV à `0x28`.

C'est **exactement** le crash rapporté sur iPhone par duper-cves (iOS 27.0 RC : `EXC_BAD_ACCESS`
à `0x28`, `rtreeRollback → … → sqlite3VdbeFreeCursorNN`). Le modèle XZone rend donc compte du
crash iOS sans aucun contenu attaquant.

Contrôles :
- `logs/bug28_asan_xzk.log` (contenu conservé, bacs seuls) : pas de signal, `VACUUM rc=1`
  (`no such table: main.r_rowid`) ;
- `logs/bug28_nonasan.log` (glibc, alloc=`log`) : `VACUUM rc=1`, pas de crash, fenêtre A=0 R=0
  F=46 → l'écart Linux/Apple vient bien de l'allocateur (XZone), pas d'une réutilisation.

### 2.3 Peut-on créer une allocation dans la fenêtre ? (variantes mesurées)

Le seul code exécuté dans la fenêtre est : fin de `sqlite3RunVacuum` →
`sqlite3ResetAllSchemasOfConnection` (frees) → `abort_due_to_error` (pas de `sqlite3VdbeError`
car `p->zErrMsg` est déjà posé ; `sqlite3VdbeLogAbort` seulement si `xLog` configuré, ce que
backupd ne fait pas) → `sqlite3VdbeHalt` → `sqlite3RollbackAll` → `sqlite3VtabRollback` →
`callFinaliser` → `rtreeRollback` → `nodeBlobReset` → `sqlite3_blob_close` →
`sqlite3_finalize` → `sqlite3VdbeHalt` (blob) → `closeAllCursors` → `sqlite3BtreeCloseCursor`.
Les seuls modules SQLite 3.53.0 qui ont un `xRollback` non nul sont **FTS3/4, FTS5 et R-Tree**.
On a donc construit deux bases où le trigger fait `INSERT INTO f` (vtab FTS, dans `vacuum_db`)
**avant** `INSERT INTO r` (R-Tree), pour que `aVTrans[0] = f` et `aVTrans[1] = r` : le finaliseur
de FTS s'exécute avant `rtreeRollback`.

- `logs/bug28_fts5_asan.log` (variante FTS5) : `finaliser:call` → `fts5:rollback` → `finaliser:done`
  puis `finaliser:call` → `rtree:endtx` → … UAF. Fenêtre seq 2945 → 3089 : **A=0, R=0, F=99** ;
  **A/R pendant `fts5:rollback` = 0** (le rollback FTS5 ne fait que libérer).
- `logs/bug28_fts4_asan.log` (variante FTS4) : `fts3:rollback` d'abord, puis rtree. Fenêtre
  seq 2934 → 3105 : **A=0, R=0, F=105** ; A/R pendant `fts3:rollback` = 0.
- Les deux variantes sous XZone : `logs/bug28_fts5_xz.err`, `logs/bug28_fts4_xz.err` →
  `SEGV on unknown address 0x28` dans `sqlite3BtreeCloseCursor`.

Autres sources d'allocation examinées (raisonnement sur la source 3.53.0, non mesuré) :
- `sqlite3VdbeError(p, "%s", sqlite3ErrStr(rc))` n'a lieu que si `p->zErrMsg == 0` ; ici `execSql`
  a posé `*pzErrMsg` avant la libération. Même si c'était le cas, la chaîne ferait 17 o → bac 32,
  pas 80 ;
- le chemin « VACUUM réussi » (qui finirait par `sqlite3VtabCommit`/`xSync`) est inatteignable
  avec un blob R-Tree ouvert : le module R-Tree résout `main.r_rowid`/`r_node` (tables d'ombre de
  `main`), donc l'`INSERT` dans `vacuum_db.r` échoue toujours (`no such table: main.r_rowid`) ;
- `sqlite3BtreeRollback` sur `main` (lecture seule, transaction de lecture) : pas d'allocation
  observée (le journal ne montre que des `F`).

---

## 3. `e6289517ea` — collision `sqlite_autoindex_*` → UAF `Index` au chargement du schéma

### 3.1 Mécanique et fenêtre (fait mesuré)

Base `ai.db` (`t0(x)`, index `i0` renommé `sqlite_autoindex_comtax_10` dans `sqlite_schema`,
table `comtax` à 10 colonnes `UNIQUE`), requête `SELECT * FROM comtax;` sur connexion READONLY.
Pendant `sqlite3InitOne` → `sqlite3InitCallback` → `sqlite3Prepare` de `CREATE TABLE comtax…` :
le 10ᵉ index automatique prend le nom `sqlite_autoindex_comtax_10` déjà présent dans
`idxHash` ; `sqlite3HashInsert(&idxHash, zName, pIndex)` **remplace** l'élément existant
(`elem->data = pIndex`, `elem->pKey = pIndex->zName`) et renvoie l'ancien index (non nul) → le
code appelle `sqlite3OomFault(db)` puis `goto exit_create_index` → `sqlite3FreeIndex(db, pIndex)`
**libère le nouvel `Index` pendant que `idxHash` le référence encore**. Le parse échoue ; dans
`sqlite3RunParser`, `sqlite3DeleteTable(db, pParse->pNewTable)` → `deleteTable(comtax)` → pour
chacun des 9 autres index : `sqlite3HashInsert(&idxHash, zName, 0)` → `findElementWithHash`
compare les clés du seau et atteint `elem->pKey` = `pIndex->zName` (dans le bloc libéré) →
`sqlite3StrICmp` lit hors du bloc libéré.

Journal `logs/ai_asan.log` (ASan, alloc=`log`) :
`@@ 182 oomfault` → `@@ 184 createindex:collision 0x50f000000130` (ancien index) →
`@@ 184 createindex:exit 0x50f000000a90` → `@@ 185…188 freeindex:freed 0x50f000000a90` →
`@@ 192 parser:before_deleteNewTable` → `@@ 193 deletetable:enter` → 7 lookups complets
(`194→249`, chacun avec `idx_lookup_done`) → `@@ 250 deletetable:idx_lookup 0x50f000000220`
**sans `idx_lookup_done`** (le journal s'arrête là). Fenêtre seq 188 → 250 : **A=0, R=0,
F=19**. ASan (`logs/ai_asan.err`) : `heap-use-after-free READ of size 1 … 144 bytes inside of
176-byte region`, pile `sqlite3StrICmp` ← `findElementWithHash` ← `sqlite3HashInsert` ←
`deleteTable` ← `sqlite3DeleteTable` ← `sqlite3RunParser` ← `sqlite3Prepare` ←
`sqlite3InitCallback` ← `sqlite3_exec` ← `sqlite3InitOne` ← `sqlite3Init` ← `sqlite3ReadSchema`.

### 3.2 Pourquoi aucune allocation ne peut recouvrir le bloc (fait mesuré + source)

- `sqlite3OomFault` (source 3.53.0) : pose `db->mallocFailed = 1` et exécute `DisableLookaside`
  (`lookaside.bDisable++`, `lookaside.sz = 0`).
- `sqlite3DbMallocRawNN` : avec `sz = 0`, toute demande `n > 0` tombe dans la branche
  `else if( db->mallocFailed ) return 0;` → **aucun appel à `malloc`** tant que OOM dure ;
  la lookaside est désactivée (`sz=0`). Le journal le confirme : 0 `A`, 0 `R` après la collision
  (le seul `R` antérieur est le tableau `aVTrans`, seq 175).
- Fin de l'échec : `sqlite3_exec` → `apiHandleError` → `sqlite3OomClear` (efface `mallocFailed`) →
  `sqlite3InitOne` : `initone:check` (seq 293, `mallocFailed==0`) → `error_out` (rc=NOMEM) →
  `sqlite3OomFault(db)` de nouveau (seq 295/296) → `sqlite3ResetOneSchema(db, 0)` (supprime `t0`
  et son index, seq 299-319) → `sqlite3ResetAllSchemasOfConnection` plus loin (seq 327/328).
  Le bloc libéré `0x511000000e20` (alloc=`xz`/`xzk`) n'est **plus jamais réutilisé** dans la
  suite du run (0 événement sur ce pointeur) : aucun pointeur mort ne survit, et l'élément
  `idxHash` fantôme (data → `Index` libéré) est détruit par la remise à zéro du schéma.
- Modèle XZone (`logs/ai_xz_asan.log`, `.out`) : `free` du bloc 176 o (bac 192 ≤ 1024) →
  `bzero` → le nom à +144 commence par 0 → `sqlite3StrICmp` rend « différent » → le lookup ne
  trouve rien (pas de `removeElement`, pas de crash). Résultat : `prepare rc=7 err=out of memory`,
  **aucun signal ASan**, A dans la fenêtre = 0.
- Contrôles : `xzk` (contenu conservé) : même résultat (`rc=7`, pas de signal) — le nom libéré
  intact ne correspond à aucune des 9 clés cherchées ; glibc non-ASan (`logs/ai_nonasan_*.out`) :
  `prepare rc=7 err=out of memory` pour `log`, `xz`, `xzk`.
- Sur iOS : pas de crash attendu, pas de fuite, pas de contrôle ; seul effet : la requête échoue
  en « out of memory » (déni de service de la connexion).

---

## 4. Synthèse « copie / libération contrôlée »

| Question | bug 28 | `e6289517ea` |
| --- | --- | --- |
| bloc libéré (demande → bac XZone) | `BtShared` 152 → 160 ; `Btree` 72 → 80 | `Index`+queue 176 → 192 |
| fenêtre | free (`sqlite3RunVacuum`) → `sqlite3BtreeCloseCursor` | free (`sqlite3FreeIndex`) → `deleteTable` (8ᵉ lookup `idxHash`) |
| allocations SQLite dans la fenêtre | **0 A / 0 R** (46 `F`) ; idem variantes FTS5 (0/0, 99 F) et FTS4 (0/0, 105 F) | **0 A / 0 R** (19 `F`) |
| allocations attaquant même classe | **0** (aucune allocation du tout) | **0** (OOM verrouille `sqlite3DbMalloc*` : `mallocFailed=1`, `lookaside.sz=0`) |
| octets relus | `Btree.sharable` +17 = 0 → `BtreeEnter` non-op ; `BtShared.pCursor` +16 = 0 → `pPrev=0` → lecture `0x28` | `zName` +144 = zéros (XZone) ou nom intact (contenu gardé) |
| résultat | SIGSEGV `0x28` (XZone/iOS, = crash duper-cves) ; `rc=1` sans crash sur glibc | `rc=7` « out of memory », pas de crash |
| copie / libération contrôlée, pointeur choisi, fuite ? | **non** | **non** |

Ce qui manquerait pour transformer l'un ou l'autre : une allocation SQLite **entre** la
libération et la relecture (bug 28), ou une collision d'index **sans** OOM (autoindex). Les deux
sont exclus par le code 3.53.0 tracé ici (fenêtre sans allocation ; collision toujours suivie de
`sqlite3OomFault` avant le free).

---

## 5. Hypothèses, limites, échecs

**Hypothèses (non vérifiées)**
- Offsets arm64 = offsets x86_64 : structures en LP64 sans champ dépendant de l'architecture
  (`Btree` 72 o, `BtShared` 152 o, `BtCursor` `pNext` +0x28) ; `sqlite-primitives.md` indique
  `ENABLE_STAT4` absent (chaîne `sqlite_stat4` présente mais sans colonnes) → `Index` 176 o comme
  ici ; si STAT4 était actif, `sizeof(Index)` serait plus grand (autre bac) mais la conclusion
  (0 allocation dans la fenêtre) ne change pas. `THREADSAFE=2` côté Apple : même branche
  `#if SQLITE_THREADSAFE` que notre build `THREADSAFE=1` pour `sqlite3BtreeEnter`.
- Si Apple compilait `SQLITE_THREADSAFE=0`, `sqlite3BtreeEnter` serait `p->pBt->db = p->db` :
  `p->pBt` (offset 8) = cookie/lien de la liste libre XZone → écriture sur une adresse non
  attaquant → crash aussi, sans contrôle (non mesuré ici).
- La vraie XZone signe le lien (PAC) et vérifie cookie/lien au pop : notre simulateur ne le fait
  pas ; sans allocation dans la fenêtre, aucun pop n'a lieu de toute façon.

**Limites**
- Simulation XZone mono-thread, cookie/lien factices ; pas de PAC ; bacs et règle de `bzero` ≤
  1024 repris de `agents/allocator-273/RAPPORT.md` (source libmalloc, recoupée binaire 886.60.6
  dans ce rapport) ; aucune mesure sur iPhone.
- Le `Btree`/`BtShared`/`BtCursor` offsets sont ceux du build de labo (NDEBUG, `THREADSAFE=1`,
  sans `SQLITE_DEBUG`) ; `SQLITE_DEBUG` ajoute `nSeek` à `Btree` (non compilé sur Apple).

**Échecs / points négatifs**
- Pas trouvé de variante avec allocation dans la fenêtre de bug 28 (FTS5 et FTS4 testés ; les
  seuls modules à `xRollback` de 3.53.0).
- Pas trouvé de chemin de collision `sqlite_autoindex_*` sans `sqlite3OomFault` (le test
  d'existence pour les noms générés automatiquement est fait par l'insertion dans `idxHash`
  elle-même en 3.53.0 ; le correctif `e6289517ea` déplace ce test).
- `o1_fts4.db` a d'abord échoué (« orphan index ») car la suppression des lignes `r_*`/`f_*` du
  schéma ne retirait pas les auto-index des tables d'ombre ; corrigé par
  `OR tbl_name GLOB 'r_*' OR tbl_name GLOB 'f_*'` dans `mkdbs.sh`.
- Le harnais a d'abord eu un défaut d'en-tête pour les blocs > 32768 (allocateur `xz`),
  corrigé (`xz_alloc`/`xz_size`).

---

## 6. Fichiers livrés (tous dans `agents/uaf-reuse-lab/`)

```text
RAPPORT.md            ce rapport
run_all.sh            rejoue build + mkdbs + exp.py, verifie o1.db et sort 0
build.sh              compile CLI 3.53/3.54/3.55, harness_log, harness_asan, probe_layout
patch_marks.py        copie instrumentee de sqlite3.c 3.53.0 (nb_mark)
harness.c             harnais vac/sel, allocateurs none|log|xz|xzk, journal A/F/R
probe_layout.c        tailles/offsets des structures internes 3.53.0
mkdbs.sh              fabrique o1.db, ai.db, o1_fts5.db, o1_fts4.db (3.53.0)
exp.py                rejoue les experiences, ecrit logs/summary.txt, verifie les assertions
logs/                 sorties et journaux (summary.txt, layout.out, *.log, *.out, *.err)
```

Rejeu : `sh run_all.sh` (prerequis : gcc, python3, amalgames 3.53.0/3.54.0/3.55.0 dans
`/tmp/nb-sq`). Comparaison : `agents/rtree-trigger` (bug 28), `agents/apple-353` (§2.2–2.3),
`agents/allocator-273` (§4 XZone), `agents/dml-triggers`.
