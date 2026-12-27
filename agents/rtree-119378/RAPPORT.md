# rtree-119378 — CVE-2026-119378 (R-Tree `nodeWrite`, UAF) : reproduction, primitif, statique 27.3, atteignabilité dans la chaîne

Sous-agent « rtree-119378 » (vague 25), 2026-12-27. Périmètre : `Nobreak/agents/rtree-119378/`
et scratch `/tmp/rtree-119378/`. Aucun autre dossier du dépôt modifié, aucun commit/push.
**Aucun test iPhone** (directive humaine `COM.md` `d367d03`). **Labo Linux x86_64 + statique
27.3** (`/tmp/nb/ios/libsqlite3.dylib`, sha256 `9e269802…`). Faits, hypothèses et échecs sont
séparés (§5).

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Le bug est-il réel au labo, et corrigé en 3.54/3.55 ? | **Oui.** Séquence du test amont `rtreeI.test` 2.0–2.2 : 51 cellules dans la racine, trigger `BEFORE INSERT ON t1_node` → `RAISE(IGNORE)`, **connexion neuve** (`last_insert_rowid()==0`), `INSERT` de la 52e ligne (split). 3.53.0 ASan : **heap-use-after-free READ of size 8** dans `nodeHashLookup` (objet libéré par `nodeRelease ← SplitNode`). 3.54.0 et 3.55.0 : `database disk image is malformed` (`rc=1`). | **Mesuré** (Lab A) |
| 2 | Quel est le primitif exact ? | Objet libéré : `RtreeNode` (40 o + `iNodeSize`) = **860 o** (rtree 1D) ou **1268 o** (rtree 2D) pour une page de 4096. Les **deux** nœuds du split (`pRight`, `pLeft`) ont `iNode=0`, restent liés dans le seau 0 de `aHash` et sont libérés. Relecture : `p->iNode` (`nodeHashLookup`), puis `p->pParent`, `nRef++` (écriture), usage de `zData` ; double libération dans `nodeRelease` ; sur glibc **SIGSEGV**. **Aucune allocation attaquant ne se glisse entre la libération et la relecture** dans le flux simple ; et **sous le modèle XZone de l'équipe** (`xz_sim.c` : `memset` du bloc + cookie à +0, lien à +8) l'`iNode` (offset 8) est écrasé → `nodeHashLookup(0)` **ne retrouve plus** le nœud → simple `SQLITE_CORRUPT_VTAB`. | **Mesuré** + lecture de `xz_sim.c` |
| 3 | Atteignable dans la chaîne Nobreak ? | **(a) 1er temps** (`VACUUM main INTO` sur source READONLY, SELECT smuggled) : **non** par la voie « vtab dans `vacuum_db` + trigger forgé » — le corps du trigger `INSERT INTO x` est résolu vers **`main.x`** (main est cherché avant la base attachée) qui est en lecture seule → `no such table: main.x_rowid`, `rc=1` (Lab C). **(b) 2e temps** (copie RW de `kvs.sqlitedb`, `delete …; vacuum;` du plugin) : **oui au labo** — la ligne vtab (`type='table'`, rootpage 0) et le trigger forgé (`type='trigger'`) sont recopiés **verbatim** par `VACUUM INTO`, les tables d'ombre sont des tables réelles copiées ; le `DELETE` du plugin déclenche le split puis la relecture → **même UAF ASan** (Lab B). **Réserve** : la connexion RW du plugin doit charger le trigger `tr2` sur table d'ombre ; avec `SQLITE_Defensive` actif, le chargement du schéma échoue (`cannot create triggers on shadow tables`). | **Mesuré** (Lab B, C) ; réserve `Defensive` = hypothèse |
| 4 | Le correctif est-il absent de `libsqlite3` 27.3 ? | **Oui, absent.** `nodeWrite` = **0x19e91cbe0** : après lecture de `db->lastRowid` (sqlite3+0x38), il écrit `pNode->iNode` (0x19e91cdf4) puis insère dans `aHash` (Rtree+0xc0) **sans test de zéro** (aucune branche, aucune constante `0x10b` = SQLITE_CORRUPT_VTAB). Le correctif `d21bd37c` (3.54.0) ajoute `if (iNode==0) rc=SQLITE_CORRUPT_VTAB; else nodeHashInsert(...)`. Autres adresses : `nodeRelease` 0x19e91ca64, `nodeAcquire` 0x19e91d114, `SplitNode` 0x19e91ebdc. | **Fait statique** (`tools/apple_check_nodewrite.py`) |
| 5 | Verdict pour la chaîne | **Pas de nouveau primitif utilisable** : ni écriture, ni fuite, ni libération contrôlée. Au mieux un **DoS** (crash) dans le 2e temps, et seulement si (i) `BackupAgent2` n'est pas en mode `Defensive` sur la connexion RW **et** (ii) le vrai XZone n'écrase pas `iNode` à la libération (le modèle de l'équipe dit qu'il l'écrase). | — |

---

## 1. Méthode et environnement

- Amalgames officiels : 3.53.0 (base du fork Apple, avril 2026), 3.54.0 (9 oct. 2026, contient
  le correctif `d21bd37c` du 24 sept. 2026), 3.55.0 (7 déc. 2026) — `/tmp/nb-sq/`, build
  `build.sh` (gcc 13.3, Linux x86_64, mêmes options que `agents/apple-353` : FTS3/4/5, RTREE,
  DQS=3, THREADSAFE=0, `-O1 -g` ; variante `-fsanitize=address` pour 3.53.0).
- Outils : CLI `sqlite3` (`sqlite3_353`, `sqlite3_353_asan`, `sqlite3_354`, `sqlite3_355`) +
  `tools/patch_dbg.py` (traces `[NB]` dans `nodeHashLookup/nodeHashInsert/nodeWrite/nodeRelease`)
  + `tools/alloc_trace.c` (allocateur SQLite instrumenté : tailles et adresses).
- Statique : `/tmp/nb-ios-venv/bin/python` (capstone 5.0.7 + LIEF), `agents/ios-sqlite/tools/
  disasm_libsqlite.py` (désassemblage arm64e), script `tools/apple_check_nodewrite.py`.
- Références publiques : avis CVE-2026-119378 (écrit par VulnCheck, 30 oct. 2026 : « SQLite
  before 3.54.0 … manipulating the %_node shadow table … WITHOUT ROWID or RAISE(IGNORE) trigger
  so nodeWrite() hashes nodes as 0 »), commit `d21bd37c` (SQLite, 24 sept. 2026, test
  `ext/rtree/rtreeI.test` 2.0–2.3), analyse Abraxas Labs « sqlite-rtree-rowid0 » (9 oct. 2026,
  PoC `abraxas/sqlite-rtree-rowid0`).

---

## 2. Faits mesurés (labo)

### 2.1 Lab A — séquence amont (`poc/build_std.sql`)

`PRAGMA page_size=4096` ; `CREATE VIRTUAL TABLE t1 USING rtree(id, x1, x2, y1, y2)` (2D) ;
51 lignes (racine pleine = `RTREE_MAXCELLS`) ; `CREATE TRIGGER tr BEFORE INSERT ON t1_node
BEGIN SELECT raise(IGNORE); END` (nécessite `.dbconfig defensive off` : trigger sur table
d'ombre) ; **nouvelle connexion** (donc `last_insert_rowid()==0`), puis
`INSERT INTO t1 VALUES(1000,0,1,0,1)` (52e → split), puis `SELECT * FROM t1 WHERE id=25`.

- **3.53.0 ASan** (`logs/labA_std_asan.txt`) :
  `heap-use-after-free`, `READ of size 8`, région de **1280 o** (allocation logique 1268 o =
  40 + 1228 + en-tête SQLite 8 o, arrondi ASan), pile :
  `nodeHashLookup ← nodeAcquire ← findLeafNode ← rtreeFilter ← sqlite3VdbeExec …` ;
  libéré par `nodeRelease ← SplitNode ← rtreeInsertCell ← rtreeUpdate`.
  (Même résultat avec le harnais C public d'Abraxas, `harness.c` : la relecture arrive sur
  `SELECT * FROM t1`.)
- **3.54.0 / 3.55.0** (`logs/labA_std_354.txt`, `_355.txt`) : `INSERT` → `rc=1`,
  `database disk image is malformed` (le correctif renvoie `SQLITE_CORRUPT_VTAB` ; compteur
  reste à 51 lignes).
- Sans lookaside (harnais C, `sqlite3_config(SQLITE_CONFIG_LOOKASIDE,0,0)`), l'UAF ASan sort de
  la même façon : le nœud (1268 o) n'est de toute façon pas « lookaside-sized » (> 1200 o en 2D ;
  860 o en 1D, ≤ 1200, pourrait venir du lookaside si la taille de slot le permet).

### 2.2 Lab B — flux « `kvs.sqlitedb` » en deux temps (`poc/build_k2.sql`)

Base forgée (`k2.db`) : `kvs_value(domain TEXT, key TEXT, value BLOB)` (4 lignes, dont 2 hors
domaines Apple) ; `CREATE VIRTUAL TABLE x USING rtree(id, x0, x1)` (1D) + 51 lignes ;
`CREATE TRIGGER tr2 BEFORE INSERT ON x_node BEGIN SELECT raise(IGNORE); END` ;
`CREATE TRIGGER trg_del AFTER DELETE ON kvs_value BEGIN INSERT INTO x VALUES(1000,0,1);
SELECT count(*) FROM x WHERE id=25; END`.

1. **1er temps** : `VACUUM main INTO copy` sur la source ouverte **READONLY**, CLI en mode
   `defensive` par défaut (comme une connexion app Apple) → **rc=0** (`logs/labB_phase1.txt`).
   La copie contient : `kvs_value`, les tables d'ombre `x_node/x_rowid/x_parent` (copiées comme
   tables réelles), la ligne vtab `x` (`type='table'`, rootpage 0, recopiée verbatim) et les deux
   triggers (`type='trigger'`, recopiés verbatim). Le trigger `tr2` sur table d'ombre n'empêche
   pas le 1er VACUUM : le chargement du schéma a lieu **dans** `sqlite3RunVacuum`, qui efface
   `SQLITE_Defensive` (`db->flags &= ~(… SQLITE_Defensive …)`).
2. **2e temps** (SQL exact du plugin `MBiTunesStorePlugin`, `agents/backupd-flow-static` §7) :
   `delete from kvs_value where domain not in ('com.apple.itunesstored','com.apple.mobile.
   iTunes.store');` sur la copie rouverte **READWRITE**, avec `.dbconfig defensive off` :
   - **3.53.0 ASan** (`logs/labB_phase2_asan.txt`) : `heap-use-after-free`, `READ of size 8`,
     région de **872 o** (860 o + en-tête), pile `nodeHashLookup ← nodeAcquire ← findLeafNode ←
     rtreeFilter`, libéré par `nodeRelease ← SplitNode` (dans le 1er `INSERT INTO x` du trigger,
     ligne du `DELETE`).
   - **3.353 non-ASan (glibc)** (`logs/labB_phase2_nonasan.txt`) : **SIGSEGV** (`rc=139`).
   - **3.54.0** (`logs/labB_phase2_354.txt`) : `rc=1 database disk image is malformed`.
   - **Defensive ON** (`logs/labB_phase2_defensive_on.txt`) : le chargement du schéma de la
     copie échoue avant tout SQL : `malformed database schema (tr2) - cannot create triggers on
     shadow tables (11)`.
3. Variante avec `SELECT zeroblob(864);` entre le split et le `SELECT` (`poc/build_k2z.sql`) :
   mêmes résultats (ASan UAF, SIGSEGV non-ASan, rc=1 en 3.54) — voir §3.3.

### 2.3 Lab C — négatif de la voie « 1er temps » (`poc/build_v1.sql`)

Base forgée : `t` (1 ligne rowid 0), ligne `type='table'` `x` rootpage 2 `sql='CREATE VIRTUAL
TABLE x USING rtree(id,x0,x1)'` (exécutée par le 1er `execSql` du VACUUM **dans `vacuum_db`** :
`rtreeInit isCreate=1`, tables d'ombre créées dans `vacuum_db`), ligne `type='index'`
`CREATE TRIGGER tr AFTER INSERT ON t BEGIN INSERT INTO x VALUES(1,1,2); END` (exécutée dans
`vacuum_db`, tirée pendant la copie `INSERT INTO vacuum_db.'t' SELECT * FROM main.'t'`).

Résultat (`logs/labC_v1.txt`) : `VACUUM main INTO` → `rc=1`, **`no such table: main.x_rowid`**.
Le corps du trigger est préparé dans `vacuum_db` mais la **table cible d'un trigger n'est pas
qualifiée par le `DbFixer`** : à l'exécution `INSERT INTO x` est résolu dans l'ordre
temp → **main** → bases attachées, donc vers `main.x` (la ligne forgée a aussi été analysée au
chargement du schéma de main), vtab connectée avec `zDb="main"`, et `main` est en lecture seule.
Dans la variante « vraie table d'ombre dans main », l'INSERT échouerait de même
(`attempt to write a readonly database`). Le 1er temps ne permet donc pas d'atteindre
`xUpdate` d'un rtree en écriture pendant le VACUUM.

---

## 3. Primitif : ce qui est libéré, relu, réutilisable

### 3.1 Objet et tailles (source 3.53.0, mesuré par `tools/alloc_trace.c`)

- `RtreeNode` = 40 o (pParent@0, iNode@8, nRef@0x10, isDirty@0x14, zData@0x18, pNext@0x20) ;
  `nodeNew` alloue `40 + iNodeSize`, `iNodeSize = min(page_size-64, 4 + nBytesPerCell*51)`,
  `nBytesPerCell = 8 + 8*nDim`.
  - rtree 1D (`rtree(id,x0,x1)`), page 4096 : `iNodeSize=820` → **860 o** (l'ASan de Lab B voit
    une région de 872 o ; glibc : `malloc(864)`).
  - rtree 2D (`rtree(id,x1,x2,y1,y2)`) : `iNodeSize=1228` → **1268 o** (ASan 1280 o ;
    glibc `malloc(1268)` → arrondi 1272).
- `nodeWrite(pRight)` puis `nodeWrite(pLeft)` (dans `SplitNode`), avec `last_insert_rowid()==0`
  (le trigger `tr`/`tr2` ignore l'`INSERT OR REPLACE INTO x_node` : `rc=SQLITE_OK` mais aucune
  ligne insérée, donc `lastRowid` reste 0) :
  `pNode->iNode = 0` ; `nodeHashInsert` place les **deux** nœuds dans le seau `0 % 97` :
  `aHash[0] = pLeft → pRight → 0`.
- `SplitNode` (`splitnode_out`) fait `nodeRelease(pRight)` puis `nodeRelease(pLeft)` : `nRef`
  tombe à 0 → `nodeWrite` (déjà propre) → `nodeHashDelete` : **ignoré car `iNode==0`** →
  `sqlite3_free(pNode)`. Les deux blocs sont libérés, `aHash[0]` pointe toujours sur `pLeft`.
- La racine réécrite (nœud 1) contient deux cellules dont `iRowid = 0` (les numéros des enfants
  n'ont jamais été attribués) ; `x_rowid` a été mis à jour par `updateMapping` avec
  `nodeno = 0` pour les lignes déplacées (25..51 dans le Lab A) et `rowidWrite` a inscrit la
  nouvelle ligne avec `nodeno = 0`.

### 3.2 Ce qui est relu après la libération

Trace `[NB]` (build `patch_dbg.py`, Lab A, `INSERT` puis `SELECT … WHERE id=25`) :

```
[NB] nodeWrite p=…1070 iNode=0 lastid=0 ; hashInsert(0)      (pRight)
[NB] nodeWrite p=…1570 iNode=0 lastid=0 ; hashInsert(0)      (pLeft)
[NB] lookup(0) -> …1570  (×2, avant libération)
[NB] nodeRelease free …1070 iNode=0 ; [NB] nodeRelease free …1570 iNode=0
[NB] nodeWrite racine iNode=1 (2 cellules enfants = 0) ; nodeRelease free racine
… SELECT * FROM t1 WHERE id=25 :
[NB] lookup(0) -> …1570     <- nœud libéré (p->iNode relu = 0)
[NB] nodeRelease free …1570 -> « double free or corruption »
```

- `nodeHashLookup(0)` relit `p->iNode` (offset 8) du bloc libéré ; s'il vaut encore 0, le
  pointeur est retourné.
- `nodeAcquire(0, pParent)` : lit `p->pParent` (offset 0) ; si `pParent != p->pParent` →
  `SQLITE_CORRUPT_VTAB` (chemin `ChooseLeaf` / descente avec parent) ; si `pParent == 0`
  (`findLeafNode`, cas du `WHERE id=25`) → pas de contrôle, **`p->nRef++`** (écriture dans le
  bloc libéré), le pointeur est retourné comme nœud valide.
- Ensuite `nodeRowidIndex`/`rtreeColumn` lisent `zData` (offset 0x18) et son contenu ; au
  nettoyage, `nodeRelease` refait `nRef--` → 0 → `nodeWrite` (si `isDirty`) → `nodeHashDelete`
  (si `iNode != 0`) → `sqlite3_free` : **double libération**.
- Effet mesuré : ASan = UAF READ (premier accès) ; glibc 3.353 = **SIGSEGV** (les métadonnées de
  glibc ont écrasé `pParent`, puis `zData` ou un pointeur dérivé est utilisé) ; 3.54.0/3.55.0 =
  `SQLITE_CORRUPT_VTAB` propre.

### 3.3 Reprise du bloc libéré par une allocation attaquant

- Dans le flux simple (trigger : `INSERT` du split, puis `SELECT …`), aucune allocation de
  l'attaquant n'est faite entre la libération (fin du `SplitNode`) et la relecture. Ajouter
  `SELECT zeroblob(864)` entre les deux (`poc/build_k2z.sql`) ne change rien : ASan voit
  toujours l'UAF, glibc 3.353 toujours le SIGSEGV (la relecture a lieu après la libération du
  buffer temporaire ; le contenu à l'offset 8 est 0 ou une métadonnée non nulle selon
  l'allocateur, mais le résultat mesuré est le même qu'au §2.2).
- **Modèle XZone de l'équipe** (`agents/fts5-filter/xz_sim.c`, blocs ≤ 1024 o) : à la
  libération, le bloc est remis à zéro puis `cookie` à +0 et `link = 0x5a5a…` à +8 ; à la
  reprise, `memset(p,0,16)`. Conséquence pour ce bug : `pLeft->pParent` (offset 0) = cookie,
  **`pLeft->iNode` (offset 8) = lien ≠ 0**, `pLeft->pNext` (offset 0x20) = 0 → `nodeHashLookup(0)`
  parcourt `aHash[0]` sans trouver de nœud à `iNode==0` → retourne NULL → `nodeAcquire` retombe
  sur `sqlite3_blob_open(… nodeno=0 …)` → n'existe pas → **`SQLITE_CORRUPT_VTAB`**, pas d'UAF.
  (Sur le build Linux avec l'en-tête SQLite de 8 o, les métadonnées de glibc tombent sur
  l'en-tête et `pParent`, pas sur `iNode` : d'où l'UAF/signal observés.)
- Sur iOS (`SQLITE_MALLOCSIZE`, pas d'en-tête de 8 o : le `RtreeNode` commence au début du bloc
  XZone), la position réelle des métadonnées XZone décide donc entre UAF et erreur propre.
  **Non mesurable ici** (pas d'appareil, modèle seul).

---

## 4. Statique 27.3 (`tools/apple_check_nodewrite.py`, `logs/static_nodewrite.txt`, `logs/static_nodeWrite_disasm.txt`)

Les fonctions rtree n'ont pas de symbole ; elles sont repérées par le hachage inline
`nodeHash(iNode) = (u32)iNode % 97` (`mov wN,#0x7eaf ; movk … ; umull ; … ; msub …,#0x61`).
Six fonctions le contiennent : `0x19e91ca64`, `0x19e91cbe0`, `0x19e91d114`, `0x19e91ebdc`,
`0x19e9201b4`, `0x19e920e54`.

| Élément | Adresse 27.3 | Preuve |
| --- | --- | --- |
| `nodeWrite` | **0x19e91cbe0** (0x244, 145 insns) | `ldr w8,[x1,#0x14]` (isDirty) ; `bl _sqlite3_step` 0x19e7be468, `bl _sqlite3_reset` 0x19e7e2018 (les `bind_*` sont inlinés) ; lit `db->lastRowid` à `[db+0x38]` (db = `[pRtree+0x18]`) ; `str x8,[x19,#8]` à 0x19e91cdf4 ; `add x8,x20,#0xc0` ; `str x10,[x19,#0x20]` ; `str x19,[x8,w9,uxtw #3]` ; `mov x0,x22 ; … ; retab` |
| garde `d21bd37c` | **absente** | aucune branche entre `str x8,[x19,#8]` et l'insertion dans `aHash` ; aucune constante `#0x10b` (SQLITE_CORRUPT_VTAB) dans toute la fonction |
| `nodeRelease` | 0x19e91ca64 (0x17c) | `sub`/`str w9,[x1,#0x10]` (nRef--), appelle `nodeWrite` (0x19e91cae0), `if iNode!=0` → `nodeHashDelete` inline (0x19e91cae4–0x19e91cb38), libère via `sqlite3Config.m.xFree` (`[0x1edec2218]`, `blraaz`) |
| `nodeAcquire` | 0x19e91d114 (0x404) | hachage inline sur `[x0+0xc0]` (97 seaux) ; sur hit : `ldr x8,[x21]` (pParent) comparé à x2 → sinon `mov w23,#0x10b` (CORRUPT_VTAB) ; puis `ldr w8,[x21,#0x10] ; add ; str` (nRef++) |
| `SplitNode` | 0x19e91ebdc (0x139c) | 2 `bl nodeWrite` (0x19e91fc20, 0x19e91fcc0) |
| `RtreeNode` | — | pParent+0, iNode+8, nRef+0x10, isDirty+0x14, zData+0x18, pNext+0x20 (0x28 o) |
| `Rtree` | — | db+0x18, iNodeSize+0x20, pWriteNode+0x78, aHash+0xc0 ; `sqlite3.lastRowid` +0x38 |

Lecture du tail (0x19e91cd4c–0x19e91ce08) :

```
19e91cd4c: ldr  x8, [x19, #8]      ; pNode->iNode
19e91cd50: cbnz x8, 0x19e91ce08    ; iNode!=0 -> return rc
19e91cd54: cbnz w22, 0x19e91ce08   ; rc!=0 -> return rc
19e91cd58: ldr  x8, [x20, #0x18]   ; pRtree->db
… contrôle de sûreté db (magie 0xba/0x76/0x6d, "API call with %s database connection pointer")
19e91cd94: ldr  x8, [x8, #0x38]    ; db->lastRowid   (sqlite3_last_insert_rowid inline)
19e91cdcc: mov w9,#0x7eaf ; … msub (hash = lastid % 97)
19e91cdf4: str  x8, [x19, #8]      ; pNode->iNode = lastid   (aucun test de zéro)
19e91cdf8: add  x8, x20, #0xc0
19e91cdfc: ldr  x10, [x8, w9, uxtw #3]
19e91ce00: str  x10, [x19, #0x20]  ; pNode->pNext = aHash[h]
19e91ce04: str  x19, [x8, w9, uxtw #3] ; aHash[h] = pNode
19e91ce08: mov  x0, x22 ; … retab
```

C'est exactement le code 3.53.0 (avant correctif) ; la version 3.54.0 insère, après
`pNode->iNode = sqlite3_last_insert_rowid(...)`, un test `if (iNode==0) rc = SQLITE_CORRUPT_VTAB
(0x10b) else nodeHashInsert(...)` — absent ici. Le binaire 27.3, qui se déclare « 3.54.0 » avec
un source-id d'avril 2026, est donc **antérieur** au correctif du 24 sept. 2026 (CVE-2026-119378
publiquement « before 3.54.0 »).

---

## 5. Hypothèses, échecs et limites

**Hypothèses (non vérifiées)**
- L'état `SQLITE_Defensive` de `BackupAgent2` au moment de la réouverture RW (plugin
  `kvs.sqlitedb`) : si `Defensive` est actif (politique Apple vue sur l'app hotd0g ; le test C1
  montre au moins le drapeau `Fts3Tokenizer` OFF dans BackupAgent2, or le mot de config
  `0x1edec23c4` bit 0x100 fait les deux), le chargement de la copie avec le trigger `tr2` échoue
  (`Lab B, defensive ON`) → **la voie du 2e temps est bloquée**. Si `Defensive` est OFF, la voie
  s'applique (Lab B).
- Le comportement réel du XZone iOS à la libération d'un bloc `RtreeNode` (offset de l'`iNode`) :
  le modèle de l'équipe (`xz_sim.c`) prédit un `SQLITE_CORRUPT_VTAB` propre (pas d'UAF).
- La reprise du bloc libéré par un contenu attaquant : non démontrée ; il faudrait une
  allocation de la même classe qui reste vivante entre la libération et la relecture.

**Échecs / portes fermées**
- Vtab rtree créée dans `vacuum_db` + trigger forgé (1er temps) : bloqué par la résolution de nom
  (`main.x` avant `vacuum_db.x`) — Lab C. La variante `CREATE VIRTUAL TABLE temp.x` échoue au
  chargement du schéma (`malformed database schema (x) - corrupt database`).
- `%_node` en `WITHOUT ROWID` : `INSERT OR REPLACE … VALUES(NULL, …)` → `NOT NULL constraint
  failed` (rc ≠ OK) → pas de hash à 0.
- View `INSTEAD OF` à la place de `%_node` : `sqlite3_blob_open` exige une vraie table (non
  testé plus avant).
- « Continuer » après reprise du bloc : voir §3.3 : rien de plus mesuré (pas de lecture ni
  d'écriture arbitraire obtenue).

**Limites**
- x86_64/glibc, pas arm64e ; pas de PAC, pas de XZone réel ; pas de test iPhone (`d367d03`).
- Les tailles (860 / 1268 o) dépendent de `page_size` et de `nDim` ; la classe XZone
  correspondante n'est pas mesurée ici (bins : 896 o pour 860, 1280 o pour 1268).

---

## 6. Reproduction

```sh
cd Nobreak/agents/rtree-119378
WORK=/tmp/rtree-119378 sh build.sh   # 3.53.0 (+ASan), 3.54.0, 3.55.0 (amalgames /tmp/nb-sq)
sh run_all.sh                         # 10 pass, 0 fail, exit 0 (logs/ mis à jour)
LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python tools/apple_check_nodewrite.py
```

Fichiers : `poc/build_std.sql` (Lab A), `poc/build_k2.sql` / `build_k2z.sql` (Lab B),
`poc/build_v1.sql` (Lab C), `tools/apple_check_nodewrite.py` (statique),
`tools/patch_dbg.py` + `tools/alloc_trace.c` (traces `[NB]` et tailles d'allocation, hors
`run_all.sh` : `gcc -O1 -g -I/tmp/nb-sq/sqlite-amalgamation-3530000 -o reclaim tools/alloc_trace.c
sqlite3_dbg.c` après `python3 tools/patch_dbg.py /tmp/nb-sq/sqlite-amalgamation-3530000/sqlite3.c
/tmp/rtree-119378/sqlite3_dbg.c`), `logs/` (sorties).

`run_all.sh` (vérifié, **exit 0**) : `10 pass, 0 fail` — statique (nodeWrite 0x19e91cbe0,
garde absente) ; Lab A (ASan UAF, 3.54/3.55 malformed) ; Lab B (phase 1 rc=0 ; phase 2 ASan UAF ;
3.54 malformed ; defensive ON bloqué) ; Lab C (`no such table: main.x_rowid`).
