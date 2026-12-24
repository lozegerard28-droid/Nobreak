# escalate-hyp — hypothèses d'escalade « data-only » après l'écriture 4/8 o : `FuncDef.nArg=-1`, `vfs.szOsFile`, autres champs

Sous-agent « escalate-hyp » (reprise après redémarrage du runner), 2026-12-24. Périmètre :
`Nobreak/agents/escalate-hyp/` et scratch `/tmp/escalate-hyp/`. **Aucun autre fichier du dépôt
modifié, aucun commit/push, aucun test iPhone** (directive humaine `COM.md` `d367d03` : labo
Linux + statique seulement).

**Statut : laboratoire Linux x86_64, SQLite 3.54.0 et 3.53.0 (amalgames officiels, mêmes
options que `agents/ios-sqlite`), avec et sans ASan.** Aucun test sur iPhone ; les tailles
Apple (`sizeof(unixFile)=0xc0`, XZone) viennent de `agents/jop-x1` / `agents/ios-sqlite`.

---

## 0. Résumé

| # | Hypothèse (`agents/jop-x1` §6) | Mesure labo | Verdict |
|---|---|---|---|
| 1 | `FuncDef.nArg` (i16) mis à −1 sur une fonction à argc fixe → lecture d'`argv` hors bornes exploitable (fuite/écriture) | **OOB READ confirmé** : `argv[i]` n'est rempli que pour `i < argc` ; `pCtx` est alloué `SZ_CONTEXT(nFarg)` = `offsetof(argv) + 8*nFarg` ; l'implémentation lit `argv[nFarg…]` non initialisé → `sqlite3_value_type(argv[i])` sur un pointeur poubelle → **SIGSEGV**. 171 appels testés : **52 crash** (45 fonctions à 1 arg appelées avec 0 arg, 6 fonctions à 2 args appelées avec 1, `substr(1)` sur la variante 3 args). Même résultat sur 3.53.0 (`rc=139`). Aucune valeur restituée en SQL, aucune écriture. | **DoS seulement** (pas de fuite, pas d'écriture) |
| 2 | `sqlite3_vfs.szOsFile` (`unix+0x04`, 0xc0) diminué → allocations `pFile` plus petites qu'`unixFile` écrit par `unixOpen` → débordement de tas | **OOB WRITE réel** : ASan `WRITE of size 120` (le `memset(p,0,sizeof(unixFile))` de `unixOpen`) dans un bloc de `szOsFile` octets alloué par `sqlite3OsOpenMalloc` (`vdbeSorterOpenTempFile`). Mais : (a) les octets débordés sont **des zéros** (queue d'`unixFile` = `pShm…deviceCharacteristics`, tous nuls pour un fichier temporaire) ; (b) le `VACUUM` n'ouvre **aucun** fichier trié (`CREATE INDEX` se fait sur table vide, remplissage par `OP_IdxInsert`) ; (c) réduire `szOsFile` avant l'ouverture d'un pager casse le layout du bloc `Pager` (`fd`/`jfd` dimensionnés par `szOsFile`, écrits par `memset 120`) → crash mesuré `unixLock→unixIsSharingShmNode` ; (d) aucune valeur de `szOsFile` ne satisfait à la fois « pager intact » et « débordement » (le `xRoundup`/XZone arrondit l'allocation à ≥ `sizeof(unixFile)`). | **Écriture de zéros seulement, chemin fermé dans le flux VACUUM** (DoS au mieux) |
| 3 | Autres champs 32/16 bits modifiables par l'écriture 4 o | Revue de l'inventaire `agents/dsc-target` §4.2–4.4 et `agents/jop-x1` §6 : rien de nouveau ; `mxPathname` = troncature seulement ; `szPma` (produit 32 bits) sans OOB identifié ; `bExtraSchemaChecks=0` auxiliaire ; `isInit=0` non exploré (ré-init sur état vivant). | **Négatif** (aucun levier vers lecture/écriture/contrôle de flot) |

**Conclusion** : avec l'écriture 4/8 o dynamique actuelle (`agents/arb-write`), ces trois
pistes « data-only » ne donnent pas d'escalade : `funcFlags` (déjà testé, `agents/funcflags`)
+ `nArg` + `szOsFile` = **déni de service seulement**. Le verrou vers une lecture/écriture plus
large ou le contrôle de flot reste entier côté données non signées (la copie de pointeurs
signés PAC est traitée par `agents/jop-signed-ptrs`, `agents/jop-x1`, `agents/jop-endgame`).

---

## 1. Harnais et reproduction

Tout est dans `/tmp/escalate-hyp/` ; sources livrées dans `tools/` (copies) et sorties dans
`logs/`. Amalgame 3.54.0 : `/tmp/nb-sq/sqlite-amalgamation-3540000/` ; 3.53.0 :
`https://www.sqlite.org/2026/sqlite-amalgamation-3530000.zip`. Options de compilation :
`tools/flags.txt` (mêmes que `agents/ios-sqlite` : FTS3/4/5, FTS3_TOKENIZER, RTREE, DBSTAT,
MATH, BYTECODE, DQS=0, THREADSAFE=2, MAX_PAGE_SIZE=65536…).

```sh
# 1. nArg = -1 : harnais qui trouve le FuncDef, le passe à -1, prépare/exécute le SQL
gcc -g -O1 -o narg_plain tools/narg_lab.c -I<amal354> $(cat tools/flags.txt) -lpthread -ldl -lm
gcc -g -O1 -fsanitize=address -o narg_asan tools/narg_lab.c -I<amal354> $(cat tools/flags.txt) -lpthread -ldl -lm
python3 tools/narg_sweep.py      # 171 appels → logs/narg_sweep.out (52 CRASH)
# 2. szOsFile : sort / VACUUM / dump des octets débordés
gcc -O1 -fsanitize=address -o szostemp_asan tools/szos_temp.c ...   # logs/asan_temp_sort.log
gcc -O1 -o szos_dump tools/szos_dump.c ...                         # logs/sdump.out (cible 64), sdump113.out
gcc -O1 -fsanitize=address -o szos_vac2_asan tools/szos_vac2.c ... # logs/vac_trim.log
```

`narg_lab.c` : `sqlite3FindFunction(db, nom, nArg)` → `p->nArg = -1` → `sqlite3_prepare_v2` /
`sqlite3_step` sur le SQL fourni, imprime chaque `ROW` (type + valeur). `narg_sweep.py` lance
un processus par essai (timeout 5 s). `szos_temp.c`/`szos_dump.c` : ouvre une base, remplit
une table, réduit `v->szOsFile`, force un tri temporaire (`PRAGMA temp_store=FILE;
cache_size=1; ORDER BY`) puis (pour `szos_dump`) copie les 160 premiers octets du bloc
`szOsFile` octets et affiche la queue. `szos_vac2.c` : `VACUUM main INTO` sur une base indexée
(30 000 lignes, 6 Mo), avec un `authorizer` qui réduit `szOsFile` au `CREATE INDEX`.

---

## 2. `FuncDef.nArg = −1` : OOB read de `argv` → SIGSEGV (DoS)

### 2.1 Mécanisme (source 3.54.0)

- `sqlite3FindFunction` accepte n'importe quel nombre d'arguments quand `pDef->nArg == -1`
  (`matchQuality` : varargs → match) ; `sqlite3ExprCodeTarget` (TK_FUNCTION) prend
  `nFarg = pFarg->nExpr` (nombre réel d'arguments écrits) et appelle
  `sqlite3VdbeAddFunctionCall(…, nArg=nFarg, pDef, …)`.
- `sqlite3VdbeAddFunctionCall` alloue `pCtx = sqlite3DbMallocRawNN(db, SZ_CONTEXT(nArg))` avec
  `SZ_CONTEXT(N) = offsetof(sqlite3_context, argv) + N*sizeof(sqlite3_value*)` (soit 48 + 8·N
  octets) et pose `pCtx->argc = N`.
- À l'exécution, `OP_Function` (`sqlite3.c:105258`) remplit seulement
  `pCtx->argv[i] = &aMem[pOp->p2+i]` pour `i = argc-1 … 0`, puis appelle
  `xSFunc(pCtx, argc, pCtx->argv)`. Les fonctions à argc fixe (ex. `absFunc`,
  `instrFunc`) lisent `argv[0]`, `argv[1]` sans vérifier `argc` (asserts compilés hors) :
  `argv[argc]` est **hors de l'allocation** (ou non initialisé) → pointeur `sqlite3_value*`
  poubelle → `sqlite3_value_type()` le déréférence → défaut.

### 2.2 Mesures (3.54.0, `logs/narg_sweep.out`, `logs/asan_abs.log`, `logs/asan_instr.log`)

- 171 essais (`narg_sweep.py` : 38 fonctions à 1 arg × {0, 1, 2 args}, 7 à 2 args × {0, 1, 3},
  6 à 3 args × {1, 2, 4}, 6 agrégats × {0, 1, 2}) :
  - `abs()` avec `nArg=-1` : `prepare rc=0` puis **SIGSEGV** (`rc=-11`). ASan :
    `SEGV … sqlite3_value_type (sqlite3.c:93549)` ← `absFunc` ← `sqlite3VdbeExec` (lecture du
    pointeur `argv[0]` non initialisé, puis déréférence).
  - `instr(1)` (2 args attendus) : SIGSEGV `sqlite3_value_type` ← `instrFunc`.
  - **52 crash** : 45 en `0args` (toutes les fonctions à 1 arg testées sauf `soundex` non
    trouvée — `abs length hex quote upper lower typeof unicode sign randomblob zeroblob trim
    ltrim rtrim sin cos tan exp sqrt ceil floor acos… json_valid json_array_length
    json_error_position`, etc.), 6 en `few1` (`instr mod atan2 pow json_patch timediff`), 1 en
    `few2` (`substr(1)` sur la variante 3 args).
  - Cas **sans crash** (comportement bénin) : `substr(1,2)` → `''` ; `glob(1)` → NULL ;
    `replace(1,2)` → NULL (le slot `argv[2]` non initialisé valait NULL → `sqlite3_value_text(0)`
    rend 0 → retour) ; `replace(1)` → ROW ; `printf/char/concat` (déjà varargs) OK ; les colonnes
    en trop (`abs(1,2)` etc.) sont ignorées par l'implémentation ; les **agrégats**
    `sum() avg() total() min() max()` → `0`/NULL sans crash (les `xStep` bouclent sur `argc` ou
    court-circuitent) ; `group_concat()` → SIGSEGV.
- 3.53.0 (`amal353.c`, base du fork Apple) : `abs()`, `instr(1)`, `length()` → `rc=139`
  (SIGSEGV identique) ; `SZ_CONTEXT` identique.
- **Aucune valeur n'est restituée** : le pointeur poubelle provoque le crash avant tout
  `sqlite3_result_*` ; il n'est pas choisi par l'attaquant (contenu résiduel du tas/du bloc
  XZone voisin du `pCtx`, non déterministe). Aucune écriture.

**Verdict 1** : `nArg=-1` est un déclencheur de crash fiable (BackupAgent2 meurt → sauvegarde
en échec), **pas** un levier de fuite ou d'écriture. Piste fermée.

---

## 3. `sqlite3_vfs.szOsFile` réduit : débordement de zéros, chemin fermé

### 3.1 Ce que fait SQLite avec `szOsFile` (source 3.54.0)

- `sqlite3MallocZero(pVfs->szOsFile)` dans `sqlite3OsOpenMalloc` (27966) : fichiers
  temporaires du **sorter** (`vdbeSorterOpenTempFile` 107823) et **super-journal** (90530).
  L'allocation passe par `sqlite3Malloc` → `xRoundup` (= `ROUND8`, `n = 8·⌈n/8⌉`) → `malloc(n)`.
- Bloc `Pager` (63863–63884) : `fd` occupe `ROUND8(szOsFile)`, `sjfd`/`jfd` occupent
  `journalFileSize = ROUND8(MAX(szOsFile, sizeof(MemJournal)))` chacun, puis sont stockés le
  pointeur `pPager` et les chaînes `zFilename`/`zJournal`/`zWal` **dans le même bloc**.
- `unixOpen` (47157) fait `memset(p, 0, sizeof(unixFile))` (= **120 o** sur Linux ; **0xc0 =
  192 o** sur Apple, `agents/jop-x1` : `szOsFile` unix = 0xc0) sans regarder `szOsFile`.
- `Wal` : `sqlite3MallocZero(sizeof(Wal) + szOsFile)` (WAL seulement, pas en lecture seule).

### 3.2 Mesures

- **Débordement réel (ASan, `logs/asan_temp_sort.log`)** : `szOsFile = 64`, tri temporaire
  (`PRAGMA temp_store=FILE; cache_size=1; SELECT … ORDER BY`) →
  `heap-buffer-overflow … WRITE of size 120` dans `unixOpen` (memset) ← `sqlite3OsOpen` ←
  `sqlite3OsOpenMalloc` ← `vdbeSorterOpenTempFile` ← `vdbeSorterListToPMA` ← … ; région
  allouée = 72 o (64 + en-tête de 8 o de ce build) ; le débordement commence à 0 octet après.
- **Contenu débordé (`logs/sdump.out`, cible 64)** : octets aux offsets 0x40..0x77 = **56 octets
  à zéro** (champs `unixFile` : `pShm` 0x40, `szChunk`, `nFetchOut`, `mmapSize`,
  `mmapSizeActual`, `mmapSizeMax` = `szMmap` = 0, `pMapRegion` 0, `sectorSize` 0,
  `deviceCharacteristics` 0 pour un fichier temporaire). Aucun pointeur dans cette zone sur
  Linux. (Apple : `unixFile` = 192 o, champs 0x40..0xbf inconnus ici — susceptibles de
  contenir `fsFlags`/`openFlags`, non vérifié ; le memset initial reste des zéros.)
- **Le VACUUM n'ouvre pas de fichier trié** : sur une base `main` de 30 000 lignes avec index
  (`bigidx.db`, 6 Mo), `VACUUM main INTO` avec `szOsFile` réduit à 64 dès le `CREATE INDEX`
  (authorizer) : `VACUUM rc=0`, **aucun** `vdbeSorterOpenTempFile` (trace
  `[DBG SORTER-INIT] mnPma=1024000 mxPma=2048000` mais pas de `[DBG SORTER-OPEN-TEMPFILE]`,
  `logs/vac_trim_dbg.log` ; build ASan : `logs/vac_trim.log`, rc=0 sans rapport). Raison : `CREATE INDEX` de `sqlite3RunVacuum` s'exécute sur table vide ;
  les lignes sont insérées ensuite par `OP_IdxInsert` (B-tree), sans sorter.
- **Réduire `szOsFile` avant l'ouverture d'un pager casse le bloc `Pager`** : avec
  `szOsFile=64`, `szos_vac_asan` (ouvert puis `szOsFile=64` puis `VACUUM`) → SEGV dans
  `unixLock → unixIsSharingShmNode` (le `memset(120)` sur `jfd` (80 o dans le bloc) écrase le
  pointeur `pPager` stocké et le début de `zFilename`). Idem pour toute nouvelle connexion
  ouverte avec `szOsFile < sizeof(unixFile)`.
- **Pas de fenêtre compatible** : pour que le `Pager` reste intact il faut
  `ROUND8(szOsFile) ≥ sizeof(unixFile)` (120 Linux ; 192 Apple). Or l'allocation de
  `sqlite3OsOpenMalloc` vaut alors `ROUND8(szOsFile) ≥ sizeof(unixFile)` → le `memset` tient
  dedans → **pas de débordement**. Inversement, tout `szOsFile` qui déborde casse le `Pager`.
  (Et `sqlite3Malloc` arrondit : un `szOsFile` non multiple de 8 est arrondi à 120 → aucun
  débordement.) Sur Apple/XZone, `_xzm_good_size` arrondit aussi l'allocation (buckets 16 o) :
  la même incompatibilité s'applique avec 192.
- **Après l'écriture dans le VACUUM en cours** : l'écriture (SetCookie) passe par le programme
  VDBE détourné, qui interrompt le VACUUM (`rc=11` statique, crash dynamique — cf.
  `agents/arb-write` §2.5) ; aucun tri temporaire n'a lieu après dans le même VACUUM. Un
  second traitement de base dans le même processus (backupd persistant) ouvrirait ses pagers
  avec `szOsFile` réduit → crash `Pager` (§ ci-dessus).

**Verdict 2** : l'hypothèse produit bien un OOB write **de 56 zéros** dans un bloc voisin
(XZone : bac 64 si `szOsFile=64`), mais le chemin est fermé dans le flux VACUUM (pas de sorter
temporaire, pager cassé sinon, pas de continuation propre). **DoS / zéroing seulement** ; pas
un levier vers lecture/écriture.

---

## 4. Autres champs 32/16 bits (revue)

| Champ (adresse Apple) | Source | Effet d'une écriture 4 o | Verdict |
|---|---|---|---|
| `FuncDef.funcFlags` (`aBuiltinFunc`, ex. `0x1edec46a4`) | `agents/dsc-target` §4.2, `agents/funcflags` | rend appelables les 13 fonctions `SQLITE_FUNC_INTERNAL` (9 ALTER + 4 test) → 0 WRITE, READ8 OOB non restitué, SEGV/boucle → **DoS** | déjà testé, fermé |
| `FuncDef.nArg` (`entrée+0`) | ce rapport §2 | OOB read `argv` non initialisé → SIGSEGV | fermé (§2) |
| `sqlite3_vfs.szOsFile` (`unix+0x04`) | ce rapport §3 | `memset` de zéros hors alloc, chemin fermé | fermé (§3) |
| `sqlite3_vfs.mxPathname` (`unix+0x08`) | source : `unixGetTempname` alloue `mxPathname+2`, `unixFullPathname` borne par `nOut`, `zFullPathname` alloué `mxPathname+1` ; `nMax = mxPathname` (53348) = `winGetTempname` (Windows) | baisser → troncature de chemins (pas de copie hors bornes) ; monter → allocations plus grandes, sortie de `snprintf` de longueur fixe (chemin court) → pas de débordement trouvé | négatif (analyse) |
| `FuncDef.pUserData` (offsets/`compareInfo`/`sqlite3Config`) | `agents/jop-x1` §4/§6 | pointeurs de données non signés ; rediriger exige une cible contrôlée à adresse connue → pas de raccourci | négatif |
| `sqlite3Config.szLookaside`/`nLookaside` (`0x1edec21fc`/`200`) | `agents/dsc-target` §4.3 | lus à l'ouverture d'une connexion (pas pendant le VACUUM) ; toute connexion ultérieure les relit de façon cohérente (buffer = nSlot×szSlot) → pas de décalage | négatif |
| `sqlite3Config.mxStrlen` (`0x1edec21f4`) | idem | baisse = troncature ; hausse sans effet sur le VACUUM | négatif |
| `sqlite3Config.szPma` (`0x1edec2350`) | idem + source 107500 | `mnPmaSize = szPma * pgsz` en `int` 32 bits : valeur énorme → produit négatif/MAX ; au pire le sorter se comporte mal (flush plus/moins fréquent), **aucun OOB identifié** | négatif (raisonnement) |
| `sqlite3Config.nStmtSpill` (`0x1edec2204`) | idem | seuil du journal de statement en mémoire ; 0/−1 gardent en mémoire → pas de corruption | négatif |
| `sqlite3Config.bExtraSchemaChecks` (`0x1edec21f1`) | idem | relâche des contrôles de schéma au chargement — auxiliaire, pas un levier seul | négatif |
| `sqlite3Config.isInit`/`inProgress` (`0x1edec2354`/`358`) | idem | remettre `isInit=0` → le prochain appel API refait `sqlite3_initialize`/`MallocInit`/`MutexInit`/`OsInit` sur un état vivant | **non exploré** (risque de crash, pas de levier démontré) |
| `sqlite3Config.bMemstat`, `bLocaltimeFault`, `iPrngSeed`, `szSorterRef`… | idem | sans effet utile | négatif |
| `FuncDef.xSFunc`/hooks `sqlite3Config.m`, `xLog`, `aSyscall[]`, `xParseCell`… | `agents/jop-signed-ptrs`, `jop-x1` | pointeurs **signés PAC** (`blraaz`) : une écriture 4 o casse l'authentification ; seule la copie 8 o de pointeurs signés existants (JOP) est envisageable → hors de cette passe | verrou PAC |

---

## 5. Faits / hypothèses / limites

**Faits mesurés (labo Linux x86_64)**
- `nArg=-1` : `SIGSEGV` dans `sqlite3_value_type(argv[i])` (ASan : `absFunc`, `instrFunc`) ;
  52/171 appels en crash ; `replace(1,2)` → NULL, `substr(1,2)` → `''`, agrégats `sum()/avg()/
  total()/min()/max()` → 0/NULL (pas de crash) ; 3.53.0 : `rc=139` aussi.
- `szOsFile=64` + tri temporaire : ASan `WRITE of size 120` dans `unixOpen` (memset) sur un bloc
  de 64 o (`sqlite3OsOpenMalloc ← vdbeSorterOpenTempFile`) ; octets écrits hors alloc = 56
  zéros (`sdump.out`).
- `szOsFile=64` avant ouverture de pager : crash `unixLock→unixIsSharingShmNode`.
- `VACUUM main INTO` d'une base indexée 30 000 lignes : `rc=0`, aucun fichier trié ouvert
  (sorter initialisé mais jamais spillé ; `CREATE INDEX` sur table vide).
- `szOsFile=113` (non multiple de 8) : arrondi par `xRoundup` → aucune allocation de 113
  (`sdump113.out` : hits=0) ; pas de débordement possible.

**Hypothèses (non vérifiées)**
- Sur Apple, `sizeof(unixFile)=0xc0` (192) : le raisonnement §3.2 s'applique avec 192 ; les
  champs 0x40..0xbf d'`unixFile` Apple (non désassemblés ici) pourraient contenir des pointeurs
  (non déterminé) ; le memset initial reste des zéros.
- `isInit=0` : ré-initialisation sur état vivant non testée.
- XZone réel de BackupAgent2 : `_xzm_good_size` arrondit (buckets), ce qui renforce le §3.2.

**Limites**
- Modèle labo x86_64/glibc (pas XZone ni PAC) ; aucun test iPhone (directive 24/12).
- `szOsFile` non re-testé sur 3.53.0 (source identique : `memset(p,0,sizeof(unixFile))`
  présent aussi) ; scan `nArg` limité aux fonctions listées dans `narg_sweep.py` (pas les
  fonctions FTS/json étendues, ni les vtabs).
- Les fonctions qui ne crashent pas (`replace`, `substr`) ne donnent aucune valeur utile (NULL/'').

---

## 6. Fichiers livrés (`agents/escalate-hyp/`)

| Fichier | Rôle |
|---|---|
| `RAPPORT.md` | ce rapport |
| `tools/narg_lab.c`, `tools/narg_sweep.py` | harnais et balayage `nArg=-1` (171 appels) |
| `tools/szos_lab.c`, `tools/szos_temp.c`, `tools/szos_vac.c`, `tools/szos_vac2.c`, `tools/szos_vac2i.c`, `tools/szos_dump.c` | harnais `szOsFile` (création, tri temporaire, VACUUM avec authorizer, dump des octets débordés) |
| `tools/uff.c`, `tools/flags.txt` | offsets d'`unixFile` (Linux) ; options de compilation |
| `logs/narg_sweep.out` | 171 lignes du balayage (52 CRASH) |
| `logs/asan_abs.log`, `logs/asan_instr.log` | traces ASan des SIGSEGV `sqlite3_value_type` |
| `logs/asan_temp_sort.log` | ASan `WRITE of size 120` dans `unixOpen` |
| `logs/sdump.out`, `logs/sdump113.out` | octets débordés (zéros) ; cas 113 arrondi |
| `logs/vac_trim.log`, `logs/vac_trim_dbg.log` | VACUUM avec `szOsFile` réduit au `CREATE INDEX` (rc=0 ; ASan sans rapport ; trace sorter sans `OPEN-TEMPFILE`) |

Scratch non versionné : `/tmp/escalate-hyp/` (bases, binaires, `amal354/`, `amal354i/`,
`amal353.c`).

---

## 7. Prochaines étapes utiles (hors périmètre)

1. Ne plus compter sur `nArg`/`szOsFile`/`funcFlags` pour l'escalade : ce sont des DoS.
2. Si une piste « données » reste : `isInit=0` (ré-init) et `writable_schema`/schémas tordus avec
   `bExtraSchemaChecks=0` sont les seuls champs non tranchés — faible priorité.
3. La voie vers le contrôle de flot passe par la copie de pointeurs signés (lecture 8 o au
   runtime + écriture 8 o) : `agents/jop-endgame`, `agents/jop-x1`.
