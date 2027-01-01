# apple-frame — porter l'Issue 4 généralisée sur la géométrie Apple 27.3 (`Mem` 64 o, `aVar=aOp+0x380`, opcodes 73/86/72) et exécuter le programme VDBE forgé au labo

Sous-agent « apple-frame », vague 32, 2027-01-01. Périmètre : `Nobreak/agents/apple-frame/`
et scratch `/tmp/apple-frame/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : statique + labo Linux seulement).

Statut : **statique du vrai `libsqlite3.dylib` 27.3** (sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base `0x19e790000`) +
**laboratoire Linux x86_64**, SQLite **3.53.0** patché (même génération de source qu'Apple
27.3, voir §2) avec XZone simulé, `-DNDEBUG`, `-no-pie`, `mmap` fixe `0x600000000000`.
Rien n'est exécuté sur iPhone ; aucun exploit arm64e.

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Quelle géométrie pour la trame Apple 27.3 ? | `S = 2048 o` = `P` 1024 o qui remplissent `out` + `T` 1024 o qui écrasent tout le bloc `aOp` : slots 0..17 (0..719), zone libre 720..871 (slots 18..21, jamais exécutés ici, `p4type=-1`), `apCsr[0..2]=0` à **872..895**, `aVar[0]` **896..959**, `aVar[1]` **960..1023** (`Mem` 64 o). Slots forgés 0..2 = `Integer(73)`, `ResultRow(86)`, `Halt(72)` (**numéros Apple, identiques à 3.53.0**), `p4type=0` ; remplissage `[05 ff×9]` (`p4type=0xFF=-1`, `P4_STATIC`, jamais libéré). Jamais de slot ≥ 22 (le slot 22 commence à 880 et mord `apCsr[1]`/`aVar[0]`). | **Fait** (modèle + labo, `NBREADY` mesure `aVar_off=0x380 apCsr_off=0x368 sizeofMem=64`) |
| 2 | La marche de varints émet-elle exactement cette trame ? | Oui : `nCol=160`, `detail=column`, colset `C` de 90 à 114 colonnes selon la variante (`max(C)` 133 ou 138), `1 ∉ C` ; poslist d'entrée **809 o** (≤ 1016 → `nSpace=1024`), feuille forgée **824 o** ; émulateur exact du callback (`simulate == S`) pour les 4 variantes. `a=4/2/8`, `v0=133` (138 pour `naive`). | **Fait** (mesuré) |
| 3 | Le labo Apple exécute-t-il la trame ? | **OUI**, sur 3.53.0 patché (géométrie Apple + XZone) : `pIdxSelect` `nOp=18 nOpAlloc=25 nMem=7 nVar=2 nCursor=3`, **un seul** `XZOVERFLOW` 1024 o dans l'`aOp` vivant (`req=1000`, voisin exact de `out`), **0 reprepare** (`NBEXP=0`, `expmask=0`, `expired=0` aux 2 seeks), `NBOP` `slot 0 op=73 Integer`, `slot 1 op=86 ResultRow`, `val=2`, `VACUUM rc=0`, `pwn=3` lignes. Variantes : `p1=4` → `val=4 iPg=2`, `pwn=2` ; `halt` → `rc=101`, `pwn=3` ; `naive` (`aVar[0]` tout zéro) → **exécute aussi** (`val=2`, `pwn=3`) ; 3.55.0 rejette (`fts5: corruption in table "ft"`). | **Mesuré** (labo, 4 cas ; logs `logs/*_sim.txt`) |
| 4 | Découverte : pourquoi le piège « aVar[0] forgé évite le reprepare » d'issue4-gen ne s'applique-t-il pas à Apple 27.3 ? | Le dylib 27.3 est daté **2026-04-09 12:25:13 ...73aapl** (même jour que 3.53.0, 44 min après) et se dit `3.54.0` : ses **numéros d'opcodes sont ceux de 3.53.0** (73/86/72), son `Vdbe` **n'a pas de champ `smimask`** (`expmask` +0x174, `pProgram` +0x178), et `sqlite3_bind_int64` est celui de 3.53 : `vdbeUnbind` (0x19e7e3854) **expire dès que le bit `expmask` est posé, sans comparer l'ancienne valeur** (pas de RSI/smimask de 3.54.0 d'octobre). Or pour la requête exacte de `pIdxSelect` (`SQLITE_PREPARE_PERSISTENT|NO_VTAB`), **3.53.0 a `expmask=0`** (aucun reprepare du tout) alors que 3.54.0 d'octobre a `expmask=1` (d'où le reprepare du labo issue4-gen). Conséquence : sur Apple/3.53 le forgé `aVar[0]` n'est pas nécessaire pour éviter le reprepare, et le `naive` passe aussi. | **Fait statique + mesure 3.53/3.54** (`exptest353/354`) ; **hypothèse** que le planificateur Apple se comporte comme 3.53.0 (non exécuté sur le dylib) |
| 5 | Ajustements nécessaires du côté base piégée (sans reprepare) | (a) **Noms de colonnes FTS5 courts** (1–2 lettres : `a..z,_`, `aa..fz`) : la chaîne SQL du `CREATE TABLE ... AS SELECT` passe de 973 o (copie `zSql` en bac XZone 1024, **entre `out` et l'`aOp`**) à 697 o (bac 768) → `out` devient voisin de l'`aOp` (`req=1000`). (b) **2e `MATCH` sans colset** (`ft MATCH 'apple'`, `pColset=0` → `fts5PoslistCallback`, pas d'amplification) : il déclenche quand même bind+step du `pIdxSelect` empoisonné mais **ne produit pas de 2e débordement** (l'ancien 2e `MATCH` avec colset écrasait un autre `aOp` vivant → `rc=5`). | **Mesuré** (labo) |
| 6 | Verdict | La trame Issue 4 généralisée **est portable sur la géométrie Apple 27.3** et y exécute un programme VDBE forgé (opcodes Apple) dans le `pIdxSelect` en cache, sans reprepare, avec effet SQL visible (`pwn` 3→2 lignes). **Limites inchangées** : `aVar[0].db` exige une adresse lisible connue (`0x600000000000` : `mmap` fixe du harnais ; sur iPhone, aucune fuite de ce type aujourd'hui), XZone simulé mono-thread, pas de test iPhone, pas de source Apple. | — |

---

## 1. Méthode et builds

- **Statique** : `/tmp/nb/ios/libsqlite3.dylib` (sha256 vérifié), capstone 5.0.7 + LIEF 1.0.0
  (`/tmp/nb-ios-venv/bin/python`), `tools/static_check.py` (**15 ok**, exit 0).
- **Sources de comparaison** : amalgames vanilla SQLite **3.53.0**, **3.54.0** (octobre,
  `smimask`) et **3.55.0** dans `/tmp/nb-sq` (`build.sh` les télécharge si absents).
- **Labo 3.53.0 patché** (`tools/patch_ap.py` → `$WORK/sqlite3_ap.c`), options proches
  d'Apple (`FTS5/FTS3/FTS4/RTREE/DBSTAT/BYTECODE/STMT_SCANSTATUS/…`, `-DSQLITE_THREADSAFE=0`,
  `SQLITE_DQS=3`, `MAX_PAGE_SIZE=65536`) :
  1. `SQLITE_MALLOC/REALLOC/FREE/MALLOCSIZE` → `nb_malloc/nb_realloc/nb_free/nb_size`
     (`tools/xz_sim.c`, XZone simulé, `nb_size` = taille demandée comme issue4-gen) ;
  2. `growOpArray` : `pParse->szOpAlloc = nb_blocksize(pNew)` (taille de bloc XZone = Apple
     `zone->size`, repli `sqlite3DbMallocSize` pour les slots lookaside) → `nOpAlloc = 1024/40
     = 25`, `MakeReady` (`x.nFree = ROUNDDOWN8(szOpAlloc - 40*nOp)`) → `nFree = 304`,
     `aVar = aOp+0x380`, `apCsr = aOp+0x368` (même sans modifier `MakeReady`) ;
  3. `struct sqlite3_value` (Mem) + 8 o de queue → `sizeof(Mem)=64` (offsets inchangés) ;
  4. `nb_realloc` copie `min(bloc_ancien, bloc_nouveau)` comme le `realloc` de zone Apple
     (cf. §5 incident 2) ;
  5. traces `NBREADY` (offsets `aVar/apCsr` dans le bloc, `sizeof Mem/Op`), `NBEXEC`,
     `NBOP` (bloc `nb_apple_aop`), `NBSEEK` (pre/post), `NBBIND`, `NBEXP`, `NBHALT`,
     `NBCLEAR`, `[T4]/[T34]` + `nb_report_overflow` (fin de `fts5SegiterPoslist`).
- **Binaire** : `$WORK/sim_ap` (`tools/sim_ap.c`, copie de `sim_i4.c`), `-DNDEBUG -no-pie`,
  `VACUUM main INTO` sur base ouverte READONLY, `mmap` fixe zéro à `0x600000000000` pour
  `aVar[0].db` (`[db+0x338]` lu à la finalisation, vaut 0).
- **Sondes expmask** : `tools/exptest.c` compilé avec 3.53.0 (`exptest353`) et 3.54.0
  (`exptest354`) : même schéma `idx(segid, term, pgno, PRIMARY KEY(segid,term)) WITHOUT
  ROWID`, même SQL que `pIdxSelect`, `SQLITE_PREPARE_PERSISTENT|NO_VTAB`.
- **Rejeu** : `sh run_all.sh` → **exit 0** : `logs/static_check.txt` 15 ok ; `logs/run_all.txt`
  **117 ok, 0 FAIL** (`logs/run_all.txt`), logs de run `logs/{int2,int4,halt,naive}_sim.txt`.
- Aucun test sur appareil.

---

## 2. Faits statiques (dylib 27.3)

| Vérification | Preuve | Statut |
| --- | --- | --- |
| Version / date | chaînes `3.54.0` et `2026-04-09 12:25:13 8fa8248e303219400c646a885e36dfc52eae33d83f4412e3f369b2be5373aapl` (même jour que 3.53.0 ; 3.54.0 d'octobre porte `2026-10-09`). | Fait |
| `sqlite3_bind_int64` = `0x19e7e6448` | appelle `vdbeUnbind` (`bl 0x19e7e3854`) **avant toute lecture de l'ancien Mem** ; puis `ldr x8,[x19,#0x80]` (`aVar`), `add x0,x8,x21,lsl #6` (`Mem` 64), `ldrh w8,[x0,#0x14]` (`flags`), `str x20,[x0]`, `mov w8,#4`, `strh w8,[x0,#0x14]` (`u.i`, `MEM_Int`). Aucune comparaison ancienne valeur. | Fait |
| `vdbeUnbind` = `0x19e7e3854` | `ldr w9,[x19,#0x174]` (`expmask`) ; si le bit du paramètre est posé : `ldrh w8,[x19,#0x10c]` / `and w8,w8,#0xfffc` / `orr w8,w8,#1` / `strh w8,[x19,#0x10c]` → **expired=1 inconditionnel** ; aucune lecture du Mem entre `expmask` et l'expiration. | Fait |
| `Vdbe` sans `smimask` | `ClearObject` (`0x19e806648`) lit `pProgram` à `[x19,#0x178]`, juste après `expmask` `+0x174` (en 3.54.0 d'octobre : `smimask` +0x178, `pProgram` +0x180). | Fait |
| `releaseMemArray` | lit `Mem.db` (`[x22,#0x18]`) puis `[x8,#0x338]` (`pnBytesFreed`) : `aVar[0].db` doit rester une adresse lisible. | Fait |
| Numéros d'opcodes | Apple = 3.53.0 : `Integer 73`, `ResultRow 86`, `Halt 72` (3.54.0 d'octobre : 72/85/71). | Fait (source + labo) |

### Sondes `exptest` (même SQL que `pIdxSelect`, `PERSISTENT|NO_VTAB`)

| Version | `expmask` | `nOp/nVar/nMem/nCursor` | bind 1 | `step1` | après reset | rebind même valeur | `step2` |
| --- | ---: | --- | --- | --- | --- | --- | --- |
| **3.53.0** (génération Apple 27.3) | **0** | 18 / 2 / 7 / 3 | `expired=0` | rc=100 col=7 | expmask=0 expired=0 | `expired=0` | rc=100 col=7 |
| **3.54.0** (oct., RSI/`smimask`) | **0x1** | 18 / 2 / 7 / 3 | **`expired=1`** | rc=100 col=7 | expmask=0x1 expired=0 | `expired=0` | rc=100 col=7 |

Lecture : en 3.53.0 aucune variable n'est marquée → **aucun reprepare** ; en 3.54.0 le
premier bind expire (RSI, `sm1=0 != sm2=1`) → reprepare (c'est ce que voyait `issue4-gen`),
et le 2e bind n'expire que parce que l'ancien `aVar[0]` est déjà `MEM_Int 1` (d'où le besoin
de forger `aVar[0]` dans le labo 3.54). Sur Apple/3.53, `expmask=0` est l'hypothèse la plus
cohérente (même génération, même code `vdbeUnbind`, pas de `smimask`) ; **elle n'est pas
mesurée dans le dylib** (voir §6).

---

## 3. Modèle de trame (`tools/apple_model.py`)

Différences avec `agents/issue4-gen/tools/model.py` (vanilla 3.54.0, S=2024) :

| Élément | issue4-gen (3.54.0) | **apple-frame (Apple 27.3 / 3.53.0)** |
| --- | --- | --- |
| `S` | 2024 o (1024 `out` + 1000 `aOp`) | **2048 o** (1024 `out` + 1024 = tout le bloc) |
| Opcodes forgés | 72 / 85 / 71 | **73 / 86 / 72** (`Integer`, `ResultRow`, `Halt`) |
| `Mem` | 56 o | **64 o** (queue +0x38 nulle) |
| `apCsr` dans le bloc | 864..887 | **872..895** |
| `aVar[0]` / `aVar[1]` | 888..943 / 944..999 | **896..959 / 960..1023** |
| `nCol` / colset | 128 / 120 colonnes | **160** / 98 (`int2`,`int4`), 90 (`halt`), 79 (`naive`) |
| Poslist d'entrée | 792 o | **809 o** (feuille 824 o, `szLeaf=823`) |
| `a` (entrée A) / `v0` (entrée C) | 7 / 124 | **4 / 133** (int4 : 2/133 ; halt : 8/133 ; naive : 4/138) |
| Remplissage slots 3..17 | `[05 ff×9]` | identique (`p4type=-1`) |
| Slots libres 18..21 | — | zone 720..871 laissée en cycles `[05 ff×9]` (non exécutés, `nOp=18` → non libérés) |

Structure de `S` (identique pour les 4 variantes) :

| Région de `S` | Offsets | Contenu |
| --- | --- | --- |
| `P` | 0..1023 | 102 cycles `[05 ff×9]` (w 0→3→0), 3 pads `0x02`, saut 1 o vers `a` (`a+2`) |
| `A` (T[0..119]) | 1024..1143 | 3 slots `VdbeOp` forgés (120 o) ; `halt` : slot 0 `Halt`, slots 1..2 = `0x02`×80 |
| `B` (T[120..871]) | 1144..1895 | 752 o : **75 cycles** `[05 ff×9]` (a_end=0, pas de steer) + saut **2 o** `[0x81, 0x07]` (v0=133 ; `naive` `[0x81,0x0c]`) vers `v0` |
| `C` (T[872..1023]) | 1896..2047 | `apCsr[0..2]=0` (24 o) ; `aVar[0]` 64 o (`u.i=1`, `flags=MENT_Int=4`, `db=0x600000000000`, `szMalloc=0`, `zMalloc=0`, `xDel=0`, queue 0 ; `naive` : `u.i=0, flags=0`) ; `aVar[1]` 64 o (`flags=0`, `db=0x600000000000`) |

- Marche `w` (varints de sortie) : `min=0`, `max=133` (138 pour `naive`), fin 26, `1 ∉ C` ;
  l'entrée C descend de `-129` (total) → `v0=133` garde `w ≥ 4` ; 177 varints de 9 o.
- `build_input` + `simulate` (copie exacte de `fts5PoslistOffsetsCallback` 3.53.0) :
  `simulate(inp) == S` pour les 4 trames (vérifié par `analyze.py`).
- Sûreté `freeP4` : `vdbeFreeOpArray` itère `nOp=18` slots ; slots 0..2 `p4type=0`,
  slots 3..17 `p4type=0xFF=-1` (`P4_STATIC`) → `min=-1 > P4_FREE_IF_LE(-7)`.

---

## 4. Base piégée et flux mesuré (labo 3.53.0, XZone simulé)

`tools/gen.py` : `CREATE VIRTUAL TABLE ft USING fts5(<160 noms courts>, detail=column)`,
1 ligne `'apple'`, `ft_data` page 137438953473 = feuille forgée 824 o (poslist 809 o),
puis copie `_vac.db` : vue `pwn` + ligne `sqlite_schema` forgée
`type='table', name='pwn', rootpage=2, sql='CREATE TABLE IF NOT EXISTS pwn AS <SELECT>'`.
`<SELECT>` = `SELECT rowid FROM ft WHERE ft MATCH '{<colset> : apple}' UNION ALL SELECT rowid
FROM ft WHERE ft MATCH 'apple'` (2e bras **sans colset**).

### 4.1 Pourquoi ces deux changements de base ?

1. **Noms courts** : avec les noms `c0..c159` (issue4-gen), le SQL du `CREATE TABLE ... AS
   SELECT` mesure 973 o → sa copie `zSql` (`sqlite3DbStrNdup` dans `sqlite3VdbeSetSql`) est
   un bloc XZone **1024** placé juste après `out` et **avant** l'`aOp` du `pIdxSelect` ; le
   débordement écrasait cette chaîne (`req=976`) au lieu de l'`aOp`. Avec 1–2 lettres, le
   SQL tombe à 697 o (bloc 768) : le bloc 1024 voisin de `out` est l'`aOp` (`req=1000`).
2. **2e `MATCH` sans colset** : `pColset=0` → `fts5PoslistCallback` (copie simple, 809 o ≤
   1024) au lieu de `fts5PoslistOffsetsCallback` (amplification → 2048 o). Le 2e bras
   déclenche quand même `fts5SegIterSeekInit` (bind + `sqlite3_step` du `pIdxSelect`
   corrompu) mais **ne déborde plus** ; avec l'ancien 2e `MATCH` à colset, le 2e débordement
   écrasait un autre `aOp` vivant (`req=1000`) → `VACUUM rc=5`.
   Note : sans colset, le 2e bras matche `'apple'` et rend des lignes (1re ligne de `pwn`
   = 2e bras + 1re ligne = lignes du 1er bras) ; `val=4` (`iPg=2`) supprime les lignes du
   2e bras → `pwn` 3 → 2 lignes (effet SQL visible).

### 4.2 Déroulé mesuré (`logs/int2_sim.txt`, sans les lignes `[T4] cb`)

```text
NBREADY p=… aOp=… aVar=aOp+0x380 apCsr=aOp+0x368 nOp=18 nOpAlloc=25 nMem=7 nVar=2 nCursor=3 sizeofMem=64 sizeofOp=40
NBBIND i=0 expmask=0 expired_before=0 ; NBBIND i=1 expmask=0
NBSEEK pre  … expmask=0 expired=0
NBEXEC (pIdxSelect) → NBSEEK post rc=100 val=2 iPg=1 bDlidx=0        (1er seek normal)
[T34] segiter detail=2 nPos=809 n=2048 cap=1024
XZOVERFLOW rowid=1 out.p=… out.n=1024 nSpace=1024 block=1024 len=1024 write_end=2048 beyond_block=1024 src_head=490000000200000001…
XZREPORT next seq=… alive=1 ptr=out.p+1024 req=1000 block=1024 delta=1024 head=490000000200000001…   (aOp pIdxSelect)
NBBIND i=0/1 expmask=0
NBSEEK pre … (même aOp écrasé) expmask=0 expired=0
NBEXEC (pIdxSelect) → NBOP n=1 slot=0 op=73 p4t=0 p1=2 p2=1 ; NBOP n=2 slot=1 op=86 p4t=0 p1=1 p2=1
NBSEEK post rc=100 val=2 iPg=1 bDlidx=0
NBCLEAR pIdxSelect aVar0db=0x600000000000 nOp=18 nOpAlloc=25 nVar=2 nMem=7
VACUUM main INTO …: rc=0 extended=0
pwn (base compactée) = 3 lignes
```

Aucun `NBEXP`, aucun `NBSAVEPOINT`, aucun `SIMSEGV`. La 2e `MATCH` ne produit qu'un seul
`XZOVERFLOW` au total (celui du 1er bras).

### 4.3 Résultats des 4 variantes + contrôle

| Cas | Trame (`NBOP`) | 2e `NBSEEK post` | `VACUUM` | `pwn` | Log |
| --- | --- | --- | --- | ---: | --- |
| `int2` | slot0 `Integer(73) p1=2 p2=1` ; slot1 `ResultRow(86) p1=1 p2=1` | rc=100 val=2 iPg=1 | rc=0 | 3 | `logs/int2_sim.txt` |
| `int4` | idem `p1=4` | rc=100 val=4 iPg=2 | rc=0 | 2 | `logs/int4_sim.txt` |
| `halt` | slot0 `Halt(72) p1=0 p2=0` | rc=101 val=-1 iPg=1 | rc=0 | 3 | `logs/halt_sim.txt` |
| `naive` | `Integer p1=2` ; `ResultRow` (aVar[0]={u.i=0,flags=0}) | rc=100 val=2 iPg=1 | rc=0 | 3 | `logs/naive_sim.txt` |
| contrôle 3.55.0 | — | — | rejeté `fts5: corruption in table "ft"` rc=1 | — | `logs/run_all.txt` |

- `halt` : `OP_Halt p1=0` → `sqlite3_step` rend `SQLITE_DONE` (101) ; `iPg` reste 1 → même
  effet que la valeur normale.
- `naive` : sur 3.53/Apple `expmask=0`, donc `bind_int64` n'exécute jamais la branche
  d'expiration ; forger `aVar[0]` n'est pas nécessaire (contraste avec issue4-gen 3.54 où
  `naive` → reprepare, 0 opcode forgé).
- `int2`/`int4` : `p4type=0`, `p1/p2` dans les bornes (`nResColumn=1 == p2`), aucun échec.

---

## 5. Échecs et incidents de laboratoire (et corrections)

1. **`SQLITE_MALLOCSIZE` global = taille de bloc** (premier essai) : crash `sqlite3StrICmp`
   ← `sqlite3ColumnIndex` ← `sqlite3AddColumn` pendant le parse du schéma (le handle de
   mémoire par blocs change trop de comportements). **Correction** : garder
   `SQLITE_MALLOCSIZE = nb_size` (requête) et ne mettre la taille de bloc **que** dans
   `growOpArray` (`szOpAlloc = nb_blocksize(pNew)`), exactement comme Apple `Parse+0x40`.
   → `NBREADY` mesure alors `aVar_off=0x380 apCsr_off=0x368 sizeofMem=64` pour `pIdxSelect`.
2. **`nb_realloc` copiait `req` au lieu de la taille de bloc** : l'`aOp` du `CTAS`
   (`CREATE TABLE ... AS SELECT`) grandit 1000 o (bloc 1024, 25 slots) → 2000 o (bloc 2048,
   `nOpAlloc=51` = 51 slots, 2040 o) → 4080 o (bloc 4096) ; la copie de 2000 o perdait le
   **slot 50**, lu ensuite comme opcode `0` = `OP_Savepoint` (`p1=0`, `p4.z=NULL`) → erreur
   `cannot open savepoint - SQL statements in progress` (`VACUUM rc=5`). **Correction** :
   `nb_realloc` copie `min(bloc_ancien, bloc_nouveau)` (le `realloc` de zone Apple copie les
   tailles utilisables). Le slot 50 redevient `OP_String8 p2=17` et `VACUUM rc=0`.
3. **`sqlite3_step` de la 1re `MATCH` avec un seul `MATCH`** (témoin) : `VACUUM rc=0` et
   aucun `XZOVERFLOW` exécuté par un 2e seek → c'est le 2e `MATCH` qui déclenche l'exécution.
4. **Build avec `assert()`** : non testé ici ; en 3.53.0 la macro `fts5BufferSafeAppendVarint`
   contient `assert(nSpace>=n)` qui se déclenche pendant le débordement (release Apple
   `-DNDEBUG`). Le labo est en `-DNDEBUG` comme Apple.
5. **Lookaside** : `pIdxSelect` est préparé `PERSISTENT` → `DisableLookaside` pendant la
   préparation (`fts5IndexPrepareStmt`), donc son `aOp` (req 1000) va au tas/XZone et non
   dans un slot lookaside 1200 : c'est ce qui rend le voisin `req=1000` possible (le reste
   des statements du VACUUM utilise le lookaside).

---

## 6. Hypothèses, limites, reste ouvert

**Hypothèses (non mesurées sur le dylib / l'appareil)**
- `expmask=0` pour le `pIdxSelect` d'Apple 27.3 (comme 3.53.0) : déduit de la date de source
  (2026-04-09), de l'absence de `smimask`/RSI (layout + `bind_int64`/`vdbeUnbind` 3.53) et de
  la sonde 3.53.0. Si le planificateur Apple marquait quand même `segid=?`, alors le
  `vdbeUnbind` Apple (expiration inconditionnelle) provoquerait un **reprepare à chaque
  bind** et le bloc forgé ne serait **jamais exécuté** (comme le `naive` d'issue4-gen).
  C'est le point à trancher en priorité sur le vrai dylib (désassembler
  `sqlite3VdbeSetVarmask`/les appelants du planificateur, ou mesurer sur appareil si la
  directive est levée).
- Géométrie XZone réelle/iOS de BackupAgent2 (`aOp` 1000 → bloc 1024, voisinage `out`) :
  modèle mono-thread, un chunk, sans magazines ; non mesurée sur iPhone.
- Adresse lisible pour `aVar[0].db` : `0x600000000000` est un `mmap` fixe du harnais
  (zone zéro, `[db+0x338]=0`). Sur iPhone, aucune fuite d'adresse lisible n'existe
  aujourd'hui (cf. vague 31) : le verrou reste entier.

**Limites**
- Trame limitée aux opcodes sans `p4` pointeur ici (`Integer`, `ResultRow`, `Halt`) ; slots
  forgés utilisables 0..21 (slot 21 : `nCycle` = `apCsr[0]` doit rester 0 ; slot 22 interdit).
- Pas de test iPhone (`d367d03`), pas de source Apple, pas d'exécution sur le dylib 27.3.
- XZone simulé (pas de threads/magazines) ; adresses de tas différentes de l'appareil.

**Reste ouvert (vague suivante)**
1. Trancher `expmask` du `pIdxSelect` sur Apple 27.3 (statique du planificateur ou mesure
   appareil si autorisée) ; si `expmask != 0`, chercher comment exécuter avant le bind
   suivant ou neutraliser l'expiration.
2. Trouver une adresse lisible connue pour `aVar[0].db` sur 27.3 (ou un moyen de s'en passer :
   `db` seulement lu à la finalisation via `[db+0x338]`).
3. Utiliser les slots 3..21 pour la chaîne JOP existante (20–22 opcodes, `SetCookie` 102,
   `SqlExec` 150, `xLog`/`xSqllog`…) une fois le slide connu (`dyn-read`).

---

## 7. Reproduction et fichiers

```sh
cd Nobreak/agents/apple-frame
sh run_all.sh                 # build + statique + modèle + 4 cas + contrôles, exit 0
# détail d'un cas :
python3 tools/gen.py /tmp/apple-frame/run/x.db /tmp/apple-frame/sq353 --twice
NB_DBG=1 NB_REPORT=1 /tmp/apple-frame/sim_ap run /tmp/apple-frame/run/x.db_vac.db /tmp/apple-frame/run/o.db
printf '.dbconfig defensive off\n.dbconfig writable_schema on\nSELECT count(*) FROM pwn;\n' \
  | /tmp/apple-frame/sq353 /tmp/apple-frame/run/o.db
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | reconstruit `sq353`, `sq355`, `sim_ap`, `exptest353`, `exptest354` (amalgames 3.53/3.54/3.55 + dylib 27.3 si absents) |
| `run_all.sh` | rejeu complet (exit 0) |
| `tools/patch_ap.py` | patch 3.53.0 : XZone, `growOpArray` block-size, Mem 64, traces NB*, `[T4]/[T34]`, rapport de débordement |
| `tools/xz_sim.c`, `tools/xz_sim.h` | modèle XZone (repris d'issue4-gen) + `nb_blocksize`, `nb_apple_aop`, `nb_realloc` copie bloc |
| `tools/sim_ap.c` | driver READONLY + `VACUUM main INTO`, `mmap` fixe `0x600000000000` |
| `tools/apple_model.py` | modèle/trame Apple S=2048 (marche varints, colset, simulateur exact) |
| `tools/gen.py` | générateur base FTS5 160 colonnes (noms courts) + base piégée `_vac.db` |
| `tools/exptest.c` | sonde expmask 3.53/3.54 |
| `tools/static_check.py` | vérifs capstone/LIEF du dylib 27.3 |
| `tools/analyze.py` | 117 vérifications (source, exptest, modèle, 4 cas, contrôle 3.55) |
| `logs/static_check.txt` | 15 ok |
| `logs/run_all.txt` | 117 ok, 0 FAIL |
| `logs/{int2,int4,halt,naive}_sim.txt` | traces filtrées des 4 exécutions |
| `logs/exptest353.txt`, `logs/exptest354.txt` | sorties des sondes |

Non versionné (`/tmp/apple-frame/`) : binaires, `sqlite3_ap.c`, bases, sorties brutes.
