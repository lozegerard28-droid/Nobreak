# memxdel-lab — un `Mem` corrompu de `aColName` (27.3) donne plus que `xDel(Mem.z)` : **libération arbitraire** (`szMalloc`/`zMalloc`), écriture 8 o par lookaside avec faux `sqlite3`, addition par `pnBytesFreed` ; la lecture par nom de colonne reste API C seulement

Sous-agent « memxdel-lab », vague 29, IA 1, 2026-12-28. Périmètre : `Nobreak/agents/memxdel-lab/`
et scratch `/tmp/memxdel-lab/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : labo Linux x86_64 + statique 27.3).

Statut : **laboratoire Linux x86_64, SQLite 3.54.0 vanilla, harnais `-DNDEBUG`** (assertions
comme dans le binaire Apple ; `Mem` vanilla 56 o, `Mem` Apple 27.3 = 64 o, mêmes offsets) et
**statique `libsqlite3.dylib` 27.3** (`9e269802…`). Rien n'est testé sur iPhone ; aucun exploit arm64e.

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Un `Mem` corrompu (tableau `aColName`) donne-t-il quelque chose de plus que `xDel(Mem.z)` (`fn(z)`) ? | **OUI : la branche `szMalloc` non dynamique appelle `sqlite3_free(zMalloc)`** à la libération du tableau → **libération arbitraire** d'une adresse choisie (`flags=MEM_Null`, `szMalloc` ≠ 0, `zMalloc` = cible). Dans le labo, l'allocation suivante de même taille reprend le bloc (C), et une allocation **SQL** le reprend aussi (`SELECT randomblob(62)`). C'est une primitive nouvelle : libérer un objet vivant à adresse connue, puis le réallouer avec un contenu choisi (écrasement d'objet, pas limité aux varints). | **Mesuré** (labo) |
| 2 | La lecture par nom de colonne est-elle visible en SQL ? | **Non.** Un `Mem` falsifié `MEM_Str|MEM_Term` (`z` = adresse choisie, `n` = longueur) est renvoyé tel quel par `sqlite3_column_name` / `sqlite3_column_decltype` (API C), mais **aucun chemin SQL ne lit `aColName`** (`grep aColName` : `SetNumCols`, `SetColName`, `ClearObject`, `columnName`). Pas de canal de fuite SQL par ce biais. | **Mesuré** (labo) + source |
| 3 | `Mem` d'une entrée **≥ 1** du tableau : faut-il un `db` valide dans la charge ? | **Non.** Les deux boucles de libération lisent `db = aColName[0].db` **une seule fois, avant la boucle**, et ne relisent jamais le champ `db` (+0x18) des entrées suivantes : une entrée ≥ 1 avec `szMalloc`/`zMalloc` est libérée avec le `db` (valide) de l'entrée 0. Labo : entrée 1 avec `db=0` → `free(zMalloc)` OK. | **Mesuré** (labo) + statique |
| 4 | Et si l'overflow touche l'entrée 0 (`db` réécrit) ? | Le `db` de l'entrée 0 sert à tout le tableau : il faut y mettre soit le vrai `db`, soit un **faux `sqlite3`** (tampon de 2 Kio tout à zéro suffit : lookaside vide, `pnBytesFreed` NULL → `free(zMalloc)`). Piège : si le faux `db` a un lookaside vide, les `zMalloc` de lookaside des autres entrées (noms de colonnes : 128 o dans le lookaside par défaut) partent dans `free()` glibc → `free(): invalid pointer` (mesuré). | **Mesuré** (labo) |
| 5 | Un faux `db` donne-t-il autre chose ? | Oui, deux variantes de `sqlite3DbNNFreeNN(db, zMalloc)` avec un faux `db` contrôlé : (a) `pnBytesFreed` ≠ NULL → `*pnBytesFreed += size` (**addition 32 bits** à une adresse choisie, taille = `xSize(zMalloc)`) ; (b) `pStart ≤ zMalloc < pEnd` (bornes du faux `db`) → **`*(u64*)zMalloc = db->lookaside.pFree`** (écriture de 8 octets choisis à l'adresse `zMalloc`, puis `pFree = zMalloc`). Les deux exigent un faux `db` à adresse connue et contrôlée. | **Mesuré** (labo) + statique |
| 6 | `MEM_Agg` ? | `flags=MEM_Agg`, `u.pDef` = faux `FuncDef` → `xFinalize(&ctx)` (`blraaz` sur 27.3) : `x0 = &ctx` (pile), `ctx.pMem` = notre `Mem`, `ctx.pFunc` = notre faux `FuncDef`. **Pas un appel `fn(pointeur choisi)`** ; aucun usage trouvé qui vaille mieux que `fn(z)`/`free(z)`. | **Mesuré** (labo) + statique |
| 7 | Atteignable avec `17ca6256` (overflow de 57 o dans un `aColName`, vague 28) ? | **Oui en principe** : sur 27.3 `Mem` = 64 o et 57 o couvrent les offsets 0..0x38 = `u`, `z`, `n`, `flags`, `enc`, `eSubtype`, `db`, `szMalloc`, `uTemp`, `zMalloc`, `xDel`, octet Apple 56 — tous les champs du chemin `zMalloc`. Charge : `flags=MEM_Null` (0x01), `szMalloc` ≠ 0, `zMalloc` = cible, `db` = 0 (entrée ≥ 1) ou vrai/faux `db` (entrée 0), octet 56 = 0. Reste la **géométrie** `out` (512 o) → `aColName` (640 o) : sibling `acolname-lab`. | **Hypothèse** (statique + labo) |
| 8 | Atteignable avec nos écritures `SetCookie` ? | Il faudrait l'adresse d'un `Mem` d'un `Vdbe` qui sera finalisé (non fournie par les fuites actuelles : `bytecode()` donne un `Fts5Table*`, `dyn-read` lit une adresse connue). L'overflow `17ca6256` s'il atteint `aColName` évite ce besoin. | **Hypothèse** |
| 9 | Verdict pour la chaîne | **Nouvelle primitive : libération arbitraire d'un bloc vivant (adresse connue) puis réallocation à contenu choisi** — utile pour écraser un objet (ex. `Fts5Table`/`Fts5Config`/`Vdbe`) sans les contraintes d'octets des varints. Les variantes `pnBytesFreed` / lookaside = addition 32 bits / écriture 8 o, **pas mieux** que l'écriture 4/8 o `SetCookie` déjà acquise. **Toujours pas d'exécution de code, pas de contournement de signature, pas d'écriture root à contenu choisi, pas de persistance.** | — |

---

## 1. Méthode et environnement

- **Binaire 27.3** : `/tmp/nb/ios/libsqlite3.dylib`, sha256
  `9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base image `0x19e790000`,
  source 3.54.0 `aapl` (09/04/2026).
- **Outils** : `/tmp/nb-ios-venv/bin/python` (capstone 5.0.7 + LIEF 1.0.0),
  `agents/ios-sqlite/tools/disasm_libsqlite.py` (classe `Image`), `tools/check_273.py`
  (60 vérifications statiques).
- **Labo** : amalgame vanilla `/tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c` inclus dans
  `tools/memtest.c` (mêmes options qu'Apple : FTS3/4/5, `ENABLE_COLUMN_METADATA` → `COLNAME_N=5`,
  `RTREE`, `DBSTAT`, `BYTECODE_VTAB`, `STMT_SCANSTATUS`, `DQS=3`, `MAX_PAGE_SIZE=65536`,
  `THREADSAFE=0`, **`-DNDEBUG`** : les `assert()` de `releaseMemArray`/`sqlite3VdbeMemRelease`
  seraient actifs sinon). `Mem` vanilla = 56 o ; `Mem` Apple 27.3 = 64 o (mêmes offsets,
  cf. `agents/memxdel-273/RAPPORT.md`).
- **Harnais `memtest`** (un mode par expérience, `tools/memtest.c`) : `layout`, `read`, `xdel`,
  `zmalloc`, `zmalloc_db0`, `zmalloc_sql`, `zmalloc_fakedb`, `pnbytes`, `lookaside_write`, `agg`,
  `dbg`. Il inclut `sqlite3.c` dans l'unité de compilation pour accéder aux internes
  (`Vdbe *p = (Vdbe *)stmt`, `p->aColName`, `Mem`, `FuncDef`, `offsetof(sqlite3, …)`).
- Rejeu : `sh run_all.sh` → **exit 0** (« ALL OK », 12 étapes + 60 vérifs statiques),
  sortie `logs/run_all.txt`.

---

## 2. Faits mesurés (labo Linux x86_64, SQLite 3.54.0 vanilla, `-DNDEBUG`)

### 2.1 `layout` : `Mem` 56 o, `aColName` = `nResColumn × 5` `Mem`

```
sizeof(Mem)=56
off z=8 n=16 flags=20 enc=22 eSubtype=23 db=24 szMalloc=32 uTemp=36 zMalloc=40 xDel=48
MEM_Null=0x1 MEM_Str=0x2 MEM_Term=0x200 MEM_Dyn=0x1000 MEM_Agg=0x8000
COLNAME_N=5, nResColumn=2 nResAlloc=2, aColName=10 Mem
colname[0] flags=0x202 (MEM_Str|MEM_Term) n=1 szMalloc=128 z="1"   (nom de colonne : slot lookaside)
colname[1] flags=0x202 n=1 szMalloc=128 z="2"
colname[2..9] flags=0x1 (MEM_Null) szMalloc=0
```
Les noms de colonnes d'un `SELECT 1,2` sont dans des `zMalloc` de **lookaside** (`szMalloc=128`).

### 2.2 (a) `read` — `Mem` falsifié `MEM_Str|MEM_Term`

`aColName[0]` : `flags=MEM_Str|MEM_Term` (0x202), `enc=SQLITE_UTF8`, `n=strlen`, `z=g_secret`,
`szMalloc=0`, `xDel=0`.
```
colname0_ptr=0x… secret_ptr=0x… eq=1 str=SECRET-0123456789-ABCDEF
colname1_untouched=2
step_rc=100   name_after_step_eq=1
decltype0=DECLT      (slot useType=1 : aColName[0 + 1*nResAlloc] falsifié de même)
```
→ `sqlite3_column_name` / `sqlite3_column_decltype` renvoient le pointeur choisi, sans copie ;
`step`/`reset` ne touchent pas `aColName`. **Aucun appelant SQL** (source : `grep aColName` =
`sqlite3VdbeSetNumCols` 0x19e7bdc74, `sqlite3VdbeSetColName`, `sqlite3VdbeClearObject`
0x19e806648, `columnName`).

### 2.3 (b) `xdel` — `MEM_Dyn` + sonde

`flags=MEM_Dyn`, `z=g_arg`, `xDel=probe_xdel`, `db=db` (entrée 0 : le `db` de l'entrée 0 est lu
en tête de boucle).
```
step_rc=100 calls_after_step=0
reset_rc=0  calls_after_reset=0
calls_after_finalize=1 arg_ok=1
```
→ `xDel(z)` est appelé **une fois, à `sqlite3_finalize`**, avec `x0 = z` exact. (Sur 27.3 :
`blraaz x8` à 0x19e845a48, clé IA mod 0 → slots `paci0` portables, cf. `memxdel-273`.)

### 2.4 (c) `zmalloc` — `MEM_Null` + `szMalloc=64` + `zMalloc=victim`

`aColName[1]` (entrée ≥ 1) : `flags=MEM_Null` (0x1 → pas `MEM_Agg|MEM_Dyn`), `szMalloc=64`,
`zMalloc=victim` (`sqlite3_malloc(64)` rempli de `'V'`), `db=db`.
```
victim=0x…            (0x…eb8)
alloc_before_finalize_same=0
same_after_finalize=1
victim_byte0=0x50     ('P' écrit par l'allocation suivante)
```
→ à `sqlite3_finalize`, `sqlite3DbNNFreeNN(db, zMalloc)` **libère `victim`** (pas de
`xDel`), puis la première allocation de même taille (64 o) **reprend le bloc** et l'écrit.

### 2.5 (c-entrée ≥ 1) `zmalloc_db0` — le champ `db` de l'entrée n'est pas lu

`aColName[1]` : `db = NULL`, `flags=MEM_Null`, `szMalloc=64`, `zMalloc=victim` ; entrée 0 intacte.
```
same_after_finalize=1
victim_byte0=0x50
```
→ la libération utilise le `db` de `aColName[0]` (valide) ; la charge n'a pas besoin de `db`
pour une entrée ≥ 1. (Statique 27.3 : les boucles de `SetNumCols` et `ClearObject` ne lisent
jamais `[entry+0x18]` ; vérification `G` de `check_273.py`.)

### 2.6 (c-SQL) `zmalloc_sql` — la réallocation peut venir d'une requête SQL

Après `sqlite3_finalize` (qui libère `victim`), exécution de `SELECT randomblob(62)` :
```
victim32_before=0x56 ('V')
step2_rc=100 victim32_after=0x…   (aléatoire, ≠ 0x56 à chaque run)
```
→ l'allocation SQL de la valeur (62 o + en-tête = même classe 64 o) **reprend le bloc libéré**
et l'écrit. La libération arbitraire est donc « encaissable » par une requête, sans appel C.

### 2.7 (c2) `zmalloc_fakedb` — `db` = faux `sqlite3` (tampon de 2 Kio à zéro)

Toutes les entrées du tableau sont blanchies (sinon voir §4) ; entrée 0 :
`db=(sqlite3*)fake` (zéros), `flags=MEM_Null`, `szMalloc=64`, `zMalloc=victim`.
```
same_after_finalize=1
victim_byte0=0x50
```
→ un `db` factice **tout à zéro** suffit (`lookaside.pEnd=0`, `pnBytesFreed=NULL` → `xFree
(victim)`), donc la charge n'a pas besoin de connaître le vrai `sqlite3*` si l'overflow peut
écrire un pointeur vers un tampon contrôlé. (`dbg` : appel direct
`sqlite3DbNNFreeNN(fake, victim)` → `same_after=1`.)

### 2.8 (c3) `pnbytes` — faux `db` + `pnBytesFreed` : `*pnBytesFreed += size`

`fake + offsetof(sqlite3, pnBytesFreed)` pointe sur un compteur ; entrée 0 comme en §2.7.
```
counter_before=0
counter_after=64
```
→ `measureAllocationSize` fait `*pnBytesFreed += sqlite3DbMallocSize(db, p)` (ici 64) :
**addition 32 bits** à une adresse choisie (lue par `xSize` sur le bloc `zMalloc`, qui doit être
un vrai bloc). Sur 27.3 : `0x19e8321a0` (`ldr w9,[x8]; add w9,w9,w0; str w9,[x8]`).

### 2.9 (c4) `lookaside_write` — faux `db` + lookaside : `*(u64*)cible = pFree`

`fake` : `lookaside.pEnd = ~0`, `pMiddle = ~0`, `pStart = 0`, `pFree = 0x1122334455667788` ;
entrée 0 : `zMalloc = target` (tampon `0xaa…`).
```
target_before=0xaaaaaaaaaaaaaaaa
target_after=0x1122334455667788 expected=0x1122334455667788 match=1
```
→ dans `sqlite3DbNNFreeNN`, la branche lookaside fait `pBuf->pNext = db->lookaside.pFree`
(c'est-à-dire **`*(u64*)zMalloc = valeur choisie`**) puis `db->lookaside.pFree = zMalloc`.
Écriture de 8 octets à une adresse choisie, avec un faux `db` contrôlé.

### 2.10 (d) `agg` — `MEM_Agg` + faux `FuncDef` : `xFinalize(&ctx)`

`aColName[0]` : `flags=MEM_Agg`, `u.pDef=&def` (`def.xFinalize=probe_fin`), `z=g_arg`.
```
calls=1 ctx=0x7ffe… (pile) ctx_eq_mem=0 ctx_pmem_eq_mem=1 ctx_pfunc_eq_def=1
```
→ `xFinalize(&ctx)` est appelé une fois à la finalisation ; `x0 = &ctx` (pile), `ctx.pMem` =
notre `Mem`, `ctx.pFunc` = notre faux `FuncDef`. Sur 27.3 : `0x19e8459d8 ldr x8,[x8,#0x20]`
(`pDef->xFinalize`), `0x19e8459dc add x0, sp, #0x40`, `0x19e8459e0 blraaz x8`. **Pas de `fn(arg
choisi)`** ici.

---

## 3. Statique 27.3 (`tools/check_273.py`, 60 vérifications OK)

| Chemin | Adresses / preuves |
| --- | --- |
| `sqlite3VdbeSetNumCols` **0x19e7bdc74** | boucle `aColName` pas 0x40 ; `0x19e7bdcb4 ldr x23,[x22,#0x18]` = `db` de l'entrée 0 ; `0x19e7bdd0c tst w8,w25` (0x9000) → `0x19e7bdcf4 bl 0x19e845920` ; sinon `0x19e7bdd14 ldr w8,[x22,#0x20]` (szMalloc) → `0x19e7bdd1c ldr x1,[x22,#0x28]` (zMalloc), `0x19e7bdd20 mov x0,x23`, `0x19e7bdd24 bl 0x19e842d68` (`sqlite3DbNNFreeNN`) ; `str wzr,[x22,#0x20]` |
| `sqlite3VdbeClearObject` **0x19e806648** (finalisation) | `0x19e80666c ldr x21,[x0,#0x98]` (aColName) ; `0x19e806674 ldrh w8,[x19,#0x106]` (nResAlloc) ; `0x19e806684 ldr x22,[x21,#0x18]` (db entrée 0) ; boucle `0x19e8066d8..0x19e8066fc` : `tst w8,w24` (0x9000) → `bl 0x19e845920` ; sinon `ldr x1,[x21,#0x28]`, `mov x0,x22`, `bl 0x19e842d68` ; `0x19e806700..0x19e806708` : libère le tableau avec `Vdbe->db` |
| `sqlite3VdbeMemRelease` **0x19e845920** | `0x19e84593c tst w8,w9` (0x9000) → `bl 0x19e845974` ; puis `0x19e84594c ldr w8,[x19,#0x20]` (szMalloc) → `0x19e845954 ldr x0,[x19,#0x18]` (Mem.db), `0x19e845958 ldr x1,[x19,#0x28]`, `0x19e84595c bl 0x19e83206c` (`sqlite3DbFreeNN`, accepte `db==0` : `cbz x0`) ; `0x19e845960 str wzr,[x19,#0x20]`, `str xzr,[x19,#8]` |
| helper de libération **0x19e845974** | agg : `0x19e8459d8 ldr x8,[x8,#0x20]`, `0x19e8459dc add x0,sp,#0x40`, `0x19e8459e0 blraaz x8` ; `MEM_Dyn` : `0x19e845a10 tbz #0xc`, `0x19e845a18 ldr x8,[x19,#0x30]`, `0x19e845a44 ldr x0,[x19,#8]`, **`0x19e845a48 blraaz x8`** ; `0x19e845a50 strh w8,[x19,#0x14]` (= MEM_Null) |
| `sqlite3DbNNFreeNN` **0x19e842d68** | lookaside : `0x19e842d68/74/80` bornes `[db+0x200]` (pEnd), `[+0x1f0]` (pMiddle), `[+0x1f8]` (pStart) ; **lookaside** : `0x19e842da4 ldr x8,[x0,#0x1e8]; 0x19e842da8 str x8,[x1]; 0x19e842dac str x1,[x0,#0x1e8]` (petit) et `0x19e842e70..e78` (`[x0,#0x1d8]`, grand) → `*(u64*)p = pFree` ; `pnBytesFreed` : `0x19e842d8c ldr x8,[x0,#0x338]` → `0x19e842da0 b 0x19e8321a0` ; sinon `0x19e842dbc ldr w8,[x8,#0x1e8]` (`sqlite3Config.bMemstat`, 0x1edec21e8) → `0x19e842e80..e98` : `ldr x2,[x8,#0x218]` (**`xFree` 0x1edec2218**), `braaz x2` |
| `measureAllocationSize` **0x19e8321a0** | `0x19e8321e0 ldr x8,[x8,#0x228]` (`xSize` 0x1edec2228) ; `0x19e8321e8 blraaz x8` ; `0x19e8321ec ldr x8,[x19,#0x338]` ; `0x19e8321f0 ldr w9,[x8]; add w9,w9,w0; str w9,[x8]` → `*pnBytesFreed += size` |
| `sqlite3DbFreeNN` **0x19e83206c** | `cbz x0` (db==0 toléré → `xFree`), `cbz x1`, `ldr x8,[x0,#0x338]` |

Rappels `memxdel-273` utilisés ici : `Mem` = **64 o** en 27.3 (`z=+8, flags=+0x14, db=+0x18,
szMalloc=+0x20, zMalloc=+0x28, xDel=+0x30`, octet Apple `+0x38`), `aColName = (nResColumn×5)<<6`
→ 2 colonnes = 640 o.

---

## 4. Hypothèses, limites, échecs

**Hypothèses (non vérifiées)**
- **H1** : le comportement labo (vanilla 56 o) se transpose à 27.3 (64 o) : mêmes offsets jusqu'à
  `xDel` ; les boucles Apple sont les mêmes (db de l'entrée 0, `tst 0x9000`, `szMalloc → free`) ;
  seul l'octet `+0x38` est en plus (doit être 0 pour le chemin `xDel` direct — il l'est si la
  charge de 57 o le met à 0).
- **H2** : sur 27.3, `free(zMalloc)` → `xFree` (`braaz`, slot signé de `sqlite3Config.m.xFree`) →
  allocateur XZone ; la réutilisation d'un bloc libéré par une allocation SQL de même classe
  dépend de XZone (non modélisé ici ; glibc le montre).
- **H3** : géométrie `out` (512 o) → `aColName` (640 o) sous XZone = sibling `acolname-lab` ;
  rien n'est conclu ici.
- **H4** : charge de 57 o (17ca6256) : `u`(0..7), `z`(8..15), `n`(16..19), `flags`(20..21),
  `enc`(22), `eSubtype`(23), `db`(24..31), `szMalloc`(32..35), `uTemp`(36..39), `zMalloc`(40..47),
  `xDel`(48..55), octet 56 → couvre tout le chemin `zMalloc`. Si l'overflow tombe sur une entrée
  ≥ 1 : `db=0` suffit (§2.5) ; sur l'entrée 0 : il faut un `db` lisible (vrai ou faux tampon zéro).
- **H5** : la libération arbitraire ne sert la chaîne que si l'on connaît l'adresse d'un objet
  vivant à libérer (fuites existantes : `bytecode()` → `Fts5Table*` ; `dyn-read` ; à voir en
  vague suivante quel objet choisir et quelle allocation SQL reprend sa classe).

**Limites**
- Labo x86_64/glibc, vanilla 3.54.0 ; pas de PAC ni d'ASLR dans le harnais ; pas de test iPhone
  (`d367d03`).
- `sqlite3_column_name` est une API C : sans appelant qui lise le nom, aucune fuite SQL (§2.2).
- Le `MEM_Agg` (§2.10) n'a pas été creusé au-delà de la forme de l'appel (`x0 = &ctx`).

**Échecs / pièges rencontrés**
- `-D_GNU_SOURCE` requis pour compiler l'amalgame (`mremap`) — ajouté dans `build.sh`.
- Premier `zmalloc_fakedb` : **`free(): invalid pointer`** (rc=134) — les autres `Mem` de
  `aColName` avaient un `zMalloc` de **lookaside** (128 o, noms « 1 »/« 2 ») ; libéré via le faux
  `db` (lookaside vide) il part dans le `free()` glibc. Corrigé en blanchissant le tableau pour
  l'expérience ; **leçon pour la chaîne** : si `db` faux sur l'entrée 0, les autres entrées ne
  doivent pas avoir de `zMalloc` de lookaside, sinon crash (ou écriture inattendue dans le
  lookaside).
- `zmalloc_sql` : vérifier un octet hors entête tcache (octet 32) — l'octet 0 est écrasé par la
  clé tcache de glibc dès la libération.

---

## 5. Reproduction et fichiers

```sh
cd Nobreak/agents/memxdel-lab
sh build.sh                       # /tmp/memxdel-lab/memtest (amalgame 3.54.0, -DNDEBUG)
/tmp/memxdel-lab/memtest zmalloc  # etc. : layout read xdel zmalloc zmalloc_db0 zmalloc_sql \
                                  #   zmalloc_fakedb pnbytes lookaside_write agg
LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python tools/check_273.py
sh run_all.sh                     # exit 0 : 12 étapes + 60 vérifs statiques (logs/run_all.txt)
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `run_all.sh` | rejeu complet (exit 0, « ALL OK ») |
| `build.sh` | compile `memtest` (`gcc -O0 -g -D_GNU_SOURCE -DNDEBUG`, options Apple-like) |
| `tools/memtest.c` | harnais labo (SQLite 3.54.0 inclus, internes visibles) : 11 modes |
| `tools/check_273.py` | 60 vérifications statiques 27.3 (boucles de libération, helper `xDel`/`xFinalize`, `DbNNFreeNN`, lookaside, `pnBytesFreed`) |
| `logs/run_all.txt` | sortie du rejeu |
| `logs/lab_*.txt` | sorties de chaque mode (`layout`, `read`, `xdel`, `zmalloc`, `zmalloc_db0`, `zmalloc_sql`, `zmalloc_fakedb`, `pnbytes`, `lookaside_write`, `agg`) |
| `logs/check_273.txt` | « checks: 60 ok, 0 FAIL » |

Non versionné (`/tmp/memxdel-lab/`) : `memtest` (binaire), copies de débogage (`sq_dbg.c`,
`memtest_dbg*.c`) — hors dépôt.
