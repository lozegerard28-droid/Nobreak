# db-free-frame — trame Issue 4 sans adresse `db` connue : lectures `Mem.db`, trames alternatives, minimum requis (vague 34)

Sous-agent « db-free-frame », 2 janvier 2027. Périmètre : `Nobreak/agents/db-free-frame/`
et `/tmp/db-free-frame/`. Aucun autre dossier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive `COM.md` `d367d03` : statique + labo Linux x86_64 seulement).

Statut : static 27.3 (capstone/LIEF, `libsqlite3.dylib` sha256 `9e269802…`), labo SQLite
3.53.0 patché « géométrie Apple » + XZone simulé (`sim_dbg`, instrumentation `NB_DBTRACE`),
modèle de trame (`model.py`, `gen.py`). Rejeu `sh run_all.sh` → **exit 0** (`logs/run_all.txt` :
30 « ok » labo/modèle + 25 « ok » statiques, 0 FAIL).

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Combien de fois `Mem.db` est-il **déréférencé** sur le chemin forgé (Apple 27.3) ? | **3 accès, sur 2 Mems distincts.** (a) `sqlite3VdbeMemSetStr` sur **`aVar[1]`** (bind_blob `term<=?`) : lecture `db->aLimit[LENGTH]` **`+0x88`** (0x19e79313c) ; (b) si `nByte > aLimit` : `sqlite3ErrorToParser` inliné, lecture `db->pParse` **`+0x158`** (0x19e793430), et si non nul **écriture** `pParse->rc` (`+0x18`, 0x19e79343c) + `pParse->nErr` (`+0x34`, 0x19e793448) ; si nul → retour 18 sans écriture ; (c) `releaseMemArray` sur `aVar[0..1]` à la finalisation : lecture `db->pnBytesFreed` **`+0x338`** (0x19e8067a8) avec `db` = **`aVar[0].db`**. **`aVar[0].db` n'est jamais lue à `+0x88`/`+0x158`** (bind_int ne déréférence pas) ; **`aVar[1].db` n'est jamais lue à `+0x338`**. | **Fait** (source 3.53.0 + statique 27.3 + labo tracé) |
| 2 | Une trame sans **aucune** adresse `db` valide (db = 0 / invalide / `PROT_NONE`) peut-elle exécuter le programme forgé ? | **NON sur ce chemin.** L'accès (c) est inconditionnel pour `nVar = 2` : `db = aVar[0].db` puis `ldr x8,[x22,#0x338]` ; si `aVar[0].db == 0` → lecture à l'adresse `0x318` (labo) / `0x338` (Apple) → SIGSEGV (l'`assert(db!=0)` est compilé hors NDEBUG). Seule échappatoire : une victime avec `nVar == 0` (`cbz w8,#0x19e806820` saute `releaseMemArray`) ou `aVar == NULL` — **non contrôlable** : la victime est `pIdxSelect` (`nVar=2`, `aVar=aOp+0x380`). | **Mesuré** (labo e2/e3/e5/e6) + statique |
| 3 | Peut-on supprimer (a)+(b) en mettant `aVar[1].db = 0` ? | **Oui au niveau sémantique** (source : `if(pMem->db)` faux → limite constante `0x7ffffffd`, 0x19e793138 → 0x19e7931b8), **mais NON encodable** : les 8 octets nuls font plonger la marche varint de la trame à **−203** → `nCol >= 204` requis ; or l'adjacence `out = aOp−1024` n'existe que pour `nCol <= 168` (vague 33). Labo `nCol=204` : trame valide construite, mais voisin = bloc neuf (`state=fresh`), **0 NBOP**. | **Fait** (modèle + labo e10) |
| 4 | Quelles valeurs `db` sont vraiment requises ? | **Contenu relâché** : (c) exige seulement une adresse **mappée lisible** ; la valeur 8 octets à `+0x338` peut être **nulle ou n'importe quelle valeur non nulle** (page remplie `0x00` → branche ZERO, `0x01` → branche SET ; les deux donnent NBOP 73/86, `VACUUM` rc=0, `pwn` 3). (a)+(b) : soit `aLimit >= nTerm` (page `0x01` : `iLimit=16843009`, **aucune lecture de `pParse`**), soit `pParse == 0` (page zéro : `iLimit=0` → TOOBIG, rc 18 ignoré). Une page de valeurs quelconques (`0xff`) **crashe** : `pParse=0xffff…` → **écriture** `pParse->rc=18`, SIGSEGV à `0x17` (`pParse+0x18`). | **Mesuré** (labo e1/e3/e4/e7/e8/e9) |
| 5 | Le minimum pour la trame actuelle ? | **Une adresse lisible mappée** pour `aVar[0].db` (seule lecture `+0x338`, valeur libre) et, pour `aVar[1].db`, soit la même page avec `aLimit >= nTerm`, soit `pParse = 0` (page zéro). **La page zéro n'est plus strictement nécessaire** (une page `0x01` convient), mais il faut toujours **une adresse connue** : le verrou « adresse lisible encodable à nCol ≤ 168 » de la vague 33 est **inchangé**. | **Fait** |
| 6 | Piste `db = vtab + K` (pointeur fuité `Fts5Table*`) ? | **Hypothèse, non démontrée.** `vtab` est un pointeur de tas (classe 80, dans un chunk tiny 16 Kio : `vtab+0x338` tombe dans le chunk mappé) → conviendrait pour `aVar[0].db` (n'importe quelle valeur à `+0x338`). Mais : (i) il est ASLR-aléatoire par processus → la trame devrait être **assemblée dynamiquement** en SQL depuis le leak (labo `dyn-payload` d'une autre vague seulement, pas refait ici) ; (ii) les octets d'un pointeur aléatoire forment rarement une trame valide à nCol ≤ 168 : échantillon 20 000/famille → `0x600000000000+` 16-alignés **0** encodable, tas `0x0000010…` 256-alignés **588 (2,94 %)**, dsc `0x180000000…` **2 (0,01 %)** ; (iii) `aVar[1].db = vtab` lirait `[vtab+0x88]`/`[vtab+0x158]` inconnus (risque d'écriture `pParse`). | **Hypothèse motivée** (modèle + échantillonnage) |
| 7 | Autre instruction interne FTS5 / autre `pIdxSelect` sans lecture `Mem.db` ? | **Non trouvé.** Les 3 accès sont dans du code générique (`sqlite3VdbeMemSetStr`, `releaseMemArray`) ; seul un Vdbe sans variable (`nVar=0`) ou sans `aVar` les éviterait, et `pIdxSelect` a `nVar=2` d'après son SQL (`segid=? AND term<=?`). Changer `p1/p2/p3` de la trame ne change pas ces accès (ils ont lieu avant/après l'exécution du programme forgé, dans l'appelant FTS5 et la finalisation). | **Fait** (source + statique + labo) |

---

## 1. Méthode

- **Statique 27.3** : `/tmp/nb/ios/libsqlite3.dylib` (sha256 `9e269802…`, identique en 27.3.1) ;
  capstone 5.0.7 + LIEF 1.0.0 (`/tmp/nb-ios-venv/bin/python`) ; `tools/check_static.py`
  (25 instructions, `logs/static_check.txt`).
- **Labo** : amalgame SQLite **3.53.0** (même génération de source que le fork Apple 27.3,
  opcodes 73/86/72) patché par `tools/patch_ap.py` (repris d'`issue4-ncol` : `Mem` 64 o,
  `growOpArray` taille de bloc réelle, XZone simulé, traces `NB_DBG`/`NB_REPORT`), puis
  `tools/patch_dbg.py` (instrumentation `NB_DBTRACE` : `NBSETSTR`, `NBSETSTR_ILIMIT`,
  `NBERRTOPARSER`, `NBRELMEM`/`NBRELMEM_PN`/`NBRELMEM_SET`/`NBRELMEM_ZERO`, `NBVMREL`,
  `NBVMCLEAR`, `NBSETINT`, `NBTOOBIG`). Deux binaires : `sim_enc` (non instrumenté) et
  `sim_dbg` (instrumenté), tous deux `-DNDEBUG -no-pie -rdynamic`.
- **Harnais `sim_enc.c`** (repris, étendu) : `NB_FAKE_ADDR` mappe une page à une adresse
  fixe avec `PROT_READ` zéro par défaut ; ajouts : `NB_FAKE_PROT=none|read|rw`,
  `NB_FAKE_FILL=0xNN` (remplit la page puis `mprotect`), **`NB_FAKE_ADDR1`** +
  `NB_FAKE_PROT1`/`NB_FAKE_FILL1` (2ᵉ page : `aVar[0].db` et `aVar[1].db` distincts).
- **Modèle** (`tools/model.py`, `tools/gen.py`, repris d'`issue4-ncol`) : trame `S=2048`
  (P 1024 + T 1024), `VdbeOp` 40, `Mem` 64, `aVar[0]` à `T[896..959]`, `aVar[1]` à
  `T[960..1023]`, `.db` à `Mem+0x18` ; extension `db1`/`--db1` pour donner à `aVar[1].db`
  une valeur propre. `tail_stats(db, db1=…)` calcule la marche varint de la queue
  (`apCsr` 24 + `aVar[0]` 64 + `aVar[1]` 64), `min_ncol`, `delta_need`.
- **Rejeu** : `sh run_all.sh` → **exit 0** ; `tools/analyze.py` : 30 « ok » (modèle + 10 runs)
  + 25 « ok » statiques, 0 FAIL ; logs filtrés `logs/e1_ctrl_ro_zero.log` …
  `logs/e10_db1zero_204.log`, `logs/static_check.txt`, `logs/random_pointers.txt`.

## 2. Faits : les accès `Mem.db` sur 27.3 (statique)

Offsets Apple `Mem` (64 o) : `flags +0x14`, `db +0x18` ; `sqlite3` : `aLimit[LENGTH] +0x88`,
`pParse +0x158`, `pnBytesFreed +0x338` (déjà établis par `agents/dbaddr-273`, reconfirmés ici
par les instructions exactes).

### 2.1 `sqlite3VdbeMemSetStr` (`0x19e793110`)

| Adresse | Instruction | Rôle |
| --- | --- | --- |
| 0x19e793134 | `ldr x22, [x19, #0x18]` | `db = pMem->db` (ici **`aVar[1]`**, bind_blob du 2ᵉ paramètre `term<=?`) |
| 0x19e793138 | `cbz x22, #0x19e7931b8` | `db == NULL` → **pas de déréférence**, limite constante `0x7ffffffd` (0x19e7931b8 `mov w24,#0xfffd` ; 0x19e7931bc `movk w24,#0x7fff,lsl#16`) |
| 0x19e79313c | `ldrsw x24, [x22, #0x88]` | **lecture** `db->aLimit[LENGTH]` |
| 0x19e793164 | `cmp x21, x24` / `b.le #0x19e7931f8` | `nByte <= aLimit` → stockage normal, pas d'autre accès `db` |

### 2.2 Branche TOOBIG (`nByte > aLimit`, `sqlite3ErrorToParser` inliné)

| Adresse | Instruction | Rôle |
| --- | --- | --- |
| 0x19e793428 | `ldr x8, [x19, #0x18]` | `pMem->db` |
| 0x19e79342c | `cbz x8, #0x19e793460` | `db == 0` → retour 18, pas de `pParse` |
| 0x19e793430 | `ldr x8, [x8, #0x158]` | **lecture** `db->pParse` |
| 0x19e793438 | `cbz x8, #0x19e7934b4` | `pParse == 0` → retour 18 (`w0=0x12`), **sans écriture** |
| 0x19e79343c | `str w0, [x8, #0x18]` | **écriture** `pParse->rc = 18` |
| 0x19e793448 | `str w9, [x8, #0x34]` | **écriture** `pParse->nErr++` |

### 2.3 `releaseMemArray` (inliné dans `sqlite3VdbeClearObject`)

| Adresse | Instruction | Rôle |
| --- | --- | --- |
| 0x19e80678c | `ldr x21, [x19, #0x80]` | `p->aVar` |
| 0x19e806790 | `cbz x21, #0x19e806820` | `aVar == NULL` → saute |
| 0x19e806794 | `ldr w8, [x19, #0x20]` | `p->nVar` |
| 0x19e806798 | `cbz w8, #0x19e806820` | **`N == 0` → saute (aucune lecture `db`)** |
| 0x19e8067a4 | `ldr x22, [x21, #0x18]` | `db = aVar[0].db` |
| 0x19e8067a8 | `ldr x8, [x22, #0x338]` | **lecture** `db->pnBytesFreed` (inconditionnelle) |
| 0x19e8067ac | `cbnz x8, #0x19e8067c4` | non nul → boucle « `szMalloc` seul » (0x19e8067c4 `ldr w8,[x21,#0x20]` ; `cbz` → itère) |
| 0x19e8067b8 | `add x21, x21, #0x40` | pas de `Mem` = 64 o (Apple) |
| 0x19e8067c8 | `cbz w8, #0x19e8067b8` | `szMalloc == 0` → pas d'usage de `db` (sinon `sqlite3DbFree(db, zMalloc)`) |
| 0x19e8067cc | `ldr x1, [x21, #0x28]` | `p->zMalloc` (servirait au free avec `db`, seulement si `szMalloc != 0`) |

## 3. Faits : labo (10 runs, `sim_dbg`, `NB_DBTRACE=1`)

Rappel géométrie : `pIdxSelect` `nOp=18 nOpAlloc=25 nVar=2 nMem=7`, `aOp` req 1000 → bloc
1024, `aVar = aOp+0x380`, `apCsr = aOp+0x368` ; `out` (1024 o) voisin de `aOp` à nCol=168 ;
débordement = `S[1024:1056]` (« slot 0 forgé ») puis 1024 o.

| Run | Trame | Pages (`aVar[0].db` / `aVar[1].db`) | Résultat | Ce que ça prouve |
| --- | --- | --- | --- | --- |
| e1 | ctrl nCol=168, db0=db1=`0x600000000000` | RO zéro / RO zéro | rc=0 ; `iLimit=0` → TOOBIG → `NBERRTOPARSER db=0x6000… errCode=18` (rc 18, pas d'écrit.) ; **NBOP 73 p1=2 p2=1 puis 86 p1=1 p2=1** ; `NBRELMEM N=2 db=0x6000… pnBytesFreed=(nil)` → ZERO ; VACUUM rc=0 ; `pwn`=3 | contrôle : chemin nominal, 3 accès |
| e2 | ctrl | `PROT_NONE` | rc=139 ; **SIGSEGV à `0x600000000088`** depuis `sqlite3_bind_blob`, aucun NBOP | 1ʳᵉ lecture = `aLimit` sur `aVar[1].db` |
| e3 | ctrl | RW remplie `0xff` | rc=139 ; `iLimit=-1` → `NBERRTOPARSER db=0x6000…` ; **SIGSEGV à `0x17`** (`pParse=0xffff…` → écriture `pParse->rc` à `pParse+0x18`), aucun NBOP | la branche (b) **écrit** dans `pParse` si non nul |
| e4 | ctrl | RW remplie `0x01` | rc=0 ; `iLimit=16843009` ≥ nTerm → **pas de `NBERRTOPARSER`** ; NBOP 73/86 ; `pnBytesFreed=0x101010101010101` → branche SET ; VACUUM rc=0 ; `pwn`=3 | contenu `+0x338` **libre** (non nul OK), `aLimit` grand ⇒ pas de lecture `pParse` |
| e5 | dual nCol=168, db0=`0x700000000000`, db1=`0x600000000000` | `PROT_NONE` / RO zéro | **NBOP 73/86 exécutés** ; puis `NBRELMEM N=2 db=0x700000000000` → **SIGSEGV à `0x700000000318`** (`sqlite3_finalize`) | `aVar[0].db` **n'est lue qu'à `releaseMemArray` (+0x318 labo = +0x338 Apple)** ; les NBOP passent avant |
| e6 | dual | RO zéro / `PROT_NONE` | rc=139 ; SIGSEGV à `0x600000000088` (`sqlite3_bind_blob`), aucun NBOP | `aVar[0].db` **n'est pas lue à +0x88** ; seul `aVar[1].db` l'est |
| e7 | dual | `0x01` / `0x01` | rc=0 ; `iLimit=16843009` ; NBOP 73/86 ; `pnBytesFreed=0x0101…` → SET ; VACUUM rc=0 ; `pwn`=3 | pages **non nulles** : fonctionne |
| e8 | dual | zéro / `0x01` | rc=0 ; `iLimit=16843009`, pas de `NBERRTOPARSER` ; NBOP 73/86 ; `pnBytesFreed=(nil)` → ZERO ; VACUUM rc=0 ; `pwn`=3 | `pnBytesFreed` 0 ou non nul : OK ; `aLimit` grand ⇒ `pParse` jamais lue |
| e9 | dual | zéro / `0xff` | rc=139 ; `iLimit=-1` → `NBERRTOPARSER db=0x6000…` → SIGSEGV à `0x17` | idem e3 avec pages distinctes (erreur sur `aVar[1].db` seulement) |
| e10 | db1=0, nCol=204 | RO zéro / (0 dans la trame) | rc=0 ; `XZREPORT next=… state=fresh` ; **aucun NBOP** ; VACUUM rc=0 ; `pwn`=3 | trame `aVar[1].db=0` constructible à 204 mais **rate l'`aOp`** (pas d'adjacence) |

Aucun `NBTOOBIG`, aucun `NBVMCLEAR`/`NBVMREL` avec déréférencement sur les pages forgées :
`bind_int` (`NBSETINT`, `aVar[0].db=0x6000…`), `sqlite3VdbeMemRelease` sur `aVar[0]`/`aVar[1]`
avant bind (flags 4/0, `sz=0`) ne touchent pas `db`.

## 4. Faits : modèle (`model.py` / `gen.py`)

- Contrôle (db0=db1=`0x600000000000`, nCol=168) : `C=98` colonnes (max 133), poslist 809 o,
  `a=4 v0=133` ; queue : `mn=-133`, `min_ncol=134`, `dmax=96`.
- Double db (`0x700000000000` / `0x600000000000`, nCol=168) : trame OK (`C=93`, max 126,
  `a=4 v0=117`).
- **`aVar[1].db = 0`** : queue `mn=-203`, `min_ncol=204` ; rejeté à nCol=160 et 168
  (« tail walk needs nCol>=204 ») ; construit à nCol=204 (`a=4 v0=203 C=133`).
- **`aVar[0].db = 0`** (db1=`0x600000000000`) : `min_ncol=230` ; rejeté à 168 et 204.
- Échantillon 20 000 adresses aléatoires par famille, fraction **canonique + `min_ncol≤168`** :
  `0x600000000000+` 16-alignés = **0** ; tas `0x0000010…` 256-alignés = **588 (2,94 %)** ;
  dsc `0x180000000…` 16 Kio-alignés = **2 (0,01 %)** (`logs/random_pointers.txt`).
  → un pointeur runtime aléatoire (type `vtab`) n'est presque jamais encodable dans la trame
  à nCol ≤ 168.

## 5. Hypothèses

- **`db = vtab + K`** (pointeur `Fts5Table*` fuité par `bytecode()`) : conviendrait à
  `aVar[0].db` (seule lecture `+0x338` dans le chunk 16 Kio, valeur libre), mais exige une
  trame **assemblée dynamiquement** en SQL à partir du leak (démontré ailleurs pour d'autres
  charges, pas pour la trame Issue 4) et un adressage dont les octets satisfont la marche
  varint (≈0–3 % des adresses aléatoires). Pour `aVar[1].db`, `vtab` exposerait des champs
  inconnus à `+0x88`/`+0x158` (risque d'écriture `pParse`) : il faudrait la page zéro ou un
  `aLimit` connu. **Non testé ici.**
- **`nVar == 0`** (ou `aVar == NULL`) supprimerait l'accès (c) : piste théorique seulement ;
  la victime `pIdxSelect` a `nVar=2` et `nVar` est dans `Vdbe`, hors du débordement
  (`aOp`/`apCsr`/`aVar` seulement).
- Sur iOS réel, les offsets Apple sont ceux de `dbaddr-273` (+0x88/+0x158/+0x338) ; le labo
  3.53.0 a `pnBytesFreed` à `+0x318` (structure `sqlite3` différente) mais `aLimit +0x88` et
  `pParse +0x158` aux mêmes offsets — les conclusions qualitatives (3 accès, 1 lecture
  inconditionnelle à `pnBytesFreed`) sont indépendantes de ces offsets.

## 6. Échecs / limites

- **Pas de trame sans adresse valide** : `releaseMemArray` lit toujours `aVar[0].db+0x338`
  quand `nVar>0` ; `db=0` n'est pas testable directement en labo (page 0 non mappable,
  `mmap_min_addr=65536`, non root) mais la statique montre la lecture à `db+0x338` (labo
  `+0x318`) et e5 la montre atteinte avec un `aVar[0].db` mappé `PROT_NONE`.
- `aVar[1].db = 0` est **rejeté par le modèle** à nCol ≤ 168 (204 requis) ; à 204 le labo
  perd l'adjacence (e10) → pas de trame exécutable avec `db1=0`.
- Labo : SQLite 3.53.0 patché (géométrie Apple), XZone simulé, 1 thread ; rien n'est exécuté
  sur iPhone. `pwn`=3 lignes vérifié avec `sq353` (`.dbconfig defensive off` +
  `writable_schema on`).
- Le verrou principal de la vague 33 reste entier : **trouver une adresse lisible connue
  encodable à nCol ≤ 168** (ou un autre chemin d'écriture sans cette contrainte).

## 7. Fichiers

- `RAPPORT.md`, `build.sh`, `run_all.sh`
- `tools/`: `model.py`, `gen.py`, `patch_ap.py`, `patch_dbg.py`, `sim_enc.c`, `xz_sim.c`,
  `xz_sim.h`, `varint_probe.c`, `check_static.py`, `analyze.py`
- `logs/`: `run_all.txt` (30 + 25 « ok », 0 FAIL), `static_check.txt`,
  `random_pointers.txt`, `e1_ctrl_ro_zero.log` … `e10_db1zero_204.log`
- Scratch : `/tmp/db-free-frame/` (`sim_enc`, `sim_dbg`, `sq353`, `sq355`, `run/`).
