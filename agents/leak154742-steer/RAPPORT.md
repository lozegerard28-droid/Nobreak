# leak154742-steer — CVE-2026-154742 : ce que contiennent les octets lus hors bornes, longueur pilotable, fuites répétées, modèle XZone

Sous-agent « leak154742-steer », vague 26, 2026-12-28. Périmètre : `Nobreak/agents/leak154742-steer/`
et scratch `/tmp/leak154742-steer/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : labo Linux x86_64 + statique 27.3).

**Statut** : laboratoire Linux x86_64, SQLite **3.55.0** (amalgame officiel) instrumenté
(`tools/patch_trace.py`) + harnais `harness.c` avec allocateur journalisé (`log`, glibc) et
modèle XZone (`xz` : chunks « tiny » de 16 Kio, blocs contigus, `bzero` d'un bloc ≤ 1024 o à la
libération, LIFO par bac, cookie + lien dans les 16 premiers octets — d'après
`agents/allocator-273/RAPPORT.md` §4.2). Rien n'a été exécuté sur l'iPhone.

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | **Origine exacte des 130 o** (PoC forum du 16/12/2026) | La copie est faite par `fts5FlushOneHash` (branche `else`, `nCopy += nPos`). L'entrée de hash « 0aa » (`Fts5HashEntry`, **128 o**, `nData=59`, `nDoclist=8`) contient le doclist `02 02 03 01 01 02 82 00` : après le marqueur de suppression de la ligne 3 (size `01`, « secure-delete ») le flush lit `02` comme delta de rowid, puis la varint `82 00` = **256** comme size → `nPos = 128, bDel = 0` → `nCopy = 2 + 128 = 130` et copie depuis `pDoclist+6` = **entrée+57** pour 130 o. Découpe mesurée : **2 o** (la varint, dans l'entrée) + **69 o** dans le reste de l'allocation de 128 o (`nData..nAlloc`) + **59 o** **hors de l'allocation** (le chunk voisin). `82 00` = `iPos(254) − 0 + 2 = 256` : c'est la varint de position du dernier jeton `aa`, ajoutée sans nouveau champ de taille (bug de l'entrée désynchronisée). | **Mesuré** (§2, traces `[W]`/`[SEAL]`/`[OOB]`/`[DUMP]`) |
| 2 | **Origine des 59 o hors allocation** | glibc : l'allocation suivante est un objet SQLite vivant de 48 o (contenu = petites structures + pointeurs du tas, non identifié avec certitude) ; selon l'état du tas, la partie « reste de l'entrée » contient aussi du texte de schéma ou d'autres données (« CREATE TABLE 'v_data'… », SQL du trigger). **Modèle XZone** : les 69 o du reste de l'entrée sont **des zéros** (bloc remis à zéro à la libération), et les 16 premiers octets du bloc voisin (128 o, même chunk) = **lien vers un autre bloc du bac 128** (pointeur tas, p. ex. `entrée+0x100`) + **cookie** (`zone_cookie ^ adresse`) puis zéros. | **Mesuré** (§3) |
| 3 | **Pilotage de la longueur** | **Oui, réglable** : `nPos = (iPos + 2) / 2` (iPos = position du dernier jeton `aa`). Mesures : `n_x` (nombre de jetons `x`) = 100 → bloc **179** o ; 253 → **411** ; 509 → **795** ; 1021 → **1563** ; 4093 → 6175 (2 blocs) ; 9000 → 13 544 (4 blocs) ; 20000 → 30 061 (8 blocs) ; 40000 → 64 139 (16 blocs). `nCopy` mesurés : 52, 130, 258, 514, 2050, 4503, 10 004, 20 004. La taille totale du ou des blocs ≈ `nCopy + n_x + ~30` (la poslist réelle des `x` s'ajoute). | **Mesuré** (§4.1) |
| 4 | **Plusieurs fuites** | **Oui** : chaque ligne de la table `src` tire le trigger → une copie de `v_data` dans `exfil` par ligne, avec de **nouveaux segments** (`n_src=2` → `274877906945\|411` ×2 + `549755813889\|411` + `412316860417\|12` ; `n_src=3` → 3 segments) ; deux `VACUUM` successifs sur la même base donnent chacun `exfil` = 4 lignes dont un bloc de 411 o. | **Mesuré** (§4.2) |
| 5 | **Ce qu'on peut y trouver** | Dans le modèle du labo : des **pointeurs du tas** (p. ex. `0x60ba4e1c2980`, `0x60ba4e1c1a10`, `0x60ba4e1c2890`, `0x64f81c926a60`), du texte (SQL de schéma, SQL du trigger), des zéros. **Aucun pointeur de code / du dsc** observé dans tous les runs. Sous XZone : surtout zéros + 1 pointeur de liste libre + cookie. | **Mesuré** (§3, §5) |
| 6 | **Côté iOS** | `sqlite3MemMalloc` = `malloc_type_zone_malloc(zone, nByte)` sans en-tête (`allocator-273`) → la demande 128 va dans le **bac 128** (chunk tiny 16 Kio, 128 blocs contigus). Au moment du `[OOB]` au labo, la classe 113..128 contenait **40 allocations vivantes : 8 × 128 o** (`Fts5HashEntry`) **et 32 × 120 o** (probablement des `Table`, `sizeof(Table)=120` d'après `agents/uaf-reuse-lab`) ; ces objets ne portent que des pointeurs du tas. Le bloc voisin peut être libre (zéros + lien/cookie), un autre `Fts5HashEntry` (2 pointeurs tas + texte du jeton) ou un `Table` (pointeurs tas). Un pointeur de dsc dans le bac 128 dépendrait d'un objet non vu au labo → **non démontré**. | **Fait statique + modèle** (§6) |
| 7 | **Verdict** | **Canal utile mais modeste, complément et non remplacement de `bytecode()`/`dyn-read`** : fuite de tas brute, longueur pilotable (jusqu'à des dizaines de Ko), répétable, sans SELECT smuggled. Elle donne des pointeurs de tas (plusieurs d'un coup) mais pas le slide ; `bytecode()` donne déjà un `Fts5Table*` et `dyn-read` lit n'importe quelle adresse (dont `pModule` → slide). | — |

---

## 1. Méthode et outillage

- `tools/patch_trace.py` : copie instrumentée de `sqlite3.c` 3.55.0. Ajoute sur stderr (si
  `NB_TRACE` est posé) :
  - `[HASH] new p=… nAlloc=… tok=… key=…` / `[HASH] realloc old -> new sz=…` dans
    `sqlite3Fts5HashWrite` ;
  - `[W] p=… rowid=… iCol=… iPos=… tok=… nData=… iRow=… iSz=… bDel=… nKey=… nAlloc=…` en fin
    de `sqlite3Fts5HashWrite` ;
  - `[SEAL] p=… nData=… iSz=… bDel=… nAlloc=…` à l'entrée de `fts5HashAddPoslistSize` quand
    `iSzPoslist≠0` ;
  - `[OOB] entry=… nAlloc=… nData=… doff=… nDoclist=… iOff=… nPos=… bDel=… nCopy=… src=… end=…
    over=…` juste avant la copie de `fts5FlushOneHash` quand `src+nCopy > entry+nAlloc` (ou
    `src ≥ end`), suivi de `[DUMP] entry[0..nAlloc]=<hex>` (128 o de l'entrée).
- `harness.c` : harnais (inspiré de `agents/uaf-reuse-lab/harness.c`) : `vac <alloc> <db> <out>`
  = `sqlite3_open_v2(READONLY)` + `PRAGMA page_count` + `VACUUM main INTO out` (comme
  BackupAgent2). Allocateurs (`SQLITE_CONFIG_MALLOC`) : `log` = glibc journalisé
  (`A seq taille ptr`, `F seq ptr`, `R seq old taille new`), `xz` = modèle XZone (chunks tiny de
  16 Kio à blocs contigus pour les bacs ≤ 1024 o, libération = `bzero` du bloc + lien/cookie
  16 o, allocation = 16 premiers octets à zéro, LIFO par bac), `xzk` = idem sans `bzero`.
- Base de départ : `pocs/trig154742.db` (copie de `agents/fts5-154742/pocs/trig154742.db`,
  sha256 `5a4d18f4…`) ; `pocs/build_variant.sh <out> <n_x> [n_src]` reconstruit la même base avec
  `n_x` jetons `x` dans le texte réinséré (`zeroblob(n_x)`) et `n_src` lignes dans `src`.
- `build.sh` construit `harness_dbg` (3.55.0 instrumenté), `harness_plain` (3.55.0 nu) et
  `sqlite3_cli` (CLI 3.55.0) dans `/tmp/leak154742-steer/`.

---

## 2. Mécanique mesurée de la sur-lecture

### 2.1 L'état de l'entrée « 0aa » avant le flush (traces `[W]`/`[SEAL]`)

Extrait de `logs/run_glibc_trace.txt` (base `trig154742.db`, `n_x=253`, rejeu de `run_all.sh` ;
entrée `0x57f141f41820`, clé `0aa`) :

```
3116:[HASH] new p=0x57f141f41820 nAlloc=128 tok=2 key=48
3117:[W] p=0x57f141f41820 rowid=2 iCol=0 iPos=1 tok=aa nData=54 iRow=2 iSz=52 bDel=0 nKey=3 nAlloc=128
3133:[SEAL] p=0x57f141f41820 nData=54 iSz=52 bDel=0 nAlloc=128 p2=(nil)
3134:[W] p=0x57f141f41820 rowid=3 iCol=-1 iPos=0 tok=aa nData=56 iRow=3 iSz=55 bDel=1 nKey=3 nAlloc=128
3161:[SEAL] p=0x57f141f41820 nData=56 iSz=55 bDel=1 nAlloc=128 p2=(nil)
3165:[W] p=0x57f141f41820 rowid=3 iCol=0 iPos=0 tok=aa nData=57 iRow=3 iSz=0 bDel=0 nKey=3 nAlloc=128
3167:[HASH] new p=0x57f141f74670 nAlloc=128 tok=1 key=48            (entrée du jeton x)
3223:[HASH] realloc 0x57f141f74670 -> 0x57f141f74670 sz=256
3353:[HASH] realloc 0x57f141f74670 -> 0x57f141f74670 sz=512
3425:[W] p=0x57f141f41820 rowid=3 iCol=0 iPos=254 tok=aa nData=59 iRow=3 iSz=0 bDel=0 nKey=3 nAlloc=128
```

Lecture :

1. Ligne 3117 : l'insertion de la ligne 2 (`'a0 aa'`) écrit `aa` à la position 1 ; le seal
   (3133) écrit la varint de taille `02` (1 octet de poslist, `bDel=0`) et remet `iSz=0`.
2. Ligne 3134 : la suppression de la ligne 3 (`'aa'`, `iCol=-1`) crée un nouveau rowid dans
   l'entrée : `iSz=55`, un octet réservé, `bDel=1` ; le seal (3161) écrit `01` (nSz=0,
   `bDel=1`) — marqueur de suppression, `iSz=0` de nouveau.
3. Ligne 3165 : la réinsertion de la ligne 3 (`'aa ' + 253 × 'x ' + 'aa'`) arrive sur **le
   même rowid** (`iRowid == p->iRowid == 3`) : la branche « nouveau rowid » (qui réserverait
   un champ de taille) n'est pas prise ; l'entrée est `iSz=0`. Les positions sont ajoutées
   directement : `02` (= 0−0+2), puis au dernier jeton `aa` (position 254, ligne 3425) la
   varint `82 00` (= 254−0+2 = **256**). Les 253 jetons `x` partent dans l'autre entrée
   (0x…4670) qui grandit 128 → 256 → 512.
4. Le doclist de l'entrée fait alors 8 octets : `02 02 03 01 01 02 82 00` (clé `30 61 61` =
   `'0' + "aa"`, `doff=51`). `[DUMP]` du rejeu : `…3061610202030101028200…`.

### 2.2 Ce que `fts5FlushOneHash` en fait (`[OOB]`)

```
[OOB] entry=0x…1820 nAlloc=128 nData=59 doff=51 nDoclist=8 iOff=6
      nPos=128 bDel=0 nCopy=130 src=0x…1859 end=0x…18a0 over=59
```

Décodage du doclist par le flush : rowid `02` (rowid 2) + size `02` → poslist `03` copiée ;
puis rowid `01` (rowid 3) + size `01` → marqueur de suppression (`bDel=1`, branche secure-delete,
`nPos=0`, copie 0 o) ; puis `02` (rowid +2) + **size `82 00` = 256** → `fts5GetPoslistSize` :
`nPos = 256/2 = 128`, `bDel = 0` → branche `else` : `nCopy = 2 + 128 = 130` ; la copie
`fts5BufferSafeAppendBlob(pBuf, &pDoclist[iOff], 130)` commence à `pDoclist + 6` = `entrée + 57`
et court jusqu'à `entrée + 187` alors que l'allocation (128 o) finit à `entrée + 128` :
**59 octets hors allocation** (les 71 premiers octets copiés sont : la varint `82 00` + 69 o du
reste de l'entrée). C'est la même ligne `sqlite3.c:263312` que le rapport ASan de la vague 25
(`READ of size 130` après la région de 136 o = 128 + en-tête de 8 o du build de labo ; sur iOS
il n'y a pas d'en-tête, cf. §6).

Note : dans le run de la vague 25 en CLI (ASan), la copie partait du bord de région (`0` octet
après) ; ici, avec le harnais, `nData=59` : le partage exact « dans/hors allocation » dépend de
l'état de l'entrée : (2 + 69) / 59. Il est donné par `[OOB]` à chaque run.

### 2.3 Les 130 octets : 2 + 69 + 59

| Partie | Taille | Source |
| --- | --- | --- |
| `82 00` | 2 o | la varint de size dans le doclist de l'entrée (dans l'allocation) |
| reste `nData..nAlloc` | 69 o | **slack** de l'allocation de 128 o (jamais écrit après `nData`) |
| au-delà de l'allocation | 59 o | **chunk voisin** dans le tas |

---

## 3. Origine des 59 octets hors allocation

### 3.1 glibc (`alloc=log`)

Journal `run_glibc_trace.txt` (même run que §2) : l'allocation de l'entrée
(`0x…5820`, 128 o) est suivie d'une allocation SQLite **vivante de 48 o** à `entrée+0x90`
(`0x…58b0` → recouvre la copie sur 43 o) ; le reste de la copie (les 16 premiers octets de la
suite) est dans la zone de cette allocation. Exemple de contenu (run précédent, `n_x=253`) :

```
block[0x60..0x94] : 41 00 00 00 00 00 00 00 a0 d4 de f3 67 64 00 00
                    02 41 01 0c 00 00 01 00 80 ce de f3 67 64 00 00 …
```

soit de petites structures accompagnées de **pointeurs du tas** (`0x6467f3ded4a0`,
`0x6467f3dece80`…). Selon l'état du tas, le slack de l'entrée (`69 o`) contient des restes de
la vie antérieure du bloc : dans un run, `CREATE TABLE 'v_data'(id INTEGER PRIMARY KEY, block
BLOB)\0` (texte de schéma), dans un autre des données diverses et des pointeurs (`0x64f81c926a60`).
**Contenu non stable d'un run à l'autre** (état du tas glibc), mais toujours : texte et
pointeurs du tas.

Pour `n_x=509` (`nCopy=258`, `logs/raw/b509.hex`, bloc de 795 o), la copie
`block[0x12..0x114)` contient : le texte de schéma `CREATE TABLE 'v_data'…` (0x21–0x5a), des
pointeurs du tas (`0x60ba4e1c2980`, `0x60ba4e1c1a10`, `0x60ba4e1c2890`), puis le **SQL du
trigger** lui-même (`CASE WHEN a_dr.i=1 THEN 'a0 aa' WHEN vv.term='a0' THEN 'aa' ELSE 'aa ' ||
replace(hex(zeroblob(509)),'0…`) jusqu'à 0x114 ; la suite du bloc (`01 01 78 03 87 7a 03 03…`)
est la poslist réelle du jeton `x`.

### 3.2 Modèle XZone (`alloc=xz`)

Base `trig154742.db`, même scénario (`logs/run_xz_trace.txt`) : `[OOB]` identique
(`nAlloc=128 nData=59 nPos=128 nCopy=130 over=59`), entrée `0x637f9c51b640`, `end=0x…b6c0`.
Bloc `%_data` `274877906945` (411 o) ; la copie (`block[0x12..0x94)`) est :

```
82 00 | 00 ×69 | 40 b7 51 9c 7f 63 00 00  c0 b6 51 9c 7f 63 de c0 | 00 ×43
        (slack)  lien (0x637f9c51b740)    cookie (0xC0DE637F9C51B6C0) reste du bloc voisin
```

- `copy[2..71)` = **69 zéros** : le bloc de l'entrée a été remis à zéro (`bzero`) à sa
  libération puis seuls ses 16 premiers octets ont été remis à zéro à l'allocation ; tout le
  slack est nul (modèle XZone, `bzero` des blocs ≤ 1024 o).
- `copy[71..79)` = **lien** de la liste libre du bac 128 : `0x637f9c51b740` = `entrée + 0x100`
  (un autre bloc de 128 o du même chunk de 16 Kio).
- `copy[79..87)` = **cookie** (`zone_cookie ^ adresse_du_bloc` ; dans le modèle :
  `0xC0DE000000000000 ^ 0x637f9c51b6c0` = `0xC0DE637F9C51B6C0`).
- le reste du bloc voisin = zéros.

Avec un `n_x` plus grand (`logs/trace_xz_1021.txt` : `nCopy=514`, 443 o hors allocation ;
`logs/trace_xz_4093.txt` : `nCopy=2050`, 1979 o hors allocation), la copie traverse plusieurs
blocs de 128 o du chunk : on y voit **deux** enregistrements lien+cookie (blocs libres) — aux
décalages `copy` 0x46 et 0xce pour 1021, 0x46 et 0xce pour 4093 — le reste étant des zéros
(blocs jamais alloués du chunk) puis, au-delà, la poslist réelle du jeton `x` (série de `03`).

---

## 4. Pilotage

### 4.1 Longueur (`exp_len.py`, `harness_plain`, `logs/exp_len_1.txt` / `exp_len_2.txt`)

`n_x` = nombre de jetons `x` entre les deux `aa` (`pocs/build_variant.sh <out> <n_x>`).
Le dernier `aa` est à la position `n_x + 1` ; la varint écrite est `n_x + 3` ; `nPos = (n_x+3)/2` ;
`nCopy = varintlen(n_x+3) + nPos`.

| `n_x` | varint | `nPos` | `nCopy` | bloc(s) `%_data` (octets) | total |
| --- | --- | --- | --- | --- | --- |
| 100 | 103 (1 o) | 51 | 52 | 179 | 179 |
| 253 | 256 (`82 00`) | 128 | 130 | 411 | 411 |
| 509 | 512 (`84 00`) | 256 | 258 | 795 | 795 |
| 1021 | 1024 | 512 | 514 | 1563 | 1563 |
| 4093 | 4096 | 2048 | 2050 | 4050 + 2125 | 6175 |
| 9000 | 9003 | 4501 | 4503 | 4050×3 + 1394 | 13 544 |
| 20000 | 20003 | 10001 | 10004 | 4050×7 + 1711 | 30 061 |
| 40000 | 40003 | 20001 | 20004 | 4050×15 + 3389 | 64 139 |

(Pour `nCopy > pgsz` la copie est découpée en plusieurs blocs `%_data` — même effet, plus de
blocs.) Total ≈ `nCopy + n_x + ~30` (+ ~10 par bloc en plus). **La longueur lue hors de
l'allocation est donc choisie par l'attaquant** (elle dépend de la position du dernier jeton,
pas de la clé).

### 4.2 Plusieurs fuites (`logs/exp_multi.txt`)

- `src` à 2 lignes (`n_x=253`) : `exfil` reçoit `274877906945|411` **deux fois**, puis un
  nouveau segment `549755813889|411` + `412316860417|12` (bloc de structure) → 2 événements de
  fuite dans le même `VACUUM`. `src` à 3 lignes → 3 segments (`…889` ×2, `824633720833|411`).
- Deux `VACUUM main INTO` successifs sur `pocs/trig154742.db` : chaque base de sortie a
  `exfil` = 4 lignes dont `274877906945|411` (vérifié par `run_all.sh`).

### 4.3 Contenu voisin : ce que l'attaquant peut y mettre

- La zone lue au-delà de l'entrée est le **chunk voisin** (glibc) ou les **blocs suivants du
  même chunk de 128 o** (XZone), plus le slack de l'entrée elle-même. L'attaquant choisit
  seulement la **longueur** (et donc combien de blocs voisins sont recopiés) ; il ne choisit
  pas leur contenu directement.
- Il peut créer des entrées de hash supplémentaires (jetons choisis) et d'autres allocations
  SQL (tables, chaînes de schéma, SQL de trigger) : leur contenu apparaît dans la fuite quand
  ils sont dans la plage lue. Exemples mesurés : SQL du trigger (déjà connu de l'attaquant),
  texte de schéma `v_data`, pointeurs des entrées voisines.
- Sous XZone, les blocs libres du bac 128 contiennent le lien et le cookie (16 premiers
  octets) : c'est ce qui sort en premier quand le bloc voisin est libre.

---

## 5. Comparaison avec `bytecode()` / `dyn-read`

| | fuite `bytecode()` (vague 10) | fuite CVE-2026-154742 (cette étude) |
| --- | --- | --- |
| Ce qu'on obtient | `Fts5Table*` (un pointeur de tas) | des **octets bruts** du tas (slack + blocs voisins) : pointeurs de tas, textes, zéros |
| Volume | 1 pointeur | réglable (52 → 20 004 o mesurés ; le bloc fait `nCopy + n_x + ~30`) |
| Répétition | 1 ligne | par ligne de `src`, par `VACUUM` |
| Pointeur de code / dsc | non (mais `dyn-read` lit ensuite `pModule` → slide) | **non observé** au labo (tous les pointeurs vus sont des adresses du tas 0x5x/0x6x) |
| Prérequis | SELECT `bytecode()` + table forgée | trigger forgé + FTS5 + secure-delete (`agents/dml-triggers`), pas de SELECT smuggled |

Conclusion : `bytecode()` + `dyn-read` reste la voie d'accès au slide ; la fuite 154742 apporte
un **panorama du tas** (plusieurs pointeurs d'un coup, texte, contenu de blocs voisins) et une
longueur libre, mais pas d'élément qualitativement nouveau (pas de pointeur dsc démontré).

---

## 6. Côté iOS (statique)

- `sqlite3MemMalloc` = `malloc_type_zone_malloc(zone, nByte)` sans en-tête (allocation-273 §0,
  `SQLITE_MALLOCSIZE`) → demande 128 → **bac 128** en chunk « tiny » de 16 Kio (128 blocs
  contigus de 128 o, `allocator-273` §4.2) ; le bloc libre = `bzero(128)` + cookie + lien 16 o ;
  à l'allocation, 16 premiers octets remis à zéro. La demande 120 (ex. `Table`) suit aussi le
  bac 128.
- Le code 27.3 est celui de 3.53.0 pour ces chemins (`fts5FlushOneHash`/`sqlite3Fts5HashWrite` ;
  correctif 154742 absent, vague 25). Les tailles sont identiques (LP64, 48 o pour
  `Fts5HashEntry` : 2 pointeurs + 4 `int` + `u8`,`u8`,`i16` + `int` + `i64`).
- Au moment du `[OOB]` au labo (journal, `logs/journal_stats.txt`), la classe 113..128
  (demandes SQLite, = bacs XZone) compte **40 objets vivants : 8 × 128 o et 32 × 120 o** ; sur
  tout le run : 17 allocations de 128 o et 96 de 120 o. Les 128 o = `Fts5HashEntry` (2
  pointeurs du tas + entiers + clé du jeton) ; les 120 o = très probablement des `Table`
  (`sizeof(Table)=120`, `agents/uaf-reuse-lab` ; pointeurs du tas `pIndex`, `pSchema`, `aCol`,
  `zTabName`). Aucun de ces objets ne porte de pointeur de code/dsc.
- Attendu sur l'appareil : la copie lit le slack du bloc de l'entrée (zéros si le bloc vient
  d'un bloc libéré, comme dans le modèle), puis les **blocs suivants du chunk 128 o** : blocs
  libres (zéros + lien signé PAC + cookie) ou vivants (autres entrées de hash, `Table`,
  chaînes) ; au-delà du chunk, tranches de 16 Kio voisines du même segment (autres bacs).
  Un pointeur de dsc n'apparaîtrait que si un objet du bac 128 en contenait un ; non observé au
  labo (à confirmer sur l'appareil — impossible ici, directive `d367d03`).

---

## 7. Hypothèses, limites, échecs

**Hypothèses (non vérifiées)**
- Les 32 objets vivants de 120 o sont des `Table` (taille identique à `probe_layout` de
  `agents/uaf-reuse-lab` ; non identifiés individuellement ici).
- Sur iOS, les blocs voisins du chunk 128 o sont, au moment du flush de `vacuum_db` dans
  `BackupAgent2`, dans l'état « modèle XZone » (libres → zéros + lien/cookie, ou vivants →
  entrées/`Table`/chaînes) ; dépend de l'état réel du tas, non observable statiquement.
- La lecture de `nCopy` de plusieurs Ko sur iOS pourrait toucher une page de garde XZone (entre
  chunks) et planter ; non mesurable ici (le labo glibc a supporté jusqu'à 20 004 o).

**Limites**
- x86_64 / glibc (labo) et modèle XZone simplifié (cookie factice, pas de PAC, pas de vrai
  segment 4 Mio) ; SQLite 3.55.0 (le fork 27.3 est 3.53.0 + rétro-portages ; même code pour ces
  chemins) ; aucun test iPhone (`d367d03`).
- Le contenu exact des 130 o glibc change d'un run à l'autre (adresses, restes du tas) : les
  exemples cités sont datés et tracés.

**Échecs / non fait**
- Pas de pointeur de code/dsc trouvé dans les fuites du labo (recherche sur tous les blocs
  extraits).
- Pas de test d'un montage où l'attaquant place volontairement un objet à pointeur dsc dans le
  bac 128 (pas d'objet de ce type identifié dans le bac).
- Le « deuxième temps » (copie RW de `kvs.sqlitedb`) n'a pas été testé ici ; le 1er temps
  (`VACUUM main INTO` sur READONLY) suffit.

---

## 8. Reproduction et fichiers

```sh
cd Nobreak/agents/leak154742-steer
sh build.sh                                   # /tmp/leak154742-steer (amalgame 3.55.0 dans /tmp/nb-sq)
sh run_all.sh                                 # 23 ok, 0 FAIL, exit 0 (~40 s)
python3 exp_len.py /tmp/leak154742-steer/harness_plain /tmp/leak154742-steer/steer 253 509 1021 4093
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `run_all.sh`, `build.sh` | rejeu complet (exit 0) ; builds `harness_dbg`, `harness_plain`, `sqlite3_cli` |
| `harness.c` | harnais (allocateurs `log`, `xz` = modèle XZone, `xzk`) |
| `tools/patch_trace.py` | instrumentation de `sqlite3.c` 3.55.0 (`[HASH]`, `[W]`, `[SEAL]`, `[OOB]`, `[DUMP]`) |
| `tools/verify.py` | assertions de `run_all.sh` (T1 glibc, T2 XZone, T3 pilotage/multi) |
| `tools/journal_stats.py` | stats de classe 113..128 au moment du `[OOB]` |
| `exp_len.py` | pilotage de la longueur (`n_x`, `n_src`) |
| `pocs/build_variant.sh` | base à trigger forgé paramétrée (`n_x`, `n_src`) |
| `pocs/trig154742.db` | base de la vague 25 (sha256 `5a4d18f4…`) |
| `logs/run_glibc_trace.txt`, `logs/run_xz_trace.txt` | traces complètes du rejeu (journal + `[W]/[SEAL]/[OOB]/[DUMP]`) |
| `logs/run_all_verify.txt` | sortie de `verify.py` (23 ok, 0 FAIL) |
| `logs/exp_len_1.txt`, `logs/exp_len_2.txt`, `logs/exp_multi.txt` | mesures de longueur, multi-fuites |
| `logs/journal_stats.txt` | classes 113..128 (40 vivants : 8×128 + 32×120) |
| `logs/trace_xz_1021.txt`, `logs/trace_xz_4093.txt` | traces XZone avec grand `n_x` |
| `logs/raw/` | blocs hex (`b509.hex`, `block_log.hex`, `xzblock.hex`) |
