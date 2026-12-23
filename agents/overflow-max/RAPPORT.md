# overflow-max — CVE-2026-154740 : débordement accru à petite capacité (nSpace 1024–65536)

Sous-agent « overflow-max », 2026-12-23. Périmètre : `Nobreak/agents/overflow-max/` et
`/tmp/overflow-max/` (scratch). Aucun commit, aucun push, aucun appareil touché.

**Statut : laboratoire Linux x86_64, SQLite 3.54.0. Rien n'est testé sur iPhone ; aucun exploit
arm64e n'est écrit.** Faits mesurés, hypothèses et échecs sont séparés (§6).

---

## 0. Résumé

- **Nouvelle construction** de base FTS5 piégée pour CVE-2026-154740 (`fts5MergePrefixLists`) :
  deux termes (`aa`, `ab`) partagent `R` rowids ; chaque liste de positions corrompue fait
  **1 octet** (`[0x01]`, marqueur de colonne final) ; les rowids sont espacés pour que la
  position fantôme lue dans l'en-tête de l'entrée suivante ait une **colonne codée sur 5 octets**
  (au lieu de 1 octet dans le PoC public q7).
- **Formules exactes** (mesurées sur 15 valeurs de R) :
  - entrées doclist : `17·R + 11` octets ;
  - budget `nOut = 17·R + 170` (= entrées + `9 + 10×15`) ; capacité `nSpace` = puissance de 2
    suivante ;
  - taille finale `out.n = 23·R + 7` ;
  - **débordement = `23·R + 7 − nSpace`**.
- **Déborde dès `nSpace = 1024`** (classe small de libmalloc, 2 × 512 o) : R = 45 → **18 o** de
  débordement ; R = 50 → **133 o**. Maximum par capacité (R calé sous la puissance de 2) :
  **489 o** à 2048, **1201 o** à 4096, **2648 o** à 8192, **5542 o** à 16384, **11330 o** à
  32768, **22630 o** à 65536 (R = 3833 ; formule 22906 o pour R = 3845, non testé).
- **ASan confirme** une première écriture hors bornes de **14 octets** (copie du tampon `tmp`,
  `sqlite3.c:258491`), ou 1–2 octets (varint de delta rowid `sqlite3.c:258425` via
  `sqlite3Fts5PutVarint`, ou copie else-branch `sqlite3.c:258509`), juste après la région
  allouée. Dans notre build Linux la région ASan vaut `nSpace + 8` (en-tête SQLite de 8 o) ;
  `out.p` est à région+8, donc la première adresse fautive est `out.p + nSpace`.
- **Sur iOS** : `sqlite3MemMalloc(nSpace)` = `malloc_type_zone_malloc(zone, nSpace)` sans
  en-tête (`agents/ios-sqlite/RAPPORT.md`) ; 1024/2048/4096/8192 sont des multiples exacts du
  quantum small (512) et 16384+ des multiples exacts de la page de 16 Kio : la demande tombe
  sur une taille ronde (pas de marge d'arrondi dans le modèle scalable ; le cas XZone reste à
  trancher par l'agent allocateur).
- **Comparaison q7** : la famille q7 ne croît que de **1 octet par ligne** pour ~76 o d'entrée
  (~1,3 %) et ne peut pas déborder sous 8192 (marge fixe 159 > croissance). La nouvelle famille
  croît de **6 octets par 17 o d'entrée** (~35 %) et déborde dans toutes les classes de 1024 à
  65536.
- **Effet secondaire important** : les deux listes fusionnées se terminent par un fantôme, donc
  `nTail = −6` ; le code écrit `varint((tmp.n + nTail)·2)` = `varint(16)` mais copie `tmp.n` = 14
  octets. Le doclist fusionné en sortie est donc incohérent en aval (ex. `count(*)` = 136 au lieu
  de 91 pour R = 45 dans `sim_ios`), mais **le VACUUM rend rc=0 dans `sim_ios`** et l'écriture
  hors bornes a bien lieu. Sous glibc (sans ASan) le tas corrompu provoque un `abort` au `free` ;
  ASan s'arrête à la 1re écriture.

---

## 1. Mécanisme et limite de la famille q7

Rappel (voir `agents/heap-prim/RAPPORT.md`, `agents/sqlite-stronger/RAPPORT.md`, correctif
upstream `2e21a28e`) :

- `sqlite3Fts5PoslistNext64()` lit un marqueur de colonne `0x01` en fin de position-list puis
  deux varints **au-delà de `nPoslist`** ; ceux-ci sont, dans le buffer d'entrée (`aBuf`/`doclist`
  construit par `fts5AppendPoslist`), le **delta rowid** et le **varint de taille** de l'entrée
  suivante du même terme. Il en résulte une position fantôme `(colonne<<32) | (offset−2)`.
- Dans `fts5MergePrefixLists`, le budget global est
  `nOut = Σ entrées + 9 + 10·nBuf` (nBuf = 15 → marge fixe 159 o). Or chaque ligne fusionnée
  peut produire des fantômes : `tmp.n` est seulement borné par ligne à
  `Σ(nPoslist_i + 10)` (contrôle `tmp.n + nTail > nTmp − 8`).
- La position fantôme est ré-encodée par `sqlite3Fts5PoslistSafeAppend` :
  `01` (marqueur si la colonne change) + varint(colonne) + varint(delta offset + 2).
  - Dans q7, la liste corrompue (`64 o` finissant par `0x01`) lit l'en-tête suivant
    (`delta 1`, `size 0x81 0x00` = 128) → fantôme colonne 1, offset 126, ré-encodé en 4 o ;
    la 2e liste (`ab`, normale, colonne 217) est la dernière traitée → `nTail = 0`.
    Croissance nette mesurée : **1 o/ligne** (entrée ~76 o) ; pour déborder il faut R ≈ 1745
    (nSpace 131072 → 1580 o). À nOut ≤ 8192 (R ≈ 107), la croissance (~102 o) est inférieure à
    la marge fixe 159 → **aucun débordement**.
- Pour croître plus vite par octet d'entrée, il faut que chaque ligne fusionnée produise des
  fantômes **plus longs que l'en-tête qu'ils consomment**. Le fantôme ré-encode
  `varint(delta_next)` (colonne) et `varint(2·nPoslist_next)` (offset) : sa taille vaut
  `1 + Ld + Ls` (marqueur + varints), soit **1 octet de plus** que l'en-tête
  (`Ld + Ls`) qu'il réutilise. Le reste du gain vient de l'en-tête fusionné
  (`delta_out + size_out`) et du fait que le `0x01` d'entrée (1 o) n'est pas recopié.
  D'où l'idée : **(a)** prendre `Ld = 5` (delta ≥ 2^28) pour les deux listes, avec des valeurs
  distinctes → deux marqueurs ; **(b)** réduire l'entrée au minimum (listes de 1 octet,
  retour de liste à 1 o) ; **(c)** deux listes seulement (k = 2 : plus k augmente, plus l'entrée
  augmente sans gain proportionnel).

---

## 2. Nouvelle construction (« deux termes entrelacés »)

Table : `CREATE VIRTUAL TABLE ft USING fts5(c0, content='');` + `pgsz = 65536`
(`ft_config` : `pgsz|65536`, `version|4`). Les lignes sont insérées dans l'ordre croissant des
rowids, en une transaction → un seul segment, une seule page feuille (`ft_data.id =
137438953473`, longueur ≈ `17·R + 66` octets, < 65536 pour R ≤ 3833).

Paramètres : `A = 0x7FFFFF00`, `B = 1`, `D = A + B = 0x7FFFFF01`.

| Ligne | Rowid | Texte (colonne c0) | Termes |
|---|---|---|---|
| partagée `S_i` (i = 1..R) | `i·D` | `aa ab` | `aa` (position 0), `ab` (position 1) |
| remplisseur `F_i` | `S_i + A` | `aa` | `aa` seul |
| sentinelle `T` | `(R+1)·D` | `ab` | `ab` seul |

Doclists avant corruption (deltas varint) :

- `aa` : `S_1` (delta `D`, 5 o), `F_1` (delta `A`, 5 o), `S_2` (delta `B=1`, 1 o),
  `F_2` (`A`), `S_3` (`B`), …, `F_R` (`A`). Chaque entrée : delta + `0x02` (taille 2 →
  nPoslist = 1) + 1 octet de position (`0x02` pour `aa` en position 0, `0x03` pour `ab` en
  position 1).
- `ab` : `S_1` (delta `D`), `S_2` (delta `D`), …, `S_R` (delta `D`), `T` (delta `D`) — toutes
  les entrées ont un delta de 5 o.

**Corruption** (`gen_small_overflow.py`, fonction `corrupt`) : dans la page feuille, pour chaque
entrée des termes `0aa` et `0ab` avec `nPoslist = 1`, remplacer l'unique octet de position-list
(`0x02`/`0x03`) par **`0x01`**. Aucune taille ni longueur ne change ; le parseur de feuille lit
l'en-tête (rowid offset, szLeaf), la page-index (varints à partir de `szLeaf`, offsets cumulés
des termes) et les entrées, puis réécrit le blob `ft_data` par `UPDATE`.

Déclenchement : requête préfixe `a*` (mêmes deux termes). Le SELECT caché utilisé est
`CREATE TABLE IF NOT EXISTS pwn AS SELECT count(*) FROM ft('a*')` (comme q7 ; la colonne de
`pwn` s'appelle `count(*)`, pas `v`).

### Déroulé par ligne partagée `S_i` (i ≥ 2)

- **Entrées** : `aa` à `S_i` : delta `B=1` (1 o) + taille (1 o) + `0x01` (1 o) = **3 o** ;
  `ab` à `S_i` : delta `D` (5 o) + 1 + 1 = **7 o** ; `aa` à `F_i` : delta `A` (5 o) + 1 + 1 =
  **7 o**. Total **17 o** par période.
- **Fusion de `S_i`** (`nMerged = 2`) :
  - `aa` : `0x01` → lit l'en-tête de `F_i` : delta `A` (colonne `0x7FFFFF00`), taille `0x02`
    (offset 0) → `SafeAppend` : `01` + varint(`0x7FFFFF00`) (5 o) + `02` (1 o) = **7 o** ;
  - `ab` : `0x01` → lit l'en-tête de `S_{i+1}` : delta `D` (colonne `0x7FFFFF01`), taille `0x02`
    → **7 o** ; colonne différente de la précédente → marqueur émis ;
  - `tmp.n = 14` ; après décodage, `iOff = 1 + 5 + 1 = 7 > nPoslist = 1` → **`nTail = −6`** ;
  - sortie : `fts5MergeAppendDocid` (delta `B` = 1 o) + varint(`(14−6)·2 = 16`) (1 o) + 14 o de
    `tmp` = **16 o** pour 10 o d'entrée (les deux entrées partagées) → **+6 o**.
- **Remplisseur `F_i`** : une seule liste → branche `else` : delta `A` (5 o) + taille (1 o) +
  `0x01` (1 o) = 7 o = entrée → **0**.
- **Bornes** : première ligne `S_1` : delta sortant `D` (5 o) + taille (1 o) + 14 o = **20 o**.
  Sentinelle `T` : delta sortant `B=1` (1 o) + taille (1 o) + position (1 o) = 3 o pour 7 o
  d'entrée → **−4 o** (une fois).
- **Total** : `out.n final = 20 + 16·(R−1) + 7·R + 3 = 23·R + 7` ; entrées =
  `(10R+4) + 7(R+1) = 17·R + 11` ; `nOut = 17·R + 170`.

Pourquoi ces valeurs :

- **`A`, `D` sur 5 octets mais < 2^31** : `sqlite3Fts5PoslistNext64` lit le 2e varint comme un
  `u32` (`iVal`) puis calcule `iOff = ((i64)iVal) << 32`. Avec `D = 2^32` (essai initial),
  `iVal` est tronqué (2^32 → 0) ou `iVal ≥ 2^31` donne un `i64` négatif : `SafeAppend`
  (`iPos >= iPrev`) rejette le fantôme. Mesuré alors : `tmp.n = 1`, `nTail = −6`, et
  `VACUUM` en erreur `rc=11 fts5: corruption in table "ft"`. Avec `A = 0x7FFFFF00`,
  `D = 0x7FFFFF01` : deux varints de 5 o, positifs, distincts.
- **`B = 1`** : le delta entrant de `aa` à `S_i` et le delta sortant de la ligne fusionnée sont
  sur 1 o → entrée minimale (3 o pour l'entrée `aa` partagée) et sortie 16 o au lieu de 20.
- **Remplisseur `F_i`** : donne un successeur à la liste `aa` corrompue de `S_i` (sans
  successeur, le fantôme lit les zéros de padding et disparaît) et rend le delta suivant de
  `aa` (`A`) différent de celui de `ab` (`D`).
- **Sentinelle `T`** (terme `ab` seul, après `F_R`) : donne un successeur à la **dernière**
  liste `ab` corrompue. Sans elle (essai R = 41, première version), la fusion s'arrête sur
  `FTS5_CORRUPT_IDX` à la dernière ligne : `VACUUM ... rc=11 ... fts5: corruption in table "ft"`,
  aucun débordement.

---

## 3. Résultats mesurés

Build : amalgame officiel 3.54.0 (`/tmp/heap-prim/sqlite-amalgamation-3540000`), `sim_asan` =
`src/probe/vacuum_probe.c` + amalgame, `-O1 -g -fsanitize=address`, flags FTS3/4/5, RTREE,
DBSTAT, etc. (mêmes flags que `lab/sqlite/run_tests.sh`). `sim_probe` = copie instrumentée
(`NB_TRACE=1`, `agents/heap-prim/instrument.py` + dump hexadécimal des buffers) pour lire
`nOut`, `nSpace`, `out.n final`, `mergedrow`. Les bases sont construites par
`gen_small_overflow.py` (SQLite 3.54.0 CLI compilé depuis `shell.c`).

Chaque ligne est vérifiée par `sim_probe` (nOut/nSpace/final) **et** par ASan (1re écriture
hors bornes). `région` = taille de la région ASan = `nSpace + 8` (en-tête SQLite de 8 o dans
notre build Linux) ; la première adresse fautive est `out.p + nSpace`.

### 3.1 Premier débordement de chaque classe (R minimal)

| Capacité `nSpace` | R | `nOut` | `out.n` final | Débordement | 1re écriture ASan | Région ASan |
|---|---|---|---|---|---|---|
| **1024** | 45 | 935 | 1042 | **18 o** | `WRITE of size 14`, `memcpy` `sqlite3.c:258491` (`tmp`) | 1032 |
| 2048 | 89 | 1683 | 2054 | 6 o | `WRITE of size 1`, `sqlite3Fts5PutVarint` `:269830` via `:258425` | 2056 |
| 4096 | 178 | 3196 | 4101 | 5 o | `WRITE of size 2`, copie else-branch `:258509` | 4104 |
| 8192 | 356 | 6222 | 8195 | 3 o | `WRITE of size 1`, `sqlite3Fts5PutVarint` `:269837` via `:258425` | 8200 |
| 16384 | 713 | 12291 | 16406 | 22 o | `WRITE of size 14`, `:258491` | 16392 |
| 32768 | 1425 | 24395 | 32782 | 14 o | `WRITE of size 14`, `:258491` | 32776 |
| 65536 | 2850 | 48620 | 65557 | 21 o | `WRITE of size 14`, `:258491` | 65544 |

R minimal = plus petit R tel que `23R + 7 > nSpace` (et `nOut > nSpace/2`) :
R = 45, 89, 178, 356, 713, 1425, 2850. En dessous : pas de débordement (ex. R = 44 → final
1019 < 1024 ; R = 88 → 2031 < 2048).

### 3.2 Débordement maximal par classe (R calé sous la puissance de 2)

| Capacité `nSpace` | R | `nOut` | `out.n` final | Débordement | 1re écriture ASan | Région ASan |
|---|---|---|---|---|---|---|
| **1024** | 50 | 1020 | 1157 | **133 o** | `WRITE of size 14`, `:258491` | 1032 |
| 2048 | 110 | 2040 | 2537 | **489 o** | `WRITE of size 1`, `:269830` via `:258425` | 2056 |
| 4096 | 230 | 4080 | 5297 | **1201 o** | `WRITE of size 2`, `:258509` | 4104 |
| 8192 | 471 | 8177 | 10840 | **2648 o** | `WRITE of size 1`, `:269837` via `:258425` | 8200 |
| 16384 | 953 | 16371 | 21926 | **5542 o** | `WRITE of size 14`, `:258491` | 16392 |
| 32768 | 1917 | 32759 | 44098 | **11330 o** | `WRITE of size 14`, `:258491` | 32776 |
| 65536 | 3833 | 65331 | 88166 | **22630 o** | `WRITE of size 14`, `:258491` | 65544 |

- R = 3833 : `sim_asan` confirme la 1re écriture (région 65544) ; `sim_probe` (glibc non
  ASan) a fait un SIGSEGV avant la fin de la trace, mais `gen_small_overflow.py` donne
  `final = 88166` par la formule et la base tient sur une seule page (`block` 65187 o).
- La formule max pour 65536 est R = 3845 (`nOut = 65535`, `final = 88442`, débordement
  **22906 o**) — non testé (R = 3833 mesuré).
- Aucun débordement possible avec cette famille pour `nSpace ≤ 512` : `nOut ≤ 512` impose
  R ≤ 20, d'où `final = 23R + 7 ≤ 467 < 512` ; la marge fixe de 159 o du code n'est pas
  surmontable avec si peu de lignes. Le plus petit `nSpace` qui déborde est **1024**.

### 3.3 Extrait ASan (R = 45, nSpace 1024) — `logs/asan_r45.txt`

```text
WRITE of size 14 at 0x519000007288 thread T0
    #0 memcpy
    #2 in fts5MergePrefixLists  /tmp/.../sqlite3.c:258491
    #3 in fts5SetupPrefixIter   /tmp/.../sqlite3.c:258966
    ...
    #12 in execSql              /tmp/.../sqlite3.c:162146
    #15 in sqlite3RunVacuum     /tmp/.../sqlite3.c:162405
0x519000007288 is located 0 bytes after 1032-byte region [0x519000006e80,0x519000007288)
```

### 3.4 Extrait ASan (R = 471, nSpace 8192) — `logs/asan_r471.txt`

```text
WRITE of size 1 at 0x525000007108 thread T0
    #0 in sqlite3Fts5PutVarint  /tmp/.../sqlite3.c:269837
    #1 in fts5MergePrefixLists  /tmp/.../sqlite3.c:258425
    #2 in fts5SetupPrefixIter   /tmp/.../sqlite3.c:258966
    ...
0x525000007108 is located 0 bytes after 8200-byte region [0x525000005100,0x525000007108)
```

Trace (`logs/trace_summary.txt`) :

```text
R=45 : NBMERGE start nBuf=15 nOut=935  nSpace=1024  p1n=322
       mergedrow rowid=2147483393 out.n=20  tmp.n=14 nTail=-6 nMerge=2
       mergedrow rowid=4294966786 out.n=43  tmp.n=14 nTail=-6 nMerge=2
       ... (chaque ligne partagée +6, chaque paire +23)
       NBMERGE end out.n=1042 nSpace=1024
R=471: NBMERGE start nBuf=15 nOut=8177 nSpace=8192  p1n=3304
       NBMERGE end out.n=10840 nSpace=8192
```

---

## 4. Portée pratique (iOS) et ce qui reste à faire

- **Taille demandée** : `sqlite3Fts5BufferSize` fait `sqlite3_realloc64(NULL, nNew)` avec
  `nNew = nSpace` (puissance de 2 ≥ nOut). Sur le vrai `libsqlite3.dylib` 27.3,
  `sqlite3MemMalloc` appelle `malloc_type_zone_malloc(zone, nByte)` sans en-tête (+8) ni marge
  (`agents/ios-sqlite/RAPPORT.md` §2.4). Donc sur iOS le tampon `out` a une taille demandée
  **exactement `nSpace`** = 1024, 2048, 4096, 8192 (multiples exacts du quantum small 512) ou
  16384+ (multiples exacts de la page 16 Kio). Selon le modèle scalable de `libmalloc` il n'y
  aurait pas de marge d'arrondi à ces tailles ; **la question XZone / bucket réelle reste
  ouverte** (agent `allocator-273`).
- **Gain vs q7** : à 8192, q7 ne déborde pas (et à 16384 son débordement est de 52 o) ; ici
  2648 o à 8192 et 5542 o à 16384. Cela permet de viser directement les classes small
  (1024–8192) avec des débordements de plusieurs centaines à plusieurs milliers d'octets, ou
  la classe large (16 Kio) avec 5542 o.
- **Pas testé sur iPhone** : base malformée + écriture hors bornes réelle → test non bénin,
  accord explicite de l'humain requis, et d'abord le modèle d'allocateur (agent allocateur) et
  le choix de l'objet voisin (agent `neighbor-target`).
- **La cohérence du doclist de sortie** : `nTail = −6` rend le doclist fusionné incohérent
  (champ taille = 16, 14 octets écrits). Dans `sim_ios` (arrondi libmalloc, R = 45) le VACUUM
  rend `rc=0` et la table `pwn` contient `count(*) = 136` (au lieu de 2R+1 = 91) : la requête
  consomme le doclist corrompu sans erreur. Sous glibc non-ASan, le tas corrompu provoque un
  `abort` au `free`. Comportement réel dans `BackupAgent2` après le débordement : inconnu
  (dépend de l'objet voisin et du chemin d'erreur).

---

## 5. Pistes pour aller plus loin (labo)

1. **Tester l'effet sur iOS de façon contrôlée** une fois le voisin choisi : la famille permet
   de choisir la classe (1024 → 8192 → 16 Kio) et la taille exacte du débordement
   (3 o à 2648 o à 8192 ; 11330 o à 32768). Un test « discriminant » sûr n'existe pas (écriture
   hors bornes réelle) ; il faut l'accord de l'humain et une sauvegarde préalable.
2. **Supprimer l'incohérence `nTail`** sans perdre le ratio : il faudrait qu'une liste non
   corrompue termine la fusion (comme `ab` dans q7, avec une colonne > colonnes fantômes) — or
   une colonne légitime est ≤ 2000 alors que le fantôme à 5 o exige une colonne ≥ 2^28. Piste
   alternative : accepter l'incohérence (le SELECT `count(*)` ne s'arrête pas) ou utiliser deux
   SELECT smuggled (le premier pour le débordement, le second pour la suite).
3. **Autres ratios** : k = 3 listes avec 3 colonnes fantômes distinctes donnerait ~9 o de
   croissance pour ~28 o d'entrée (32 %, < 35 %) ; k = 16 listes partageant les mêmes rowids
   ont des colonnes identiques (2e fantôme sans marqueur) et un coût d'entrée bien supérieur.
   Non retenu.
4. **Réutiliser `pwn`/`count(*)`** : le SELECT smuggled peut être n'importe quelle requête
   préfixe (`ft('a*')`) ; la valeur écrite dans `pwn` dépend du doclist corrompu (136 pour
   R = 45) — sans importance pour le débordement.

---

## 6. Faits / hypothèses / échecs

### Faits (mesurés ici)

- Formules vérifiées pour R ∈ {45, 50, 89, 110, 178, 230, 356, 471, 713, 953, 1425, 1917, 2850,
  3833} : `nOut = 17R + 170`, `out.n final = 23R + 7`, `nSpace` = puissance de 2 suivante.
- ASan : débordement confirmé pour chacune de ces valeurs ; 1re écriture = 14 o
  (`sqlite3.c:258491`, copie `tmp.p`/`tmp.n`), 1 o (`sqlite3Fts5PutVarint` :269830/:269837
  depuis `fts5MergeAppendDocid` :258425), ou 2 o (`sqlite3.c:258509`, copie else-branch).
- Déborde dès `nSpace = 1024` (R = 45, 18 o) ; max mesuré 133 o à 1024, 489 o à 2048,
  1201 o à 4096, 2648 o à 8192, 5542 o à 16384, 11330 o à 32768, 22630 o à 65536.
- `tmp.n = 14`, `nTail = −6`, incrément `out.n` = 20 puis 23 par période (16 + 7) ; trace
  `logs/trace_summary.txt`.
- `sim_ios` (allocateur arrondi, R = 45) : VACUUM `rc=0`, `pwn` = 136 ; le doclist corrompu ne
  fait pas échouer la requête.
- Sans sentinelle `T` : `rc=11 fts5: corruption in table "ft"` à la dernière ligne, pas de
  débordement. Avec `D = 2^32` : fantômes rejetés/tronqués (`tmp.n = 1`).

### Hypothèses (non démontrées)

- Sur iOS, `malloc(nSpace)` (sans +8) tombe sur un bloc de taille exacte pour 1024/2048/4096/
  8192 (small, quantum 512) et 16384+ (pages 16 Kio) → le débordement atteint le voisin ou la
  suite de la région dès l'octet `nSpace` ; dépend de la zone réelle (scalable vs XZone).
- Le VACUUM de `BackupAgent2` continue après l'écriture hors bornes comme `sim_ios` (rc=0)
  tant que l'objet voisin n'est pas fatal ; non testé.
- La taille du débordement peut être ajustée au byte près via R et un remplissage éventuel de
  `nOut` (non fait ici).

### Échecs / limites

- Premier schéma avec `D = 2^32` (`tmp.n = 1`, positions fantômes invalides) ; corrigé par
  `A = 0x7FFFFF00`, `D = 0x7FFFFF01` (< 2^31).
- Sans sentinelle : erreur de corruption FTS5 à la dernière ligne.
- `nSpace ≤ 512` : pas de débordement dans cette famille (marge 159 o).
- Sous glibc non-ASan : `abort` au `free` (métadonnées de tas en ligne) dès qu'il y a
  débordement ; R = 3833 : SIGSEGV avant la fin de la trace `sim_probe`.
- La sortie `pwn` n'est pas fiable (doclist fusionné incohérent à cause de `nTail = −6`) ;
  ne pas utiliser cette famille pour un test bénin de type « pwn = valeur attendue ».
- Pas de test iPhone, pas de test dans `BackupAgent2`, pas de modèle libmalloc réel.

---

## 7. Fichiers et reproduction

```text
Nobreak/agents/overflow-max/
├── RAPPORT.md                  ce rapport
├── gen_small_overflow.py       générateur paramétré (R, --sqlite, --no-trap)
├── pocs/
│   ├── poc_1024_r45.db         20 480 o  sha256 520f80f166823776f64d27ec923ffc60b27701bd33353d4a7e8b9a9031c290b7  (déborde 18 o)
│   ├── poc_1024_r50.db         20 480 o  sha256 001fa7d3e8f3b464b48be3bf8c9222ef6efb13b7bb60f3339e06c3b17e8a278f  (déborde 133 o)
│   ├── poc_2048_r110.db        20 480 o  sha256 b78fa7a5e01349133317e783838c960032f9d97ae01949a1f681a7657ae1869c  (déborde 489 o)
│   ├── poc_4096_r230.db        28 672 o  sha256 f04e36a31f9ff5aeda111a7316e5787bdf317ecdcbe1a196922ef7650af08798  (déborde 1201 o)
│   ├── poc_8192_r471.db        36 864 o  sha256 f8f87cfb559a49845ba40628e95e622bf93de851f501ad5a73c2cabdfc0f9590  (déborde 2648 o)
│   └── poc_16384_r953.db       61 440 o  sha256 4c13c0d6da8161476d57063b9c383fb184bbe0d3228bbeb469847c524b4cf646  (déborde 5542 o)
└── logs/
    ├── asan_r45.txt            stack ASan (WRITE 14, :258491, région 1032)
    ├── asan_r471.txt           stack ASan (WRITE 1, :269837, région 8200)
    ├── asan_r953.txt           stack ASan (WRITE 14, :258491, région 16392)
    └── trace_summary.txt       extraits NB_TRACE (nOut/nSpace/final, mergedrow)
```

Les PoC contiennent la vue `pwn` + la ligne falsifiée `sqlite_schema`
(`CREATE TABLE IF NOT EXISTS pwn AS SELECT count(*) FROM ft('a*')`) et le `ft_config`
`pgsz = 65536`. Chaque `.db` est reproductible octet pour octet :

```sh
# 1. outils (une fois)
AMAL=/tmp/heap-prim/sqlite-amalgamation-3540000   # ou télécharger sqlite-amalgamation-3540000.zip
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0"
gcc -O1 -o sqlite3_354 "$AMAL/shell.c" "$AMAL/sqlite3.c" -I"$AMAL" $FLAGS -lpthread -ldl -lm
gcc -O1 -g -fsanitize=address -o sim_asan src/probe/vacuum_probe.c "$AMAL/sqlite3.c" -I"$AMAL" $FLAGS -lpthread -ldl -lm

# 2. base + déclenchement + ASan
python3 agents/overflow-max/gen_small_overflow.py 45 /tmp/poc.db --sqlite ./sqlite3_354
ASAN_OPTIONS=detect_leaks=0 ./sim_asan run /tmp/poc.db /tmp/out.db   # WRITE of size 14 ... :258491
```

Note : la base générée pour R = 45 sans `--no-trap` contient déjà le piège ; pour observer le
VACUUM en cours d'exécution, `sim_asan run /tmp/poc.db /tmp/out.db` suffit.
