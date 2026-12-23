# heap-prim — CVE-2026-154740 : du memcpy hors bornes vers un primitif exploitable sur iOS arm64e

Sous-agent « heap-prim », 2026-12-23. Périmètre : `Nobreak/agents/heap-prim/` uniquement
(scratch : `/tmp/heap-prim`). Aucun commit, aucun push, aucun appareil touché.

**Statut : laboratoire Linux x86_64, SQLite 3.54.0 (amalgame officiel, sha256
`2da161e310ef0aba3465f22a4d12b8a43723236f0942fa76e8aac523c3317243`). Rien n'est testé sur
iPhone ; aucun exploit arm64e n'est écrit.** Faits mesurés, hypothèses et échecs sont séparés (§8).

---

## 0. Résumé

1. **Le « débordement de 272 octets » du PoC public n'est en réalité que 52 octets hors du
   tampon** (plus 8 octets du `memset` final, soit 60 octets au total). ASan rapporte
   `WRITE of size 272` parce que le `memcpy` de 272 octets *commence* à l'offset 16164 d'un
   tampon de 16384 octets. C'est le seul site d'écriture fautif du PoC (`sqlite3.c:258509`,
   branche « copie simple »), après 217 lignes fusionnées dans la branche `merge`.
2. **Les octets écrits sont contrôlés par la base** : la région de position-list de 270 octets
   du doclist de `rowid=1000000` (bloc `ft_data.id=412316860417`, offsets 13..282) est recopiée
   telle quelle hors du tampon. Un patch de cette région change les octets du débordement
   (vérifié par trace et ASan).
3. **La taille du débordement est réglable** : dans cette famille de générateur, le dépassement
   final vaut `G − 159` octets, avec `G = N − 5` (`N` = nombre de colonnes/docs) et 159 =
   marge fixe `9 + 10×15` du code. En ajustant le nombre de tokens `T` du document
   `rowid=1000000` pour placer `nOut` exactement sur une puissance de 2, on obtient :
   **52 octets** (`N=216, T=270`), **270 octets** (`N=434, T=304`), **707 octets**
   (`N=871, T=297`), **1580 octets** (`N=1745, T=283`). Limite pratique ≈ **1581 octets**
   (plafond `SQLITE_MAX_COLUMN` = 2000 : au-delà, `nOut` ne peut plus atteindre la puissance
   de 2 suivante, 262144).
4. **Problème côté iOS : l'arrondi de `libmalloc` absorbe tout.** SQLite alloue
   `capacité + 8` octets via `malloc_zone_malloc(malloc_default_zone(), …)`. Avec le
   scalable zone d'iOS (médium désengagé sous 32 GiB de RAM), une capacité ≥ 16384 donne une
   allocation « large » arrondie à la page de 16 Kio : `16392 → 32768`, soit **16376 octets
   de marge** — bien plus que les 1581 octets maximaux. Les capacités plus petites ont
   8 octets de marge (tiny, ≤ 512 o) ou 504 octets (small, 1024–8192 o), mais cette famille
   de générateur ne déborde pas dans ces classes (il faudrait `G > 663` avec `nOut ≤ 8192`).
   Un banc `sim_ios.c` qui reproduit cet arrondi montre que le VACUUM **réussit sans crash**
   et sans corruption d'un autre objet pour les 4 tailles testées (52 / 270 / 707 / 1580 o).
5. **Conséquence** : sur un BackupAgent2 utilisant le scalable zone (cas par défaut d'un
   démon système non « critique »), CVE-2026-154740 tel que construit **n'atteint pas de
   bloc voisin** ; c'est une écriture silencieuse dans la marge de sa propre allocation de
   32 Kio. Deux issues restent ouvertes, détaillées §7 : (a) **XZone** (XZM) — si
   BackupAgent2 y est basculé sur iOS 27.3, l'arrondi/bucket est différent et le débordement
   pourrait toucher un bloc voisin ; (b) **augmenter le taux de croissance `G`/entrées** pour
   déborder dans la classe « small » (marge 504 o) — non démontré, piste la plus concrète
   au labo.

---

## 1. Méthode et reproduction

Amalgame SQLite 3.54.0 téléchargé depuis
`https://www.sqlite.org/2026/sqlite-amalgamation-3540000.zip` dans `/tmp/heap-prim/`.
Compilation (gcc 13.3, Linux x86_64) avec les mêmes options que
`Nobreak/lab/sqlite/run_tests.sh` (FTS3/4/5, FTS3_TOKENIZER, RTREE, DBSTAT, … `DQS=0`).

- `sim_asan` : `Nobreak/src/probe/vacuum_probe.c` + amalgame, `-fsanitize=address`.
- `sim_trace` : amalgame instrumenté par `instrument.py` (voir §5), sans ASan.
- `sim_ios` : amalgame non modifié + `sim_ios.c` (allocateur SQLite personnalisé qui applique
  l'arrondi libmalloc iOS, voir §6).

```sh
cd /tmp/heap-prim
# (télécharger/décompresser sqlite-amalgamation-3540000.zip, copier q7.db et q7_vac.db)
python3 /chemin/Nobreak/agents/heap-prim/instrument.py        # écrit /tmp/heap-prim/sqlite3_trace.c
# compiler sim_asan et sim_trace (flags dans build_trace.sh)
ASAN_OPTIONS=detect_leaks=0 ./sim_asan run q7_vac.db q7_out.db
NB_TRACE=1 ./sim_trace run q7_vac.db q7_out.db 2> trace.err
```

Reproduction du PoC : `q7_vac.db` (fourni par `agents/sqlite-stronger/pocs/`) ou régénéré par
`gen_variant.py --ncols 216 --last-tokens 270` (sortie SQL identique ; base obtenue sha256
`4ee1dac8fab4731e80a14583238038788cb98eb22f40ad1843bcb16285b7d2f6`, identique à `q7.db`)
puis `q7_vacuum_trap.sql`.

ASan (identique au rapport `sqlite-stronger`) :

```text
WRITE of size 272 at 0x529000009208
  #0 memcpy
  #2 fts5MergePrefixLists  sqlite3.c:258509
  #3 fts5SetupPrefixIter   sqlite3.c:258966
  #4 sqlite3Fts5IndexQuery sqlite3.c:259683
  ... fts5ExprNearInitAll → fts5ExprNodeFirst → sqlite3Fts5ExprFirst →
      fts5CursorFirst → fts5FilterMethod → sqlite3VdbeExec → ...
      execSql (162146) → execSqlF (162177) → sqlite3RunVacuum (162405)
0x529000009208 is located 0 bytes after 16392-byte region
```

---

## 2. Portée réelle du débordement : 52 octets, pas 272

Trace instrumentée de `q7_vac.db` (`N = 216`, `T = 270`), extraits :

```text
NBMERGE start nBuf=15 nOut=16384 out=… nSpace=16384 p1n=1659
NBMERGE input aBuf[0].n=3 aBuf[1].n=14563 aBuf[2..14].n=0
… 217 lignes « NBMERGE mergedrow » (rowid=2, 5, 6, 8, 11, … 23225 ; nMerge=2, nTail=0) …
NBMERGE copy rowid=1000000 out.n=16164 nSpace=16384 len=272 nPoslist=270 nSize=2 … OVERFLOW
NBMERGE OVERFLOW … bytes: 84 1c 02 03 03 03 … (272 octets)
NBMERGE end out.n=16436 nSpace=16384 out.p=…
```

- `nOut = 1659 + 3 + 14563 + 9 + 10×15 = 16384` → `sqlite3Fts5BufferSize` alloue
  `nSpace = 16384`.
- La branche `else` (une seule liste pour ce rowid) copie 272 octets à partir de `out.n =
  16164` : `16164 + 272 = 16436`, soit **52 octets au-delà de 16384**. ASan signale la
  totalité du `memcpy` (272) car la destination déborde ; l'excédent réel est 52.
- Ensuite `memset(&out.p[out.n], 0, 8)` écrit 8 zéros supplémentaires aux offsets 16436..16443
  (52..59 hors tampon), puis le tampon est libéré.
- Côté glibc (non-ASan), c'est l'en-tête du chunk voisin (métadonnées en ligne) qui est écrasé :
  `free(): invalid next size (normal)` → SIGABRT ; pour `N ≥ 432`, SIGSEGV.
- Après la fusion, `fts5SetupPrefixIter` alloue `pData = sqlite3_malloc64(16 + s.doclist.n + 8)`
  = 16464 octets (`s.doclist.n = 16436`) puis copie `s.doclist.n` octets depuis `out.p` :
  **52 octets lus hors du tampon** (dans la marge de l'allocation) sont recopiés dans le
  doclist FTS5. Voir §7 pour la question de fuite.

Le commentaire du code dit que la sortie peut grossir de jusqu'à `(nBuf+1)` positions
supplémentaires de 10 octets ; la marge `9 + 10×nBuf = 159` est censée l'absorber. Ici la
croissance cumulée `G` dépasse 159 de 52.

---

## 3. Contrôle des octets écrits

La base `q7.db` contient un bloc `ft_data` de 284 octets, `id = 412316860417` (`0x600000001`,
feuille du segment 96, terme `0ab` = « ab »), qui porte l'entrée du doclist `rowid=1000000` :

```text
offset 0..3   : 00 00 01 1b     (en-tête de page)
offset 4..7   : 03 30 61 62     (longueur 3, terme "0ab")
offset 8..10  : bd 84 40        (delta rowid = 1000000)
offset 11..12 : 84 1c           (varint nPos = 540 → nPoslist = 270 ; nSize = 2)
offset 13..282: 02 03 03 … 03   (position-list, 270 octets)
offset 283    : 04              (octet de pied de page, hors entrée)
```

L'entrée copiée par `fts5BufferSafeAppendBlob(&out, pI->aPoslist, nPoslist+nSize)` est
exactement `offset 11..282` (272 octets).

**Expérience 1 — patch d'un octet** : remplacer l'octet 150 (`0x03`) par `0x41` dans
`ft_data.block` de `q7_vac.db` → le dump `NBMERGE OVERFLOW` montre `0x41` à la position
correspondante ; ASan rapporte toujours `WRITE of size 272` ; même comportement.

**Expérience 2 — motif complet** : remplacer les 270 octets `offset 13..282` par
`41 42 43 … 5a 41 42 …` → dump :

```text
NBMERGE OVERFLOW rowid=1000000 out.n=16164 nSpace=16384 len=272 bytes:
  84 1c 41 42 43 44 45 46 47 48 49 4a 4b 4c 4d 4e 4f 50 51 52 53 54 55 56 57 58 59 5a 41 42 …
NBMERGE end out.n=16436 nSpace=16384
```

ASan : `WRITE of size 272` au même endroit (`sqlite3.c:258509`).

**Contraintes observées** :
- Les octets 13..282 sont opaques pour l'itérateur de doclist (il ne lit que le delta rowid
  et le varint `nPos` puis saute `nPoslist` octets) : **contenu arbitraire**.
- L'octet 283 (pied de page) n'en fait pas partie : le passer à `0x41` fait disparaître
  l'entrée de l'itération (`p1n` 1659 → 1384, plus de copie `rowid=1000000`, VACUUM rc=0).
  Le laisser tel quel.
- La longueur `len = nSize + nPoslist` est réglée par le nombre de tokens `T` du document
  `rowid=1000000` : `len = T + 2` (`T=100 → 102`, `T=2000 → 2002`). Le varint `nPos`
  (offset 11..12) peut aussi être choisi, mais doit rester cohérent avec la taille réelle.
- Pour les gros `N` (`≥ 871`), le premier débordement ASan se produit dans la **branche
  merge**, `sqlite3.c:258491` (`fts5BufferSafeAppendBlob(&out, tmp.p, tmp.n)`), avec
  `tmp.n = 72` : les octets viennent du tampon temporaire `tmp` (positions fusionnées,
  ré-encodées par `sqlite3Fts5PoslistSafeAppend` depuis les position-lists de la base) ; les
  écritures suivantes (`:258493`, copie de `nTail`, puis lignes suivantes) portent le total à
  `final − nSpace` (707 / 1580 octets). Le contenu vient des données de position-list de la
  base (non patché individuellement ici).

---

## 4. Mise à l'échelle du débordement (générateur paramétré)

`gen_variant.py` est dérivé de `q7_prefix_gen.py` ; il paramètre `--ncols N` (216 dans le
PoC) et `--last-tokens T` (270 dans le PoC). Pour cette famille :

- pour `N ≥ ~128` : `nOut(N,270) = 16384 + 75·(N − 216)` (±1 d'arrondi) ; `nOut(N,T) = nOut(N,270) + (T − 270)`.
- `final = nOut + (N − 164)` (indépendant de `T`), donc l'excédent hors tampon vaut
  `extent = final − nSpace`. Pour l'avoir maximal, on choisit `T` tel que `nOut = nSpace`
  (puissance de 2) : `extent = N − 164`.
- Limite : `SQLITE_MAX_COLUMN` par défaut = 2000 (non surchargé dans les options Apple
  listées ; à confirmer sur le binaire iOS). À `N = 2000`, `nOut ≈ 150 000 < 262144`, donc la
  puissance de 2 atteignable la plus haute est 131072 avec `N ≈ 1745` → **extent max
  ≈ 1581 octets** pour cette famille.

Mesures (chaque ligne : base générée, piégée par `q7_vacuum_trap.sql`, `sim_trace` puis
`sim_asan`) :

| N | T | `nOut` | `nSpace` | `before` (out.n) | `len` | `final` | **excédent hors tampon** | Première erreur ASan | non-ASan (glibc) |
|---|---|---|---|---|---|---|---|---|---|
| 216 | 270 | 16384 | 16384 | 16164 | 272 | 16436 | **52** | WRITE 272, `:258509` | SIGABRT `free(): invalid next size` |
| 216 | 250 | 16364 | 16384 | 16164 | 252 | 16416 | **32** | (idem) | SIGABRT |
| 216 | 200 | 16314 | 16384 | 16164 | 202 | 16366 | 0 (pas de débordement) | — | rc=0 |
| 434 | 304 | 32768 | 32768 | 32732 | 306 | 33038 | **270** | WRITE 306, `:258509`, après région 32776 | SIGSEGV |
| 871 | 297 | 65536 | 65536 | 65944 (déjà hors) | 299 | 66243 | **707** | WRITE 72, `:258491` (tail), après région 65544 | SIGABRT |
| 1745 | 283 | 131071 | 131072 | 107215 | 285 | 132652 | **1580** | WRITE 72, `:258491`, après région 131080 | SIGABRT |
| 1745 | 270 | 131058 | 131072 | 107215 | 272 | 132639 | **1567** | WRITE 72, `:258491` | SIGABRT |
| 1746 | 270 | 131133 | 262144 | 107215 | 272 | 132715 | 0 (pas de débordement) | — | rc=0 |

Tailles des bases : `N=216` 131 072 o ; `N=434` 327 680 o ; `N=871` 1 118 208 o ;
`N=1745` 4 362 240 o. (Les fichiers de test restent dans `/tmp/heap-prim/vars/`, non versionnés.)

Détail utile : pour `N=871` et `N=1745`, `final − nOut = 707` / `1581` = `N − 164`, ce qui
confirme la formule ; l'écriture hors bornes commence dans la branche merge
(`:258491`, `tmp.p`/`tmp.n=72`) et non dans la copie finale.

---

## 5. Allocations autour du tampon `out` (trace instrumentée)

`instrument.py` patche une copie de l'amalgame et journalise, quand `NB_TRACE=1` :
`NBALLOC` (chaque `sqlite3MemMalloc/Free/Realloc`), `NBFTSDATA` (`fts5DataRead`),
`NBMERGE start/input/copy/mergedrow/overflow/end`, `NBFORMERGE`.

Extrait pour `q7_vac.db` (`N=216, T=270`) :

- `out` : `sqlite3Realloc(NULL, 16384)` → `sqlite3MemMalloc(16384)` → **`malloc_zone_malloc(zone,
  16392)`** (en-tête SQLite de 8 octets). `seq=2737`, alloué au début de
  `fts5MergePrefixLists` par `sqlite3Fts5BufferSize`.
- `tmp` : `M 64` puis `R 64→128` (`seq=2738-2739`) pendant la fusion ; libéré à la fin.
- `p1` (`s.doclist` avant fusion) : 2048 o (`seq=2711`).
- Après `NBMERGE end` : libérations `p1` (2048), `tmp` (128), un tampon 16384, puis
  `pData = M 16464` (`16 + 16436 + 8`), `M 368`, puis `F out` (16384) → c'est ce `free` qui
  déclenche l'abort glibc.
- Dans le tas glibc, `out` (0x…41558) réutilise l'adresse d'un bloc de 32 768 o libéré
  (`seq=2735`) ; les allocations vivantes voisines sont à `-0x78f0`, `-0x7710`, `-0x6030`,
  `-0x4010`. **Ces adresses ne prédisent rien pour iOS** (allocateur différent).

**Côté Apple** (source `apple-oss-distributions/libmalloc`, `main`, consultée le 23/12/2026 ;
`sqlite3.c:28300-28510` pour SQLite) :

- SQLite est compilé `SQLITE_SYSTEM_MALLOC` ; sous `__APPLE__`, `SQLITE_MALLOC(x)` =
  `malloc_zone_malloc(_sqliteZone_, x)`. `sqlite3MemInit` fait
  `_sqliteZone_ = malloc_default_zone()` si `hw.ncpu > 1` (cas de l'iPhone 13 Pro) — donc
  **zone par défaut du processus**, pas de zone dédiée.
- `sqlite3MemMalloc(n)` demande `n + 8` octets et renvoie `raw + 8` (en-tête = taille).
- `libmalloc/src/thresholds.h` : `TINY_LIMIT_THRESHOLD = 1008` (quantum 16), `SMALL_LIMIT_THRESHOLD
  = 15×1024` sur iOS (quantum 512), `MEDIUM_QUANTUM = 32 Kio`, `MEDIUM_LIMIT_THRESHOLD = 8 Mio`,
  `MEDIUM_ACTIVATION_THRESHOLD = 32 GiB`.
- `magazine_malloc.c:1733` : `is_medium_engaged = magazine_medium_enabled && memsize >=
  magazine_medium_active_threshold` → **non engagé sur un iPhone de 6 Go** (si le libmalloc
  embarqué garde ces seuils ; non vérifié sur le binaire 27.3).
- `magazine_malloc.c:261-298` : au-delà de `SMALL_LIMIT_THRESHOLD`, `large_malloc` avec
  `round_large_page_quanta(size)` ; `base.h:144` prend `max(vm_kernel_page_shift,
  vm_page_shift)` = 14 (16 Kio) sur arm64e iOS.
- `sim_ios.c` applique cet arrondi : ≤ 1008 → multiple de 16 ; ≤ 15360 → multiple de 512 ;
  au-delà → multiple de 16384.

Conséquences pour une capacité `2^k` (demande `2^k + 8`) :

| Capacité `nSpace` | Demande | Classe iOS | Bloc arrondi | Marge après le tampon |
|---|---|---|---|---|
| ≤ 512 (k≤9) | ≤ 520 | tiny (16 o) | `2^k + 16` | **8 o** |
| 1024–8192 (k=10..13) | 1032–8200 | small (512 o) | `2^k + 512` | **504 o** |
| ≥ 16384 (k≥14) | ≥ 16392 | large (page 16 Kio) | `2^k + 16384` | **16376 o** |

Même si la page était de 4 Kio (elle ne l'est pas sur arm64e iOS), la marge « large » serait
de 4080 o > 1581 o : la conclusion ne change pas.

---

## 6. Vérification avec l'arrondi iOS (`sim_ios`)

`sim_ios.c` installe un allocateur SQLite (`sqlite3_config(SQLITE_CONFIG_MALLOC)`) qui
reproduit l'arrondi ci-dessus avec de vrais blocs `malloc` de taille arrondie (pas de
métadonnées dans la marge). Résultats de `sim_ios run <base> <sortie>` :

| Base | `rc` VACUUM | Valeur dans la table `pwn` de sortie | Crash |
|---|---|---|---|
| `q7_vac.db` (N=216, débordement 52 o) | 0 | 218 | non |
| `vx_434_304_vac.db` (270 o) | 0 | 436 | non |
| `vy_871_297_vac.db` (707 o) | 0 | 873 | non |
| `vy_1745_283_vac.db` (1580 o) | 0 | 1747 | non |

**Lecture** : avec l'arrondi du scalable zone, les écritures hors tampon restent dans la marge
de l'allocation de 32 Kio (ou plus) ; rien d'autre n'est touché, `VACUUM` réussit, la requête
`SELECT count(*) FROM ft('a*')` retourne `N+2` lignes et la table `pwn` est créée normalement.
Le débordement est **silencieux et sans effet mémoire utile** dans ce modèle.

Ce que `sim_ios` ne prouve pas : le comportement réel de `BackupAgent2` (voir §7 : XZone) ;
il ne remplace pas un test sur iOS et ne couvre pas les allocations < 16 Kio d'autres objets.

---

## 7. Analyse : peut-on quand même exploiter ? Objets voisins et plan

### 7.1 Les deux scénarios d'allocateur (question n°1 à trancher)

- **Scalable zone (attendu pour un démon système non critique)** : le débordement de cette
  famille reste dans la marge (8 / 504 / 16376 o) ; aucun objet voisin n'est atteint. Pour
  atteindre un voisin il faudrait :
  - capacité **≤ 8192** (small, marge 504) et excédent **> 504** → il faut `G > 159 + 504 = 663`
    avec `nOut ≤ 8192` (et idéalement `nOut = 8192` pour que l'excédent = `G − 159`).
  - ou capacité **≤ 512** (tiny, marge 8) et `G > 167` avec `nOut ≤ 512` : la marge fixe 159
    du code (`9 + 10×15`) rend cet objectif très difficile (il faudrait plus de 167 o de
    croissance pour ≤ 353 o d'entrées).
- **XZone (XZM)** : depuis iOS 17/18, Apple dirige vers XZM les processus « critiques » et les
  apps tierces ; les sources publiques de `libmalloc` ne contiennent pas XZM. Si
  `BackupAgent2` utilise XZM sur 27.3, les allocations non typées de SQLite (`malloc_zone_malloc`
  sans type) sont bucketisées et l'arrondi n'est pas celui du scalable zone ; un débordement de
  52 à 1580 o pourrait alors toucher le bloc suivant du même bucket. **Non déterminé ici** (pas
  de libmalloc 27.3 dans le labo, `BackupAgent2` seul ne suffit pas à le savoir). À vérifier
  par extraction de `libmalloc.dylib` (dyld shared cache) et/ou test discriminant sur appareil.

### 7.2 Augmenter `G` : la piste labo la plus concrète

Dans le générateur q7, `G = N − 5` (≈ 1 octet de croissance par colonne/doc fusionné). Le
code de `fts5MergePrefixLists` indique que la sortie peut gagner jusqu'à `(nBuf+1)` positions
fantômes de 10 octets par position-list corrompue (interprétation de `-1`/EOF comme position
dans `sqlite3Fts5PoslistSafeAppend`). Si l'on construit une base où **plusieurs rowids sont
présents dans ≥ 2 listes avec des position-lists malformées très courtes** (octets de
continuation varint en fin de liste, valeurs de colonne énormes), chaque ligne fusionnée peut
croître de plusieurs dizaines d'octets pour quelques octets d'entrée. Objectif chiffré :
**`G > 663` avec `nOut ≤ 8192`** → excédent > 504 dans la classe small (bloc 8704 o).
Étapes : instrumenter `G` par rowid (`out.n` avant/après chaque ligne fusionnée, déjà loggé
par `instrument.py` : `NBMERGE mergedrow`), puis générer/corriger directement les blocs
`ft_data` (le format est simple : en-tête 4 o, terme, doclists varint) au lieu de passer par
les INSERT FTS5. **Non démontré à ce stade.**

### 7.3 Objet voisin candidat (si un débordement atteint la classe small, marge 504)

- Même classe `msize=17` (8192 + 8 → 8704) : un autre `Fts5Buffer` de capacité 8192 (`s.doclist`
  ou `aBuf` d'une fusion précédente), ou `pData` (`16 + s.doclist.n + 8`, si `n ≈ 8400` →
  8704). Un `Fts5Buffer` voisin est `{u8 *p; int n; int nSpace}` (16 o) : écraser `p` (pointeur
  de données, **non signé PAC**), `n` ou `nSpace` donne un levier sans adresse connue si l'on
  ne touche qu'aux entiers (ex. `nSpace` énorme → écritures suivantes hors bornes ; `n`
  négatif/grand → lectures). Un `Fts5Data` voisin est `{u8 *p; int nn; int szLeaf}` : écraser
  `nn`/`szLeaf` (entiers, sans ASLR) peut produire des lectures/écritures hors bornes dans
  les pages FTS5.
- Pour un pointeur, il faut une fuite d'adresse (ASLR) et tenir compte de PAC : les pointeurs
  de données ne sont pas authentifiés, les pointeurs de code oui ; `fts3_tokenizer(1 arg)`
  est un candidat de fuite documenté (autre agent). Non intégré ici.
- Sous XZM, l'objet voisin dépend du bucket/type ; à modéliser seulement quand le scénario
  allocateur sera connu.

### 7.4 Fuite par lecture hors bornes

Après le débordement, `memcpy(pData->p, s.doclist.p, s.doclist.n)` lit 52 octets (PoC) à
1580 octets (N=1745) au-delà de `out.p`, dans la marge de l'allocation. Dans une grande
allocation VM fraîche la marge est à zéro ; si la page est recyclée (large cache / « death
row » de libmalloc), elle peut contenir des données résiduelles. Ces octets sont copiés dans
le doclist FTS5 (`pData`) et pourraient influencer/réapparaître via une requête smuggled
(`snippet`/`highlight`, longueurs, comptage) dans la table `pwn` écrite dans la copie de
sauvegarde. Hypothèse non testée (le banc `sim_ios` met la marge à zéro car `malloc` ne
recycle pas de contenu utile ici).

### 7.5 Test discriminant sur appareil (à réserver à l'humain, non bénin)

Faire une sauvegarde locale avec une base `q7_vac` (ou variante) plantée dans `Documents` :
- si BackupAgent2 utilise le scalable zone, la sauvegarde devrait **réussir** et la copie
  contenir `pwn = 218` (comme `sim_ios`) ;
- si elle échoue/crash (BackupAgent2), c'est que l'allocateur n'absorbe pas (XZM ou autre) —
  information capitale pour la suite.
Ce n'est **pas** un test bénin (base malformée, écriture hors bornes réelle) : accord explicite
de l'humain requis, et à ne pas lancer dans le cadre de ce sous-agent.

---

## 8. Faits / hypothèses / échecs

### Faits (mesurés ici)

- Amalgame 3.54.0 officiel (sha256 `2da161e3…`) ; `gen_variant.py` par défaut régénère `q7.db`
  à l'identique (sha256 `4ee1dac8…`).
- `q7_vac.db` : ASan `WRITE of size 272` (`:258509`) après région 16392 o ; excédent réel
  **52 o** (+8 o de `memset`), `final = 16436`.
- Trace : `nOut=16384`, `nSpace=16384`, 217 lignes fusionnées (`nMerge=2`, `nTail=0`), 1 copie
  (`rowid=1000000`, `len=272`, `nPoslist=270`, `nSize=2`), avant copie `out.n=16164`.
- Patch des octets 13..282 de `ft_data.id=412316860417` → octets du débordement contrôlés
  (motif `41..5a` visible dans le dump) ; octet 283 hors entrée.
- `len = T + 2` pour le doc `rowid=1000000` ; `T` testé de 100 à 2000.
- `final − nOut = N − 164` dans cette famille (N ≥ 128) ; `nOut(N,270) = 16384 + 75·(N−216) ± 1`.
- Extensions mesurées : 52 (N=216,T=270), 270 (434,304), 707 (871,297), 1580 (1745,283) ;
  ASan confirme `WRITE of size 306` à `:258509` (N=434) et `WRITE of size 72` à `:258491`
  (N=871/1745, branche merge, `tmp.p`/`tmp.n=72`) juste après la région.
- `sim_ios` (arrondi libmalloc iOS) : rc=0, aucune corruption visible, `pwn` = 218/436/873/1747
  pour les 4 tailles.
- libmalloc (source publique `main`, 23/12/2026) : seuils tiny 1008 / small 15 Kio (iOS) /
  médium 32 Kio quantum non engagé sous 32 GiB / large arrondi page 16 Kio ; SQLite ajoute
  8 o et utilise `malloc_default_zone()` sur multicœur.

### Hypothèses (non démontrées)

- La conclusion « pas de corruption d'objet voisin » vaut pour BackupAgent2 si et seulement si
  sa zone par défaut est le scalable zone (et si les seuils du libmalloc 27.3 sont ceux de
  `main`). Non vérifié sur le binaire 27.3.
- XZone pourrait rendre le débordement utile (arrondi/bucket inconnus publics).
- On peut augmenter `G` au-delà de 663 avec `nOut ≤ 8192` en exploitant les positions fantômes
  (10 o par liste) ; plausible d'après les commentaires du code, non réalisé.
- La lecture hors bornes de 52–1580 o dans la marge pourrait fuiter des données recyclées vers
  le doclist / la table `pwn` ; non testé.
- La limite `SQLITE_MAX_COLUMN = 2000` s'applique au libsqlite3 d'iOS 27.3 (options Apple
  listées : pas de surcharge vue) ; à confirmer.

### Échecs / limites

- Aucune corruption d'objet voisin dans le modèle iOS scalable pour les 4 tailles testées.
- Impossible de faire déborder cette famille dans la classe small (≤ 8192 o) : à `nOut ≤ 8192`,
  `N ≈ 107` et `G − 159 = N − 164 < 0`.
- Le patch naïf de l'octet 283 (pied de page) fait disparaître le déclenchement (piège).
- `sim_ios` n'est pas un faithful libmalloc (pas de nano/tiny réels, pas de magazines, pas de
  recyclage de contenu, pas de XZM) ; il ne sert qu'à tester l'effet de l'arrondi.
- Pas de test iPhone, pas de libsqlite3.dylib iOS 27.3 dans ce labo, pas d'exploit arm64e.

---

## 9. Fichiers livrés et commandes

```text
Nobreak/agents/heap-prim/
├── RAPPORT.md          ce rapport
├── instrument.py       patch la copie de sqlite3.c 3.54.0 : logs NBALLOC/NBFTSDATA/NBMERGE/NBFORMERGE
├── gen_variant.py      générateur q7 paramétré (--ncols, --last-tokens) ; défaut = q7.db
├── sim_ios.c           harnais VACUUM avec allocateur SQLite « arrondi libmalloc iOS »
└── analyze_trace.py    résumé d'une trace NB_TRACE (allocations vivantes autour de out)
```

Commandes clés (dans `/tmp/heap-prim`, `$GEN=<chemin>/gen_variant.py`) :

```sh
# variante paramétrée
python3 $GEN --ncols 434 --last-tokens 304 > g.sql
(printf '.bail off\n.open v.db\n'; cat g.sql) | ./sqlite3_354
cp v.db v_vac.db && ./sqlite3_354 v_vac.db < q7_vacuum_trap.sql
NB_TRACE=1 ./sim_trace run v_vac.db out.db 2> trace.err
python3 <chemin>/analyze_trace.py trace.err
ASAN_OPTIONS=detect_leaks=0 ./sim_asan run v_vac.db out.db
# modèle d'arrondi iOS
./sim_ios run v_vac.db out_ios.db   # rc=0, SELECT * FROM pwn dans out_ios.db
```

Remarque pour la suite : `docs/mobilebackup.md` et `docs/state-of-play.md` parlent encore de
« 272-byte overflow » ; le présent rapport précise qu'il s'agit de l'accès ASan (272 o) et de
52 o hors tampon pour le PoC, et que l'arrondi libmalloc iOS absorbe cette famille.
