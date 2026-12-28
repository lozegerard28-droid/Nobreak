# bug49-273 — bug 49 (`d829805113`, FTS3/FTS4 NEAR) dans iOS 27.3 : le garde du 12/06 est présent, le correctif du 18/12 absent → **débordement de tas de taille et de contenu pilotés** (pas 1 octet : 323 o pour le PoC amont, jusqu'à 60 Ko et plus en réglant la racine forgée)

Sous-agent « bug49-273 », vague 26, 2026-12-27. Périmètre : `Nobreak/agents/bug49-273/` et
scratch `/tmp/bug49-273/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : labo Linux x86_64 + statique 27.3).

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Le garde du 12/06/2026 (`85afd8e291`, « delta négatif refusé » dans `fts3PutDeltaVarint`) est-il dans `libsqlite3` 27.3 ? | **OUI, présent** aux deux sites inlinés : `fts3PoslistMerge` 0x19e8d1ba8 (boucle de varint 0x19e8d1e6c : `0x19e8d1e5c subs x12, x8, x11 ; 0x19e8d1e60 b.mi #0x19e8d1ea0` → 0x19e8d1ea0 `mov x8, x11` = on garde l'ancien `iPrev`) et `fts3PoslistPhraseMerge` 0x19e8d2158 (boucle 0x19e8d2410 : `0x19e8d2400 subs x9, x8, x21 ; 0x19e8d2404 b.mi #0x19e8d242c` → 0x19e8d242c `mov x8, x21`). C'est le code de 3.54.0/3.55.0, pas celui de 3.53.0 (qui écrit le delta inconditionnellement). | **Fait statique** (`tools/apple_check_d829805113.py`) |
| 2 | Le correctif du 18/12/2026 (`d829805113`, bug 49 : bornes `pEnd` + `pRc`) y est-il ? | **NON, absent** : `fts3PoslistMerge` est appelé avec **3 arguments** (`0x19e8d510c : mov x0, sp ; add x1, sp, #0x28 ; add x2, sp, #0x10`) — pas de `pEnd` ; aucune comparaison de fin de tampon dans la boucle d'écriture ; `fts3EvalNearTrim` (0x19e8d5054) a 5 arguments (pas de `pRc`). 27.3 (14/12/2026) est de toute façon antérieur au correctif (18/12). | **Fait statique** |
| 3 | Le bug 49 s'applique-t-il à 27.3 ? | **OUI** : 27.3 = garde présent + correctif absent = exactement l'état de 3.54.0/3.55.0, sur lesquels le PoC déborde (mesuré) ; 3.53.0 nu (sans garde) est inerte (mesuré) et 3.54.0 privé du garde aussi (contrôle négatif, mesuré). | **Fait (statique + labo)** |
| 4 | Primitive réelle du PoC amont ? | **Pas 1 octet** : le test amont 2.2 donne un `memcpy` de **323 o** au-delà d'un tampon de **368 o** (`fts3ColumnlistCopy` ← `fts3PoslistMerge` ← `fts3PoslistNearMerge`/`fts3EvalNearTrim`), et la taille est **pilotée** par la racine forgée : N=1000 → `WRITE of size 1023` après 1064 o ; N=8000 → 8023 après 8064 o ; N=60000 → 60023 après 60064 o (formule : tampon = N+68, copie = N+23, ≈ N−4 o hors bornes). | **Mesuré** (ASan, 3.54.0 + 3.55.0) |
| 5 | Contenu du débordement ? | Octets **issus des listes de positions de l'attaquant**, ré-encodés en varints FTS3 par `fts3PoslistPhraseMerge` (dans `aTmp`) puis copiés par `fts3ColumnlistCopy` : 0x07 répété dans le PoC ; contrainte d'encodage : pas d'octet `0x00`, `0x01` seulement en dernier octet d'un varint multi-octets, octets `>= 0x80` = continuation. | **Mesuré** (traces) |
| 6 | Atteignable dans la chaîne ? | **Oui** : (a) simple `SELECT rowid FROM t2 WHERE t2 MATCH 'aa* NEAR bb*'` sur connexion **READONLY fraîche** (`file:db?mode=ro`), table FTS4 **ou FTS3** ; (b) **`VACUUM main INTO`** sur READONLY avec la ligne `sqlite_schema` forgée (même combine que CVE-2026-119372) : le SELECT est exécuté par `execSql` pendant le VACUUM → `WRITE of size 323` (pile : `fts3ColumnlistCopy` ← `fts3PoslistMerge` ← … ← `execSql` ← `sqlite3RunVacuum`). | **Mesuré** (3.54.0 ASan ; 3.53.0 ASan : inerte) |
| 7 | Effet sans ASan ? | 3.54.0 et 3.55.0 s'arrêtent sur **`munmap_chunk(): invalid pointer`** (rc=134) → corruption réelle du tas. | **Mesuré** |
| 8 | Verdict | **Nouveau primitif** : débordement de tas **de taille arbitraire (≥ 60 Ko) et de contenu piloté**, déclenché par un MATCH en lecture seule sur une table FTS3/4 forgée (une seule racine `t2_segdir.root`), là où `fts3-119372` n'avait décrit qu'« écriture de 1 o ». Même famille que `fce5d43893` (FTS5, 2056 o) mais autre fonction, autre déclencheur, taille réglable. L'usage pour l'escalade (choix du voisin, XZone) reste à étudier : non fait ici. | — |

---

## 1. Méthode et builds

- Amalgames officiels 3.53.0 / 3.54.0 / 3.55.0 (`/tmp/nb-sq/sqlite-amalgamation-{3530000,3540000,3550000}`),
  options proches d'Apple (FTS3/4/5, `FTS3_TOKENIZER`, RTREE, DBSTAT, BYTECODE, MATH, CARRAY,
  `DQS=3`, `RECURSIVE_TRIGGERS`, `MAX_PAGE_SIZE=65536`, `THREADSAFE=0`, `-O1 -g` ; `-fsanitize=address`
  pour les variantes ASan). `build.sh` → `/tmp/bug49-273/` : `sqlite3_{353,354,355}_asan`,
  `sqlite3_{354,355}` (non-ASan), `sqlite3_354_dbg_asan` (traces `[T]`, `tools/patch_dbg.py`),
  `sqlite3_354_noguard_asan` (garde retiré, contrôle négatif, `tools/patch_noguard.py`).
- PoC (`tools/build_pocs.py`) : test amont `fts3corrupt5.test` 2.1 (racine 99 o, copiée verbatim)
  et 2.2 (racine 701 o, reconstruite : 2 termes « aa »/« bb », doclists 343/346 o) ; variante
  paramétrée `t22_scale_<N>.sql` (remplit les deux listes de N octets 0x07, ajuste les varints
  de taille de doclist) ; `mkvac22.sql` (base « VACUUM smuggled » : table FTS4 `t2` + vue `pwn`
  + ligne `sqlite_schema` forgée).
- Sources : SQLite upstream `test/fts3corrupt5.test` au commit `d829805113` (18/12/2026, bug 49 de
  Anthropic-20261216) ; diff du correctif `d829805113` (bornes `pEnd`, retours `FTS_CORRUPT_VTAB`
  dans `fts3PutDeltaVarint`, `fts3ColumnlistCopy`, `fts3PutColNumber`, `fts3PoslistMerge`,
  `fts3PoslistPhraseMerge`, `fts3PoslistNearMerge`, `fts3EvalNearTrim`) ; check-in `85afd8e291`
  (12/06/2026, « Fix a buffer overwrite in fts3 that could occur while processing NEAR queries
  against corrupt records », branche 3.53).
- Statique : `/tmp/nb/ios/libsqlite3.dylib` (27.3, sha256 `9e269802…`), `/tmp/nb-ios-venv`
  (capstone 5.0.7 + LIEF), `agents/ios-sqlite/tools/disasm_libsqlite.py`,
  `tools/apple_check_d829805113.py`.
- Rejeu complet : `sh run_all.sh` → **exit 0** (« ALL OK », 23 vérifications), sortie `logs/run_all.txt`.

---

## 2. Faits mesurés (labo Linux x86_64)

### 2.1 Test amont 2.1 (racine 99 o) — débordement de 1 o

`pocs/t21.sql` (connexion en mémoire, `.dbconfig defensive off` pour l'`UPDATE t2_segdir`, puis
`SELECT rowid FROM t2 WHERE t2 MATCH 'aa* NEAR bb*'`) :

| Build | rc | Résultat (logs) |
| --- | --- | --- |
| `sqlite3_354_asan` | 134 | `heap-buffer-overflow`, **`WRITE of size 1`**, 0 o après une région de **64 o** ; `#0 fts3PoslistMerge` (197190 = `*p++ = POS_END`) ← `fts3PoslistNearMerge` ← `fts3EvalNearTrim` ← `fts3EvalNearTest` ← `fts3EvalTestExpr` ← `sqlite3Fts3EvalTestDeferred` ← `fts3EvalNext` ← `fts3NextMethod` ← `fts3FilterMethod` ; région allouée par `fts3TermSelectMerge` (`logs/lab21_354.err`) |
| `sqlite3_355_asan` | 134 | idem (`logs/lab21_355.err`) |
| `sqlite3_353_asan` | 0 | inerte : aucun rapport ASan, rend `1` (`logs/lab21_353.out`) |

### 2.2 Test amont 2.2 (racine 701 o) — `WRITE of size 323`

| Build | rc | Résultat (logs) |
| --- | --- | --- |
| `sqlite3_354_asan` | 134 | **`WRITE of size 323`**, 0 o après une région de **368 o** ; `#0 memcpy` ← `fts3ColumnlistCopy` (197047) ← `fts3PoslistMerge` (197183) ← `fts3PoslistNearMerge` ← `fts3EvalNearTrim` ← … ← `fts3FilterMethod` ; région allouée par `fts3TermSelectMerge` (197791) (`logs/lab22_354.err`) |
| `sqlite3_355_asan` | 134 | idem (`logs/lab22_355.err`) |
| `sqlite3_353_asan` | 0 | inerte, rend `1` (`logs/lab22_353.out`) |
| `sqlite3_354_noguard_asan` (3.54.0 sans le garde) | 0 | inerte, rend `1` : **le garde du 12/06 est le déclencheur** (`logs/lab22_noguard.out`) |
| `sqlite3_354_asan`, table `fts3` au lieu de `fts4` (`pocs/t22_fts3.sql`) | 134 | même `WRITE of size 323` après 368 o (`logs/lab22_fts3.err`) |

### 2.3 Taille pilotée par la racine forgée

`t22_scale_<N>.sql` : chaque doclist = en-tête + N × `0x07` + `0x00`, tailles de doclist
recalculées (varint FTS3) ; racine totale ≈ 2N + 101 o.

| N | Copie (ASan) | Région ASan | Tampon demandé (`nDoclist+11`, arrondi SQLite) |
| --- | --- | --- | --- |
| 300 (PoC amont 2.2) | `WRITE of size 323` | 368 o | 354 o (nDoclist 343) |
| 1000 | `WRITE of size 1023` | 1064 o | 1054 o |
| 1000 (3.55.0) | `WRITE of size 1023` | 1064 o | idem |
| 8000 | `WRITE of size 8023` | 8064 o | 8054 o |
| 16000 | `WRITE of size 16023` | 16064 o | 16054 o |
| 60000 | `WRITE of size 60023` | 60064 o | 60054 o |

→ tampon = N + 68, copie = N + 23, soit **≈ N − 4 octets hors bornes** (mesuré pour N=300 :
dst = base + 341, 27 o dans le tampon, 296 o dehors). La requête reste rapide (≈ 0,1 s à N=60000).

### 2.4 Traces 3.54.0 (`sqlite3_354_dbg_asan`, `logs/dbg22.err`)

```
[T] TermSelectMerge alloc nDoclist=343 size=354 ptr=0x…2508      (phrase "aa")
[T] TermSelectMerge alloc nDoclist=346 size=357 ptr=0x…26c8      (phrase "bb")
[T] nearTrim IN nNear=10 nParam1=11 nParam2=11 pList=0x…26c9 nList=345 paPoslist=0x…2509 pnToken=1 nt=1
[T] nearMerge aTmp=0x…3688 len1=331 len2=332
[T] nearTrim OUT res=1 written=333
[T] nearTrim IN nNear=10 nParam1=11 nParam2=11 pList=0x…2509 nList=342 paPoslist=0x…26c9 pnToken=1 nt=1
[T] nearMerge aTmp=0x…3688 len1=331 len2=331
[T] colcopy n=323 dst=0x…2655 src=0x…368f hex=080808040807050703060505070307060807060508070307
```

Lecture : `fts3TermSelectMerge` alloue `aaOutput[0] = sqlite3_malloc64(nDoclist + FTS3_VARINT_MAX
+ 1)` (10 + 1 o de marge) ; `pList` pointe 1 o après le début (varint docid). Premier
`fts3EvalNearTrim` : écrit 333 o dans la liste « bb » (345 o disponibles). Second : `pOut` =
`pList` de « aa » (nList 342) ; `fts3PoslistMerge` réécrit par-dessus et `fts3ColumnlistCopy`
copie 323 o à `base + 341` (buffer utile 360 o) → 296 o hors bornes. `colcopy` source =
`aTmp + 7` (sortie de `fts3PoslistPhraseMerge`).

Variante de contenu : 100 × `0x41` puis 200 × `0x07` à la place des 300 × `0x07` → `colcopy n=224`,
hex `08080804…0703 a3…` (le varint de sortie devient `a3 0x` = delta 35+128…) → le contenu copié
suit bien les valeurs de positions choisies dans la racine ; `0x85 0x01` (150 ×) → `colcopy n=23`
(pas de débordement, la liste de sortie est plus courte).

### 2.5 Hors ASan et chemin de la chaîne

- Sans ASan, connexion READONLY fraîche sur `db22.db` (base construite hors ligne avec
  `pocs/t22.sql` lignes 1–4) : 3.54.0 et 3.55.0 → **`munmap_chunk(): invalid pointer`** (rc=134)
  (`logs/ro22_{354,355}.err`).
- **VACUUM smuggled** (`pocs/mkvac22.sql` → `vac22.db` : `t2` FTS4 + vue `pwn` + ligne
  `sqlite_schema` `type='table' name='pwn' sql="CREATE TABLE IF NOT EXISTS pwn AS SELECT rowid
  FROM t2 WHERE t2 MATCH 'aa* NEAR bb*'"`) :
  - 3.54.0 ASan, `file:vac22.db?mode=ro`, `PRAGMA trusted_schema=ON; VACUUM main INTO 'out22.db'`
    → rc=134, **`WRITE of size 323`**, pile `fts3ColumnlistCopy` ← `fts3PoslistMerge` ← … ←
    `execSql` ← `sqlite3RunVacuum` (`logs/vac22_354.err`) ;
  - 3.53.0 ASan : rc=0, aucun rapport, `out22.db` créé (`logs/vac22_353.out`).

---

## 3. Statique 27.3 (`tools/apple_check_d829805113.py`, `logs/apple_check.txt`)

Dérivation sans symboles (assertions dans le script) :
- chaîne `fts3` (0x19e941d70) → fonction d'init 0x19e8bd61c → `sqlite3_module` fts3/fts4
  **0x1e4154728** (`__AUTH_CONST`, iVersion 4) ; vtable : xOpen 0x19e8c757c, xClose 0x19e8c75ec,
  xFilter 0x19e8c76a8, **xNext 0x19e8c7e20**, xEof 0x19e8c7f60, xColumn 0x19e8c7fa0,
  xRowid 0x19e8c8188, xUpdate 0x19e8c8198 ;
- xNext → `fts3EvalNextRow` **0x19e8d2b58**, `sqlite3Fts3EvalTestDeferred` **0x19e8d35a0** →
  `fts3EvalTestExpr` **0x19e8d419c** → **`fts3EvalNearTrim` 0x19e8d5054** (qui inline
  `fts3PoslistNearMerge` et appelle `fts3PoslistPhraseMerge` **0x19e8d2158** 2×) →
  **`fts3PoslistMerge` 0x19e8d1ba8** (callee unique non-`PhraseMerge`).
- **Garde 85afd8e291 présente** :
  - `fts3PoslistMerge` 0x19e8d1ba8..0x19e8d2158, une boucle d'écriture de varint (0x19e8d1e6c) ;
    avant : `0x19e8d1e54 cmp x23, x10 ; csel x8, x23, x10, lt` (min des deux positions) ;
    **`0x19e8d1e5c subs x12, x8, x11`** (`x11` = `iPrev`) ; **`0x19e8d1e60 b.mi #0x19e8d1ea0`** ;
    cible `0x19e8d1ea0 mov x8, x11` (on ne met pas à jour `*piPrev`, on saute l'écriture) ;
    après le chemin normal ou sauté : `0x19e8d20c8 sub x11, x8, #2` (= `iPrev -= 2`).
  - `fts3PoslistPhraseMerge` 0x19e8d2158..0x19e8d2798 : 2 boucles ; 0x19e8d2380 = numéro de
    colonne inliné (`*p++ = 0x01` + `sqlite3Fts3PutVarint`, sans garde) ; 0x19e8d2410 = delta
    varint avec **`0x19e8d2400 subs x9, x8, x21 ; 0x19e8d2404 b.mi #0x19e8d242c`** → `mov x8, x21`,
    puis `0x19e8d2434 sub x21, x8, #2`.
  - Comparaison : sur un build x86_64 gcc -O2, 3.54.0 a le même test (`sub %r12,%rax ; js`), 3.53.0
    ne l'a pas (`logs/x86_garde_353_vs_354.txt`).
- **Correctif d829805113 absent** : appel `fts3PoslistMerge` à 0x19e8d510c avec 3 arguments
  seulement (`mov x0, sp ; add x1, sp, #0x28 ; add x2, sp, #0x10`) ; pas de comparaison de fin de
  tampon avant `*p++ = POS_END` (0x19e8d211c) ni dans la boucle de varint ; `fts3EvalNearTrim`
  garde sa signature à 5 arguments (`nNear, aTmp, paPoslist, pnToken, pPhrase`).
- Conclusion : 27.3 (source-id avril 2026, version 27.3 du 14/12/2026) = **garde du 12/06 présent
  (rétro-portage supplémentaire, au-delà du lot du 11/05 déjà connu) + correctif du 18/12 absent**
  → même état que 3.54.0/3.55.0 → **bug 49 ouvert**. (À retenir : Apple a intégré au moins une
  partie du lot de juin de la branche 3.53 ; les autres correctifs de juin sont à revérifier de même.)

---

## 4. Hypothèses, limites, échecs

**Hypothèses (non vérifiées)**
- Comportement sur arm64e/XZone non mesuré : le débordement écrit dans le voisin du tampon
  `aaOutput[0]` dans le même bac ; comme sa taille d'allocation est pilotée par `nDoclist`
  (N+11 o), on peut choisir le bac (16 à 60 Ko+) et viser un voisin comme dans `fce5-aop`, mais
  aucun voisin utile n'est identifié ici.
- Le contenu copié est contraint par l'encodage varint FTS3 (valeurs de positions → varints
  canoniques : pas d'octet `0x00` ; `0x01` seulement en dernier octet d'un varint multi-octets ;
  octets `>= 0x80` = continuation). Ce n'est pas du contenu arbitraire octet par octet comme les
  blocs bruts de `fce5d43893`, mais une large gamme de motifs est atteignable (deltas 1–9 octets).
- L'effet d'un débordement multi-Ko sur XZone/iOS (marche dans les blocs voisins, plantage,
  écriture utile) n'est pas testé ; sans ASan glibc, l'allocateur s'arrête (`munmap_chunk`).

**Limites**
- ASan s'arrête au premier octet hors bornes : la taille « réelle » est celle du `memcpy`
  (N+23, mesuré jusqu'à 60023) ; le nombre d'octets effectivement hors bornes est N−4 (mesuré
  pour N=300 : 296).
- La formule tampon=N+68 / copie=N+23 vaut pour cette famille de racines (deux termes, listes
  ajustées) ; d'autres formes peuvent exister.
- Labo x86_64/glibc ; pas de test iPhone (`d367d03`) ; pas de source Apple (déduction par
  désassemblage).

**Échecs**
- Aucun test en échec : `run_all.sh` = 23 « ok », 0 « FAIL », exit 0.

---

## 5. Reproduction et fichiers

```sh
cd Nobreak/agents/bug49-273
sh build.sh                       # /tmp/bug49-273 (amalgames /tmp/nb-sq, gcc, ASan)
sh run_all.sh                     # exit 0 : statique + labo A-F (logs/run_all.txt)
LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python tools/apple_check_d829805113.py
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `run_all.sh` | rejeu complet (exit 0, 23 vérifications) |
| `build.sh` | builds 3.53.0/3.54.0/3.55.0 (ASan, non-ASan, traces, sans garde) |
| `tools/build_pocs.py` | génère `pocs/*.sql` (2.1, 2.2, 2.2 fts3, `t22_scale_<N>`, `mkvac22.sql`) |
| `tools/apple_check_d829805113.py` | statique 27.3 : garde présent, correctif 18/12 absent |
| `tools/patch_dbg.py` | traces `[T]` dans 3.54.0 (alloc doclist, nearTrim, colcopy) |
| `tools/patch_noguard.py` | 3.54.0 sans le garde (contrôle négatif) |
| `pocs/t21.sql`, `pocs/t22.sql`, `pocs/t22_fts3.sql`, `pocs/t22_scale_1000.sql`, `pocs/mkvac22.sql` | PoC |
| `logs/run_all.txt` | sortie du rejeu |
| `logs/apple_check.txt` | statique |
| `logs/lab21_*.{out,err}`, `logs/lab22_*.{out,err}`, `logs/lab_scale_*.{out,err}` | ASan (3.53/3.54/3.55/sans garde/fts3) |
| `logs/dbg22.err/.out` | traces |
| `logs/ro22_*.{out,err}` | non-ASan (connexion READONLY fraîche) |
| `logs/vac22_*.{out,err}` | chemin VACUUM main INTO READONLY + ligne forgée |
| `logs/x86_garde_353_vs_354.txt` | extraits x86 gcc -O2 : garde absent en 3.53.0, présent en 3.54.0 |
