# cve154739-lab — CVE-2026-154739 (FTS5 `pgsz=65536` + `NEAR`) : reproduction, étendue et comparaison avec `fce5`

Sous-agent « cve154739-lab », 2026-12-26. Périmètre : `Nobreak/agents/cve154739-lab/` et
scratch `/tmp/cve154739-lab/`. **Aucun autre fichier du dépôt modifié, aucun commit/push,
aucun test iPhone** (directive humaine `COM.md` `d367d03` : labo Linux seulement).

**Statut** : laboratoire Linux x86_64, SQLite **3.54.0** (même version upstream que la base
du `libsqlite3.dylib` d'iOS 27.3) et **3.55.0** (encore vulnérable d'après l'avis), compilés
depuis les amalgames officiels, avec et sans ASan. Le CVE a déjà été caractérisé par un
rapport antérieur (`agents/fts5-exploitability.md`, 22/12/2026) ; ce travail **re-mesure le
PoC public dans le chemin exact de BackupAgent2 (`READONLY` + `VACUUM main INTO` avec
`sqlite_schema` forgé)**, chiffre l'écriture hors bornes, vérifie le correctif amont et
tranche la comparaison avec le débordement `fce5` déjà utilisé par la chaîne.

---

## 0. Réponse courte

| Question | Réponse | Statut |
| --- | --- | --- |
| Le CVE est-il reproduit ? | **Oui** : `READ` hors bornes dans `sqlite3Fts5GetVarint32` (1 octet après le tampon) et `WRITE` hors bornes dans `sqlite3Fts5PutVarint` ← `sqlite3Fts5PoslistSafeAppend` ← `fts5ExprNearIsMatch`. | Mesuré (ASan, 3.54.0 et 3.55.0) |
| Par le chemin BackupAgent2 (`sqlite3_open_v2(READONLY)` + `VACUUM main INTO out`) ? | **Oui** : même rapports ASan avec la pile `sqlite3RunVacuum → execSql → … → fts5FilterMethod → … → fts5ExprNearIsMatch`. Base piégée = `gen-fts5` de `src/probe/vacuum_probe.c` (SQL public dans une ligne `sqlite_schema` forgée `CREATE TABLE IF NOT EXISTS pwn AS SELECT rowid FROM ft('NEAR(aa aa, 2147483600)') LIMIT 1`). | Mesuré |
| Quel tampon déborde, de combien ? | `pPhrase->poslist` (champ `Fts5Buffer` de `Fts5ExprPhrase`), tampon `p` de **64 octets** (`nSpace = 64`), **un par phrase** (2 phrases « aa » « aa » → 2 tampons). L'écriture dépasse `nSpace` : **1 octet** (`n` 63→65) quand les octets voisins donnent un varint à 2 octets, **4 octets** (`n` 63→68) quand ils valent `0xbe`. | Mesuré (build instrumenté + ASan) |
| Quelle valeur est écrite ? | Les octets **de queue du varint ré-encodé** de la position « fantôme » lue après le tampon : `0x00` (cas 1 octet) ou `fc fc fd 3e` (cas 4 octets, `iPos = 1335842408`). **Pas librement choisis** : dépendent des octets qui suivent le tampon (tas). | Mesuré |
| Stable ? | **10/10** rapports `READ` ASan, **10/10** rapports `WRITE` ASan, **10/10** écritures hors bornes dans le build instrumenté. | Mesuré |
| 3.54.0 / 3.55.0 / correctif ? | 3.54.0 : vulnérable. **3.55.0 : vulnérable aussi** (l'avis dit « through 3.55.0 » ; correctif `2f98790` / `bbbd431a20` du 16/12/2026, postérieur à 3.55.0). Contre-épreuve : 3.54.0 + **plafond `pgsz` à 65515** (partie du correctif) → `VACUUM rc=0`, plus aucun rapport ASan. | Mesuré |
| Sur iOS 27.3 ? | Côté statique déjà établi (`agents/apple-sqlite-primitives.md` §2) : le handler `pgsz` accepte 32..65536 et le plafond 65515 est absent → **code vulnérable**. Le binaire importe `_malloc_type_zone_malloc` et `_malloc_size` (indice d'une allocation **sans en-tête de 8 o**), ce qui rendrait les 4 octets hors bornes directement contigus au slot voisin (hypothèse, non testée ; voir §4). | Hypothèse (statique) |
| Meilleur primitif que `fce5` ? | **Non.** `fce5` (= **CVE-2026-154740**, pas 154739) écrit **901 octets choisis** dans un `aOp` voisin (21 opcodes VDBE exécutés). 154739 n'écrit que **1 à 4 octets** (borne normale de ce PoC), de valeur dépendante du tas, après un tampon de 64 o. | Verdict argumenté |

---

## 1. Le bug (forum `9c774e7435`, correctif `2f98790` / Fossil `bbbd431a20`)

Références : <https://sqlite.org/bugs/forumpost/9c774e7435>, correctif
<https://sqlite.org/src/info/bbbd431a20> (copie locale : `upstream_fix_2f98790.patch`),
avis CVE-2026-154739 (VulnCheck, 17/12/2026 ; crédit Qi Qin / depthfirst).

Enchaînement, chaque étape vérifiée dans le labo :

1. **Débordement du champ 16 bits `szLeaf`.** Une table FTS5 créée avec `pgsz=65536` peut
   produire une feuille de plus de 65535 octets de contenu ; `fts5WriteFlushLeaf()` écrit la
   taille dans un `u16` qui boucle. Mesuré dans la base du PoC : bloc `ft_data`
   `id=137438953473`, longueur **65 546 o**, `u16` à l'offset 2 = **`0x0009`** (9).
2. **`fts5LeafSeek()` accepte un offset au-delà du contenu déclaré** (16 360 < bloc physique
   de 65 546 o). Les octets à cet endroit ressemblent à une entrée de dictionnaire pour le
   terme `aa` (absent des documents).
3. **Copie de la liste de positions.** `fts5ExprNearTest()` (branche phrase mono-terme) fait
   `fts5BufferSet(&pPhrase->poslist, pIter->nData, pIter->pData)` avec **`nData = 64`**.
   Les 64 octets copiés (relevés dans `ft_data` `id=137438953474`, longueur 389, offset 7)
   sont : `30 63 63 … 63 81` (1 octet `0x30`, 62 octets `0x63`, 1 octet **`0x81`** —
   varint tronqué). `nSpace = 64` (allocation `sqlite3Fts5BufferSize`, puissance de 2).
4. **Lecture sans borne.** `fts5ExprNearIsMatch()` initialise un lecteur *lookahead* sur
   `(p, n=64)` puis remet `n = 0` pour réécrire en place. `fts5LookaheadReaderNext()` →
   `sqlite3Fts5PoslistNext64()` → `fts5FastGetVarint32` → `sqlite3Fts5GetVarint32(&a[i])`
   **sans vérifier `i < n`** : le `0x81` final se complète avec les octets **après** le
   tampon (jusqu'à 9 octets ; `i_after` mesuré : **65** à **72**). Position fantôme obtenue :
   6060 + (valeur du varint − 2) — ex. **6186** avec un octet suivant `0x00`,
   **1 335 842 408** avec des octets `0xbe`.
5. **Écriture sans contrôle de capacité.** `sqlite3Fts5PoslistSafeAppend(pOut, &iPrev, iPos)`
   ré-encode la position fantôme dans le **même** tampon (début = 0) sans tester `nSpace`
   (le code suppose que la nouvelle liste est un sous-ensemble de l'ancienne). Le varint de
   la position fantôme occupe jusqu'à **5 octets** alors que son entrée tronquée n'en prenait
   qu'**1** : `pBuf->n` dépasse 64 → **1 à 4 octets écrits hors bornes**.
6. **Effet visible** : la requête renvoie un **rowid fantôme `2`** (jamais inséré) ;
   `step end rc=101` (`SQLITE_DONE` avec erreur interne) — pas de crash en build normal.

Le correctif amont (`upstream_fix_2f98790.patch`) fait trois choses : plafond
`pgsz = MIN(pgsz, 0xFFFF − 20)` = **65515** (`fts5_config.c`), **zéro-padding de 8 octets**
après la liste copiée dans `fts5ExprNearTest` (`fts5_expr.c`), et un `assert_nc(buf.n <=
0xFFFF)` dans `fts5WriteFlushLeaf` (`fts5_index.c`).

---

## 2. Mesures

Builds : SQLite 3.54.0 / 3.55.0 amalgames officiels, `-O1 -g`, options FTS3/4/5 proches
d'Apple (voir `build.sh`). Pilote « chemin BackupAgent2 » : `src/probe/vacuum_probe.c`
(`gen-fts5`, puis `run` = `sqlite3_open_v2(READONLY)` + `VACUUM main INTO out`).
Pilote direct : `src/poc_run.c` (mêmes SQL en `:memory:`).

### 2.1 ASan — lecture puis écriture (3.54.0)

- **Lecture** (`logs/direct354_read_asan.txt`, `logs/vacuum354_read_asan.txt`) :
  `READ of size 1 … 0 bytes after 72-byte region` (région = en-tête mémoire de 8 o du build
  `SQLITE_DEBUG` + 64 o du tampon), pile :
  `sqlite3Fts5GetVarint32 ← sqlite3Fts5PoslistNext64 ← fts5LookaheadReaderNext ←
  fts5ExprNearIsMatch ← fts5ExprNearTest ← fts5ExprNodeTest_STRING ← … ← fts5FilterMethod ←
  sqlite3VdbeExec ← sqlite3_step ← execSql ← execSqlF ← sqlite3RunVacuum`.
- **Écriture** (`logs/direct354_write_asan.txt`, `logs/vacuum354_write_asan.txt`) : build
  « lecture sans ASan » (attribut `no_sanitize_address` sur les 3 fonctions de lecture, comme
  l'option clang `-mllvm -asan-instrument-reads=false` du rapporteur ; `clang` absent de la
  VM) :
  `WRITE of size 1 … 0 bytes after 72-byte region`, pile :
  `sqlite3Fts5PutVarint ← sqlite3Fts5PoslistSafeAppend ← fts5ExprNearIsMatch ← … ← execSql ←
  sqlite3RunVacuum`.
- **3.55.0** : même rapport `READ` par le chemin `VACUUM` (`logs/vacuum355_read_asan.txt`).
- **Contre-épreuve** : 3.54.0 + plafond `pgsz` 65515 → `VACUUM main INTO …: rc=0 extended=0`,
  aucun rapport ASan (`logs/vacuum354fix_asan.txt`).

### 2.2 Étendue et octets écrits (build instrumenté, sans ASan)

`scripts/patch_trace.py` + `src/trace_hook.c` : chaque `Fts5Buffer` reçoit 64 octets de marge
(pour ne pas écraser le tas) ; `NB_PAD` remplit cette marge avec un motif choisi (simulation
d'octets voisins maîtrisés) ; `sqlite3Fts5PoslistSafeAppend` journalise `nSpace`, `n` avant /
après et les octets écrits au-delà de `nSpace` ; le lecteur journalise les dépassements.

| Contexte | `nSpace` | `n` avant | position fantôme `iPos` | `n` après | OOB | octets OOB |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| direct, marge non remplie (tas) | 64 | 63 | 6186 (1 phrase) ; l'autre phrase : voisins `0xff` → valeur < précédente, non écrite | 65 | 1 | `00` |
| direct, `NB_PAD=00` | 64 | 63 | 6186 | 65 | 1 | `00` (×2 phrases) |
| direct, `NB_PAD=be` | 64 | 63 | 1 335 842 408 | 68 | 4 | `fc fc fd 3e` (×2 phrases) |
| `VACUUM`, marge non remplie | 64 | 63 | 6186 | 65 | 1 | `00` |
| `VACUUM`, `NB_PAD=be` | 64 | 63 | 1 335 842 408 | 68 | 4 | `fc fc fd 3e` (×2 phrases) |

- `logs/trace_default.err`, `logs/trace_pad00.err`, `logs/trace_padbe.err`,
  `logs/vacuum354_trace.err`, `logs/vacuum354_trace_padbe.err` ; sorties : `ROW rowid=2`,
  `VACUUM … rc=0`.
- **Stabilité** (`logs/stability_*.txt`) : 10/10 `READ`, 10/10 `WRITE`, 10/10 `NB_OOB` (cas
  par défaut du build instrumenté : 1 octet).
- **Borne** : pour ce PoC, la position fantôme reste sur 31 bits (masque `0x7FFFFFFF`) →
  varint ré-encodé ≤ 5 octets écrits à partir de l'offset 63 → **dépassement ≤ 4 octets**
  (64 → 68). Un cas à 10 octets existe par une autre voie (`iVal == 1`, changement de
  colonne, octets voisins très particuliers) : il n'est **pas** atteint par ce PoC, voir
  `agents/fts5-exploitability.md` §3.1.
- Le **contenu** des octets OOB n'est donc pas choisi : il est la fin du varint d'une valeur
  lue dans le tas voisin. Un *heap grooming* pourrait orienter cette valeur (non fait ici).

---

## 3. Comparaison avec `fce5` et correction d'étiquetage CVE

- **Correction documentaire** : le débordement `fce5d43893` déjà utilisé par la chaîne
  (`fts5MergePrefixLists`, requêtes préfixes ; check-in 16/12/2026, forumpost
  `3004005afe`, patch Fossil `89c3edfb3a`) est **CVE-2026-154740** d'après les avis
  (VulnCheck, Red Hat, Rocky Linux). **CVE-2026-154739** est le bug NEAR/`pgsz` étudié ici
  (forumpost `9c774e7435`, patch Fossil `bbbd431a20`). Une ligne de
  `agents/sqlite-ndays-2612/RAPPORT.md` (~l. 125) associe `fce5d43893` à « CVE-2026-154739 » :
  c'est une erreur d'étiquette (à corriger par l'IA principale ; je ne modifie pas ce dossier).
- **Puissance** : `fce5` = jusqu'à 15 994 o amplifiés, **901 o de contenu choisi** écrits
  dans le bloc `aOp` voisin (21 opcodes VDBE exécutés, base de l'écriture arbitraire de la
  chaîne : `agents/fce5-aop`). CVE-2026-154739 = **1 à 4 o** (borne normale de ce PoC) après
  un tampon de 64 o, valeur issue du tas, sur un objet voisin non choisi. **Ce n'est pas un
  meilleur primitif** ; au mieux un petit complément d'écriture si un jour un voisin
  favorable est placé (non démontré).
- **Mêmes conditions de déclenchement** : SQL exécuté par `VACUUM main INTO` sur une base
  forgée (chemin BackupAgent2), 3.54.0 et 3.55.0.

---

## 4. Portée iOS (hypothèses, non testées)

- Le binaire 27.3 est vulnérable au moins sur le plafond `pgsz` (absent ;
  `agents/apple-sqlite-primitives.md` §2, handler `sqlite3Fts5ConfigSetValue` 0x19e8ecf60 :
  accepte 32..65536, pas de `MIN(…, 65515)`).
- Allocateur : `libsqlite3.dylib` importe `_malloc_type_zone_malloc` **et** `_malloc_size` →
  cohérent avec `SQLITE_MALLOCSIZE` (allocation de `nByte` exactement, **sans** en-tête de
  8 o). Dans ce cas, un tampon `nSpace = 64` occupe un quantum nano/tiny de 64 o (quantum
  16 o) et les octets après `p[63]` sont **le début du slot voisin** (pas une marge de 8 o
  comme dans l'arithmétique de `agents/fts5-exploitability.md` §4, qui supposait un en-tête
  de 8 o). Conséquence : les 1–4 octets OOB toucheraient directement l'objet voisin — mais
  l'objet voisin et ses octets restent à obtenir par *grooming*, et la lecture fantôme
  dépend aussi d'eux. **Rien n'est mesuré sur l'iPhone.**

---

## 5. Échecs et limites

- Pas de `clang` ni de `valgrind` dans la VM, pas de `sudo` (installation impossible) ;
  GCC ASan s'arrête au premier rapport (`halt_on_error=0` n'a pas permis de continuer).
  Contournement : build « lecture sans ASan » par attributs `no_sanitize_address`
  (`scripts/patch_write_asan.py`) — équivalent de l'option clang du rapporteur, utilisé
  uniquement au labo.
- L'étendue (1 vs 4 octets) dépend des octets voisins du tas ; les builds ASan et le build
  instrumenté donnent 1 octet avec des voisins nuls (le rapport ASan porte sur ce cas) ; le
  cas 4 octets est obtenu en fixant la marge (`NB_PAD=be`), pas par un *grooming* réel.
- La contre-épreuve n'applique que le plafond `pgsz` du correctif (suffisant pour ce PoC) et
  non le zéro-padding de `fts5ExprNearTest`.
- Le cas à 10 octets (`iVal == 1`) n'est pas reproduit ici ; borne normale de ce PoC : 4 o.
- Pas d'essai sur arm64e (PAC, allocateur Apple, ASLR) ; aucune exécution de code, aucun
  contournement de signature, aucune persistance.
- Plusieurs données iOS (pas d'en-tête de 8 o) sont des **indices statiques** (imports), pas
  une preuve d'exécution.

---

## 6. Fichiers et reproduction

```sh
cd Nobreak/agents/cve154739-lab
WORK=/tmp/cve154739-lab sh build.sh     # ~4 min : 8 binaires (ASan lecture/écriture, 3.55.0, correctif, traces)
WORK=/tmp/cve154739-lab sh run_all.sh   # écrit logs/, vérifie tout, exit 0 → « ALL CHECKS PASSED »
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `poc.sql` | SQL public du CVE (forum `9c774e7435`) |
| `upstream_fix_2f98790.patch` | correctif amont (copie du commit GitHub `2f98790`) |
| `build.sh` | compile les 8 binaires depuis les amalgames 3.54.0 / 3.55.0 |
| `run_all.sh` | exécute tout, écrit `logs/`, vérifie (exit 0 constaté : `ALL CHECKS PASSED`) |
| `src/poc_run.c` | pilote direct en `:memory:` (PoC public) |
| `src/trace_hook.c` | hooks de trace `NB_READ` / `NB_OOB` + remplissage `NB_PAD` |
| `scripts/patch_write_asan.py` | lecture sans ASan (attribut `no_sanitize_address`) pour atteindre l'écriture |
| `scripts/patch_trace.py` | instrumentation des tailles / octets hors bornes |
| `scripts/patch_fix_clamp.py` | contre-épreuve : plafond `pgsz` 65515 du correctif |
| `logs/direct354_read_asan.txt` | ASan READ (direct) |
| `logs/direct354_write_asan.txt` | ASan WRITE (direct) |
| `logs/vacuum354_read_asan.txt` | ASan READ via `VACUUM main INTO` (READONLY) |
| `logs/vacuum354_write_asan.txt` | ASan WRITE via `VACUUM main INTO` |
| `logs/vacuum355_read_asan.txt` | ASan READ en 3.55.0 (toujours vulnérable) |
| `logs/vacuum354fix_asan.txt` | contre-épreuve correctif (rc=0, pas de rapport) |
| `logs/trace_*.err/.out`, `logs/vacuum354_trace*.err/.out` | étendue, `iPos`, octets OOB, 1 vs 4 octets |
| `logs/stability_read.txt`, `stability_write.txt`, `stability_trace.txt` | 10 runs chacun |

Chemin utilisé par défaut (référence) : `src/probe/vacuum_probe.c` du dépôt (non modifié).
