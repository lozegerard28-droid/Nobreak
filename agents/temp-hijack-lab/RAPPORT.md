# temp-hijack-lab — fichier temporaire SQLite nommé laissé sur disque après détournement de `aSyscall[UNLINK]` (labo)

Sous-agent « temp-hijack-lab » (vague 20), 2026-12-26. Périmètre : `Nobreak/agents/temp-hijack-lab/` et
scratch `/tmp/temp-hijack-lab/`. **Laboratoire Linux x86_64 uniquement** (directive humaine `COM.md`
`d367d03` : aucun test iPhone, aucune consigne de test) + statique sur `libsqlite3.dylib` 27.3
(`/tmp/nb-ios-sqlite/out/libsqlite3.dylib`, sha256 `9e269802…3e`). Aucun autre dossier du dépôt
modifié, aucun commit/push.

**Statut** : au labo (SQLite 3.54.0, binaire `-no-pie`, sans PAC, XZone simulé ; build « parité
Darwin » `-DNB_NO_TMPFILE` : fichiers temporaires **nommés** `etilqs_<hex>` au lieu du `O_TMPFILE`
Linux), le payload VDBE 901 o écrit `aSyscall[16].pCurrent` (2 `OP_SetCookie`) puis exécute
`OP_SqlExec` avec `SELECT*FROM b,c ORDER BY 1` (26 car.) : le tri déborde, SQLite crée
`<tmp>/etilqs_<hex>`, l'`unlink` immédiat de `unixOpen` appelle la cible détournée et **renvoie 4096
au lieu de 0** ; le fichier (9 253 515 o) **reste sur disque** après le SIGSEGV (5/5 runs, noms
distincts ; `/var/tmp` si `TMPDIR` est absent). En C simple (même build parité), la base temporaire
`CREATE TEMP TABLE …` laisse un fichier `etilqs_*` de 3 010 560 o qui est une **base SQLite valide**
(`SQLite format 3`, table `t`, 1 ligne de 3 000 000 o) après blocage de l'`unlink`, y compris après
`sqlite3_close`. 34 vérifications, `run_all.sh` exit 0.

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | `CREATE TEMP TABLE t(a)` / `INSERT` via `OP_SqlExec` sur la connexion READONLY (≤ 27 car.) ? Un fichier temporaire est-il créé ? Où ? | **Le SQL marche** : `CREATE TEMP TABLE t(a)` (22 car.) → rc=0, 1 hook `xSqllog` ; `INSERT INTO t VALUES(1)` seul (23 car.) → rc=1 « no such table: t », 0 hook. **Aucun fichier créé** pour une petite table temporaire (règle « spill seulement » : le pager temporaire n'ouvre son fichier qu'au premier débordement du cache, ~2 Mio en labo, 512 Kio avec l'option Apple `DEFAULT_CACHE_SIZE=128`). Dossier si création : `sqlite3_temp_directory` → `$SQLITE_TMPDIR` → `$TMPDIR` → `/var/tmp` → `/usr/tmp` → `/tmp` → `.` ; en labo `TMPDIR` non défini → **`/var/tmp`**. `PRAGMA temp_store=FILE` (22 car.) : rc=0, aucun effet (déjà fichier par défaut, `TEMP_STORE=1`). Avec ≤ 27 car., un fichier temporaire peut être créé par le **tri** (`SELECT*FROM b,c ORDER BY 1`, 26 car., tables `b,c` de la base forgée, > seuil de tri). | **Mesuré** (H1, H2, H4, H5, H9, P1–P6, P11) |
| 2 | `aSyscall[UNLINK].pCurrent` → cible renvoyant une valeur non nulle : le fichier reste-t-il ? Contenu ? | **Oui au labo.** Payload 901 o, **20 slots** : 2 `SetCookie` écrivent `nb_ret_nonzero` (doublure labo qui renvoie **4096**) dans le slot `aSyscall[16].pCurrent`, puis `OP_SqlExec` exécute `SELECT*FROM b,c ORDER BY 1` (26 car.) → `NBTEMP_OPEN_UNLINK_RC 4096` (au lieu de 0) → fichier `etilqs_<hex>` **9 253 515 o laissé sur disque** après le SIGSEGV (`VdbeHalt`), **5/5 runs**, 5 noms distincts ; sans `TMPDIR` : `/var/tmp/etilqs_*`. Contenu = **enregistrements du tri (PMA)** : en-tête `f7 89 4c 83 …`, pas une base SQLite. Avec une **base temporaire** (C simple, `LD_PRELOAD` qui bloque `unlink` sur `etilqs_`) : fichier `etilqs_*` 3 010 560 o = **base SQLite valide** (`SQLite format 3\0`, table `t`, 1 ligne de 3 000 000 o), présent après `_exit(139)` **et** après `sqlite3_close` (sur Darwin, `unixOpen` n'efface qu'à l'ouverture, `unixClose` n'efface pas). Nom : `etilqs_` + 64 bits aléatoires en hexadécimal (`sqlite3_randomness`, 16 chiffres hex observés à chaque run), jamais deux fois le même. | **Mesuré** (H3, H6, H7, H8, H9, P7–P9) |
| 3 | `PRAGMA temp_store_directory` : longueur minimale, ≤ 27 car. ? | Lecture seule : `PRAGMA temp_store_directory` = **27 car.** (rc=0). Écriture : `=''` = **30**, `='/'` = **31**, `='/tmp'` = **34** ; valeur sans guillemets (`=/tmp`) → **erreur de syntaxe** rc=1 ; pas d'alias ni d'expression. **Donc impossible en ≤ 27 car.** Avec le budget « écriture aSyscall seule » (35 car., 22 slots), `PRAGMA temp_store_directory='/tmp'` (34 car.) tient (22 slots exactement) mais c'est une instruction unique : plus de place pour l'instruction qui crée le fichier, et seuls des dossiers de ≤ 5 car. passent (`/`, `/tmp`, `/var`). Le PRAGMA fonctionne quand même (fichier créé dans le dossier choisi, trace P10). | **Mesuré** (P10) + source `pragma.c` |
| 4 | Verdict | **Oui au labo** : avec le détournement d'`UNLINK`, un fichier temporaire SQLite **nommé** reste sur disque après la mort du processus, avec un contenu choisi par le SQL — mais (a) nom **aléatoire** inconnu (`etilqs_<hex>`), (b) dossier subi (`/var/tmp` ou `$TMPDIR`), (c) avec ≤ 27 car. le contenu est un fichier de **tri PMA** (pas une base) ; une **base SQLite valide** avec table/lignes exige la base temporaire (`CREATE TEMP TABLE …` + données > seuil = ~58 car. en C simple), hors budget ≤ 27 car. (et 36 car. `CREATE TEMP TABLE t AS SELECT*FROM b` = 23 slots > 22). **Aucun pas vers un fichier root à chemin choisi, vers du code ou vers `TrustStore`.** | **Mesuré + calculé** |

---

## 1. Harnais et reproduction

```sh
cd Nobreak/agents/temp-hijack-lab
WORK=/tmp/temp-hijack-lab sh build.sh    # ~3 min : sim_temp, tprobe, tprobe128, 2 .so
sh run_all.sh                            # ~40 s : 34 vérifications, exit 0
python3 exp_temp.py h6 --sql "SELECT*FROM b,c ORDER BY 1" --asys --big-n 150
python3 exp_temp.py h5 --sql "SELECT*FROM b,c ORDER BY 1" --xsqllog --big-n 150
```

Machine : `/tmp/nb-sq/sqlite-amalgamation-3540000/` (SQLite 3.54.0), `/tmp/nb-ios-venv/bin/python`
non nécessaire ici. Binaire de labo non-PIE à adresses fixes : `T=&sqlite3Config.xLog = 0x533598`,
`xSqllog = T+0x10`, `pSqllogArg = T+0x18`, `asys_unlink_slot = 0x537268`, `nb_ret_nonzero = 0x407916`,
`nb_sql_text = 0x538428`.

| Fichier (`agents/temp-hijack-lab/`) | Rôle |
| --- | --- |
| `build.sh` | Chaîne de patchs `agents/sqllog-lab` (`xzone-exploit`, `fts5-filter`, `fce5-aop`, `arb-write`, `jop-lab`, `patch_sqllog.py`) + `patch_temp.py` → `sim_temp` compilé `-DNB_NO_TMPFILE` ; `tprobe` = amalgame 3.54.0 vierge (branche `O_TMPFILE` désactivable) ; `tprobe128` = idem avec `-DSQLITE_DEFAULT_CACHE_SIZE=128` (option de compilation Apple 27.3) ; `preload_trace.so` (traceur open/unlink/close), `preload_block_unlink.so` (bloque `unlink` sur `etilqs_`, doublure du détournement en C simple) |
| `patch_temp.py` | Instrumentation labo : `#if defined(__linux__) && defined(O_TMPFILE) && !defined(NB_NO_TMPFILE)` ; traces `NBTEMP_TEMPNAME <chemin>` (dans `unixGetTempname`), `NBTEMP_OPEN_UNLINK <chemin>` / `NBTEMP_OPEN_UNLINK_RC <rc>` (autour de `osUnlink(zName)` dans `unixOpen`, branche `isDelete`) ; accesseurs `nb_cfg_asys_open/unlink/munmap` |
| `sim_temp.c` | Copie de `sqllog-lab/sim_sqllog.c` + `nb_ret_nonzero()` (renvoie 4096), sonde `probe` (adresses `asys_unlink_slot`, `ret_nonzero`), `NBTEMP_ASYS_AT_SEGV / _AT_END` (valeur du slot), env `NB_TEMP_ASYS=1` (pose le slot au démarrage, pour isoler l'effet) |
| `tprobe.c` | Sonde C simple : ouvre la base READONLY, `sqlite3_exec(<SQL>)`, puis `_exit(139)` (`TP_CRASH=1`, sans `sqlite3_close`) ou `sqlite3_close` |
| `exp_temp.py` | Construit le payload (8 `Goto` trampoline + pivot `SetCookie P1=2 P2=301` + 4 dwords `xSqllog`/`pSqllogArg` optionnels + 2 dwords `aSyscall[16].pCurrent` optionnels + texte SQL en `nb_sql_text` + `OP_SqlExec` + `OP_Halt`), calcule les slots, lance `sim_temp` et liste les fichiers laissés dans `$TMPDIR` |
| `gen_ff_big.py` | Copie locale de `gen_ff.py` : ajoute les tables `b(x,y)` et `c(x,y)` (N lignes de L octets) à la base forgée, sans toucher `n` |
| `check_all.py` / `run_all.sh` | 34 vérifications (P1–P11 en C simple, H1–H10 dans le harnais), `ALL CHECKS PASSED` |
| `logs/` | traces et sorties de chaque vérification (`.out`, `.err`, `.trace`) |

Budget du payload (901 o = 22 slots, slots 0–21 exécutables) : `slots = 8 (Goto) + 1 (pivot) +
4 (xSqllog/pSqllogArg) + 2 (slot aSyscall) + n4 (texte, 4 octets/dword) + 2 (SqlExec, Halt)`.
Donc : **27 car.** max avec `xSqllog` seul ; **19 car.** avec `xSqllog` + écriture `aSyscall` ;
**35 car.** avec l'écriture `aSyscall` seule (mesuré : H10 = 24 slots pour 26 car. + les deux, refusé).

---

## 2. Faits mesurés

### 2.1 Règle « spill seulement » : une petite table temporaire ne touche pas le disque

| Essai (C simple, `tprobe`, parité Darwin) | SQL | Fichier `etilqs_*` ? |
| --- | --- | --- |
| P1 / P2 | `CREATE TEMP TABLE t(a)` (22 car.), crash ou close | **non** (rc=0, aucune trace `etilqs`) |
| P3 | `ATTACH '' AS z` (14 car.) | non |
| P4 | `CREATE TEMP TABLE t(a);INSERT INTO t VALUES(1)` | non |
| P5 | `… INSERT INTO t VALUES(zeroblob(100000))` (100 Kio) | non |
| P6 | `SELECT*FROM n ORDER BY x` (table de 5 lignes) | non |
| P7 / P8 | `CREATE TEMP TABLE t(a);INSERT INTO t VALUES(zeroblob(3000000))` (3 Mo) | **oui** (3 010 560 o) |
| P9 | `SELECT*FROM n ORDER BY x` (table 60 000 × 200 o = 12,9 Mo) | **oui** (12 507 123 o) |

Source (3.54.0, `sqlite3.c`) : le pager d'une base temporaire n'ouvre son fichier que dans
`pager_write_pagelist` quand `!isOpen(pPager->fd)` → `pagerOpentemp()` (ligne ~63432 ; drapeaux
`READWRITE|CREATE|EXCLUSIVE|DELETEONCLOSE`, `zName = 0`) ; `pagerFlushOnCommit` renvoie 0 pour un
`tempFile` dont le fichier n'est pas encore ouvert ; `unixOpen` avec `zName == 0` (ligne ~47257)
choisit `O_TMPFILE` **seulement** `#if defined(__linux__) && defined(O_TMPFILE)` (absent sur
Darwin) sinon `unixGetTempname()` : `"%s/"SQLITE_TEMP_FILE_PREFIX"%llx"` = `etilqs_` + 64 bits
aléatoires (ligne ~46964, boucle `osAccess` ; préfixe `SQLITE_TEMP_FILE_PREFIX "etilqs_"`
ligne 16808) ; puis `if( isDelete ) osUnlink(zName)` (ligne ~47396), et **rien à la fermeture**
sauf si `SQLITE_UNLINK_AFTER_CLOSE` est défini (ligne ~42962) — **option absente** des 74 options
de compilation Apple (`agents/sql-surface-static/out/compile_options.txt` : pas de
`UNLINK_AFTER_CLOSE` ; chaîne absente du dylib).
`unixTempFileDir()` (ligne ~46895) : `sqlite3_temp_directory`, `SQLITE_TMPDIR`, `TMPDIR`,
`/var/tmp`, `/usr/tmp`, `/tmp`, `.` (dossier existant + `access(03)`).
Le tri (`vdbeSorterInit`, ligne ~107498) : `mnPmaSize = szPma(250) × pgsz`,
`mxPmaSize = max(mnPmaSize, |cache_size|)` ; au-delà, `vdbeSorterOpenTempFile` ouvre
`sqlite3OsOpenMalloc(db->pVfs, 0, TEMP_JOURNAL|READWRITE|CREATE|EXCLUSIVE|DELETEONCLOSE)` → même
chemin `unixOpen(zName=0)`.

### 2.2 Dans le harnais (payload 901 o, `OP_SqlExec`, ≤ 27 car.)

- **H1** `SELECT 1` + `xSqllog` : 18 slots, 1 hook.
- **H2** `CREATE TEMP TABLE t(a)` + `xSqllog` (21 slots) : 1 hook (`-- CREATE TEMP TABLE t(a)`),
  **aucun** `NBTEMP_TEMPNAME`, aucun fichier.
- **H4** `INSERT INTO t VALUES(1)` (23 car., 21 slots) : 0 hook (rc=1, pas de table `t`).
- **H3** `CREATE TEMP TABLE t(a)` + écriture du slot `aSyscall[16].pCurrent` (19 slots) :
  `NBTEMP_ASYS_AT_SEGV unlink_pcurrent=0x407916` (= `nb_ret_nonzero`).

### 2.3 Le tri crée un fichier, et l'`unlink` immédiat est détournable

Table forgée : `b(x,y)` et `c(x,y)`, 150 lignes de 200 octets chacune (base forgée 108 544 o, le
montage d'exploitation fonctionne toujours à cette taille).

| Essai | Payload | Trace | Fichier laissé |
| --- | --- | --- | --- |
| **H5** contrôle | `xSqllog` seul (22 slots), `SELECT*FROM b,c ORDER BY 1` (26 car.) | 1 hook (`-- SELECT*FROM b,c ORDER BY 1`), `NBTEMP_TEMPNAME …/etilqs_5575…`, `NBTEMP_OPEN_UNLINK_RC 0` | **aucun** |
| **H6** détournement | `aSyscall[16].pCurrent := nb_ret_nonzero` (20 slots, sans `xSqllog`), même SQL | `NBTEMP_TEMPNAME …/etilqs_ea8e…`, `NBTEMP_OPEN_UNLINK`, **`NBTEMP_OPEN_UNLINK_RC 4096`**, `NBSEGV sig=11` | **`etilqs_ea8e1fc1d1d2bd45`, 9 253 515 o** |
| **H7** | `xSqllog` + slot posé au démarrage (`NB_TEMP_ASYS=1`) (22 slots) | 1 hook + `NBTEMP_OPEN_UNLINK_RC 4096` | 9 253 515 o |
| **H8** | H6 × 5 runs | 5/5 `UNLINK_RC 4096` | 5/5, 5 noms distincts (`etilqs_8c70…`, `etilqs_c9f4…`, …) |
| **H9** | H6 avec `TMPDIR` non défini | `NBTEMP_TEMPNAME /var/tmp/etilqs_…` | `/var/tmp/etilqs_…` (supprimé après vérification) |

Trace LD_PRELOAD de H6 (`logs/h6.trace`) : `open64(…/etilqs_ea8e…, 0xa00c2, 0600) = 7` puis
`close(7) = 0` ; **aucun `unlink()` libc** (l'appel est passé par le pointeur détourné de la table
`aSyscall`, qui renvoie 4096). Contenu du fichier laissé (H6) : 9 253 515 o, en-tête
`f7 89 4c 83 17 07 08 83 1d 08 83 1d` puis les enregistrements triés (`'A'×200`), ce n'est **pas**
une base SQLite.

### 2.4 Base temporaire + `unlink` bloqué (C simple, `LD_PRELOAD preload_block_unlink.so`)

- **P7** `CREATE TEMP TABLE t(a);INSERT INTO t VALUES(zeroblob(3000000))` + `_exit(139)` :
  `etilqs_…`, **3 010 560 o**, en-tête `SQLite format 3\0`, ouvert avec `sqlite3` Python :
  `sqlite_schema` = `[('table','t')]`, `SELECT count(*),sum(length(a)) FROM t` = `(1, 3000000)`.
- **P8** même chose avec `sqlite3_close` (fermeture propre) : le fichier reste (rouvrable, même
  contenu) — la branche Darwin n'efface pas à la fermeture.
- **P9** tri sur table 12,9 Mo : sans blocage → `unlink(...) = 0` immédiat, rien ne reste ; avec
  blocage → **12 507 123 o** laissés (PMA, 240 000 occurrences de `'A'×200`).

### 2.5 Option de compilation Apple `DEFAULT_CACHE_SIZE=128` (seuils plus bas sur iPhone)

`compile_options.txt` Apple : `DEFAULT_CACHE_SIZE=128`, `DEFAULT_PAGE_SIZE=4096`, `TEMP_STORE=1`,
`THREADSAFE=2`, `OMIT_AUTORESET`, `OMIT_LOAD_EXTENSION` (pas d'`OMIT_DEPRECATED` → le PRAGMA
`temp_store_directory` existe ; chaînes `etilqs_`, `/var/tmp`, `/usr/tmp`, `TMPDIR`,
`SQLITE_TMPDIR`, `temp_store_directory` présentes dans le dylib). Mesures avec `tprobe128`
(`-DSQLITE_DEFAULT_CACHE_SIZE=128`, parité Darwin) :

| Essai | SQL | Résultat |
| --- | --- | --- |
| P11 | tri, base page_size 1024, table 1 000 × 200 o (~210 Ko) | **pas** de fichier |
| P11 | tri, même base, table 1 250 × 200 o (~262 Ko) | fichier créé (seuil ≈ 250 × 1024 = 256 000 o) |
| P11 | base temp, `zeroblob(100000)` | pas de fichier |
| P11 | base temp, `zeroblob(500000)` | fichier créé (cache 128 × 4096 = 524 288 o) |

Conséquence (hypothèse calculée, non mesurée sur iPhone) : sur 27.3, le SQL de tri à 26 car. n'a
besoin que de ~35 lignes de 200 o par table `b`/`c` (35² × ~210 o > 256 000 o) au lieu de 150 en
labo ; la base forgée reste petite.

### 2.6 `PRAGMA temp_store_directory` (P10)

| Texte | Longueur | Effet |
| --- | ---: | --- |
| `PRAGMA temp_store_directory` | 27 | rc=0, lecture seule |
| `PRAGMA temp_store_directory=''` | 30 | écrit le global (chaîne vide) |
| `PRAGMA temp_store_directory='/'` | 31 | idem |
| `PRAGMA temp_store_directory='/tmp'` | 34 | idem |
| `PRAGMA temp_store_directory=/tmp` | 31 | **rc=1 « near "/": syntax error »** |
| `PRAGMA temp_store=FILE` | 22 | rc=0, aucun effet (déjà fichier) |

Mesure : `PRAGMA temp_store_directory='<dossier>';CREATE TEMP TABLE t(a);INSERT INTO t VALUES(zeroblob(3000000))`
→ fichier `etilqs_*` créé **dans `<dossier>`** (trace), pas dans `$TMPDIR`. Le setter n'existe
donc pas en ≤ 27 car. ; à 34 car. il tient dans le budget « aSyscall seul » (35 car., 22 slots)
mais sans instruction de débordement ensuite.

---

## 3. Ce que ça change / ce que ça ne change pas

**Ce que ça ajoute (labo)** : une façon, pour le payload (20 slots), de faire laisser par SQLite un
fichier **nommé** `etilqs_<hex>` (contenu = données de la base forgée triées, ex. `'A'×200`), dans
`/var/tmp` ou `$TMPDIR`, qui survit à la mort du processus ; et, si l'`unlink` est bloqué, un
fichier temporaire SQLite **valide** (base SQLite complète) avec table/lignes choisis via
`CREATE TEMP TABLE` + `INSERT` (démontré en C simple).

**Ce que ça ne change pas** :
- le nom du fichier est **imposé et aléatoire** (`etilqs_` + 64 bits, 5/5 noms distincts) : on ne
  peut pas viser un chemin précis, ni `TrustStore.sqlite3`, ni un emplacement utile ;
- le dossier est **subi** (`/var/tmp` ou `$TMPDIR` ; `PRAGMA temp_store_directory` ≥ 30 car.) ;
- le fichier est créé par `BackupAgent2` **root**, mode `0600` (lisible seulement par root) ;
- en ≤ 27 car. (budget avec `xSqllog`), le contenu est un fichier de **tri PMA** (pas une base
  SQLite) ; une base SQLite valide demande la base temporaire, donc ≥ 58 car. (C simple) ou 36 car.
  `CREATE TEMP TABLE t AS SELECT*FROM b` = **23 slots** (1 de trop) ; il ne tiendrait qu'avec une
  écriture `aSyscall` d'**1 dword** (low32 seul, cible dans la même image que `_unlink`, ex.
  `_getpid` dans libsystem_kernel — hypothèse iOS non mesurée, le harnais labo écrit 2 dwords car
  sa doublure est dans le binaire non-PIE à high32=0) ;
- aucun contenu exécutable, aucune écriture à chemin choisi, aucune persistance ; au mieux des
  déchets dans `/var/tmp` (~9 Mo par sauvegarde dans le modèle labo, non ramassés) ;
- le journal du `VACUUM` (`o<tag>.db-journal`) reste lui aussi sur disque après le crash (créé
  avant le payload, supprimé après le crash jamais atteint) : ce n'est pas dû au détournement.

**Côté iPhone (non testé)** : `BackupAgent2` est un démon launchd root (profil sandbox
`MobileBackup` = `(allow default)` + liste de `deny`, sans exception `/var/` nécessaire) ; son
`TMPDIR` est probablement absent (démon système) → `unixTempFileDir()` choisirait `/var/tmp` si le
dossier existe et est accessible en écriture (`access(03)`), sinon `/tmp` ; à confirmer sur
appareil. Cible de remplacement de `aSyscall[16].pCurrent` (0x1ef3aac28, `P2=0x53a22c`) renvoyant
non nul en root : `_geteuid` renvoie 0 pour root (ne convient pas), `_getpagesize`/`_getpid`/
`getcwd` conviennent (cf. `agents/syscall-hijack-static` §4).

---

## 4. Échecs, limites et non-vérifié

- **Fragilité du montage d'exploitation** : avec des noms de fichiers longs (tag `H6_sort150_asys`,
  base `/tmp/temp-hijack-lab/H6_sort150_asys.db` → 39 car. ; idem tags à 14–20 car.), le
  détournement VDBE **n'a pas eu lieu** (VACUUM rc=0, `idx=301` absent, 0 hook) ; avec des tags
  courts (`h6`, `r0`, `H6_a`, `H6_abcd`, `H6_abcdefghij`) : 12/12 OK. `check_all.py` utilise des
  tags courts (`h1`…`h9`, `r0`…`r4`). Cause probable : sensibilité du tas libmalloc simulé à la
  taille des allocations (chemins).
- **Plafond du simulateur XZone** : `MAX_CHUNKS=128` (`xz_sim_brk.c`) ; une base forgée de 6 Mo
  (tables `b`,`c` de 3 × 1 Mo) fait avorter le harnais (`XZSIM: too many chunks`). La route
  « base SQLite valide en ≤ 22 slots » (`CREATE TEMP TABLE t AS SELECT*FROM b`, 36 car.) n'a donc
  **pas** été démontrée dans le harnais, seulement en C simple (3 Mo `zeroblob`).
- `PRAGMA temp.cache_size=1` (24 car.) non testé (le code de `PRAGMA cache_size` ne touche que le
  btree principal ; le pager temporaire prend `SQLITE_DEFAULT_CACHE_SIZE` à l'ouverture).
- Le détournement n'a pas été testé avec deux `OP_SqlExec` (budget : 22 slots insuffisant pour
  PRAGMA + instruction).
- Non testé sur iPhone (directive) : `TMPDIR` réel de `BackupAgent2`, comportement exact du
  sandbox pour `/var/tmp` et pour un `etilqs_*` laissé, cible signée iOS précise.
- Aucun fichier de `agents/sqllog-lab`, `agents/syscall-hijack-static` ni ailleurs n'a été modifié.
