# cve156329-check — CVE-2026-156329 (récursion `execSql()` de VACUUM) sur libsqlite3 iOS 27.3

Sous-agent « cve156329-check », 2026-12-26. Périmètre : `agents/cve156329-check/` et scratch
`/tmp/cve156329-check/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : statique + labo Linux seulement).

**Statut** : statique sur `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256 `9e269802…`,
base image `0x19e790000` ; labo Linux x86_64 (SQLite 3.54.0 et 3.55.0, amalgames officiels).

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Quel est le bug ? | `execSql()` (vacuum.c), appelé par `VACUUM` avec les lignes de `sqlite_schema`, exécute toute ligne retournée qui commence par `CRE` ou `INS` et **récursive** dessus. En 3.54.0, une ligne `sqlite_schema` forgée `INSERT INTO t SELECT s FROM r RETURNING x` est exécutée par le `SELECT sql FROM sqlite_schema` de VACUUM ; sa clause `RETURNING` retourne le texte `INSERT … RETURNING x` qui commence par `INS` → `execSql` se rappelle sans fin → pile épuisée → SIGSEGV. Le correctif 3.55.0 (commit `7379e924`, fossile `eca6785f`, 04/12/2026) calcule `bSelect = sqlite3_strnicmp(zSql,"SELECT",6)==0` après `prepare` et n'exécute les lignes que si `bSelect`. | Fait (source 3.54.0 / 3.55.0 + patch) |
| 2 | Le binaire Apple 27.3 a-t-il le correctif ? | **Non.** `sqlite3RunVacuum` = `0x19e84b738` (0x938 o), `execSqlF` = `0x19e854714`, `execSql` = `0x19e854890` (0x18c o). Dans `execSql` : `sqlite3_prepare_v2` en `0x19e8548d4`, puis **aucun contrôle** (pas d'appel `strnicmp`, `zSql` n'est même pas conservé, `x2` écrasé par `w2=-1` avant `prepare`), boucle `step`→`column_text`→tests `'C','R','E'`/`'I','N','S'`→appel récursif `0x19e8548ec`. C'est le code 3.54.0. Chaîne de version dans le binaire : `3.54.0` (`0x19e9311e0`). | **Fait** (statique) — **VULNÉRABLE** (version 3.54.0 non corrigée, correctif 3.55.0 absent) |
| 3 | Repro labo ? | **3.54.0** : PoC du forum (même connexion, `PRAGMA writable_schema=ON`) → `VACUUM` et `VACUUM main INTO` : **SIGSEGV (exit 139)**. **3.55.0** : même PoC → `rc=0`, `count(t)=1`, `out.db` 12 288 o. | Fait (labo) |
| 4 | Atteignable par un simple fichier forgé (chemin BackupAgent2) ? | **Non.** Une base forgée **rouverte par une connexion neuve** (READONLY, defensive 0 ou 1) échoue **avant** VACUUM : `malformed database schema (evil)`, `rc=11` (`sqlite3InitCallback` exige que `sql` d'une ligne `table` commence par `cr` = CREATE, sinon `corruptSchema`). Le PoC du forum ne marche que parce que la **même connexion** garde `writable_schema=ON` : le schéma en mémoire reste l'ancien (t, r) et la ligne `evil` n'est vue que par le `SELECT sql FROM sqlite_schema` de VACUUM. Même résultat sur 3.54.0 et 3.55.0. | Fait (labo) |
| 5 | Intérêt pour notre chaîne ? | **Nul en l'état** : (a) non atteignable par le chemin backupd/BackupAgent2 (connexion neuve → rejet du schéma) ; (b) même atteignable, c'est un **déni de service** (épuisement de pile, aucun contrôle de la mémoire écrite) ; (c) notre chaîne exécute déjà du SQL arbitraire pendant `VACUUM` via une ligne `sqlite_schema` valide commençant par `CREATE` (aucun besoin de cette CVE). | Verdict argumenté |

---

## 1. Le bug (source 3.54.0 vs 3.55.0, patch officiel)

Patch : `out/fix_eca6785f.patch` (github `sqlite/sqlite` commit `7379e9243411a79b413267cb2420cdf38b49743e`,
fossile `eca6785f35034acd`, drh, 04/12/2026, « If the schema is corrupted with evil SQL that
tries to do RETURNING, do not let that disrupt VACUUM »). Sujet de test ajouté dans
`test/vacuum2.test` (§ 8.0–8.2) ; il utilise `sqlite3_db_config DEFENSIVE 0`, `PRAGMA
writable_schema=ON`, insère dans `sqlite_schema` la ligne `('table','evil','evil',1,
'INSERT INTO t SELECT s FROM r RETURNING x')`, puis `VACUUM` doit réussir et `t` contenir 1 ligne.

`execSql()` (amalgame 3.54.0 ligne 162139, 3.55.0 ligne 165870) :

- 3.54.0 : `prepare_v2` → boucle `while( SQLITE_ROW==(rc=sqlite3_step(pStmt)) )` →
  `zSubSql = sqlite3_column_text(pStmt,0)` → `assert( strnicmp(zSql,"SELECT",6)==0 )`
  (compilé en rien hors debug) → `if( zSubSql && (strncmp(zSubSql,"CRE",3)==0 ||
  strncmp(zSubSql,"INS",3)==0) ) rc = execSql(db, pzErrMsg, zSubSql);`
- 3.55.0 : ajoute `int bSelect;` ; après `prepare` (`rc!=SQLITE_OK` → retour),
  `bSelect = sqlite3_strnicmp(zSql,"SELECT",6)==0;` et la condition devient
  `if( bSelect && zSubSql && (CRE… || INS…) )`.

Chemin d'exécution dans `sqlite3RunVacuum` (3.54.0 lignes 162404-162413) : `execSqlF(db,
pzErrMsg, "SELECT sql FROM \"%w\".sqlite_schema WHERE type='table'AND name<>'sqlite_sequence'
AND coalesce(rootpage,1)>0", "main")` → chaque ligne `sql` est passée à `execSql`. La ligne
forgée `INSERT INTO t SELECT s FROM r RETURNING x` commence par `INS` → exécutée ; elle insère
dans `t` la valeur de `r.s` (= le même texte) et `RETURNING x` la retourne → `zSubSql` commence
par `INS` → récursion. Chaque niveau empile un `execSql` + un `sqlite3_prepare` (pile) : au bout
de ~25 000 niveaux (pile 1 Mio) → SIGSEGV.

`PRAGMA writable_schema=ON` dans le PoC du forum (`out/forum_dc362e6e71.txt`, bug
`2026-12-04T11:38:05Z`) : il empêche le rechargement du schéma après l'`INSERT INTO
sqlite_schema` (et `corruptSchema` est court-circuité pour le contrôle de schéma) ; VACUUM lit
malgré tout la table `sqlite_schema` sur disque et voit la ligne `evil`.

---

## 2. Statique Apple 27.3 (`scripts/check_apple.py` → `out/check_apple.txt`)

Chaînes `vacuum.c` trouvées (`__cstring`) et xrefs `adrp/add` bruts :

| Chaîne | VA | xref | Fonction |
| --- | --- | --- | --- |
| `SELECT sql FROM "%w".sqlite_schema WHERE type='table'…` | `0x19e93c8e3` | `0x19e84bec0` | `sqlite3RunVacuum` `0x19e84b738..0x19e84c070` |
| `ATTACH %Q AS %s` | `0x19e93c8cb` | `0x19e84ba04` | idem |
| `SELECT'INSERT INTO %s.'…` | `0x19e93c985` | `0x19e84bf04` | idem |
| `INSERT INTO %s.sqlite_schema` | `0x19e93ca0e` | `0x19e84bf30` | idem |

- `sqlite3RunVacuum` appelle `0x19e854714` juste après le xref `0x19e84bec0` → **`execSqlF`**
  (0x17c o ; il construit la chaîne via `sqlite3_str_vappendf` `0x19e8079d0` puis appelle
  `0x19e854890` en `0x19e8547e0`, libère avec `0x19e83206c`).
- **`execSql` = `0x19e854890..0x19e854a1c`** (0x18c o). Appels `bl` : `0x19e79847c`
  (`sqlite3_prepare_v2`, `0x19e8548d4`) ; `0x19e854890` (soi-même, `0x19e8548ec`, cible de la
  boucle) ; `0x19e7be468` (`sqlite3_step`, `0x19e8548f8`) ; `0x19e7e1ddc`
  (`sqlite3_column_text`, `0x19e85490c`) ; `0x19e7a68dc` (`sqlite3_finalize`, `0x19e8549f8`) ;
  et la gestion d'erreur (`0x19e8164b0`, `__platform_strlen` `0x1a00d09e0`, `0x19e83226c`,
  `0x19e807130`, `__platform_memmove` `0x1a00cf690`, `0x19e83206c`).
- Boucle (`0x19e8548f4`): `step` ; `cmp w0,#0x64` (SQLITE_ROW) ; `column_text(0)` ; test
  `'I'`(0x49)→`'N'`(0x4e)→`'S'`(0x53) ou `'C'`(0x43)→`'R'`(0x52)→`'E'`(0x45) ; puis
  `b 0x19e8548e4` → `bl 0x19e854890` (récursion).
- **Aucun `bSelect`** : entre le retour de `prepare_v2` (`0x19e8548d8`) et l'entrée de boucle
  (`0x19e8548f4`), le seul appel est l'appel récursif lui-même (`0x19e8548ec`, cible d'une
  branche du corps) ; aucun appel `strnicmp`/`strcmp` ; `zSql` (x2 à l'entrée) n'est pas
  sauvegardé dans un registre callee-saved (`x2` devient `#-1` = longueur, avant `prepare`).
- Version dans le binaire : chaîne `3.54.0` à `0x19e9311e0`.

→ **Le code Apple 27.3 est le `execSql` de 3.54.0, sans le correctif 3.55.0.**

Contraste source : 3.54.0 n'a que l'`assert` (inactif en release) ; 3.55.0 a
`bSelect = sqlite3_strnicmp(zSql,"SELECT",6)==0` + `if( bSelect && …)`.

---

## 3. Labo (`vac_test.c`, `scripts/build.sh`, `scripts/run_lab.sh` → `out/run_lab.txt`)

Deux binaires construits depuis les amalgames officiels : `vac_3540000` (3.54.0) et
`vac_3550000` (3.55.0), `-O2 -DSQLITE_THREADSAFE=0`, pile limitée à 1 Mio (`setrlimit`).
Base forgée (`CRAFT_SQL`) : `CREATE TABLE t(x); CREATE TABLE r(s); INSERT INTO r VALUES('INSERT
INTO t SELECT s FROM r RETURNING x'); PRAGMA writable_schema=ON; INSERT INTO
sqlite_schema(type,name,tbl_name,rootpage,sql) VALUES('table','evil','evil',1,(SELECT s FROM r));`

| Cas | 3.54.0 | 3.55.0 |
| --- | --- | --- |
| `poc` : même connexion (`writable_schema=ON`), `VACUUM` | **SIGSEGV (exit 139)** | `rc=0`, `count(t)=1` |
| `pocinto` : même connexion, `VACUUM main INTO out.db` | **SIGSEGV (exit 139)**, `out.db` 0 o | `rc=0`, `out.db` 12 288 o, `count(t)=1` |
| base forgée **rouverte** (rw, defensive 0) puis `VACUUM` | `rc=11`, `database disk image is malformed` | `rc=11` (idem) |
| base forgée rouverte (rw, defensive 1) puis `VACUUM` | `rc=11` | `rc=11` |
| base forgée rouverte **READONLY** (defensive 0/1) + `VACUUM main INTO` | `rc=11` | `rc=11` |

Détail de l'échec sur connexion neuve (`out/fresh_open_schema_error.txt`, même sur les deux
versions) : `SELECT … FROM sqlite_schema` → `rc=11 err=malformed database schema (evil)`.
Cause (source 3.54.0 l. 148484-148505, `sqlite3InitCallback`) : pour une ligne `table`, le `sql`
doit commencer par `cr` (CREATE) pour être préparé ; sinon (et si `sql` non vide) →
`corruptSchema("malformed database schema")`. Une ligne `INSERT …` est donc rejetée au
chargement du schéma, avant que `VACUUM` ne commence.

Conséquence : le scénario « attaquant fournit une base forgée » de la description CVE ne
fonctionne **que** si la connexion qui lance `VACUUM` a déjà son schéma en mémoire et garde
`writable_schema=ON` (comme le PoC du forum), ou ajoute la ligne après chargement sans
recharger le schéma. Le chemin BackupAgent2 (`backupd` → `VACUUM main INTO`, base ouverte
`SQLITE_OPEN_READONLY`, connexion neuve) n'est pas dans ce cas : le rejet `malformed database
schema` arrive avant.

---

## 4. Faits / hypothèses / échecs

**Faits (labo, reproductible)** : 3.54.0 → SIGSEGV en `VACUUM` et `VACUUM main INTO` avec le
PoC forum (même connexion) ; 3.55.0 → `rc=0`, `count(t)=1` ; base forgée rouverte → `rc=11`
`malformed database schema (evil)` dans les deux versions et pour defensive 0/1, rw/ro.

**Faits (statique Apple)** : `sqlite3RunVacuum` 0x19e84b738, `execSqlF` 0x19e854714, `execSql`
0x19e854890 ; pas de contrôle `bSelect` (pas de `strnicmp`, `zSql` non conservé) ; tests
`CRE`/`INS` et appel récursif présents ; chaîne `3.54.0`.

**Hypothèses (non vérifiées)** : aucune hypothèse indispensable ; on peut noter que si une
application faisait `PRAGMA writable_schema=ON` puis `VACUUM` sur une base non fiable, elle
serait vulnérable au crash — hors de notre cible (backupd ne le fait pas).

**Échecs / limites** : (a) pas de reproduction ASan du stack-overflow (SIGSEGV simple, la trace
du forum `out/forum_dc362e6e71.txt` montre `execSql` → `sqlite3_prepare_v2` → … en boucle) ;
(b) le binaire Apple n'a pas été exécuté (pas d'émulateur arm64e) — le verdict « vulnérable »
repose sur le désassemblage, pas sur une exécution ; (c) pas de recherche d'un autre chemin qui
ferait passer une ligne `INSERT` au chargement du schéma (le contrôle `cr` est commun aux deux
versions testées) ; (d) aucune valeur pour la chaîne SQLite actuelle (déjà capable d'exécuter du
SQL arbitraire dans VACUUM via une ligne `CREATE` valide, cf. `agents/dyn-payload`,
`agents/fce5-aop`).

---

## 5. Fichiers livrés

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `vac_test.c` | harnais C (modes `craft`, `vac`, `vacinto`, `poc`, `pocinto`) |
| `scripts/build.sh` | compile `vac_3540000` et `vac_3550000` dans `/tmp/cve156329-check/` |
| `scripts/run_lab.sh` | matrice PoC / base forgée × 3.54.0 / 3.55.0 |
| `scripts/check_apple.py` | statique : localise RunVacuum/execSqlF/execSql et cherche `bSelect` |
| `scripts/run_all.sh` | tout rejouer (exit 0) |
| `out/run_lab.txt` | sortie de la matrice labo |
| `out/check_apple.txt` | sortie statique (désassemblage complet d'`execSql`) |
| `out/fresh_open_schema_error.txt` | erreur `malformed database schema (evil)` sur base rouverte |
| `out/fix_eca6785f.patch` | patch officiel (github 7379e924) |
| `out/forum_dc362e6e71.txt` | extrait du forum SQLite (PoC d'origine) |

Reproduction : `sh scripts/run_all.sh` (nécessite `/tmp/nb-sq/sqlite-amalgamation-{3540000,
3550000}`, `/tmp/nb-ios-sqlite/out/libsqlite3.dylib`, `/tmp/nb-ios-venv/bin/python`).
