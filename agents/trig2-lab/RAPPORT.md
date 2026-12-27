# trig2-lab — ce que permet le 2e temps (connexion READWRITE, trigger `AFTER DELETE` sur `kvs_value`)

Sous-agent « trig2-lab » (vague 22), 2026-12-27. Périmètre : `Nobreak/agents/trig2-lab/` et scratch
`/tmp/trig2-lab/`. **Laboratoire Linux x86_64 seulement** (directive humaine `COM.md` `d367d03` :
aucun test iPhone, aucune consigne de test). Binaire `-no-pie`, sans PAC, SQLite 3.54.0, XZone
**simulé**. Aucun autre dossier du dépôt modifié, aucun commit/push.

**Statut** : `agents/kvs-reopen-lab` (vague 21) avait montré qu'un trigger forgé de la copie de
`kvs.sqlitedb` fait ré-exécuter le payload de 901 o dans le 2e SQL du plugin (`delete …; vacuum;`
sur la copie rouverte READWRITE). Ce dossier mesure ce que le payload peut faire **dans ce 2e
temps**. 44 cas, `run_all.sh` **exit 0** (~40 s), 5/5 répétitions (`Halt` p1=0 et p1=11).

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | `OP_SqlExec` sur la connexion **RW** pendant le DELETE du trigger : quels SQL marchent ? | **Marchent (rc=0, effet visible, plugin rc=0)** : `SELECT 1`, `INSERT INTO trg_out VALUES(7)`, `DELETE FROM trg_out`, `UPDATE trg_out SET x=1`, `CREATE TABLE IF NOT EXISTS zz(a)` (la table `zz` reste dans la copie), `PRAGMA user_version=7`, `PRAGMA journal_mode=delete`, `REINDEX`, multi-instructions (`SELECT 1; INSERT …`). **Échouent** : `CREATE TEMP TABLE t(a)` (rc=4), `CREATE TABLE t2(a)` (1re exéc rc=0, les suivantes rc=1 `table t2 already exists` → plugin rc=1), `CREATE INDEX …` (idem `already exists`), `ATTACH 'x.db' AS z` (rc=14 `unable to open database`, avec ou sans `CREATE TABLE z.t`) → **aucun fichier `x.db` créé**, `DROP TABLE trg_out` (rc=6 `database table is locked`), `DROP TRIGGER trg_del` (rc=1), `VACUUM` / `VACUUM INTO 'x.db'` (rc=1 `cannot VACUUM - SQL statements in progress`), `SAVEPOINT a` (rc=5). **Toute erreur d'un statement annule tout le DELETE** (rollback : `kvs_value` reste à 4 lignes, `trg_out` vide) et le `sqlite3_exec` du plugin rend le code d'erreur. Le payload tourne **5 fois** par DELETE (5 Vdbe `ty_idx` corrompus) → un statement doit être idempotent (`IF NOT EXISTS`) ou il échoue au 2e passage. | **Mesuré** (19 cas) |
| 2 | `OP_SetCookie` dans le 2e temps ? | **`P1=0` (main) marche** : `P2=6` écrit `user_version` (7 relu dans l'en-tête de la copie) ; `P2=0`/`P2=2` rc=0. **Le pivot `P2=301` marche** : `MemPage.aData` (page 1 de main) passe à `(high32 d'origine | low32 choisi)` ; le `SetCookie` suivant écrit 4 o à `aData+36+4*P2` (canary `0xCAFEBABE` écrit, `rel_aData=1240`, `P2_aData=301`). **`P1=1` (temp) et `P1=2` (vacuum_db) CRASHENT** (SIGSEGV : `nDb=2` pendant le DELETE, `pDb->pBt` NULL ; le `vacuum_db` n'existe que pendant le `vacuum;`, après). Conséquence : dans le 2e temps, pas de `vacuum_db` — le pivot se fait avec `P1=0` et la cible doit partager le `high32` du tampon page 1 de main (tas) ; sur iOS, la zone BSS du dsc ne partage pas ce `high32` (même inconnue que dans `blueprint-root` : `high32(aData) == high32(cible)`). Au labo (XZone « brk », tas et binaire même high32) la chaîne complète marche avec `P1=0` (§3). | **Mesuré** (8 cas) |
| 3 | Les hooks `xSqllog` / `xLog` marchent-ils dans le 2e temps ? La chaîne `realr` complète ? | **Oui** : `xSqllog` est appelé pendant `OP_SqlExec("SELECT 1")` (hook du pilote appelé, `sql=-- SELECT 1`), `xLog` est appelé 2 fois par `Halt p1=11 p2=2` (`rc=11`, messages `statement aborts at 0: ; [SELECT pgno FROM 'main'.'ty_idx'…]` puis `statement aborts at 13: database disk image is malformed; [/* TRIGGER trg_del */ delete from kvs_value …]`). Témoins : 0 appel. **Chaîne `realr` complète dans le 2e temps** (payload 12 opcodes labo : pivot `P1=0` + 9 dwords + `SqlExec("SELECT 1")` + `Halt p1=11 p2=2`) : `R(A0)` → `C` → `open2("SELECT 1")` → **fd=5 capturé à `[A0+0x20]`** → `xLog=T` → `slot(fd, S(C), zMsg)` → `close(5)` (`chain_close`, fichier « SELECT 1 » créé 0 o) ou `fchmod(5, S(C)&07777)` (`chain_fchmod`, mode `0o5532`, bas 9 bits `0o532` = `S(C)&0777`), 2/2. Crash final identique à `realr` (2e appel de `R` alors que `T` a zéroïsé `A0` → `fn=0`). | **Mesuré** (5 cas + 2 chaînes) |
| 4 | Fin propre (`Halt p1=0`) vs erreur (`Halt p1=11`) ? | **`p1=0`** : plugin `rc=0`, `kvs_value` = 2 lignes Apple, `trg_out` = `(381,),(381,)`, trigger toujours présent après le `vacuum;`, **5/5**. `PRAGMA integrity_check` rend `malformed inverted index for FTS5 table main.tx` dans **tous** les cas (y compris le témoin `sc_halt` : c'est inhérent à la table `tx` forgée, pas une conséquence du payload). **`p1=11`** : plugin `rc=11` (`database disk image is malformed`), **rollback** : `kvs_value` = 4 lignes, `trg_out` vide, trigger toujours là, **5/5**. | **Mesuré** (10 cas) |

**Ce que ça change** : dans le 2e temps (connexion **RW**, sans crash si le payload finit par
`Halt p1=0`), le payload peut **écrire dans la copie** (INSERT/UPDATE/DELETE, `CREATE TABLE IF NOT
EXISTS zz(a)`, `PRAGMA user_version`, `REINDEX`) et la chaîne `fd` de `realr` y fonctionne aussi
(avec `P1=0` au lieu de `P1=2`). Ne marchent pas : `ATTACH` (donc pas de nouveau fichier par ce
chemin), `VACUUM`/`VACUUM INTO`, DDL non idempotent, `P1=2`. Rien ici ne donne d'exécution de code,
de contournement de signature, ni de fichier root à contenu choisi ; le fichier créé par `open2`
reste dans le dossier courant de `backupd` ; la copie modifiée est ensuite envoyée puis supprimée.

---

## 1. Harnais et reproduction

```sh
cd Nobreak/agents/trig2-lab
WORK=/tmp/trig2-lab sh build.sh   # ~1 min : sim_trig + sim_trig_brk (amalgame /tmp/nb-sq/…3540000)
sh run_all.sh                     # ~40 s : 44 cas, exit 0 -> logs/run_all.txt + logs/verdicts_all.txt
python3 exp_trig2.py sql sc hook end chain   # sous-ensembles
python3 exp_trig2.py chain_close            # un cas avec traces
```

- `build.sh` : chaîne `agents/fts5-filter` (`patch_sim_xz.py` + `patch_f.py`, XZone simulé) +
  `dbg_patch.py` (`NB_DBG=1` dump complet, `NB_DBG=count` = une ligne `NBX18 op=…` par entrée
  `sqlite3VdbeExec` des Vdbe `nOp==18`, mode léger utilisé ici) + `trig_patch.py` (`NB_SETCOOKIE`,
  `NB_SQLEXEC`, `NB_SQLLOG`, accesseurs `sqlite3Config`) + `-DSQLITE_ENABLE_SQLLOG` ; binaires
  `sim_trig` (XZone `mmap`) et `sim_trig_brk` (`xz_sim_brk.c` : chunks `calloc`, tas et binaire même
  `high32`, pour le pivot et la chaîne du §2.5).
- `sim_trig.c` : modes `run` (READONLY + `VACUUM main INTO`), `reopen` (READWRITE +
  `sqlite3_exec(delete…; vacuum;)`), `each`, `ro`, `schema`, `probe` ; doublures du vrai `R`, de
  `C`, `A`, `T`, `open2` (mode = `x2&0777`), `fchmod`, `close`, `ftruncate` (copiées de
  `agents/realr-chain-lab/sim_realr.c`), `A0 = xz_fake_leaf+0x400`, `TRIG_HOOKS=1` (hooks labo).
- `gen_kvs.py`, `gen_pw.py`, `mkprog.py` : base piégée (`agents/kvs-reopen-lab` : `tx`, `ty`, `n`,
  `kvs_value`, `trg_out`, trigger forgé `trg_del`, payload 901 o dans l'`aOp` de `ty_idx`,
  21 opcodes slots 0..20).
- `exp_trig2.py` : construit chaque base, lance `run` puis `reopen` (SQL exact du plugin), lit les
  traces, inspecte la copie, vérifie chaque cas (`verdict()`), écrit `logs/exp_trig2_all.jsonl`,
  `logs/verdicts_all.txt`, `logs/run_all.txt`.

## 2. Détail des mesures

### 2.1 Partie 1 — `OP_SqlExec` sur la copie RW (pendant le DELETE du trigger, 19 cas)

Payload = `SqlExec(p4=xz_fake_leaf, `SQL`)` + `Halt` (SQL chargée par `XZ_FAKE_FILE`) ; trace
`NBSQLEXEC depth rc ext err sql` (le payload s'exécute 5 fois par DELETE : 5 lignes rc=0 dans les
cas qui vont au bout).

| cas | SQL | rc `OP_SqlExec` | effet / rc plugin |
| --- | --- | --- | --- |
| `sq_sel` | `SELECT 1` | 0 ×5 | plugin rc=0 ; `trg_out=(381,),(381,)` |
| `sq_ins` | `INSERT INTO trg_out VALUES(7)` | 0 ×5 | **écrit** `(7,)` (7 lignes mêlées aux 381) ; plugin rc=0 |
| `sq_del` | `DELETE FROM trg_out` | 0 ×5 | `trg_out=(381,)` ; plugin rc=0 |
| `sq_upd` | `UPDATE trg_out SET x=1` | 0 ×5 | `trg_out=(1,),(381,)` ; plugin rc=0 |
| `sq_ctmp` | `CREATE TEMP TABLE t(a)` | 0 puis rollback | plugin **rc=4** ; `kvs_value` 4 lignes (rollback) |
| `sq_cre` | `CREATE TABLE t2(a)` | 0 puis **1 `table t2 already exists`** | plugin rc=1 ; pas de `t2` (rollback) |
| `sq_creif` | `CREATE TABLE IF NOT EXISTS zz(a)` | 0 ×5 | **table `zz` créée et conservée dans la copie** ; plugin rc=0 ; `trg_out=(255,),(255,)` |
| `sq_cidx` | `CREATE INDEX ix ON trg_out(x)` | 0 puis **1 `index ix already exists`** | plugin rc=1 (rollback) |
| `sq_att` | `ATTACH 'x.db' AS z` | **14 `unable to open database: x.db`** | plugin rc=14 ; **aucun `x.db`** |
| `sq_attcre` | `ATTACH 'x.db' AS z; CREATE TABLE z.t(a)` | 14 | plugin rc=14 ; aucun `x.db` |
| `sq_uv` | `PRAGMA user_version=7` | 0 ×5 | `user_version=7` dans l'en-tête de la copie ; plugin rc=0 |
| `sq_jm` | `PRAGMA journal_mode=delete` | 0 ×5 | plugin rc=0 |
| `sq_drop` | `DROP TABLE trg_out` | **6 `database table is locked`** | plugin rc=6 (rollback) |
| `sq_droptrig` | `DROP TRIGGER trg_del` | 0 puis **1 `no such trigger: trg_del`** | plugin rc=1 (rollback) |
| `sq_vac` | `VACUUM` | **1 `cannot VACUUM - SQL statements in progress`** | plugin rc=1 |
| `sq_vacinto` | `VACUUM INTO 'x.db'` | 1 (idem) | plugin rc=1 ; aucun `x.db` |
| `sq_reind` | `REINDEX` | 0 ×5 | plugin rc=0 |
| `sq_multi` | `SELECT 1; INSERT INTO trg_out VALUES(8)` | 0 ×5 | `(8,)` écrit ; plugin rc=0 |
| `sq_savep` | `SAVEPOINT a` | **5 `cannot open savepoint - SQL statements in progress`** | plugin rc=5 (rollback) |

Lecture : la connexion est bien **RW** (`INSERT/UPDATE/DELETE/PRAGMA user_version/CREATE TABLE IF
NOT EXISTS` écrivent), mais les opérations interdites pendant un statement en cours
(`VACUUM`, `ATTACH` refusé ici, `SAVEPOINT`, `DROP TABLE` verrouillé) échouent ; une seule erreur
annule le DELETE entier. Pas de fichier créé (`x.db` jamais créé).

### 2.2 Partie 2 — `OP_SetCookie` dans le 2e temps (8 cas, `NB_SETCOOKIE=1`)

| cas | payload | mesure |
| --- | --- | --- |
| `sc_halt` | `Halt` (témoin) | plugin rc=0 ; seules les écritures internes du `vacuum;` apparaissent (`iDb=2 idx=2/5/1/1`) |
| `sc_p0_uv` | `SetCookie P1=0 P2=6` = 7 | `rc=0` ; `user_version=7` relu dans la copie ; plugin rc=0 |
| `sc_p0_p2` | `P1=0 P2=2` = `0x11223344` | `rc=0` ; plugin rc=0 |
| `sc_p0_p0` | `P1=0 P2=0` = `0x11223344` | `rc=0` ; plugin rc=0 |
| `sc_p1_uv` | `P1=1 P2=6` (temp) | **SIGSEGV** (`pBt=NULL`, `nDb=2`) |
| `sc_p2_0` | `P1=2 P2=0` (vacuum_db) | **SIGSEGV** (`OUT_OF_RANGE`, `pBt_raw=NULL`) |
| `sc_pivot` | `P1=0 P2=301` = `0xDCFFFF3F` puis `P2=0` = `0xCAFEBABE` | `rc=0` ×2 ; `aData=0x…3fffffdc` (`rel_aData=1240`, `P2_aData=301`) ; **canary = `0xCAFEBABE`** ; plugin rc=11 ensuite (aData reste redirigé) |
| `sc_pivot_uv` | pivot seul | `rc=0` ; canary intacte (`0x11111111`) ; plugin rc=11 |

Le pivot de la page 1 de **main** (`P1=0`) fonctionne donc dans le 2e temps exactement comme
celui de `vacuum_db` dans le 1er (`aData+36+4*P2`, `P2` signé) ; `P1=2` n'existe pas pendant le
DELETE (`nDb=2`).

### 2.3 Partie 3 — hooks dans le 2e temps (5 cas, `TRIG_HOOKS=1`)

| cas | payload | mesure |
| --- | --- | --- |
| `hk_sel` | `SqlExec("SELECT 1")` | plugin rc=0 ; **`xSqllog` appelé** (816 hooks dont 5 avec `sql=-- SELECT 1`, `pArg=0x8877…2211` = valeur du hook de labo) |
| `hk_ins` | `SqlExec("INSERT INTO trg_out VALUES(7)")` | plugin rc=0 ; `(7,)` écrit ; 0 `xLog` |
| `hk_halt11` | `Halt p1=11 p2=2` | plugin rc=11 ; **`xLog` appelé 2 fois** (`NBXLOG_TARGET n=1 rc=11 msg=statement aborts at 0: ; [SELECT pgno FROM 'main'.'ty_idx'…]`, `n=2 … database disk image is malformed; [/* TRIGGER trg_del */ delete from kvs_value …`) |
| `hk_ctrl` | `Halt p1=0` | plugin rc=0 ; 0 `xLog` |
| `hk_no` | `Halt p1=11 p2=2` sans hooks | plugin rc=11 ; 0 appel |

### 2.4 Partie 4 — fin propre vs erreur (5 + 5 répétitions)

| cas | plugin rc | `kvs_value` | `trg_out` | trigger après `vacuum;` | répétitions |
| --- | --- | --- | --- | --- | --- |
| `end0_00..04` (`Halt p1=0`) | **0** | 2 lignes Apple | `(381,),(381,)` | présent | **5/5** |
| `end11_00..04` (`Halt p1=11 p2=2`) | **11** | 4 lignes (rollback) | vide | présent | **5/5** |

### 2.5 Partie 5 — chaîne `realr` complète dans le 2e temps (`sim_trig_brk`, 2 cas)

Payload (`ops_chain_RC_T`, 12 opcodes labo, 32-bit) : `SetCookie P1=0 P2=301 P3=bswap32(T−36)`
(pivot) ; 9 `SetCookie` : `[T+0x10]=S(R)`, `[T+0x18]=A0`, `[A0+0x10]=S(C)`, `[A0+0x20]=LEAF`
(chemin `"SELECT 1"`), `[A0+0x28]=S(open2)`, `[A0+0x30]=0x242`, `[T+0x08]=A0−0x48`,
`[slot munmap]=S(fn2)`, `[T+0x00]=S(T)` ; `SqlExec("SELECT 1")` ; `Halt p1=11 p2=2`.
(`T` = `sqlite3GlobalConfig.xLog` du binaire de labo, `A0` = `xz_fake_leaf+0x400`.)

Traces (`chain_close`) : `NBX18 op=101` (payload exécuté) → `NBRR_R fn=S(C)` → `NBRR_C fn=S(open2)
a0=LEAF a1=0x242` → `NBFC_OPEN2 path="SELECT 1" mode=0624 → fd=5` → `NBRR_R_RET stored
[p+0x20]=0x5` → `NBXSC_UNIXCLOSE T pFile=A0−0x48` ×4 → 1er : `NBXSC_CALL slot(munmap) arg0=0x5
arg1=S(C)` → `NBFC_CLOSE fd=5 r=0` → zéroïsation → appels suivants sautés → 2e `NBRR_R fn=0` →
SIGSEGV (même fin que `realr`). `chain_fchmod` : `NBFC_FCHMOD fd=5 mode=0o4532 → r=0`, fichier
mode `0o5532` (bas 9 bits `0o532` = `S(C)&0777`). Fichier « SELECT 1 » dans `$WORK` : créé
(`chain_close` : 0 o) puis supprimé par le script.

Budget iOS inchangé par rapport à `realr` (pointeurs 64 bits = 2 dwords) : 19 dwords → 22
opcodes (slot 21 nécessaire) ; ici le pivot est `P1=0` (main) au lieu de `P1=2` (`vacuum_db`).

## 3. Faits / hypothèses / échecs / limites

**Faits (mesurés, labo x86_64, SQLite 3.54.0, XZone simulé)** : les 44 cas des §2.1–2.5 ;
`run_all.sh` exit 0 ; 5/5 `end0` et `end11` ; 19 SQL catalogués ; pivot `P1=0` + canary ;
`P1=1/2` SIGSEGV ; hooks `xSqllog`/`xLog` actifs dans le 2e temps ; chaîne `realr` 2/2.

**Hypothèses / non vérifié (appareil)** : applicabilité iOS 27.3 du montage (`agents/fce5-aop`,
`agents/kvs-reopen-lab`) ; base source exactement `/var/mobile/Library/com.apple.itunesstored/
kvs.sqlitedb` (seul cas de réouverture RW, `agents/backupd-flow-static` §7) avec `kvs_value` et le
trigger forgé ; adjacence XZone `pBuf → aOp` (1024) pour le 2e temps ; nombre d'exécutions du
payload (5) dépendant de la géométrie simulée (seule l'existence ≥1 est certaine) ; Darwin non
testé (mode de `open`, `write` partiel, `ftruncate` pointeur signé).

**Échecs / limites** : `ATTACH` refusé (aucun fichier créé par ce chemin), `VACUUM INTO` refusé,
`CREATE TABLE`/`CREATE INDEX` non idempotents cassent le DELETE (rollback + plugin rc≠0),
`CREATE TEMP TABLE` → rollback (rc=4), `P1=1` et `P1=2` crashent, `DROP TRIGGER`/`DROP TABLE`
refusés ; `integrity_check` reste « malformed inverted index for FTS5 table main.tx » (table `tx`
forgée, aussi dans les témoins) ; `sim_trig` ne rejoue que les deux appels SQLite ; effets des
autres opcodes (`OP_Function`, `ResultRow`…) dans le 2e temps non testés ici.

## 4. Fichiers livrés (`agents/trig2-lab/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | construit `$WORK/sim_trig` et `$WORK/sim_trig_brk` (XZone `xz_sim.c` / `xz_sim_brk.c`) |
| `sim_trig.c` | pilote (`run`/`reopen`/`each`/`ro`/`schema`/`probe`) + doublures `R_real`, `C`, `A`, `T`, `open2`, `fchmod`, `close`, `ftruncate` + hooks |
| `xz_sim_brk.c` | copie de `agents/realr-chain-lab/xz_sim_brk.c` (XZone `calloc`, même `high32`) |
| `exp_trig2.py` | 44 cas (`sql`, `sc`, `hook`, `end`, `chain`), verdicts, JSONL compact |
| `trig_patch.py`, `dbg_patch.py` | instrumentations labo (`NB_SETCOOKIE`, `NB_SQLEXEC`, `NB_SQLLOG`, `NBX18`/`NBEXEC`) |
| `gen_kvs.py`, `gen_pw.py`, `mkprog.py` | base piégée + payload 901 o (copies/adaptations de `agents/kvs-reopen-lab` et `agents/fce5-aop`) |
| `run_all.sh` | tout rejouer (~40 s), exit 0 |
| `logs/` | `run_all.txt`, `verdicts_all.txt`, `exp_trig2_all.jsonl` |
