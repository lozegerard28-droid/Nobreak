# sqllog-lab — hook `xSqllog` (4 arguments) déclenché au labo dans un VACUUM : `xSqllog(pSqllogArg, db, zExpanded, 1)`

Sous-agent « sqllog-lab », 2026-12-26. Périmètre : `Nobreak/agents/sqllog-lab/` et scratch
`/tmp/sqllog-lab/`. **Laboratoire Linux x86_64 uniquement** (directive humaine `COM.md`
`d367d03` : aucun test iPhone, aucune consigne de test). Binaire `-no-pie`, sans PAC, SQLite
3.54.0, modèle XZone simulé. Aucun autre fichier du dépôt modifié, aucun commit/push.

**Statut** : le hook `xSqllog` / `pSqllogArg` de `sqlite3Config` (repéré en statique dans le
binaire Apple 27.3 par `agents/xlog3` : `vdbeInvokeSqllog` 0x19e7a6a94) est **appelé au labo
depuis le payload VDBE injecté** dans un seul `VACUUM main INTO` READONLY. Le payload écrit
`xSqllog` + `pSqllogArg` par 4 `OP_SetCookie`, puis exécute **`OP_SqlExec`** (P4 = texte SQL
placé par `SetCookie` dans un tampon statique) : `sqlite3_exec(db, texte)` exécute chaque
instruction, dont le `sqlite3VdbeReset` appelle
`xSqllog(pSqllogArg, db, zExpanded, 1)`. **12/12 runs**, arguments exacts.

---

## 0. Résumé

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Le hook est-il appelé depuis le payload injecté ? | **Oui** : `NBSQL_HOOK n=1 pArg=0x1122334455667788 db=0x1f036360 zSql=0x1f02fd10 iStmt=1 len=11 sql=-- SELECT 1` (variante `e1`, `SELECT 1`). **12/12** runs indépendants (ASLR varié) avec `hits=1`, `by1=1`, `pArg` exact. | **Démontré (labo)** |
| 2 | Quels arguments reçoit `xSqllog` ? | **x0 = pSqllogArg** (64 bits entièrement choisis : `0x1122334455667788`, `0xfffffffffffffff0`, `0` mesurés exacts) ; **x1 = `db`** (pointeur tas, handle `sqlite3*` de la connexion VACUUM) ; **x2 = `zExpanded`** (pointeur tas, chaîne texte) ; **x3 = `1`** (`iStmt`, toujours 1 pour un statement terminé). | **Mesuré** |
| 3 | Contenu de `zExpanded` ? | **`"-- "` + texte SQL de l'instruction** (le préfixe `-- ` vient de `sqlite3VdbeExpandSql` car `db->nVdbeExec>1` pendant le VACUUM : chaque ligne est mise en commentaire). `e1` : `len=11` = 3+8 (`-- SELECT 1`) ; `e3` : `len=28` = 3+25 (`-- SELECT 'AAAAAAAAAAAAAAAA'`). Allocation tas (`sqlite3DbMalloc`), **libérée juste après l'appel** (`sqlite3DbFree`) ; même adresse réutilisée d'un appel au suivant. Le texte est **notre texte** (les octets SQL passent tels quels, préfixés). | **Mesuré** |
| 4 | Combien d'appels par VACUUM ? | **1 par instruction exécutée avec succès** : `SELECT 1` → 1 (`hits=1`) ; `SELECT 1; SELECT 2` → 2 ; `SELECT 1; SELECT 2; SELECT 3` → 3 ; `PRAGMA user_version` → 1 (`len=22`). Même `db`, même `pArg` à chaque appel. | **Mesuré** |
| 5 | Comment déclencher `sqlite3VdbeReset` ? | **`OP_SqlExec`** (opcode standard : `sqlite3_exec(db, pOp->p4.z, 0, 0, &zErr)`, utilisé par ANALYZE). Le texte SQL est écrit par `SetCookie` dans un tampon statique du binaire de labo (`nb_sql_text`, 0x538428) ; P4 = son adresse. `OP_Halt p1=0` seul ne suffit pas dans ce montage (crash dans `VdbeHalt` **avant** le `reset`, §2.5). | **Mesuré** |
| 6 | Levier `OP_SqlExec` | Exécute du **SQL arbitraire** sur la connexion VACUUM : `SELECT` et `PRAGMA` OK ; `CREATE TABLE zz(x)` → `SQLITE_READONLY` (rc=8, « attempt to write a readonly database ») car la connexion `main` est ouverte READONLY. Budget du payload : **22 slots** (0..21) → texte ≤ **27 caractères**. | **Mesuré** |
| 7 | Ce que ça ajoute | Un appel à **4 arguments** : `G(x0=64 bits choisis, x1=db, x2=chaîne tas contrôlée, x3=1)` vers **n'importe quel pointeur signé copiable** (cible signée : statique, `sqllog-static`), au lieu de `fn(arg)` (1 arg) / `F(arg0,arg1)` (2 args). Le processus meurt **après** (SIGSEGV dans `VdbeHalt`) : les appels ont lieu pendant `sqlite3_exec` seulement. | **Démontré (labo)** ; cibles iOS non testées |

**Ce que ça ne change pas** : pas d'exécution de code en soi (il faut une cible signée qui
utilise ces 4 arguments), pas de contournement de signature, pas de persistance. Côté iOS,
`OP_SqlExec` = **150** dans la numérotation Apple (vanilla 149 ; handler 0x19e7c05f0, cf.
`agents/gen-apple-nums/out/apple_handlers.tsv`) ; la disposition `xLog +0x00, pLogArg +0x08,
xSqllog +0x10, pSqllogArg +0x18` est la même dans le binaire Apple (0x1edec2378…2390) et dans
le binaire de labo compilé avec `-DSQLITE_ENABLE_SQLLOG` (vérifié par `probe`).

---

## 1. Harnais et reproduction

```sh
cd Nobreak/agents/sqllog-lab
WORK=/tmp/sqllog-lab sh build.sh     # ~1 min : chaîne de patchs xlog-lab + patch_sqllog.py, -DSQLITE_ENABLE_SQLLOG
sh run_all.sh                        # ~1 min : 17 vérifications (check_all.py), exit 0
python3 exp_sqllog.py e1 --sql "SELECT 1"          # une variante avec traces
python3 exp_sqllog.py e3 --sql "SELECT 'AAAAAAAAAAAAAAAA'"
python3 exp_sqllog.py e5 --sql "SELECT 1; SELECT 2; SELECT 3"
```

- `build.sh` : même chaîne de patchs que `agents/xlog-lab` (`xzone-exploit`, `fts5-filter`,
  `fce5-aop`, `arb-write`, `jop-lab`) puis `patch_sqllog.py` ; **ajoute
  `-DSQLITE_ENABLE_SQLLOG`** aux flags (sans lui, `sqlite3Config` n'a pas `xSqllog`/`pSqllogArg` ;
  il faut aussi fournir `void sqlite3_init_sqllog(void){}`, fourni par `sim_sqllog.c`).
  Deux tampons globaux en plus dans `sim_sqllog.c` : `nb_sql_text[256]` (texte SQL écrit par le
  payload) et la cible `nb_sqllog_target(void *pArg, void *db, const char *zSql, int iStmt)`.
- `patch_sqllog.py` (traces seulement, activées par variables d'environnement) :
  accesseurs d'adresses `nb_xlog_cfg_{xlog,plogarg,xtest,blocal}` +
  `nb_sqllog_cfg_{xsqllog,psqllogarg}` ; `NBSQL_TRACE` dans `vdbeInvokeSqllog` ;
  `NBLAYOUT` dans `sqlite3VdbeMakeReady` ; `NBCUR*` dans `btreeCursor`/`CloseCursor`/
  `saveCursorsOnList` ; `NBHALT` dans `sqlite3VdbeHalt`.
- `sim_sqllog.c` : copie de `agents/xlog-lab/sim_xlog.c` + la cible `nb_sqllog_target` qui
  journalise `NBSQL_HOOK n=… pArg=… db=… zSql=… iStmt=… len=… sql=…` et compte par `iStmt`
  (`NBSQL_SUMMARY hits=… by0=… by1=… by2=… last_arg=… min_len=… max_len=…`). `sim_sqllog probe`
  imprime les adresses réelles (binaire `-no-pie`) : `xlog=0x533598 plogarg=0x5335a0
  xsqllog=0x5335a8 psqllogarg=0x5335b0 xtest=0x5335c0 blocal=0x5335c8 gadget=0x407958
  target=0x407a67 sql_text=0x538428`.
- `gen_ff.py`, `common.py` : copies de `agents/xlog-lab` (montage dynamique `arb-write`/`fce5-aop`,
  payload 901 o dans l'`aOp` du Vdbe « blob » de 8 opcodes, repris à `pc=4` ; `gen_pw.build(src,
  pay, 42, 1016, None)` + `gen_ff.build(src, db, [])`).
- `exp_sqllog.py` : construit le payload (`make_payload` : 4 dwords `xSqllog`/`pSqllogArg` ;
  `make_payload_sqlexec` : + texte SQL + `OP_SqlExec` + `OP_Halt`), lance `sim_sqllog run`,
  journalise dans `logs/<tag>.err`.
- `check_all.py` / `run_all.sh` : rejoue 17 vérifications (`PASS`/`FAIL`, `ALL CHECKS PASSED`).

---

## 2. Faits mesurés (labo)

### 2.1 Le programme injecté (`e1`, 18 slots sur 22)

Le premier montage essayé (`s1`) écrivait seulement `xSqllog`/`pSqllogArg` puis `OP_Halt p1=0` :
`hits=0` — car le `sqlite3VdbeReset` n'est jamais atteint (§2.5). La variante qui marche ajoute
`OP_SqlExec` :

| slot | opcode | rôle |
| ---: | --- | --- |
| 0–7 | `Goto(8)` ×8 | trampoline (pc=4 → 8) |
| 8 | `SetCookie P1=2 P2=301 P3=bswap32(T−36)` | pivot `MemPage.aData` low32 → `T−36` (`T = &sqlite3Config.xLog = 0x533598`) |
| 9 | `SetCookie P2=7` | `pSqllogArg` haut → `T+0x1c` |
| 10 | `SetCookie P2=6` | `pSqllogArg` bas → `T+0x18` (`0x1122334455667788`) |
| 11 | `SetCookie P2=5` | `xSqllog` haut → `T+0x14` (0) |
| 12 | `SetCookie P2=4` | `xSqllog` bas → `T+0x10` (`&nb_sqllog_target = 0x407a67`) |
| 13–15 | `SetCookie P2=(0x538428−T)/4 + k` | écrit `"SELECT 1\0"` (3 dwords) dans `nb_sql_text` |
| 16 | **`OP_SqlExec` P1=0 P4type=−1 (STATIC) P4=0x538428** | `sqlite3_exec(db, "SELECT 1", 0, 0, &zErr)` |
| 17 | `OP_Halt P1=0` | fin (le crash arrive après, dans `VdbeHalt`) |

Trace `logs/e1.err` (extraits) :

```text
NBSETCOOKIE iDb=2 idx=301 val=74355300 pPage1=0x1f0b7a78 aData=0x1f0b75f0 aOp=0x1f0d1f30 … rel_aData=1240 P2_aData=301 …
NBSETCOOKIE iDb=2 idx=4 val=677a4000 pPage1=0x1f0b7a78 aData=0x533574 aOp=0x1f0d1f30 …
NBSQL_HOOK n=1 pArg=0x1122334455667788 db=0x1f036360 zSql=0x1f02fd10 iStmt=1 len=11 sql=-- SELECT 1
NBSEGV sig=11 addr=0x60 rip=0x41ddcf
NBSQL_SUMMARY(segv) hits=1 by0=0 by1=1 by2=0 last_arg=0x1122334455667788 min_len=11 max_len=11
```

et la trace `NBSQL_TRACE` (dans `vdbeInvokeSqllog`, avant l'appel) :

```text
NBSQL_TRACE v=0x290d1920 db=0x29040360 xSqllog=0x407a67 pArg=0x1122334455667788
            zExpanded=0x29039d10 len=11 zSql=0x74e222208ea0 raw=SELECT 1
```

- `zSql` (texte brut du Vdbe, `v->zSql`) = `SELECT 1` ; `zExpanded` (alloué par
  `sqlite3VdbeExpandSql`) = `-- SELECT 1` ; `len` = 11.
- `zExpanded` est libéré juste après le retour du hook (`sqlite3DbFree(v->db, zExpanded)`) :
  `e2`/`e5` montrent la **même adresse** (`0x657cd10` / `0xe8ecd10`) réutilisée pour le 2ᵉ et
  le 3ᵉ appel.

### 2.2 Variantes mesurées

| Tag | Texte `OP_SqlExec` | Slots | Hook(s) | `zExpanded` |
| --- | --- | ---: | --- | --- |
| `e1` | `SELECT 1` | 18 | 1 (`iStmt=1`, `len=11`) | `-- SELECT 1` |
| `e2` | `SELECT 1; SELECT 2` | 20 | **2** (`len=12` puis `11`) | `-- SELECT 1;` , `-- SELECT 2` |
| `e5` | `SELECT 1; SELECT 2; SELECT 3` | 23 | **3** (`len=12,12,11`) | `-- SELECT 1;`, `-- SELECT 2;`, `-- SELECT 3` |
| `e3` | `SELECT 'AAAAAAAAAAAAAAAA'` | 22 | 1 (`len=28`) | `-- SELECT 'AAAAAAAAAAAAAAAA'` |
| `e9` | `PRAGMA user_version` | 20 | 1 (`len=22`) | `-- PRAGMA user_version` |
| `e4` | `SELECT 1`, `pArg=0xfffffffffffffff0` | 18 | 1, `pArg=0xfffffffffffffff0` | `-- SELECT 1` |
| `e6` | `SELECT 1`, `pArg=0` | 18 | 1, `pArg=0x0000000000000000` | `-- SELECT 1` |
| `e8` | `CREATE TABLE zz(x)` | 20 | **0** (`SQLITE_READONLY` rc=8, base `main` READONLY) | — |
| `e7` | texte 42 o (> budget) | 26 | **0** (texte tronqué au-delà du slot 22 → SQL invalide) | — |

- `e5` (23 slots) : `OP_SqlExec` tombe au slot 21 (offset 840, encore dans le payload) et les
  3 instructions s'exécutent **avant** le crash ; l'opcode suivant (slot 22, tronqué/écrasé à
  l'offset 880 = `apCsr[0]`) part en vrille → crash différent (`rip=0x423dc4`).
- **Budget** : 22 slots utiles (0..21) = 8 trampoline + 1 pivot + 4 config + N dwords de texte
  + 1 `OP_SqlExec` + 1 `OP_Halt` → N ≤ 7 dwords, soit **SQL ≤ 27 caractères** (NUL compris :
  28 o). `e3` (26 o avec NUL) tient exactement ; `e7` (43 o) déborde.

### 2.3 Contrôles négatifs

| Contrôle | Résultat |
| --- | --- |
| `ctrl_null` : même payload `OP_SqlExec`, mais `xSqllog = 0` (aucun pointeur écrit) | `hits=0` (aucun `NBSQL_TRACE`, aucun appel) — cohérent avec `if( sqlite3GlobalConfig.xSqllog && …)` |
| `ctrl_halt0` : payload sans écriture, `OP_Halt p1=0` seul | `hits=0` : le crash `VdbeHalt` arrive avant tout `sqlite3VdbeReset` (§2.5) |
| `e8` : `CREATE TABLE` | `hits=0` ; `NBABORT rc=8 ext=8 zErr=attempt to write a readonly database` (le handle `db` est ouvert `SQLITE_OPEN_READONLY` ; seul `vacuum_db` est inscriptible) |

### 2.4 Ce que `OP_SqlExec` donne en plus

`OP_SqlExec` exécute `sqlite3_exec(db, pOp->p4.z, 0, 0, &zErr)` sur la **connexion du VACUUM**
(le handle `db` de `sim_sqllog`, pas la base `vacuum_db` attachée). Dans notre contexte :
- `SELECT` et `PRAGMA` s'exécutent et **chaque instruction réussie** appelle `xSqllog` ;
- les écritures sur `main` échouent (`SQLITE_READONLY`) ; `VACUUM`/`ATTACH` ne sont pas testés
  (interdits ou sans intérêt dans une transaction VACUUM) ;
- la cible du hook est **fixe** pour tous les appels d'un même payload (`xSqllog` et
  `pSqllogArg` ne changent pas entre les instructions).

### 2.5 Pourquoi `OP_Halt p1=0` seul ne suffit pas (échec documenté)

Avec le payload « écrire config + `Halt p1=0` » (sans `OP_SqlExec`), `vdbeInvokeSqllog` n'est
jamais atteint : `sqlite3VdbeReset` (qui appelle le hook) est invoqué au `sqlite3_finalize`/
`reset`, **après** `sqlite3VdbeHalt`, et `VdbeHalt` plante : `SIGSEGV addr=0x60 rip=0x41ddc3`
(`btreeParseCell` ← `sqlite3BtreePayloadSize` ← `saveCursorKey` ← `saveCursorPosition` ←
`saveCursorsOnList` ← `saveAllCursors` ← `sqlite3BtreeSavepoint` ← `vdbeCloseStatement` ←
`sqlite3VdbeHalt`). Même crash **sans aucune écriture** (`ctrl_halt0`), donc inhérent au
montage :

- le payload écrase 901 o dans le bloc `aOp` 1000 o du Vdbe de 8 opcodes ; la queue inutilisée
  de ce bloc porte `apCsr[0]` (offset 880) et `aMem`/`aVar` (offset 888) ; `mkprog.make_payload`
  met 864..887 à 0 → `apCsr[0] = 0` : le curseur BtCursor ouvert par ce Vdbe (iTable 27) reste
  lié dans `pBt->pCursor` et n'est pas fermé par `closeAllCursors` ;
- `NBHALT` (Vdbe 8 opcodes) : `rc=0 eAct=0 iStmt=0 nStmt=1 autoCommit=0 eStmtOp=1` →
  `sqlite3VdbeCloseStatement(RELEASE)` → `sqlite3VtabSavepoint(RELEASE)` renvoie **267**
  (`SQLITE_CORRUPT_VTAB`, modules FTS5 forgés) → `VdbeHalt` promeut l'erreur, rétablit
  `autoCommit=1` ; le Vdbe appelant (207 opcodes) reçoit rc=267 → `NBABORT rc=267` → son
  `VdbeHalt` (`eStmtOp=2` ROLLBACK) → `saveAllCursors` sur le curseur orphelin
  (`NBCUR_LIST p=0x3320acd0 pNext=(nil) pBt=(nil) … pPage=(nil)`) → crash.
- Conséquence : dans **ce** montage, un `Halt p1=0` valide ne peut pas servir de déclencheur
  direct ; `OP_SqlExec` déclenche le hook **avant** le crash (pendant l'exécution du Vdbe), ce
  qui suffit pour 1..N appels.

---

## 3. Limites et hypothèses

- **Faits (labo)** : appels `xSqllog(pSqllogArg, db, zExpanded, 1)` (1..3 par payload), `pArg`
  64 bits exact, `iStmt=1`, `zExpanded = "-- " + SQL` (alloué tas, libéré après), contrôles
  négatifs OK, crash postérieur identifié (`VdbeHalt`/savepoint vtab), budget 22 slots / SQL
  ≤ 27 o. 12/12 runs.
- **Hypothèses (non vérifiées)** : le binaire de labo compile SQLite 3.54.0 **vanilla** avec
  `SQLITE_ENABLE_SQLLOG` ; le binaire Apple 27.3 a la même disposition (0x1edec2378…2390,
  `vdbeInvokeSqllog` 0x19e7a6a94, cf. `agents/xlog3`) et le même comportement de
  `sqlite3VdbeExpandSql` (préfixe `-- ` si `nVdbeExec>1`), mais **non exécuté** (pas
  d'émulateur arm64e). Sur iOS : `OP_SqlExec` = 150 (vanilla 149) ; il faut une zone
  inscriptible d'adresse connue pour le texte SQL (p. ex. trou BSS du dsc `0x1eba98800`, comme
  dans `agents/jop-step2`) — non testé.
- **Non fait / limites** : le processus meurt après `OP_SqlExec` (pas de retour propre au
  VACUUM ni d'appel `sqlite3_close` iStmt=2) ; pas de chaînage « réécrire `pSqllogArg` entre
  deux appels » mesuré ici ; pas de cible signée réelle testée (côté statique : `sqllog-static`) ;
  `ATTACH`/`VACUUM`/`load_extension` via `OP_SqlExec` non testés ; texte SQL > 27 o non
  atteignable avec ce payload (le trou `nb_sql_text` est propre au binaire de labo).

---

## 4. Fichiers livrés (`agents/sqllog-lab/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | construit `/tmp/sqllog-lab/sim_sqllog` (chaîne de patchs + `-DSQLITE_ENABLE_SQLLOG`) |
| `sim_sqllog.c` | pilote (copie `sim_xlog.c`) + `nb_sqllog_target`, `nb_sql_text`, `probe`, compteurs |
| `patch_sqllog.py` | accesseurs `sqlite3Config` (`xSqllog`, `pSqllogArg`), traces `NBSQL_TRACE`, `NBLAYOUT`, `NBCUR*`, `NBHALT` |
| `gen_ff.py`, `common.py`, `xz_sim_brk.c` | copies de `agents/xlog-lab` (montage dynamique + allocateur XZone simulé) |
| `exp_sqllog.py` | générateur de payloads (`make_payload`, `make_payload_sqlexec`) + lanceur + `summarize` |
| `check_all.py`, `run_all.sh` | rejeu automatique (17 vérifications, `ALL CHECKS PASSED`, exit 0) |
| `logs/` | journaux de référence (`e1`…`e9`, `ctrl_null`, `ctrl_halt0`, `r00`…`r11`) |
