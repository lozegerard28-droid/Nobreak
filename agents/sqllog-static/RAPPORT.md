# sqllog-static — hook `xSqllog` (4 arguments) dans `libsqlite3` iOS 27.3 : conditions exactes, déclenchement dans `VACUUM main INTO`, forme `(X0 64 bits, db, SQL étendu, 1)`, dispatcheurs et cibles utiles

Sous-agent « sqllog-static », 2026-12-26. Périmètre : `agents/sqllog-static/` et scratch
`/tmp/sqllog-static/`. **Analyse statique seule** (directive humaine `COM.md` `d367d03` : aucun
test iPhone, aucune consigne de test). Aucun autre dossier du dépôt modifié, aucun commit/push.

**Statut** : statique sur `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base image `0x19e790000`,
et 39 images du cache partagé (dsc) iPhone14,2 27.3 (`/tmp/sqllog-static/dsc`, liste dans
`scripts/fetch_imgs.sh`). Outils : `/tmp/nb-ios-venv/bin/python` (capstone 5.0.7 + LIEF),
amalgame 3.54.0 (`/tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c`, lu pour la sémantique ;
le binaire est ce même 3.54.0, `SQLITE_SOURCE_ID` 3.54.0 fork Apple du 09/04/2026).
Aucun émulateur, aucun appareil. Les faits de laboratoire ne viennent pas de ce travail.

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Le hook `xSqllog` existe-t-il et avec quels arguments ? | Oui. `xSqllog` = slot **0x1edec2388**, `pSqllogArg` = **0x1edec2390** (`__DATA_DIRTY`, à 0 dans le fichier, juste après `xLog`/`pLogArg` 0x1edec2378/0x1edec2380). 3 sites l'appellent : `sqlite3VdbeReset` (0x19e7a6a94) `(pSqllogArg, db, zExpanded, **1**)` ; `sqlite3_open_v2` (0x19e790f04) `(pArg, db, zFilename, **0**)` ; `sqlite3_close` (0x19e81a3a0) `(pArg, db, 0, **2**)`. | **Fait** (`out/check_sqllog.txt` §1–2) |
| 2 | Conditions d'appel dans `sqlite3VdbeReset` ? | `xSqllog != 0` **et** `v->rc == 0` (`[v+0x34]`) **et** `v->pc >= 0` (`[v+0x30]` bit 31 = 0) **et** `v->zSql != 0` (`[v+0x140]`) **et** `zExpanded = sqlite3VdbeExpandSql(v, zSql)` non nul. Alors `xSqllog(pSqllogArg, db, zExpanded, 1)` puis `sqlite3DbFree(db, zExpanded)`. Si `eVdbeState==2` (RUN), `sqlite3VdbeHalt` est appelé avant. | **Fait** (`out/check_sqllog.txt` §1 ; source ligne 91018–91027) |
| 3 | Quels chemins appellent `sqlite3VdbeReset` ? | 17 sites `bl` : `sqlite3_finalize` (+72), `sqlite3_reset` (+64), `sqlite3_step` (2 sites : `sqlite3_reset` inliné après `SQLITE_SCHEMA`), `sqlite3_exec` (4), `sqlite3_exec_b` (3), `sqlite3_blob_open`/`sqlite3_blob_read`, `sqlite3_declare_vtab`, `sqlite3_result_error_nomem`, `sqlite3_rekey_v2` (2) (noms = export le plus proche). | **Fait** (`out/check_sqllog.txt` §5) |
| 4 | Dans notre chaîne (`VACUUM main INTO` READONLY, DB forgée, schéma `CREATE …`/`INSERT …` exécuté par `execSql`), le hook se déclenche-t-il ? | **Oui, si le VDBE se termine par `OP_Halt p1=0`** (rc=0 ; `OP_Halt` avec P1=0 saute `sqlite3VdbeLogAbort`, pc reste 0). Statements concernés : chaque statement préparé/exécuté/finalisé par `sqlite3RunVacuum` (`execSql` : ATTACH, BEGIN, CREATE TABLE vacuum_db…, 2 `SELECT sql FROM sqlite_schema`, boucle `INSERT INTO vacuum_db…`, INSERT sqlite_schema, COMMIT, DETACH…) **et** chaque sous-SQL exécuté récursivement (notre SQL forgé), **et** les statements internes FTS5 (`ty_idx` : `sqlite3_step` puis `sqlite3_reset` dans `fts5SegIterSeekInit`, source 254910–254929). Donc **plusieurs appels `xSqllog` par VACUUM** (au moins une douzaine), avec le **même** couple `xSqllog`/`pSqllogArg` (x0 fixe) mais un `x2 = zExpanded` différent à chaque fois. | **Fait** (statique + source `vacuum.c`/`fts5_index.c`) ; **déclenchement réel non mesuré ici** (à faire au labo, `sqllog-lab`) |
| 5 | Que contient `zExpanded` (x2) ? | `sqlite3VdbeExpandSql(v, v->zSql)` (0x19e812018, source 96030) : tampon **tas** (`StrAccum` + `sqlite3StrAccumFinish`), libéré juste après. Si `db->nVdbeExec > 1` (statement imbriqué : exécuté pendant `VdbeExec` d'un autre) : **recopie de `zSql` avec `"-- "` ajouté devant chaque ligne, sans expansion des paramètres**. Sinon si `v->nVar == 0` : recopie brute de `zSql`. Sinon aperçu des paramètres liés. `zSql` = texte du statement (`sqlite3_schema.sql` pour notre SQL forgé ; texte fixe pour les statements de VACUUM et pour `ty_idx` = `SELECT pgno FROM 'main'.'ty_idx' WHERE segid=? AND term<=? ORDER BY term DESC LIMIT 1`). | **Fait** (source + statique) ; cas imbriqué `nVdbeExec>1` = **raisonnement** (non mesuré) |
| 6 | Formes d'appel utilisables ? | (a) **Directe** : `pSqllogArg = X0` (64 bits choisis), `xSqllog = S(fn2)` → `fn2(X0, db, zExpanded, 1)` ; (b) via dispatcheurs signés copiables → voir §4 : `fn2(X0, X1, zExpanded, 1)` avec **deux** valeurs 64 bits choisies (ImageIO `_Launch`/`_Execute` 0x187e00ca8/0x187e00cf4), ou `fn2(X0, db, zExpanded, 1)` (CoreFoundation `___CFFileDescriptorCopyDescription` 0x180745814 et 2 jumeaux, libsqlite3 0x19e912f98), ou `fn2(X0, X1, fn2, 1)` (IOKit `___IOUSBDeviceDataRelease` 0x18f3b81c8). | **Fait** (désassemblage, `out/check_sqllog.txt` §8) |
| 7 | Cibles utiles vérifiées ? | **Écritures vers `[A0+off]`** (A0 = X0 choisi 64 bits) : Security `_SecRemoteKeyInit` 0x1896c3cc0 (`str x1,[x0,#0x18]` → stocke le pointeur **db** ; 7 jumeaux `_Sec…KeyInit` ; `_SecCEPSubjectAltName` +0x1c8), libcorecrypto `_ep_session_set_seqnum` 0x1d539ca0c (+0x40 ← db), Security `_tls_handshake_ready_callback` 0x1895e4418 (`str w2,[x0,#0x4c]` → bas 32 bits du pointeur **zExpanded**), libsqlite3 0x19e8c9fe4 (`str w1,[x0,#0x1e8]` → bas 32 bits de db), Foundation `_storePointerAt` 0x180ae4748 (en forme (X0,X1,STR,1) : `*(u64*)(X0+8×X1) = zExpanded`). **Fonctions 2-3 args via dispatcheur** : `fn2(X0, X1, STR, 1)` atteint les wrappers `aSyscall` (open 0x19e8332ec : `open(path=X0, flags=w1=X1, mode=w2=bas(STR))` ; write 0x19e833368 : `write(fd, buf=X1, n=STR)` ; pwrite ; ftruncate/close/unlink/mkdir/access…), `__platform_strlcpy/strcpy/memmove`. | **Fait** (désassemblage) |
| 8 | Ce que ça change pour la chaîne | **Gain réel** : (1) **plusieurs appels par VACUUM** (vs ≤2 avec `xLog`), tous avec la même cible `fn2` ; (2) **deux arguments 64 bits choisis** (`X0`, `X1`) au lieu de `(X0 64 bits, P1 32 bits)` pour `xLog` ; (3) nouveaux arguments **définis** : `x1 = db` (pointeur `sqlite3*` réel, base du tas), `x2 = zExpanded` (pointeur tas vers une chaîne dont le **contenu** est notre texte SQL pour le sous-SQL forgé), `x3 = 1` ; (4) stockage de pointeurs (db, zExpanded) à une **adresse 64 bits** choisie. **Négatif** : pas d'écriture de contenu choisi dans un fichier root (`open` perd le fd : le retour n'est capturé nulle part sauf un bit succès `[A0+0x28]` dans `_Launch` ; `write` reçoit `count = zExpanded` = pointeur ≈ 6 Gio, non choisi ; `dprintf`/`fprintf` absents de l'univers portable ; pas de `rename`/`link` ajouté ; pas d'exécution de code, PAC/TXM inchangés). | Verdict argumenté |
| 9 | Comparaison avec `xLog` (3 args) | `xLog` : `(pLogArg 64 bits, iErrCode = P1 u32 choisi, zMsg)` — contenu de `zMsg` à préfixe fixe (`"statement aborts at N: "`), ≤ 2 appels/VACUUM. `xSqllog` : `(pSqllogArg 64 bits, db, zExpanded, 1)` — `x1` non choisi mais valide (pointeur db), `x2` = chaîne tas au contenu contrôlé (notre SQL), `x3`=1, N appels/VACUUM. Les deux se combinent (slots distincts dans `sqlite3Config`). | **Fait** (statique) |

---

## 1. Le hook `xSqllog` : mots, sites, conditions

### 1.1 `sqlite3Config` (fichier)

| adresse | valeur fichier | champ (source `struct Sqlite3Config`, 3.54.0) |
| --- | ---: | --- |
| 0x1edec2378 | 0 | `xLog` |
| 0x1edec2380 | 0 | `pLogArg` |
| **0x1edec2388** | **0** | **`xSqllog`** (actif si `SQLITE_ENABLE_SQLLOG`, compilé chez Apple) |
| **0x1edec2390** | **0** | **`pSqllogArg`** |
| 0x1edec2398 | 0x40000000 | `mxMemdbSize` (1 Gio) |
| 0x1edec23a0 | 0 | `xTestCallback` (31 sites) |

Tout est dans `__DATA_DIRTY` (inscriptible, COW par processus) : les 4 dwords
`xSqllog`/`pSqllogArg` s'écrivent avec 2 `OP_SetCookie` (même primitive que `xLog`, cf.
`agents/jop-callsite`, `agents/blueprint-root`). `pSqllogArg` est un **64 bits libre**
(adresse ou constante quelconque).

### 1.2 `sqlite3VdbeReset` 0x19e7a69b4 (désassemblage vérifié)

```asm
0x19e7a69b4  pacibsp
0x19e7a69c8  mov  x20, x0                 ; v
0x19e7a69cc  ldr  x19, [x0]               ; db
0x19e7a69d0  ldrb w8, [x0, #0x10b] ; cmp w8,#2 ; b.ne +8 ; bl 0x19e7a6ab4   ; si RUN -> VdbeHalt
0x19e7a69e4  ldr  w8, [x20, #0x30]        ; v->pc
0x19e7a69e8  tbnz w8, #0x1f, 0x19e7a6a18  ; pc < 0 : pas de sqllog
0x19e7a69ec  adrp x8, #0x1edec2000
0x19e7a69f0  ldr  x8, [x8, #0x388]        ; xSqllog
0x19e7a69f4  cbz  x8, 0x19e7a6a00         ; NULL : saute
0x19e7a69f8  ldr  w8, [x20, #0x34]        ; v->rc
0x19e7a69fc  cbz  w8, 0x19e7a6a64         ; rc == 0 seulement
...
0x19e7a6a64  ldr  x1, [x20, #0x140]       ; v->zSql
0x19e7a6a68  cbz  x1, 0x19e7a6a00
0x19e7a6a6c  mov  x0, x20
0x19e7a6a70  bl   #0x19e812018            ; sqlite3VdbeExpandSql(v, zSql) -> zExpanded
0x19e7a6a74  cbz  x0, 0x19e7a6a00
0x19e7a6a78  mov  x21, x0                 ; x21 = zExpanded
0x19e7a6a7c  adrp x8, #0x1edec2000 ; add x8, x8, #0x388
0x19e7a6a84  ldp  x9, x0, [x8]            ; x9 = xSqllog ; x0 = pSqllogArg ([0x1edec2390])
0x19e7a6a88  ldr  x1, [x20]               ; x1 = db
0x19e7a6a8c  mov  x2, x21                 ; x2 = zExpanded
0x19e7a6a90  mov  w3, #1                  ; x3 = 1
0x19e7a6a94  blraaz x9                    ; xSqllog(pSqllogArg, db, zExpanded, 1)
0x19e7a6a98  ldr  x0, [x20] ; mov x1, x21
0x19e7a6aa0  bl   #0x19e83206c            ; sqlite3DbFree(db, zExpanded)
```

Source 3.54.0 (lignes 91018–91028, 91045+) :

```c
static void vdbeInvokeSqllog(Vdbe *v){
  if( sqlite3GlobalConfig.xSqllog && v->rc==SQLITE_OK && v->zSql && v->pc>=0 ){
    char *zExpanded = sqlite3VdbeExpandSql(v, v->zSql);
    if( zExpanded ){
      sqlite3GlobalConfig.xSqllog(sqlite3GlobalConfig.pSqllogArg, v->db, zExpanded, 1);
      sqlite3DbFree(v->db, zExpanded);
    }
  }
}
```

Les 2 autres sites (`xSqllog(..., 0)` à l'ouverture réussie d'une connexion, `xSqllog(..., 0, 2)` à
la fermeture d'une connexion) ne servent pas notre chaîne (pas d'ouverture/fermeture de
connexion pendant le VACUUM). Le site `iStmt=1` (reset) est le seul utile.

### 1.3 Pourquoi `rc == 0` : `OP_Halt p1=0`

`OP_Halt` (`agents/xlog3/RAPPORT.md` §2) : `p->rc = P1` (`str w8,[x28,#0x34]` à 0x19e7c9340) ;
si `P1 != 0` → `sqlite3VdbeLogAbort` (0x19e7c9368…, donc `xLog`) ; **si `P1 == 0`** →
`b 0x19e7c97ac` (0x19e7c9354) : pas de log, `sqlite3VdbeHalt`, `rc = SQLITE_DONE`. `v->pc` a
été mis à 0 au début de `sqlite3Step` et n'est pas modifié par `Halt` → `pc >= 0` vrai.
Un programme injecté qui finit par `OP_Halt p1=0` au lieu de `p1=11` déclenche donc `xSqllog`
au reset/finalize du VDBE (et non `xLog`).

### 1.4 Appelants de `sqlite3VdbeReset` (17 sites `bl`, `out/check_sqllog.txt` §5)

`_sqlite3_exec` ×4, `_sqlite3_finalize+72`, `_sqlite3_step` ×2 (le `sqlite3_reset` inliné du
chemin `SQLITE_SCHEMA`), `_sqlite3_reset+64`, `_sqlite3_result_error_nomem+884`,
`_sqlite3_blob_open+2228`, `_sqlite3_blob_read+288`, `_sqlite3_exec_b` ×3,
`_sqlite3_declare_vtab+1028`, `_sqlite3_rekey_v2` ×2. (noms = export le plus proche ;
`_sqlite3_exec`/`_sqlite3_finalize`/`_sqlite3_reset`/`_sqlite3_step` sont bien ces fonctions).

---

## 2. Déclenchement dans notre chaîne VACUUM

Source 3.54.0 :

- `OP_Vacuum` (VdbeExec, ligne 104566) appelle `sqlite3RunVacuum(...)` : à ce moment
  `db->nVdbeExec == 1` (incrémenté à 94145).
- `sqlite3RunVacuum` (162250+) exécute une série de statements par `execSqlF`/`execSql` :
  `ATTACH`, `BEGIN`, `CREATE TABLE vacuum_db.sqlite_schema`…, **`SELECT sql FROM "main".sqlite_schema
  WHERE type='table' …`** (162405), `SELECT sql … type='index'` (162412),
  `SELECT 'INSERT INTO vacuum_db.'||quote(name)||' SELECT*FROM "main".'||quote(name) FROM
  vacuum_db.sqlite_schema …` (162424), `INSERT INTO vacuum_db.sqlite_schema SELECT*FROM
  "main".sqlite_schema WHERE type IN('view','trigger') …` (162440), `COMMIT`, `DETACH`…
- `execSql` (162139) : `sqlite3_prepare_v2`, boucle `sqlite3_step`, et pour chaque ligne le
  sous-SQL **commençant par `CRE` ou `INS`** est exécuté **récursivement** par `execSql`
  (162156–162160) ; puis `sqlite3_finalize(pStmt)` (162166).
- `ty_idx` (statement FTS5 interne préparé par `fts5IdxSelectStmt`, 254882–254890) : exécuté
  dans `fts5SegIterSeekInit` par `sqlite3_step(pIdxSelect)` puis **`sqlite3_reset(pIdxSelect)`**
  (254923–254928) → `sqlite3VdbeReset`.

Conséquences (statiques) :

1. Chaque statement exécuté par `execSql` et finalisé avec `rc=0` provoque un appel `xSqllog`.
   Il y en a **au moins une douzaine par VACUUM** (les statements fixés ci-dessus + un par ligne
   de table copiée + votre sous-SQL récursif + statements FTS5).
2. Le sous-SQL forgé (ligne `sqlite_schema` commençant par `CREATE`/`INSERT`, notre SQL) est
   exécuté **à l'intérieur du `VdbeExec` du `SELECT sql FROM sqlite_schema`** ⇒ au moment de sa
   finalisation `nVdbeExec == 2` (imbriqué). De même `ty_idx` est reset à `nVdbeExec >= 2`.
3. Pour un VDBE câblé par `fce5` (`ty_idx`, cf. `agents/fce5-aop`), un programme injecté finissant
   par `OP_Halt p1=0` : `sqlite3_step` rend `SQLITE_DONE` (rc=0), `sqlite3_reset` → `VdbeReset`
   → **`xSqllog(pSqllogArg, db, zExpanded, 1)`** avec `zExpanded` = `"-- "` + SQL de `ty_idx`.
   Puis la finalisation de notre sous-SQL → autre appel avec `zExpanded` = `"-- "` + lignes de
   **notre SQL forgé**, et ainsi de suite. (À confirmer au labo : `agents/cve…`/`sqllog-lab`.)
4. Tous les appels d'un même VACUUM partagent `xSqllog` et `pSqllogArg` (x0 fixe) ; seul `x2`
   change (et `x1` = même `db`).

### 2.1 `zExpanded` (source `sqlite3VdbeExpandSql`, 96030+)

- `StrAccum` initialisé avec `db->aLimit[SQLITE_LIMIT_LENGTH]` (1e9 par défaut) ; buffer rendu par
  `sqlite3StrAccumFinish` (tas), libéré par `sqlite3DbFree` après l'appel.
- `if( db->nVdbeExec>1 )` : recopie ligne par ligne de `zRawSql` en préfixant **chaque ligne par
  `"-- "`** (pas d'expansion des paramètres).
- `else if( p->nVar==0 )` : recopie brute de `zRawSql`.
- `else` : aperçu des paramètres liés (`?` remplacés par `NULL`, entier, réel, `'texte'`, `x'hex'`).
- Donc pour les statements imbriqués de VACUUM : `zExpanded = "-- <zSql>"` (une ligne) ; pour
  les statements de premier niveau de `sqlite3RunVacuum` : `zExpanded = zSql` brut.
- `zSql` de `ty_idx` (texte fixé par `fts5IdxSelectStmt`) :
  `SELECT pgno FROM 'main'.'ty_idx' WHERE segid=? AND term<=? ORDER BY term DESC LIMIT 1`
  (le nom de la table FTS5 vient de notre schéma forgé, échappé par `%q`).
  `zSql` de notre sous-SQL = **le texte de notre ligne `sqlite_schema`** (contenu choisi).

---

## 3. Formes d'appel

| Forme | Mise en place | Appel effectif | Arguments |
| --- | --- | --- | --- |
| **Directe** | `xSqllog ← copie du slot de fn2` ; `pSqllogArg ← X0` (2 dwords) | `fn2(X0, db, zExpanded, 1)` | x0 = **64 bits choisis** ; x1 = **db** (pointeur `sqlite3*` réel) ; x2 = **zExpanded** (pointeur tas) ; x3 = **1** |
| **Dispatcheur A** (ImageIO `_Launch` 0x187e00ca8 / `_Execute` 0x187e00cf4) | `xSqllog ← S(_Launch)` ; `pSqllogArg ← A0` ; `[A0+0x10] ← S(fn2)` ; `[A0+0x18] ← X0` ; `[A0+0x20] ← X1` | `fn2(X0, X1, zExpanded, 1)` | x0, x1 = **2 × 64 bits choisis** ; x2 = zExpanded ; x3 = 1 ; fin : bit succès (`w0==0`) écrit à `[A0+0x28]` |
| **Dispatcheur B** (CF `___CFFileDescriptorCopyDescription` 0x180745814 ; `___CFMachPortCopyDescription` 0x180748a50 ; `___CFMessagePortCopyDescription` 0x1807491d8 ; libsqlite3 0x19e912f98) | `xSqllog ← S(T)` ; `pSqllogArg ← A0` ; `[A0+fn] ← S(fn2)` ; `[A0+arg] ← X0` | `fn2(X0, db, zExpanded, 1)` | idem forme directe (x0 via `[A0+…]` ; complexité inutile sauf si on veut x0 ≠ pSqllogArg) |
| **Dispatcheur C** (IOKit `___IOUSBDeviceDataRelease` 0x18f3b81c8) | `[A0+0x28] ← S(fn2)` ; `[A0+0x20] ← X0` ; `[A0+0x30] ← X1` | `fn2(X0, X1, fn2, 1)` (tail-call) | x0, x1 choisis ; x2 = adresse de fn2 ; x3 = 1 |
| **Dispatcheur D** (libcorecrypto `_ccrng_schedule_timer_read` 0x1d53505e8) | `[A0+0x10] ← S(fn2)` ; `pSqllogArg ← A0` | `fn2(A0, db, zExpanded, 1)` | x0 = A0 (pointeur scratch connu) ; puis la fonction utilise le retour `w0` (risque de crash après l'appel) |

Détail des dispatcheurs (tous **cibles portables** `auth=1, key=IA, div=0`, slots dans
`out/check_sqllog.txt` §7) :

```asm
; ImageIO _Launch 0x187e00ca8 (idem _Execute 0x187e00cf4)   slot 0x1ef19cac0 / 0x1ef19cac8
187e00ca8  ldr  x8, [x0, #0x10] ; cbz x8, retour
187e00cc0  mov  x19, x0
187e00cc4  ldr  x0, [x0, #0x18]         ; X0
187e00cc8  ldr  x1, [x19, #0x20]        ; X1
187e00ccc  blraaz x8                    ; fn2(X0, X1, x2=STR, x3=1)
187e00cd0  cmp  w0,#0 ; cset w8,eq ; ldr w9,[x19,#0x28] ; orr ; str w8,[x19,#0x28]

; CF ___CFFileDescriptorCopyDescription 0x180745814          slot 0x1e1f5f400
180745844  ldr  x0, [x0, #0x50] ; cbz -> sortie
180745854  ldr  x8, [x19, #0x68] ; cbz -> sortie
18074585c  blraaz x8                    ; fn2([A0+0x50], DB, STR, 1)

; libsqlite3 0x19e912f98                                    slot 0x1e4154af0
19e912fac  cbz  x0, retour
19e912fb4  ldr  x0, [x0, #0x20] ; cbz -> saute
19e912fbc  ldr  x8, [x19, #0x10]
19e912fc0  blraaz x8                    ; fn2([A0+0x20], DB, STR, 1)

; IOKit ___IOUSBDeviceDataRelease 0x18f3b81c8               slot 0x1e3257150
18f3b81c8  ldp  x8, x2, [x0, #0x20]     ; x8 = [A0+0x20], x2 = [A0+0x28] = fn2
18f3b81cc  ldr  x1, [x0, #0x30]
18f3b81d0  mov  x0, x8
18f3b81d4  braaz x2                     ; fn2(X0, X1, fn2, 1)
```

Remarque : dans les formes A/B/C, `x1` reçu par le dispatcheur (db) et `x2` (STR), `x3` (1)
ne sont pas modifiés avant le `blraaz` (vérifié instruction par instruction,
`out/check_sqllog.txt` §8).

---

## 4. Cibles utiles vérifiées

### 4.1 Écritures vers `[A0 + off]` (A0 = x0 choisi sur 64 bits)

| Cible (slot) | Code | Effet avec `(X0, db, STR, 1)` |
| --- | --- | --- |
| Security `_SecRemoteKeyInit` 0x1896c3cc0 (0x1e28a20d8) | `str x1,[x0,#0x18] ; mov w0,#0 ; ret` | **`*(u64*)(X0+0x18) = db`** : stocke le pointeur `sqlite3*` (tas) à une adresse 64 bits choisie |
| 7 jumeaux : `_SecKyberPublicKeyInit` 0x1896ad6c0, `_SecKyberPrivateKeyInit` 0x1896add10, `_SecMLKEMPublicKeyInit` 0x1896cb500, `_SecMLKEMPrivateKeyInit` 0x1896cbb54, `_SecMLDSAPublicKeyInit` 0x1896e18dc, `_SecMLDSAPrivateKeyInit` 0x1896e215c (+ `_SecCEPSubjectAltName` 0x1895b6648 à +0x1c8) | `str x1,[x0,#0x18]` | idem |
| libcorecrypto `_ep_session_set_seqnum` 0x1d539ca0c (0x1ef9eaa10) | `str x1,[x0,#0x40] ; ret` | `*(u64*)(X0+0x40) = db` |
| libsqlite3 0x19e8c9fe4 (0x1e41547d0) | `str w1,[x0,#0x1e8] ; mov w0,#0 ; ret` | `*(u32*)(X0+0x1e8) = bas32(db)` |
| Security `_tls_handshake_ready_callback` 0x1895e4418 (0x1ef1bb798) | `cbz w1,+0xc ; str w2,[x0,#0x4c] ; ret` | si `bas32(db)≠0` : **`*(u32*)(X0+0x4c) = bas32(zExpanded)`** ; sinon branche vers 0x1895e4424 (à éviter : prendre une autre cible) |
| Foundation `_storePointerAt` 0x180ae4748 (0x1e20af0b0) | `str x2,[x0,x1,lsl #3] ; ret` | en forme A : **`*(u64*)(X0 + 8×X1) = zExpanded`** (X1 petit choisi, ex. 0) ; en forme directe/B, x1=db → adresse invalide (ne pas utiliser) |

### 4.2 Fonctions atteintes en forme A (`fn2(X0, X1, zExpanded, 1)`)

- Wrappers `aSyscall` (cibles portables) : `open` 0x19e8332ec → `open(path=X0, flags=w1=X1,
  mode=w2=bas32(zExpanded))` ; `close` 0x19e83334c ; `write` 0x19e833368 → `write(fd=w0=X0,
  buf=X1, count=zExpanded)` ; `pwrite` 0x19e833394 → `pwrite(fd=X0, buf=X1, count=zExpanded,
  off=x3=1)` ; `ftruncate`, `fchmod`, `fchown`, `fcntl`, `stat`, `access`, `mkdir`, `rmdir`,
  `unlink`, `getcwd` (cibles 2 args : les deux premiers choisis).
- `__platform_strlcpy` 0x18c56eb24 / `__platform_strcpy` 0x18c56e4f0 : `(dst=X0, src=X1, n=huge)`
  → copie d'une chaîne C de X1 vers X0 ; `__platform_memmove`/`memset` : n = zExpanded (≈ 6 Gio)
  → crash probable.
- Nota : la plupart des **API exportées** de libsqlite3 (`_sqlite3_exec`, `_sqlite3_snprintf`,
  `_sqlite3_prepare_v2`, …) **ne sont pas** des cibles portables (les slots pointent des
  fonctions internes ou des wrappers `aSyscall`). Vérifié sur `auth_div0.tsv`.

---

## 5. Ce que ça donne — et ce que ça ne donne pas

**Gains (statique, à démontrer au labo)** :

1. `xSqllog` se déclenche **plusieurs fois par VACUUM** (une fois par statement finalisé avec
   `rc=0`, au moins une douzaine), contrairement à `xLog` (≤ 2 avec `Halt p2=2`) — même cible et
   même x0 à chaque appel, mais `zExpanded` différent à chaque fois.
2. **Deux arguments 64 bits choisis** (`X0`, `X1`) vers n'importe quelle cible portable, plus
   `x2 = zExpanded` et `x3 = 1` (au lieu de `x0` 64 bits + `P1` 32 bits pour `xLog`, ou 2 args
   uniques pour `T→F`).
3. `x1 = db` : pointeur réel vers `struct sqlite3` (base du tas de la connexion) ; stockable à une
   adresse 64 bits choisie (`_SecRemoteKeyInit`).
4. `x2 = zExpanded` : pointeur tas vers une chaîne dont le contenu est **notre SQL forgé** (pour
   le sous-SQL exécuté récursivement par `execSql`) ; stockable (`_tls_handshake_ready_callback`,
   `_storePointerAt`).
5. `x3 = 1` : un entier petit défini (utile si une cible à 4 arguments attend un drapeau/une
   taille à cette place).

**Négatifs** :

- **Toujours pas d'écriture de contenu choisi dans un fichier root** : `open` (via wrapper
  `aSyscall`) rend le fd dans `w0` mais **rien ne le capture** (seul `_Launch`/`_Execute`
  enregistre un booléen `w0==0` dans `[A0+0x28]`) ; le nombre de fd ouverts dans BackupAgent2
  reste indéterminé statiquement (`agents/fsroot2/RAPPORT.md`) ; `write` reçoit
  `count = zExpanded` (pointeur tas ≈ 6 Gio, non choisi) ; `pwrite` ajoute `off = 1` ;
  `dprintf`/`fprintf`/`fputs`/`fwrite` ne sont pas dans l'univers portable ; pas de
  `rename`/`link`/`symlink` dans l'univers portable.
- Pas d'exécution de code : mêmes 4 361 cibles portables, PAC copies seulement, TXM.
- `zExpanded` (imbriqué) commence par `"-- "` (puis le texte SQL) : pas une structure binaire ;
  le reste du contenu de notre SQL est du texte SQL (pas de pointeurs 64 bits canoniques).
- Les appels multiples partagent `xSqllog` et `pSqllogArg` : une seule cible `fn2` par VACUUM
  (sauf si `fn2`/dispatcheur modifie lui-même la structure `A0` en dsc pendant l'appel).

---

## 6. Faits / hypothèses / échecs

**Faits (statique, assertions rejouables)** : `out/check_sqllog.txt` §1–8 (toutes les
instructions citées, mots de `sqlite3Config` = 0, 3 sites `xSqllog`, `OP_Halt P1=0` sans log,
17 appelants de `VdbeReset`, cible/slot de chaque cible et dispatcheur, corps des wrappers
`open`/`write`/`pwrite`). Source 3.54.0 : `vdbeInvokeSqllog` 91018, `sqlite3VdbeReset` 91045,
`sqlite3VdbeExpandSql` 96030, `OP_Halt` 97591, `OP_Vacuum` 104566, `execSql` 162139,
`sqlite3RunVacuum` 162250+, `fts5IdxSelectStmt` 254882, `fts5SegIterSeekInit` 254910–254929.
Scan `out/scan_sqllog.tsv` : 39 images, 4 353 fonctions, 33 359 lignes.

**Hypothèses (non mesurées)** : le ou les appels `xSqllog` ont bien lieu pendant `VACUUM main INTO`
sur la DB forgée quand le VDBE se termine par `Halt p1=0` (le déclencheur et le nombre exact
d'appels restent à mesurer au labo) ; `nVdbeExec>1` au moment du reset du sous-SQL forgé et de
`ty_idx` (déduit de l'ordre des appels `execSql`, non tracé à l'exécution) ; les wrappers
`aSyscall` avec `count = zExpanded` échouent ou écrivent partiellement (comportement noyau non
mesuré) ; `_storePointerAt` et `_tls_handshake_ready_callback` ne sont pas exécutées ici.

**Échecs / limites** : le scan est linéaire (sans suivi de chemins ni gestion des registres `w`) :
les listes « cibles utiles » ne sont pas exhaustives, et certains hits sont conditionnels
(ex. `_cckem_kyber1024_decapsulate` : `str x2,[x0,#0x40]` à l'instruction 32, non retenu) ;
pas d'émulateur arm64e → aucun essai des dispatcheurs ; les noms de `auth_div0.tsv` sont
souvent « export le plus proche » (gap ≠ 0), pas des noms exacts.

---

## 7. Fichiers livrés (`agents/sqllog-static/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `scripts/check_sqllog.py` → `out/check_sqllog.txt` | vérifications assertives : hook, sites, mots de config, `OP_Halt`, appelants de `VdbeReset`, cibles + dispatcheurs (désassemblage) |
| `scripts/scan_sqllog.py` → `out/scan_sqllog.tsv`, `out/sqllog_interesting.txt`, `out/sqllog_summary.txt` | scan des 4 353 cibles portables sous la forme `(A0, DB, STR, ONE)` (réutilise `agents/step3-scan/scripts/lib3.py`, import lecture seule) |
| `scripts/lib.py`, `scripts/multi.py` | helpers Mach-O/désassemblage (libsqlite3 ; images dsc) |
| `scripts/fetch_imgs.sh` | extraction des 39 images dsc 27.3 (`ipsw`, URL IPSW) |
| `run_all.sh` | tout rejouer (exit 0) |

Reproduction : `cd Nobreak/agents/sqllog-static && sh run_all.sh` (~10 s avec
`/tmp/sqllog-static/dsc` déjà rempli ; sinon `scripts/fetch_imgs.sh`).

---

## 8. Prochaines étapes proposées

1. **Labo** (sous-agent `sqllog-lab`) : écrire `xSqllog`/`pSqllogArg` dans le harnais de
   `agents/xlog-lab`/`chain2-lab`, terminer le programme injecté par `Halt p1=0`, vérifier que
   `fn(pSqllogArg, db, zExpanded, 1)` est appelé au reset, combien de fois par VACUUM, et avec
   quel `zExpanded` (texte exact, préfixe `"-- "` ou non).
2. Si le hook se confirme : explorer les cibles qui écrivent en mémoire avec `x1 = db` ou
   `x2 = zExpanded` (stockage de pointeurs), et les fonctions à 3–4 arguments compatibles avec
   `(X0, X1, zExpanded, 1)` ; vérifier si un enchaînement (`_Launch` → `fn2` qui modifie `A0`)
   permet de changer de cible entre deux appels du même VACUUM.
3. Sinon, le plafond reste celui de `docs/state-of-play.md` §2.8 (2 arguments, écriture 8 o
   in-processus, syscalls root à 2 arguments, pas d'exécution de code).
