# xlog3 — site `xLog` : forme exacte de l'appel à 3 registres, `P1`, `zMsg`, second hook `xSqllog`, et cibles signées utiles sous la forme `G(x0 choisi, x1=P1, x2=zMsg)`

Sous-agent « xlog3 », 2026-12-26. Périmètre : `Nobreak/agents/xlog3/` et scratch
`/tmp/xlog3/`. **Analyse statique seule** (directive humaine `COM.md` `d367d03` : aucun test
iPhone, aucune consigne de test). Aucun autre fichier du dépôt modifié, aucun commit/push.

**Statut** : statique sur `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802…`, base image `0x19e790000`, et 38 images du cache partagé (dsc) iPhone14,2 27.3
(`/tmp/xlog3/dsc`, liste et SHA dans `scripts/fetch_imgs.sh`). Outils :
`/tmp/nb-ios-venv/bin/python` (capstone 5.0.7 + LIEF), amalgame 3.54.0
(`/tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c`) pour lire la sémantique source.
Aucun émulateur, aucun appareil. Les faits de laboratoire cités (2 logs, routes A/B) viennent
de `agents/chain2-lab/RAPPORT.md` (autre sous-agent), pas de ce travail.

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Quelle est la forme exacte de l'appel `xLog` ? | `_sqlite3_log` (0x19e7ab014) appelle `xLog` à `0x19e7ab0e4` avec **3 registres posés** : `x0 = [0x1edec2380]` (pLogArg, inscriptible), `x1 = x19` (iErrCode ; `mov x19,x0` à l'entrée : 64 bits, mais le seul appelant VDBE charge `w1`, donc **32 bits zéro-extendus**), `x2 = sp+0x28` (tampon `zMsg` sur la pile, 5120 o). **Aucun `x3..x7` posé** → résidus. Deux formes d'appel : **directe** (`xLog = S(H)` → `H(pLogArg, P1, zMsg)`) ou **gadget** (`xLog = S(0x19e913078)` → `fn([A0+0x20])` avec `x1 = &pile`, `x2 = zMsg` conservé, `x7 = paciza(0x19e9135e8)`). | **Fait** (`out/shape_check.txt` §A, `out/xlog3_check.txt` §4) |
| 2 | Que contient `zMsg` ? | Format `"statement aborts at %d: %s; [%s%s]"` (0x19e93c172) : `pc = (pOp−aOp)/0x28` (taille `VdbeOp` = 40 o, déduite de `0x19e846f00–0f0c`), `zErrMsg` = texte d'erreur (`P4.z` de `OP_Halt` via `sqlite3VdbeError`, vide si `P4` non utilisé ; préfixe trigger `/* %s */ ` géré), `zPrefix` = préfixe trigger ou vide, `zSql = p->zSql` (texte SQL du VDBE). Message construit dans `StrAccum` sur **la pile** (`sp+0x28`, `0x1400` = 5120 o max, NUL final). Le préfixe `"statement aborts at N: "` est fixe ; la partie `zSql` vient du texte SQL (tronquée par le tampon). | **Fait** (`out/shape_check.txt` §B) |
| 3 | `OP_Halt` : `P1` / `P2` acceptés ? | `P1` = **u32 brut, aucun masque** (`ldr w8,[x22,#4]` → `str w8,[x28,#0x34]` = `p->rc`) ; `P2` = octet → `errorAction` (`strb w9,[x28,#0x108]`). Si `P1 != 0` : `sqlite3VdbeLogAbort(p, P1, pOp, aOp)` → `sqlite3_log(P1, fmt, …)` → **`x1 = zéro_extend32(P1)`, valeur au choix 1..0xffffffff** (0 = pas de log). `P3`/`P5`/`P4` choisissent la source de `zErrMsg`. Labo (`chain2-lab`) : `P2 ∈ {2,3}` → 2 logs (rc du 2e = `P1`, sauf 1→267), jamais 3. | **Fait** (statique) ; 2 logs = **mesuré au labo** par `chain2-lab` |
| 4 | Autres slots globaux inscriptibles appelés avec ≥3 registres ? | **Oui, un second hook** : `xSqllog` (`0x1edec2388`) + `pSqllogArg` (`0x1edec2390`), tous deux à 0 dans le fichier et inscriptibles. `vdbeInvokeSqllog` (dans `sqlite3VdbeReset`, site `0x19e7a6a94`) appelle **`xSqllog([0x1edec2390], db, zExpanded, 1)`** (4 arguments) si `xSqllog != 0 && v->rc == 0 && v->zSql && v->pc >= 0`. 2 autres sites (échec `sqlite3_open_v2`, close « unfinalized statement »). Les autres slots appelés (`xFree` 1928 sites, `xSize` 997, mutex enter/leave 1278/1175, `aSyscall` 24 slots, `xTestCallback` 0x1edec23a0 : `w0=0x64/0x48` seul) ne donnent que 1–2 arguments ; `xLog` est le seul à 3 registres **tous contrôlés**. | **Fait** (`out/shape_check.txt` §E-F, `out/slot_calls2.txt`) ; `xSqllog` **non testé** |
| 5 | Cibles signées portables utiles sous la forme directe `G(x0 choisi 64 bits, x1=P1, x2=zMsg)` ? | Trois cibles vérifiées, toutes **copiables** (`auth=1, key=IA, div=0`) : (a) Foundation `_storePointerAt` `0x180ae4748` (slot `0x1e20af0b0`) : `str x2,[x0,x1,lsl #3]; ret` → écrit `x2` (= zMsg, pointeur pile) à **`[x0 + 8×x1]`** = adresse 64 bits choisie (`x1 = P1 ∈ [1, 0xffffffff]`) ; (b) Security `_SecRemoteKeyInit` `0x1896c3cc0` (slot `0x1e28a20d8`) : `str x1,[x0,#0x18]; mov w0,#0; ret` → écrit `x1` (= `P1` 32 bits) à `[x0+0x18]` ; (c) libcorecrypto `_ep_session_set_seqnum` `0x1d539ca0c` (slot `0x1ef9eaa10`) : `str x1,[x0,#0x40]; ret`. **Nouveau** : l'adresse est sur 64 bits (la limite ±8 GiB du `SetCookie` ne s'applique plus), valeur = u32 choisi ou pointeur pile. Rien qui exécute du code. | **Fait** (`out/shape_check.txt` §D) |
| 6 | Un site à 3+ arguments donne-t-il `write`/`pwrite`/`open`/`rename`/`link` ? | **Non** : aucune cible G-shape n'appelle ces fonctions avec des arguments utiles. Les cibles `io_methods` (`unixRead` 0x19e79660c, `unixWrite` 0x19e7e1160, `unixTruncate` 0x19e7f4e18, `unixSync` 0x19e7e12e8, `unixFileSize` 0x19e7a81f8, `unixClose` 0x19e7eb618, `xFileControl` 0x19e7f6b4c…) reçoivent en forme directe `x1=P1` (pointeur invalide) et `x2=zMsg` (bas 32 bits comme `w2`) ; en forme gadget `x1=&pile`, `x2=zMsg`. `xFileControl` est analysé à part par le sous-agent `xfc-scan`. | **Fait** (négatif étayé) |
| 7 | Ce que ça change pour la chaîne | Pas d'exécution de code, pas de contournement de signature. Deux gains : (1) **écriture à adresse 64 bits** (valeur u32 ou pointeur pile) là où `SetCookie` est limité à `X ± 8 GiB` ; (2) piste **`xSqllog`** : un 4-argument `(64 bits choisis, db, SQL étendu, 1)` quand un VDBE se termine avec `rc=0` — à tester au labo (le payload devrait finir par `Halt p1=0` au lieu de `Halt p1=11`). | Verdict argumenté ; `xSqllog` = **hypothèse à tester** |

---

## 1. Le site `xLog` dans `_sqlite3_log` (0x19e7ab014)

Relevé (assertions dans `scripts/check_xlog3.py` et `scripts/shape_check.py`, sorties
`out/xlog3_check.txt` / `out/shape_check.txt`) :

```asm
0x19e7ab044  mov  x19, x0                 ; iErrCode (x0 entier conserve)
0x19e7ab05c  ldr  x8, [x21, #0x378]       ; xLog ([0x1edec2378])
0x19e7ab064  cbnz x8, +0x08               ; sinon teste l'octet 0x1edec23c4 bit0
0x19e7ab07c  add  x8, sp, #0x28           ; zText = pile
0x19e7ab080  str  x8, [sp, #0x10]
0x19e7ab084  mov  w8, #0x1400             ; 5120 octets
0x19e7ab088  str  w8, [sp, #0x18]
0x19e7ab09c  bl   0x19e8079d0             ; sqlite3_str_vappendf(&acc, zFormat, ap)
0x19e7ab0cc  ldr  x8, [x21, #0x378]       ; xLog
0x19e7ab0d0  cbz  x8, 0x19e7ab0e8
0x19e7ab0d8  ldr  x0, [x9, #0x380]        ; x0 = pLogArg ([0x1edec2380])
0x19e7ab0dc  add  x2, sp, #0x28           ; x2 = zMsg (pile)
0x19e7ab0e0  mov  x1, x19                 ; x1 = iErrCode
0x19e7ab0e4  blraaz x8                    ; xLog(x0, x1, x2)
```

- **x3..x7 ne sont pas posés ici** : ce sont des résidus de `sqlite3_str_vappendf` /
  `sqlite3StrAccumFinish` (non contrôlés).
- Après l'appel : si l'octet `0x1edec23c4` a le bit 0, `0x19e8325d0(iErrCode, zMsg)` relaie le
  message au log unifié (os_log ; chaîne de format fixe, aucun pointeur de fonction). Cet octet
  vaut **0** dans le fichier.
- `0x1edec2378` (xLog) et `0x1edec2380` (pLogArg) valent 0 dans le fichier ; ils sont dans
  `__DATA_DIRTY` (inscriptibles, COW par processus).

### 1.1 Les deux formes d'appel utilisables

| Forme | Mise en place | Appel effectif | Registres contrôlés |
| --- | --- | --- | --- |
| **Directe** | `xLog ← copie du slot de H` (pointeur signé copiable) ; `pLogArg ← A0` (2 dwords) | `H(A0, P1, zMsg)` | x0 = **64 bits choisis** ; x1 = **P1** (u32, 1..0xffffffff) ; x2 = **zMsg** (pointeur pile). x3..x7 = résidus. |
| **Gadget** | `xLog ← copie du slot 0x1e4154af8` (S(0x19e913078)) ; `pLogArg ← A0` ; `[A0+0x18] ← S(fn)` ; `[A0+0x20] ← arg` | `fn(arg, &pile, zMsg, …)` | x0 = **64 bits choisis** ; x1 = `sp+8` (pointeur pile) ; x2 = **zMsg** ; x7 = `paciza(0x19e9135e8)` ; x3..x6 = résidus. |

La forme directe est validée au labo par `chain2-lab` (route B : `xLog = S(T)`, `T =
unixClose` appelée `(A0, 11, &zMsg)` et ignorant `x1`/`x2`, 12/12 runs). La forme gadget est
celle de `agents/jop-callsite`.

### 1.2 `zMsg` (contenu, taille, localisation)

- Format unique (0x19e93c172) : `"statement aborts at %d: %s; [%s%s]"` ; préfixes trigger
  `"/* %s */ "` (0x19e93c151) ou `"/* unknown trigger */ "` (0x19e93c15b).
- Appelant : `sqlite3VdbeLogAbort` (0x19e846e74) → `sqlite3_log(rc = x19 = P1, fmt, pc,
  p->zErrMsg, zPrefix, p->zSql)` (`0x19e846f1c–0f28`). `pc = (pOp − aOp)/0x28`.
- `sqlite3_log` recopie dans `StrAccum` sur **la pile de `_sqlite3_log`** (`sp+0x28`, max
  `0x1400` = 5120 o, NUL final). Le préfixe `"statement aborts at N: "` est fixe ; `zErrMsg`
  vient de `P4.z` de l'`OP_Halt` (ou `""` s'il n'est pas utilisé) ; `zSql` est le texte SQL du
  VDBE (`p->zSql`), tronqué par le tampon.
- `pLogArg` (x0) est libre : on peut viser n'importe quelle adresse 64 bits (pour la forme
  directe). `zMsg` est un pointeur **pile** (ASLR inconnu).

---

## 2. `OP_Halt` : `P1` brut 32 bits, `P2` octet

```asm
0x19e7c2200  ldr  x0, [x28, #0x160]      ; p->pFrame
0x19e7c2204  ldr  w8, [x22, #4]          ; w8 = P1 (aucun masque)
0x19e7c2208  cbz  x0, 0x19e7c9340        ; pas de frame -> chemin normal
0x19e7c9340  str  w8, [x28, #0x34]       ; p->rc = P1
0x19e7c9344  ldr  w9, [x22, #8]          ; P2
0x19e7c9348  strb w9, [x28, #0x108]      ; errorAction = (u8)P2
0x19e7c9350  cbnz w8, 0x19e7c9368        ; if( p->rc ) -> log
0x19e7c9798  ldr  w1, [x22, #4]          ; P1 -> w1 (zéro-étendu à 64 bits)
0x19e7c979c  mov  x0, x28                ; p
0x19e7c97a0  mov  x2, x22                ; pOp
0x19e7c97a4  mov  x3, x23                ; aOp
0x19e7c97a8  bl   0x19e846e74            ; sqlite3VdbeLogAbort(p, P1, pOp, aOp)
```

- **`iErrCode = P1`**, sur 32 bits non signés (le `ldr w1` met les 32 bits hauts à zéro ; le
  source 3.54.0 ne pose qu'un `assert(pOp->p1!=SQLITE_INTERNAL)` en build debug). Donc
  `x1 = 0x00000000_XXXXXXXX` avec `X` au choix dans `1..0xffffffff` (0 → pas de log).
- `P2` : octet (`errorAction`). `P3`, `P5`, `P4` choisissent la source de `zErrMsg`
  (`P3>0` → texte du registre `P3` ; `P5` → `"%s constraint failed"` ; sinon `"%s", P4.z`).
- `sizeof(VdbeOp) = 0x28` (40 o) dans le binaire Apple 27.3 : `pc = (pOp−aOp)>>3 ×
  0xcccccccccccccccd` (inverse de 5) = `(pOp−aOp)/40`.
- Mesures labo (`agents/chain2-lab`, à ne pas confondre avec du statique) : `Halt p2 ∈ {2,3}`
  → 2 logs (`rc` du 2e = `P1`, sauf 1→267) ; `p2 ∈ {0,1,4,5}` → 1 log ; jamais 3. Grandes
  valeurs de `P1` (bits hauts) non testées au labo ; `p->rc` arbitraire influe sur
  `sqlite3VdbeHalt` (non modélisé ici).

---

## 3. Second hook de configuration : `xSqllog` (0x1edec2388) + `pSqllogArg` (0x1edec2390)

Découverte de ce passage (l'ancien `slot_calls2.txt` ne montrait que « 0x1edec2388 calls=2 »).
Les deux mots valent **0** dans le fichier (`out/shape_check.txt` §F) et sont inscriptibles
(`__DATA_DIRTY`, juste après `xLog`/`pLogArg`).

```asm
; sqlite3VdbeReset (contient 0x19e7a69b4) :
0x19e7a69ec  adrp x8, #0x1edec2000
0x19e7a69f0  ldr  x8, [x8, #0x388]       ; xSqllog
0x19e7a69f4  cbz  x8, 0x19e7a6a00
0x19e7a69f8  ldr  w8, [x20, #0x34]       ; v->rc
0x19e7a69fc  cbz  w8, 0x19e7a6a64        ; seulement si rc == 0
0x19e7a6a64  ldr  x1, [x20, #0x140]      ; v->zSql
0x19e7a6a68  cbz  x1, 0x19e7a6a00
0x19e7a6a70  bl   0x19e812018            ; sqlite3VdbeExpandSql -> zExpanded (tas)
0x19e7a6a84  ldp  x9, x0, [x8]           ; x9 = xSqllog ; x0 = pSqllogArg ([0x1edec2390])
0x19e7a6a88  ldr  x1, [x20]              ; db
0x19e7a6a8c  mov  x2, x21                ; zExpanded
0x19e7a6a90  mov  w3, #1
0x19e7a6a94  blraaz x9                   ; xSqllog(pSqllogArg, db, zExpanded, 1)
```

C'est `vdbeInvokeSqllog` (source 3.54.0, `SQLITE_ENABLE_SQLLOG` compilé chez Apple : chaîne
`"%s unfinalized statement"` voisine). Trois sites chargent `0x1edec2388` :
`vdbeInvokeSqllog` (4 args ci-dessus), l'échec de `sqlite3_open_v2` (`0x19e790f04` :
`(pArg, 0, x19, 0)`) et la fermeture avec instructions non finalisées (`0x19e81a3a0` :
`(pArg, db, 0, 2)`).

**Conséquence pour la chaîne (hypothèse)** : avec `xLog` on force `Halt p1 != 0` pour déclencher
`sqlite3_log`. Si le programme injecté finit au contraire par **`Halt p1 = 0`**, le VDBE
termine avec `rc = 0` et, quand il est *reset/finalized*, `xSqllog` (que l'on écrit avec une
copie de slot signé) est appelé avec **`(64 bits choisis, db réel, SQL étendu, 1)`**.
`x0` et `w3` sont choisis ; `x1` (pointeur `sqlite3*` réel) et `x2` (chaîne tas) ne le sont pas.
À démontrer au labo (non fait ici) ; en particulier il faut que le VDBE qui porte l'`aOp`
injecté soit bien *reset* avec `rc=0` dans le montage `fce5`/VACUUM.

---

## 4. Inventaire des slots globaux inscriptibles appelés

`scripts/slot_calls2.py` → `out/slot_calls2.txt` (7 091 appels, 128 adresses globales). Ce
scan linéaire est sur-approximatif (adresses de champs, faux positifs) : les comptes ci-dessous
sont **bruts du scan** ; seuls `xLog`, `xSqllog`, `xTestCallback` et `aSyscall` ont été relus
à la main dans le désassemblage.

| Slot | Adresse | Sites | Arguments | Contrôlables |
| --- | --- | ---: | --- | --- |
| `xLog` | 0x1edec2378 | 1 (`0x19e7ab0e4`) | **3** : `(pLogArg, iErrCode, zMsg)` | **x0, x1, x2** (forme directe) |
| `xSqllog` | 0x1edec2388 | 3 | **4** : `(pSqllogArg, db, zExpanded, 1)` | x0, x3(=1) |
| `xFree` | 0x1edec2218 | 1928 | `(ptr)` | x0 |
| `xSize` | 0x1edec2228 | 997 | `(ptr)` | x0 |
| mutex enter/leave | 0x1edec2280 / 0x1edec2290 | 1278 / 1175 | `(mutex)` | x0 |
| `xTestCallback` | 0x1edec23a0 | 31 | `(int 0x64/0x48…)` | 1 entier constant |
| `aSyscall` (24 slots) | 0x1ef3aaaa0.. | — | ≤ 2 valeurs au mieux (`agents/jop-step2`) | 2 max |

Détails vérifiés utiles à la chaîne :
- `aSyscall` : wrapper `open` `0x19e8332ec`, `close` `0x19e83334c`, `write` `0x19e833368`
  (`mov x3,x2 ; b stub _write 0x1a00d1370`), `pwrite` `0x19e833394` (`mov x4,x3 ; b _pwrite
  0x1a00d9440`), `read`/`pread` directs (`_read`/`_pread`), `openDirectory` `0x19e7a8370`,
  `sysconf` `0x19e8333c8` ; pas de `rename`/`link`/`symlink`/`chown`/`utimes`/`setxattr`.
- Les hooks `open`/`close`/`write`/`pwrite` (`0x1edec5b08..b28`) sont dans
  `__DATA_DIRTY.__bss` → **nuls** au chargement : les wrappers sautent droit vers les stubs.
- `0x1edec2398` = donnée `0x40000000` (pas un slot).

---

## 5. Cibles signées utiles sous la forme directe `H(x0 choisi, x1=P1, x2=zMsg)`

Scan `scripts/gshape_scan.py` sur les 4 361 couples (cible, propriétaire) de
`agents/universe2/out/auth_div0.tsv` avec les 38 images dsc → `out/gshape_hits.tsv`
(6 186 lignes : `CALL_A2` 2362, `CALL_A1A2` 2146, `CALL_REG` 884, `CALL_A1` 402,
`DEREF_A12` 381, `STORE_A12` 11). **Attention** : ce tracker linéaire est très
sur-approximatif — un appel où `x2` n'a pas été écrasé est étiqueté `A(2)`, donc les colonnes
`CALL_A2`/`CALL_A1A2` ne veulent pas dire « utilise x2 utilement ». Seuls les cas relus à la
main sont retenus ci-dessous.

### 5.1 Trois cibles vérifiées (désassemblage + mot de slot, `out/shape_check.txt` §D)

| Cible | Slot signé | Code | Effet avec `(x0=A0, x1=P1, x2=zMsg)` |
| --- | --- | --- | --- |
| Foundation `_storePointerAt` `0x180ae4748` | `0x1e20af0b0` (`auth=1 key=IA div=0`) | `str x2,[x0,x1,lsl #3] ; ret` | **`*(u64*)(A0 + 8×P1) = zMsg`** : écrit un pointeur pile (vers le message) à une adresse **64 bits choisie** (`A0` et `P1` libres, `P1≠0`). |
| Security `_SecRemoteKeyInit` `0x1896c3cc0` | `0x1e28a20d8` | `str x1,[x0,#0x18] ; mov w0,#0 ; ret` | **`*(u64*)(A0+0x18) = zéro_extend32(P1)`** : écrit une valeur 32 bits choisie à une adresse **64 bits choisie**. |
| libcorecrypto `_ep_session_set_seqnum` `0x1d539ca0c` | `0x1ef9eaa10` | `str x1,[x0,#0x40] ; ret` | idem à `A0+0x40`. |

C'est **nouveau** par rapport aux 20 dwords `SetCookie` (limités à `X ± 8 GiB`) : l'adresse est
ici sur 64 bits. Limites : la valeur écrite est soit un u32 zéro-extendu (`P1`), soit le
pointeur pile `zMsg` (dont on ne connaît pas la valeur) ; on ne connaît pas d'adresse utile
hors dsc (tas/pile ASLR inconnus), donc l'intérêt pratique immédiat reste dans la dsc
(déjà couverte par `SetCookie`). Utilisable seulement en **forme directe** (en forme gadget
`x1 = &pile` → `_storePointerAt` calcule `A0 + 8×&pile`, inutilisable ; `SecRemoteKeyInit` /
`ep_session_set_seqnum` écriraient `&pile`).

### 5.2 Négatifs

- `__NSSetObjectSetAssignValueForKeyInIvar` (Foundation `0x180efe1ec`) : `str x2,[x20+x0]` où
  `x0` vient d'un appel utilisant `x4` (résidu non contrôlé) → inutilisable proprement.
- Les 6 autres `STORE_A12` sont `__platform_strlcpy.cold.2` (`stp x1,x0,[sp]!` = sauvegarde
  d'arguments sur pile) — artefacts.
- Aucune cible G-shape n'appelle `open`/`write`/`pwrite`/`rename`/`link`/`dlopen`/… avec des
  arguments utiles ; les cibles `io_methods` de libsqlite3 ne reçoivent pas des arguments
  compatibles avec leur signature (voir §0 ligne 6).
- Aucune cible qui fasse `*(u64*)(A0+off) = x2` (stockage direct de `zMsg`) hormis
  `_storePointerAt` ; aucune qui copie `zMsg` vers `A0` (`strcpy`-like) trouvée.

---

## 6. Faits / hypothèses / échecs

**Faits (statique, assertions rejouables)** : `out/shape_check.txt` §A–F (toutes les
instructions citées, format 0x19e93c172, tampon `0x1400` sur pile, `OP_Halt` `P1`/`P2`, taille
`VdbeOp` 0x28, `xSqllog`/`pSqllogArg`, 3 cibles et leurs slots signés, octet 0x1edec23c4 = 0,
hooks BSS nuls). `out/xlog3_check.txt` : site xLog, gadget, table `aSyscall` (24 slots signés
+ 5 NULL), wrappers, sites `write/pwrite/read/pread`, `_storePointerAt`.

**Faits (labo, d'un autre sous-agent — `agents/chain2-lab`)** : 2 logs max par VACUUM
(`p2 ∈ {2,3}`), route B (forme directe `xLog = S(T)`) 12/12 runs, route A (gadget, 2e cible)
12/12 runs, budget 21 opcodes (route B 32 bits).

**Hypothèses** : `xSqllog` peut être déclenché dans le même VACUUM avec un payload finissant
`Halt p1=0` (4-argument `(64 bits choisis, db, SQL étendu, 1)`) — non testé ; `P1` grandes
valeurs acceptées (le statique ne montre aucun masque ; le labo n'a testé que 1, 5, 11, 19,
26) ; `_storePointerAt` / `SecRemoteKeyInit` / `ep_session_set_seqnum` appelées en vrai
(statique seulement) ; les 3 cibles `io_methods`-like ne sont pas exploitables.

**Échecs / limites** : pas d'émulateur arm64e → pas d'exécution des 3 cibles ; le scan G-shape
est linéaire (sans suivi de chemins ni gestion des registres `w` dans les vecteurs d'arguments),
donc il ne prouve pas un négatif exhaustif sur les 4 361 cibles ; les cibles hors dsc (tas)
restent inatteignables faute d'adresse connue ; `x1`/`x2` de `xSqllog` non contrôlés.

---

## 7. Fichiers livrés (`agents/xlog3/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `scripts/check_xlog3.py` → `out/xlog3_check.txt` | vérifs reproductibles : site xLog, `OP_Halt` (P1/P2), LogAbort, gadget, `aSyscall` + wrappers, sites write/pwrite/read/pread, `_storePointerAt`, tables VFS |
| `scripts/shape_check.py` → `out/shape_check.txt` | vérifs : forme exacte xLog (3 registres), format/taille de `zMsg`, taille `VdbeOp`, `OP_Halt` P1/P2, 3 cibles G + slots, octet os_log, hooks BSS, **xSqllog** |
| `scripts/gshape_scan.py` → `out/gshape_hits.tsv` | scan des 4 361 cibles portables sous la forme `G` |
| `scripts/slot_calls2.py` → `out/slot_calls2.txt` | inventaire des slots globaux inscriptibles appelés dans libsqlite3 |
| `scripts/fetch_imgs.sh` | extraction des 38 images dsc 27.3 (ipsw) |
| `run_all.sh` | tout rejouer (scans + vérifs, exit 0) |

Reproduction (statique, ~10 s avec `/tmp/xlog3/dsc` déjà rempli ; ~2 min sinon) :

```sh
cd Nobreak/agents/xlog3 && PY=/tmp/nb-ios-venv/bin/python sh run_all.sh
```

---

## 8. Prochaines étapes proposées

1. **Labo** : tester `xSqllog` — écrire `xSqllog ← copie du slot d'une cible simple` et
   `pSqllogArg ← marqueur`, terminer le programme par `Halt p1=0`, vérifier que
   `fn(marqueur, db, SQL étendu, 1)` est appelée au reset/finalize (harnais `chain2-lab`/`xlog-lab`).
2. Si `xSqllog` marche : chercher parmi les 4 361 cibles celles qui exploitent `(A0 choisi,
   db, ptr chaîne, 1)` — p. ex. une cible à 2 arguments `(dst, src)` appelée via `x1`/`x2`
   réels, ou `_storePointerAt` avec `x1=db` (inutilisable), en vérifiant aussi les cibles
   hors libsqlite3.
3. `xFileControl` (`0x19e7f6b4c`) : laissé au sous-agent `xfc-scan` (switch sur `w1`, cas
   1..0xcb ; `_rename` atteint d'après `agents/stubs-resolve` via `0x19e834db0 → 0x19e836148`).
