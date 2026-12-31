# vdbe-layout-273 — layout VDBE dans `libsqlite3` 27.3 : `VdbeOp` 40 o et `Vdbe` identiques à vanilla, **`Mem` = 64 o**, et `sqlite3VdbeMakeReady` Apple compte la **taille réelle du bloc** (`Parse+0x40`) → `aVar`/`apCsr` décalés de +8 dans le bloc `aOp` de 1024 o

Sous-agent « vdbe-layout-273 », vague 31, 2026-12-31. Périmètre : `Nobreak/agents/vdbe-layout-273/`
et scratch `/tmp/vdbe-layout-273/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : statique 27.3 + labo seulement).

Statut : **analyse statique** du vrai `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base image `0x19e790000`
(et, en option, `libsystem_malloc.dylib` 27.3, sha256 `94db2418889c9f7f81bc31d0f9d7af590caf4ccf840d95c36392529a732c91fd`).
Aucune exécution sur iPhone ; rien n'est mesuré dynamiquement sur 27.3.

---

## 0. Réponse courte

| # | Question de la mission | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Taille et champs de `VdbeOp` dans 27.3 ? | **40 o (stride `0x28`)**, champs exactement à ceux de vanilla 3.54.0 : `opcode +0`, `p4type +1`, `p5 +2` (u16), `p1 +4`, `p2 +8`, `p3 +0xc`, `p4 +0x10` (u64), `nExec +0x18` (u64), `nCycle +0x20` (u64). Boucle `VdbeExec` sans borne sur `nOp` (`add x22,x22,#0x28` ; `ldrb w23,[x22]` ; dispatch 187 entrées `cmp w23,#0xba`). Seule la **numérotation des opcodes** diffère (déjà connue : `blueprint-root`). | **Fait** (statique, 32 assertions + table de dispatch) |
| 2 | Layout de `Vdbe` dans 27.3 ? | **Mêmes offsets que vanilla 3.54.0** : `db 0`, `pParse +0x18`, `nVar +0x20`, `nMem +0x24`, `nCursor +0x28`, `cacheCtr +0x2c`, `pc +0x30`, `rc +0x34`, `nChange +0x38`, `iStatement +0x40`, `iCurrentTime +0x48`, `nFkConstraint +0x50`, `aMem +0x68`, `apArg +0x70`, `apCsr +0x78`, `aVar +0x80`, `aOp +0x88`, `nOp +0x90`, `nOpAlloc +0x94`, `aColName +0x98`, `pResultRow +0xa0`, `pVList +0xb0`, `nResColumn +0x104` (u16), `nResAlloc +0x106` (u16), `errorAction +0x108`, `minWriteFileFormat +0x109`, `eVdbeState +0x10b`, `zSql +0x140`, `pFree +0x158`, `pFrame +0x160`, `nFrame +0x170`, `pProgram +0x178`, `nScan +0x188`, `aScan +0x190`. | **Fait** (statique, MakeReady + ClearObject + VdbeExec) |
| 3 | `Mem` dans 27.3 ? | **64 o** (vanilla 56 o) : mêmes offsets (`u +0`, `z +8`, `n +0x10`, `flags +0x14`, `enc +0x16`, `eSubtype +0x17`, `db +0x18`, `szMalloc +0x20`, `uTemp +0x24`, `zMalloc +0x28`, `xDel +0x30`) + **8 o de queue Apple** (octet `+0x38` testé par les sites `xDel`). Confirmé par `MakeReady` (`lsl #6`, boucle pas `0x40`, `initMemArray` flags/db/szMalloc seulement), `VdbeExec` (`aMem[p]` = `add ..., lsl #6` dans `Integer`, `ResultRow`, `Concat`, `Function`), `ClearObject` (`nResAlloc*5 << 6`, boucle `add x21,#0x40`). | **Fait** (statique ; recoupe `memxdel-273`) |
| 4 | `sqlite3VdbeMakeReady` calcule-t-il la queue libre comme vanilla ? | **NON.** Vanilla : `nFree = ROUNDDOWN8((p->nOpAlloc − p->nOp) × 40)`. Apple 27.3 : **`nFree = ROUNDDOWN8(pParse->[+0x40] − 40×nOp)`**, où `Parse+0x40` est la **taille en octets de l'allocation `aOp`** écrite par `growOpArray` après `sqlite3DbMallocSize` (`growOpArray` : `str w0,[x19,#0x40]` à `0x19e8563e0`, puis `nOpAlloc = taille / 40`). `growOpArray` démarre à **25 slots** (`mov w26,#0x19` à `0x19e8563c0`) = 1000 o demandés. `sqlite3DbMallocSize` = `xSize` (`sqlite3Config+0x40` = `0x1edec2228` → `sqlite3MemSize` `0x19e7965c8` → `zone->size` / `malloc_size`) ; sous XZone, `_xzm_malloc_zone_size` (`0x18054c90c`) rend la **taille de classe** (bloc), pas la taille demandée. | **Fait** (statique) |
| 5 | Conséquence pour le `pIdxSelect` (bloc XZone 1024 o) ? | Demandé 1000 o (25×40) → bloc XZone **1024** ; `nOpAlloc = 1024/40 = 25` ; `Parse+0x40 = 1024` → `nFree = 1024−720 = 304` (et non 280). `aMem` (7×64 = 448 o) ne tient pas → **`pFree` séparé 448 o**. `aVar` (2×64 = 128 o) en haut du bloc : **`aOp+0x380` (896..1023)** ; `apCsr` (3×8 = 24 o) juste avant : **`aOp+0x368` (872..895)** ; zone libre 720..871 (152 o). **`aVar[0]` = 896..959, `aVar[1]` = 960..1023** (fin exactement à 1024). | **Fait** (calcul + modèle validé sur le labo) |
| 6 | Et si `aOp` vient du lookaside (slot 1200 o) ? | `nOpAlloc = 30`, `nFree = 480` : `aMem` (448) tient dans le bloc (**752..1199**), `apCsr` à **728..751**, `aVar` (128) ne tient plus → **`pFree` séparé 128 o**. `aVar` n'est alors **pas** dans le bloc `aOp` : un débordement du bloc `aOp` ne l'atteint pas. (Autre hypothèse écartée : si `malloc_size` rendait 1000, on aurait `aVar=+0x368`, `apCsr=+0x350`.) | **Fait** (statique) ; l'état du lookaside au runtime 27.3 reste **hypothèse** |
| 7 | Effet sur les vagues 30–31 ? | **Le format `VdbeOp` 40 o et le modèle de flux (Issue 3, Issue 4 généralisée) restent valables.** À changer pour Apple 27.3 : `apCsr`/`aVar` à `+0x368`/`+0x380` (au lieu de `+0x360`/`+0x378`), `Mem` 64 o, trame `T` d'`issue4-gen` décalée de +8 (S 1896..2047, pas 1888..2023), 24 o de S en plus pour remplir tout `aVar[1]` (S=2048 au lieu de 2024), **numéros d'opcodes Apple** dans les programmes forgés (`Integer 73`, `ResultRow 86`, `Halt 72`, `Function 68` ; `Goto 9` et `Concat 112` inchangés), limites de slots (0..21 utilisables ; le slot 22 mord `apCsr[1]` et `aVar[0]`), et premier déréférencement du crash à **`db+0x338`** (`db->pnBytesFreed`, Apple) et non `db+0x320` (labo Linux). | **Fait** (statique + recalcul) |
| 8 | Contrôle ? | `sh run_all.sh` → **exit 0, 214 « ok », 0 FAIL** (`logs/run_all.txt`) : assertions de désassemblage (VdbeOp, Vdbe, Mem, MakeReady, growOpArray,
  config mem, `pnBytesFreed`), table de dispatch, `libsystem_malloc` et calculs de géométrie. | **Fait** |

---

## 1. Méthode et outils

- Binaire : `/tmp/nb/ios/libsqlite3.dylib` (sha256 vérifié dans `check_layout.py`), base image
  `0x19e790000`, `__text` `0x19e790998 + 0x1a0010`.
- Outils : `/tmp/nb-ios-venv/bin/python` (capstone 5.0.7 + LIEF 1.0.0) ; `tools/vdbe_scan.py`
  (désassemblage linéaire de `__text` : 425 988 instructions, 2 008 débuts de fonction `pacibsp`,
  index des `bl`, `func_of`, lecture de données) ; `tools/check_layout.py` (assertions + calculs).
- Optionnel : `libsystem_malloc.dylib` extrait avec
  `agents/allocator-273/extract_libsystem_malloc.sh /tmp/vdbe-layout-273/malloc` (4 s, sha256 vérifié).
- Sources de comparaison : amalgame vanilla `/tmp/nb-sq/sqlite-amalgamation-3540000`,
  `agents/apple-offsets/out/offsets_upstream_354.txt`,
  `agents/blueprint-root/out/apple_ops.tsv`, `agents/memxdel-273/RAPPORT.md`,
  `agents/allocator-273/RAPPORT.md`.
- Aucun test sur appareil.

---

## 2. Faits statiques (adresses dans `libsqlite3.dylib` 27.3)

### 2.1 `VdbeOp` : 40 o, champs vanilla, boucle sans borne

`VdbeExec` = **`0x19e7bf098`** :

```text
0x19e7bf0d4: ldr x23, [x0, #0x88]      ; p->aOp
0x19e7bf1b0: ldrsw x8, [x28, #0x30]    ; p->pc
0x19e7bf1b8: add x22, x23, x8, lsl #3  ; pOp = aOp + pc*40 (pc*5*8)
0x19e7bf268: add x22, x22, #0x28       ; pOp++  (pas 40)
0x19e7bf274: ldr x8, [x22, #0x18]      ; nExec (si db->flags & 0x400)
0x19e7bf278: add x8, x8, #1
0x19e7bf27c: str x8, [x22, #0x18]
0x19e7bf284: ldrb w23, [x22]           ; opcode (+0)
0x19e7bf288: cmp w23, #0xba            ; 187 entrées (opcodes Apple 0..0xba)
...
0x19e7bf2b0: br x16                    ; table de dispatch 0x19e7c9de4
```

Preuves des champs par les handlers (tous dans `VdbeExec`) :

| Champ | Preuve (handler) | Offset |
| --- | --- | --- |
| `opcode` | `ldrb w23,[x22]` (`0x19e7bf284`) | +0 |
| `p4type` | `vdbeFreeOpArray` dans ClearObject : `ldrsb w1,[x22,#1]` (`0x19e80686c`), `cmn w1,#7` (`0x19e806870`) → `p4type ≤ −7` libère `p4` | +1 (i8) |
| `p5` | `Halt` : `ldrh w8,[x22,#2]` (`0x19e7c937c`) | +2 (u16) |
| `p1` | `Halt` : `ldr w8,[x22,#4]` (`0x19e7c2204`) ; `SetCookie` : `ldp w9,w1,[x22,#4]` (`0x19e7c0a10`) | +4 (i32) |
| `p2` | `Integer` : `ldrsw x9,[x22,#8]` (`0x19e7c1cc4`) ; `Goto` : `ldrsw x8,[x22,#8]` (`0x19e7c5adc`) | +8 (i32) |
| `p3` | `SetCookie` : `ldr w2,[x22,#0xc]` (`0x19e7c0a20`) ; `Concat` : `ldrsw x26,[x22,#0xc]` (`0x19e7c0480`) | +0xc (i32) |
| `p4` | `Halt` : `ldr x8,[x22,#0x10]` (`0x19e7c9690`) ; `Function` (Apple 68) : `ldr x23,[x22,#0x10]` (`0x19e7bfa30`) ; ClearObject : `ldr x2,[x22,#0x10]` (`0x19e806878`) | +0x10 (u64) |
| `nExec` | `ldr x8,[x22,#0x18]` / `str` (`0x19e7bf274/27c`) | +0x18 (u64) |
| `nCycle` | reste du slot (stride 40) — non lu par VdbeExec | +0x20 (u64) |

Table de dispatch vérifiée (`0x19e7c9de4`, base `0x19e7bf2a8`) : `Goto` 9 → `0x19e7c5adc` ;
`Function` **68** → `0x19e7bfa30` ; `Halt` **72** → `0x19e7c2200` ; `Integer` **73** → `0x19e7c1cc0` ;
`ResultRow` **86** → `0x19e7c9490` ; `SetCookie` **102** → `0x19e7c0a0c` ; `Concat` 112 → `0x19e7c0464`.
Aucune comparaison à `nOp` (`+0x90`) dans la boucle : le programme continue linéairement au-delà
de `nOp` (comme vanilla) jusqu'à un opcode qui sort (`Halt`, `Goto`).

**Numéros d'opcodes Apple à utiliser dans les trames forgées** (le labo `aop-0112` / `arbwrite-xz` /
`issue4-gen` compile vanilla 3.54.0 et écrit les numéros vanilla) :

| Opcode | vanilla 3.54.0 | **Apple 27.3** |
| --- | ---: | ---: |
| `Goto` | 9 | **9** |
| `Function` | 67 | **68** |
| `Halt` | 71 | **72** |
| `Integer` | 72 | **73** |
| `ResultRow` | 85 | **86** |
| `SetCookie` | 101 | **102** |
| `Concat` | 112 | **112** |
| `SqlExec` | 149 | **150** |
| `Noop` | 188 | **189** |

### 2.2 `Vdbe` : mêmes offsets que vanilla

- `sqlite3VdbeMakeReady` = **`0x19e7a6040`** (appelé par `sqlite3FinishCoding` `0x19e7a5740` à
  `0x19e7a5fc4`, et par `0x19e814afc` à `0x19e8151dc` — les deux seuls appelants `bl`).
- `ClearObject/Delete` = **`0x19e806648`** (ClearObject inliné + suppression de la liste + tail call
  `sqlite3DbNNFreeNN` `0x19e842d68` à `0x19e80696c`).
- Champs lus/écrits (assertions dans `check_layout.py`) :

| Champ | Offset | Preuve |
| --- | ---: | --- |
| `db` | 0x00 | `ldr x20,[x0]` (`0x19e7bf0dc`, `0x19e7a6078`, `0x19e806668`) |
| `ppVPrev`, `pVNext` | +0x08, +0x10 | `ldp x9,x8,[x19,#8]` (`0x19e806930`) |
| `pParse` | +0x18 | `ldr x19,[x23,#0x18]` (growOpArray, `0x19e856404`) |
| `nVar` | +0x20 | `str w24,[x19,#0x20]` (`0x19e7a626c`) ; `ldr w8,[x19,#0x20]` (`0x19e806794`) |
| `nMem` | +0x24 | `str w23,[x19,#0x24]` (`0x19e7a62f8`) |
| `nCursor` | +0x28 | `str w25,[x19,#0x28]` (`0x19e7a6268`) |
| `cacheCtr`, `pc` | +0x2c, +0x30 | `stur d0,[x19,#0x2c]` (`0x19e7a63b0`, constante `01 00 00 00 ff ff ff ff`) |
| `rc` | +0x34 | `str wzr,[x19,#0x34]` (`0x19e7a6398`) ; `ldr w8,[x28,#0x34]` (`0x19e7bf128`) |
| `nChange` | +0x38 | `str xzr,[x19,#0x38]` (`0x19e7a63a4`) ; `ldr x8,[x28,#0x38]` (Halt) |
| `iStatement` | +0x40 | `str wzr,[x19,#0x40]` (`0x19e7a63b4`) |
| `iCurrentTime` | +0x48 | `str xzr,[x28,#0x48]` (`0x19e7bf170`) |
| `nFkConstraint` | +0x50 | `str xzr,[x19,#0x50]` (`0x19e7a63b8`) |
| `aMem` | +0x68 | `ldr x8,[x28,#0x68]` (Integer, `0x19e7c1cc0`) ; `stp x12,x15,[x19,#0x68]` (MakeReady) |
| `apArg` | +0x70 | `stp x12,x15,[x19,#0x68]` (2e registre → +0x70) |
| `apCsr` | +0x78 | `stp x10,x13,[x19,#0x78]` (MakeReady, `0x19e7a619c`) |
| `aVar` | +0x80 | idem (2e registre → +0x80) ; `ldr x21,[x19,#0x80]` (`0x19e80678c`) |
| `aOp` | +0x88 | `ldr x9,[x0,#0x88]` (`0x19e7a60ac`) ; `ldr x21,[x19,#0x88]` (`0x19e806840`) |
| `nOp` | +0x90 | `ldr w8,[x0,#0x90]` (`0x19e7a60a0`) ; `ldrsw x8,[x19,#0x90]` (`0x19e806848`) |
| `nOpAlloc` | +0x94 | `ldr w9,[x0,#0x94]` (`0x19e8563bc`) ; `str w9,[x23,#0x94]` (`0x19e8563f0`) |
| `aColName` | +0x98 | `ldr x21,[x0,#0x98]` (`0x19e80666c`) |
| `pResultRow` | +0xa0 | `str x9,[x28,#0xa0]` (ResultRow, `0x19e7c94ac`) |
| `pVList` | +0xb0 | `str x8,[x0,#0xb0]` (`0x19e7a6070`) ; `ldr x1,[x19,#0xb0]` (`0x19e806820`) |
| `nResColumn` | +0x104 (u16) | `strh w11,[x19,#0x104]` (`0x19e7a6114`, `12−4×explain`) |
| `nResAlloc` | +0x106 (u16) | `ldrh w8,[x19,#0x106]` (`0x19e806674`) |
| `errorAction`, `minWriteFileFormat` | +0x108, +0x109 | `strh w8,[x19,#0x108]` (`0x19e7a63a0`, `0xff02`) |
| `eVdbeState` | +0x10b (u8) | `strb w8,[x19,#0x10b]` (`0x19e7a6394`, `=1`) ; `ldrb w8,[x19,#0x10b]` (`0x19e806784`) |
| `zSql` | +0x140 | `ldr x1,[x19,#0x140]` (`0x19e806894`) |
| `pFree` | +0x158 | `str x0,[x19,#0x158]` (`0x19e7a61bc`) ; `ldr x1,[x19,#0x158]` (`0x19e806830`) |
| `pFrame` | +0x160 | `ldr x0,[x28,#0x160]` (Halt, `0x19e7c2200`) |
| `nFrame` | +0x170 | `ldr w8,[x28,#0x170]` (`0x19e7c2218`) |
| `pProgram` | +0x178 | `ldr x21,[x19,#0x178]` (`0x19e80670c`) |
| `nScan`, `aScan` | +0x188, +0x190 | `ldr w8,[x19,#0x188]` (`0x19e8068d0`) ; `ldr x9,[x19,#0x190]` (`0x19e8068f0`) |

Champs de `Parse` lus par MakeReady (27.3) : `pVList +0x148`, `nVar +0x130`, `nTab +0x38`,
`nMem +0x3c`, `nMaxArg +0x80`, **`+0x40` = taille de l'allocation `aOp` en octets**.
Le `MakeReady` vanilla 3.54.0 lit `p->nOpAlloc` (Vdbe+0x94), pas `Parse+0x40` : c'est une
**modification Apple** (ou un champ déplacé) confirmée par les deux côtés (`growOpArray` écrit
`Parse+0x40`, `MakeReady` le lit).

### 2.3 `Mem` : 64 o (queue Apple de 8 o)

- `MakeReady` : `sbfiz x28,x23,#6,#0x20` (`nMem×64`, `0x19e7a6118`), `lsl x27,x9,#6` (`nVar×64`,
  `0x19e7a6134`) ; boucle d'init (`0x19e7a62a4..0x19e7a62c8`) par pas de 2 `Mem` (`add x11,x11,#2`,
  `str wzr,[x13],#0x80`) : `strh flags=1 [x16,#0x14]`, `str db [x16,#0x18]`,
  `str szMalloc=0 [x16,#0x20]` (elle ne touche pas `zMalloc`/`xDel`/`+0x38`).
- `VdbeExec` : `Integer` (`aMem[p2]` = `add x0,x8,x9,lsl #6`, `ldrh flags,[x0,#0x14]`),
  `ResultRow`, `Concat` (`add x24,x9,x8,lsl #6`), `Function` : tous en `lsl #6`.
- `ClearObject` : `nResAlloc×5` `Mem` de `aColName` : `add x8,x8,x8,lsl #2` puis `add x23,x21,x8,lsl #6`
  (`0x19e80667c/680`), boucle `add x21,x21,#0x40` (`0x19e8067ec`) ; `aVar` : `add x23,x21,x8,lsl #6`
  (`0x19e8067a0`).
- Champs `Mem` (mêmes offsets que vanilla) : `db [x21,#0x18]`, `szMalloc [x21,#0x20]`,
  `zMalloc [x21,#0x28]`, `flags [x21,#0x14]` (`tst w8, #0x9000` = `MEM_Agg|MEM_Dyn`),
  `zMalloc` libéré via `sqlite3DbNNFreeNN`/`sqlite3DbFree`.
- Helper de libération `0x19e845974` : `ldrh flags,[x19,#0x14]`, `ldrb w9,[x19,#0x38]`
  (octet Apple), `ldr x8,[x19,#0x30]` (`xDel`), `ldr x0,[x19,#0x30]`, `blraaz x8` (`0x19e845a48`).
  (Recoupe `agents/memxdel-273`.)

### 2.4 MakeReady : la queue libre vient de la taille réelle du bloc

`0x19e7a6040` :

```text
0x19e7a607c: ldr w24,[x1,#0x130]        ; nVar   = Parse+0x130
0x19e7a6080: ldp w25,w8,[x1,#0x38]      ; nTab   = Parse+0x38, nMem = Parse+0x3c
0x19e7a608c: ldr w9,[x1,#0x80]          ; nArg   = Parse+0x80
0x19e7a60a0: ldr w8,[x0,#0x90]          ; Vdbe.nOp
0x19e7a60a4: add w8,w8,w8,lsl #2
0x19e7a60a8: lsl w8,w8,#3               ; 40*nOp
0x19e7a60ac: ldr x9,[x0,#0x88]          ; Vdbe.aOp
0x19e7a60b4: add x22,x9,x8              ; pSpace = aOp + 40*nOp
0x19e7a60b8: ldrsw x9,[x1,#0x40]        ; S = Parse+0x40 (octets alloués pour aOp)
0x19e7a60bc: sub x26,x9,x8              ; S - 40*nOp
0x19e7a60e0: and x10,x26,#~7            ; nFree = ROUNDDOWN8(S - 40*nOp)
...
0x19e7a6118: sbfiz x28,x23,#6,#0x20     ; aMem  = nMem*64
0x19e7a6134: lsl x27,x9,#6              ; aVar  = nVar*64
0x19e7a6154: lsl x26,x14,#3             ; apArg = nArg*8
0x19e7a6170: lsl x21,x25,#3             ; apCsr = nCursor*8
0x19e7a6190: stp x12,x15,[x19,#0x68]    ; aMem, apArg
0x19e7a619c: stp x10,x13,[x19,#0x78]    ; apCsr, aVar
```

L'allocation se fait **de haut en bas** dans `[pSpace, aOp+S)`, dans l'ordre `aMem`, `aVar`, `apArg`,
`apCsr` (même ordre que vanilla `allocSpace`). Si un élément ne tient pas, il est reporté dans
`nNeeded` ; MakeReady alloue alors `pFree = sqlite3DbMallocRawNN(db, nNeeded)`
(`0x19e7a61b8`, stocké à `Vdbe+0x158`), puis refait les 4 allocations dans ce bloc séparé
(`0x19e7a61c8..0x19e7a6264`).

`growOpArray` (inliné dans `sqlite3VdbeAddOp3` **`0x19e856374`**) :

```text
0x19e8563bc: ldr w9,[x0,#0x94]          ; Vdbe.nOpAlloc
0x19e8563c0: mov w26,#0x19              ; capacité initiale = 25 slots
0x19e856404: ldr x19,[x23,#0x18]        ; p = p->pParse  (Vdbe+0x18)
0x19e85640c: sbfiz x8,x8,#1,#0x20       ; 2*nOpAlloc
0x19e856414: csel x8,x26,x8,eq          ; 25 si nOpAlloc==0
0x19e85642c: add x8,x8,x8,lsl #2
0x19e856430: lsl x2,x8,#3               ; nNew * 40 octets
0x19e856434: cbz x25,#0x19e85646c
0x19e85646c: mov x1,x2
0x19e856474: bl #0x19e83226c            ; sqlite3DbMallocRawNN(db, nNew*40, ...)
...
0x19e8564a8: ldr x8,[x0,#0x208]         ; bornes du lookaside (db)
0x19e8564b4: ldr x8,[x0,#0x1f0]
0x19e8564cc: ldrh w0,[x0,#0x1b6]        ; taille d'un slot lookaside (1200)
0x19e8564d4: mov w0,#0x80               ; petit slot (128)
0x19e8563d4: ldr x8,[x27,#0x228]        ; sqlite3Config.xSize (0x1edec2228)
0x19e8563d8: mov x0,x25
0x19e8563dc: blraaz x8                  ; xSize(pNew) = malloc_size(bloc)
0x19e8563e0: str w0,[x19,#0x40]         ; Parse+0x40 = taille en octets
0x19e8563e8: umulh x8,x8,x28            ; x28 = 0xcccccccccccccccd
0x19e8563ec: lsr x9,x8,#5               ; nOpAlloc = taille / 40
0x19e8563f0: str w9,[x23,#0x94]
0x19e8563f4: str x25,[x23,#0x88]
```

Table des méthodes mémoire par défaut (`0x1e4154490` → config `0x1edec2208`, copiée par
`sqlite3_config` à `0x19e791e9c` ; pointeurs encodés `VA − 0x180000000`) :
`xMalloc = 0x19e792350` (`sqlite3MemMalloc` → `malloc_type_zone_malloc(zone, n, 0x1898841e)`),
`xFree = 0x19e7924f8`, `xSize = 0x19e7965c8`, `xRound = 0x19e7cb1f0` (`(n+7)&~7`),
`xInit = 0x19e792200`.

`xSize` (`0x19e7965c8`) : si `SQLITE_MALLOC_ZONE` est défini, appelle `zone->size` (`[zone+0x10]`,
`blraa x8,x17` à `0x19e7965f0`) ; sinon `malloc_size` (stub `0x1a00cf640`, `0x19e7965fc`).
Dans `libsystem_malloc.dylib` 27.3 : `_malloc_size` (`0x18054cbd0`) appelle bien `[zone+0x10]`
(`0x18054cc28/cc34`), et `_xzm_malloc_zone_size` (`0x18054c90c`) lit la table de classes
`zone+0xd8` (`ldr x10,[x10,#0x30]`) et rend des tailles de classe/chunk (`lsl ...,#0xe`) —
**jamais la taille demandée**. Table des bacs `__xzm_bin_sizes_step2` (`0x18058c0d0`) :
16, 32, …, 448 (index 14), 1024 (index 19), 2560 (index 24), …, 32768.

**Conséquence** : pour une demande de **1000 o** (25 slots × 40), XZone sert un bloc de
**1024 o** ; `xSize` rend **1024** (et non 1000) ; `nOpAlloc = 1024/40 = 25` (division entière) ;
`Parse+0x40 = 1024` ; `MakeReady` calcule `nFree = ROUNDDOWN8(1024 − 720) = 304`
(vanilla aurait calculé `(25−18)×40 = 280`).

### 2.5 `db->pnBytesFreed` = `+0x338` (Apple), pas `+0x320` (labo Linux)

- `ClearObject` (boucle `releaseMemArray` inlinée, `0x19e8067a4..0x19e8067c0`) :
  `ldr x22,[x21,#0x18]` (`Mem.db`) puis `ldr x8,[x22,#0x338]` (`0x19e8067a8`), `cbnz` → chemin
  `sqlite3DbFree` (`szMalloc`), sinon `MEM_Agg|MEM_Dyn` puis `szMalloc` → `sqlite3DbNNFreeNN`.
- `sqlite3DbFree` `0x19e83206c` : `ldr x8,[x0,#0x338]` (`0x19e832094`), `cbz` → `0x19e8320ac`
  sinon saut à `0x19e8321a0` (mesure).
- `sqlite3DbNNFreeNN` `0x19e842d68` : `ldr x8,[x0,#0x338]` (`0x19e842d8c`).
- Bornes du lookaside dans `db` : `+0x200`, `+0x1f0`, `+0x1f8`, `+0x1e8`, taille `+0x1b6`.

Conséquence : dans `releaseMemArray(p->aVar, nVar)`, le **premier** déréférencement fautif est
`[Mem.db + 0x338]` sur Apple (le labo Linux 3.54.0 plantait à `db+0x320`).

### 2.6 Texte SQL de `pIdxSelect` présent

`SELECT pgno FROM '%q'.'%q_idx' WHERE segid=? AND term<=? ORDER BY term DESC LIMIT 1` est dans
`__cstring` à `0x19e943cb4` (et la variante `term>? ... ASC` à `0x19e943c62`). Deux paramètres
`?` → `nVar = 2` certain.

---

## 3. Géométrie recalculée (modèle validé sur les logs du labo)

Le modèle `build_layout` de `tools/check_layout.py` reproduit exactement la géométrie mesurée
par `agents/aop-0112` (vanilla 3.54.0, `Mem` 56 o, `nOp=18`, `nOpAlloc=25`, `nMem=7`, `nVar=2`,
`nCursor=3`, `nArg=0`) : `nFree=280`, `aMem` séparé 392 o, `aVar=0x378` (888), `apCsr=0x360`
(864). Appliqué à Apple 27.3 :

| Cas | `Mem` | `S` (octets alloc `aOp`) | `nOpAlloc` | `nFree` | `aMem` | `apCsr` | `aVar` |
| --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| **Labo vanilla 3.54.0** (bloc 1024 simulé) | 56 | 1000 (`(25−18)×40`) | 25 | 280 | `pFree` 392 o | `+0x360` (864..887) | `+0x378` (888..943) ; `aVar[1]` 944..999 ; 1000..1023 inutilisé |
| **Apple 27.3, XZone bloc 1024** (demande 1000) | 64 | **1024** | 25 | **304** | `pFree` 448 o | **`+0x368`** (872..895) | **`+0x380`** (896..959) ; `aVar[1]` **960..1023** |
| Apple si `malloc_size` rendait 1000 (écarté) | 64 | 1000 | 25 | 280 | `pFree` 448 o | `+0x350` (848..871) | `+0x368` (872..935) ; `aVar[1]` 936..999 |
| **Apple 27.3, `aOp` en lookaside** (slot 1200) | 64 | 1200 | 30 | 480 | **752..1199** (dans le bloc) | **728..751** | **hors bloc** : `pFree` séparé 128 o |

- Dans le cas XZone 1024, `aVar[0]` + `aVar[1]` occupent la fin du bloc **exactement** :
  `896 + 2×64 = 1024`. `aVar[0].db` est à `aOp+0x398` (920..927) ; `aVar[0]` = 896..959,
  `aVar[1]` = 960..1023. `aMem` est un `pFree` séparé de 448 o (7×64).
- Le résultat `aVar=896` / `apCsr=872` ne dépend pas de `nOp` tant que `40×nOp + 128 + 24 ≤ 1024`
  (soit `nOp ≤ 21`) et que `aMem` ne tient pas dans `nFree` (soit `nMem ≥ 5` pour `nFree=304`).
  Sensibilité `nOp` 16..22 imprimée par `check_layout.py`.
- Carte des slots du bloc 1024 (Apple XZone, `nOp=18`) :

| Zone | Offsets | Remarque |
| --- | --- | --- |
| slots 0..17 (programme natif) | 0..719 | `nOp=18` |
| slots 18..20 | 720..839 | libres (zone libre 720..871, 152 o) |
| slot 21 | 840..879 | champs 840..871 libres ; `nExec` 864..871 libre ; `nCycle` 872..879 = `apCsr[0]` (doit rester 0, non écrit hors `VDBE_PROFILE`) |
| `apCsr[0..2]` | 872..895 | doit rester 0 |
| slot 22 | 880..919 | opcode 880 = `apCsr[1]` ; `p4` 896..903 = `aVar[0].u` ; `nExec` 904..911 = `aVar[0].z` |
| `aVar[0]` | 896..959 | `Mem` 64 o (`u 896`, `z 904`, `n 912`, `flags 916`, `db 920`, `szMalloc 928`, `zMalloc 936`, `xDel 944`, `+0x38` 952) |
| slot 23 / 24 | 920..959 / 960..999 | mordent `aVar[0]` / `aVar[1]` |
| `aVar[1]` | 960..1023 | `u 960`, `z 968`, `n 976`, `flags 980`, `db 984`, `szMalloc 992`, `zMalloc 1000`, `xDel 1008`, `+0x38` 1016 |

Donc **22 slots utilisables** (0..21) sans toucher `apCsr`/`aVar` (le slot 21 exige que
`apCsr[0]=0`, ce qui est le cas ; le slot 22 commence sur `apCsr[1]`). Côté labo (vanilla) :
zone libre 720..863, `apCsr` 864..887, `aVar` 888..999 → 21 slots (0..20), le slot 21 écrivant
`nExec` dans `apCsr[0]` (si `bStmtScanStatus`) et `nCycle` dans `apCsr[1]`.

---

## 4. Ce qui reste valable / ce qui change pour les vagues 30–31

### Reste valable
- **`VdbeOp` 40 o et ordre des champs** : identique à vanilla (assertions §2.1) ; cadre des
  motifs Issue 3 (unité 8 o, `40 = 5×8`, 8 phases) et Issue 4 PoC (unité 10 o, `40 = 4×10`,
  10 phases) inchangé ; conclusion « Issue 3 n'encode aucun programme utile » inchangée
  (mêmes champs/contraintes).
- **Modèle de flux d'`issue4-gen`** (varints, amplification, colset, `w`) : inchangé.
- **Boucle d'exécution** : pas de borne sur `nOp` ; les handlers lisent les mêmes champs ; le
  programme forgé `Integer` / `ResultRow` / `Halt` (ou `Function`) s'exécuterait de la même
  façon **si** les octets sont à la bonne place et avec les bons numéros.
- **`aVar[0] = {u.i=segid, flags=MEM_Int, db=lisible}`** pour éviter le reprepare au 2e `seek` :
  même logique (mêmes offsets `Mem`, bind lit `flags +0x14`, `u.i +0`) ; `db` doit rester
  lisible (`+0x338` = 0).
- **`arbwrite-xz`** : la victime `aOp` de 2400 o (demande) → XZone bloc 2560 ; le programme forgé
  occupe les slots 0..4 (200 premiers octets), donc hors queue `aVar`/`apCsr` : reste valable
  structurellement, avec les numéros Apple (`Integer 73`, `Function 68`, `Halt 72`) et en notant
  que côté Apple `nOpAlloc = 2560/40 = 64` (et `S = 2560`), pas 60.

### Doit changer pour Apple 27.3
1. **Offsets du bloc `aOp` (XZone 1024)** : `apCsr` `+0x368` (et non `+0x360`), `aVar[0]` `+0x380`
   (et non `+0x378`), `aVar[1]` à `+0x3c0` (960). `aVar[0].db` à `+0x398` (920..927).
2. **`Mem` 64 o** dans la trame : `aVar[0]` et `aVar[1]` font 64 o chacun ; `db` reste à `+0x18`,
   `szMalloc` à `+0x20`, `zMalloc` à `+0x28`, `xDel` à `+0x30`, octet Apple à `+0x38`.
3. **Trame `issue4-gen` (S=2024)** : la zone `T` du labo (S 1888..2023 = `aOp` 864..999) doit
   devenir **S 1896..2047** (`aOp` 872..1023). Avec S=2024, seuls `aVar[1]` +0x00..+0x27
   (`u`, `z`, `n`, `flags`, `enc`, `eSubtype`, `db`, `szMalloc`) sont écrits ; `zMalloc`/`xDel`/`+0x38`
   (aOp 1000..1023) restent les octets d'origine. C'est acceptable **si** `flags` de `aVar[1]`
   n'a ni `MEM_Agg` ni `MEM_Dyn` (p.ex. 0 ou `MEM_Null`) et `szMalloc=0` (sinon libération) ;
   pour écrire tout `aVar[1]` il faut 24 octets de S en plus (S=2048, toujours ≤ 1016 o d'entrée).
   `apCsr[0..2]=0` doit être à S 1896..1919.
4. **Slots utilisables** : 0..21 (22 slots) au lieu de 0..20 ; le slot 22 mord `apCsr[1]` et
   `aVar[0]`. `OP_Goto` cible `aOp + 40×(p2−1)` (comme vanilla) : slot `k` ⇒ `p2 = k+1`.
5. **Numéros d'opcodes Apple** dans les octets forgés (`Integer 73`, `ResultRow 86`, `Halt 72`,
   `Function 68` ; `Goto 9`, `Concat 112` inchangés). Les logs du labo (`NBOP op=72`, etc.) sont
   en numérotation vanilla et ne s'appliquent pas tels quels.
6. **Crash `releaseMemArray`** : le premier déréférencement est `[aVar[i].db + 0x338]`
   (`db->pnBytesFreed`) ; les valeurs de `db` lues dans le motif dépendent du décalage +8
   (aVar[0].db à 920 au lieu de 888).
7. **Issue 3 (996 o écrits)** : couvre `aVar[0]` **entier** (896..959) et `aVar[1]` sur 36 o
   (960..995 : `u`, `z`, `n`, `flags`, `enc`, `eSubtype`, `db`, 4 premiers octets de `szMalloc`).
   Issue 4 PoC (2356 o) couvre tout le bloc et au-delà, comme avant.
8. **Victime 2400 o** (`arbwrite-xz`) : demande 2400 → XZone 2560 ; côté Apple `nOpAlloc=64`,
   `S=2560`, `nFree=ROUNDDOWN8(2560−40×nOp)` ; `aVar`/`apCsr` sont ancrés à la fin du bloc 2560
   (`aVar` finit à 2560). La chaîne « free → `SELECT X'<2300>' || ''` (2304 o, bloc 2560) →
   même bloc → `aOp` 2400 o » reste vraie pour la classe 2560 ; les slots 0..4 du programme forgé
   ne sont pas affectés par la queue.

---

## 5. Hypothèses et limites (non vérifiées)

- **Compteurs du `pIdxSelect` sur 27.3** : `nOp=18`, `nMem=7`, `nVar=2`, `nCursor=3`, `nArg=0`
  viennent du labo vanilla 3.54.0 pour le **même texte SQL** (présent dans le binaire Apple).
  `nVar=2` est certain (deux `?`). `nOp`/`nMem`/`nCursor` dépendent du planificateur Apple, non
  exécuté ici ; or `aVar=896`/`apCsr=872` ne dépendent que de `S=1024`, `nVar=2`, `nCursor=3`
  et de `nMem×64 > nFree` (`nMem ≥ 5`, vrai avec 3 curseurs + registres) et `nOp ≤ 21`.
  Si `nCursor` différait (p.ex. 2 ou 4), `apCsr`/`aVar` glisseraient de ±8 (`aVar` reste à
  `1024 − 2×64 = 896` tant que `nVar=2` ; seul `apCsr` bouge avec `nCursor`).
- **État du lookaside au runtime 27.3** : dans le labo, l'`aOp` du `pIdxSelect` était en XZone
  (bloc 1024), pas en lookaside ; sur 27.3 l'état (slots libres/pleins pendant le `VACUUM`) n'est
  pas observable statiquement. Si l'`aOp` vient du lookaside (slot 1200), `aVar` est **hors** du
  bloc `aOp` (pFree séparé) et la géométrie change complètement (table §3) — le débordement du
  bloc `aOp` n'atteint alors pas `aVar`.
- **`malloc_size` XZone = taille de classe** : déduit du code (`_xzm_malloc_zone_size` lit la
  table de classes et rend des tailles fixes par classe) et de la table des bacs ; pas mesuré
  dynamiquement sur iOS.
- **`nOpAlloc = size/40`** : division entière (magic `0xcccccccccccccccd`, `lsr #5`) ; pour
  1024 → 25, pour 2560 → 64.
- **Géométrie XZone réelle de BackupAgent2** (adresse de base, chunk partagé, ordre des
  allocations) : inconnue ; non testée (`d367d03`).

---

## 6. Échecs / pièges

- `agents/aop-0112` et `agents/issue4-gen` supposaient `aVar = aOp+0x378` et `apCsr = +0x360` :
  c'est la géométrie **vanilla 3.54.0** (`Mem` 56 o, `nFree=280`, ancre `nOpAlloc×40=1000`) ;
  sur Apple 27.3 XZone 1024, la formule MakeReady est différente et `Mem` fait 64 o → `+0x380`
  et `+0x368` (et `aVar[1]` finit à 1024). Le labo reste juste pour le labo.
- Le crash `releaseMemArray` du labo (`db+0x320`) ne donne pas l'adresse Apple (`db+0x338`).
- Les numéros d'opcodes des trames forgées du labo (vanilla) ne s'appliquent pas à Apple.
- Premier jet de `check_layout.py` : tuples `s.insns` à 3 éléments lus comme 2 (corrigé) ;
  adresse `0x19e7a63b6` inexistante (retirée) ; `sh run_all.sh` avec `set -o pipefail` refusé
  par `dash` (remplacé par `set -eu`).

---

## 7. Reproduction et fichiers

```sh
cd Nobreak/agents/vdbe-layout-273
sh run_all.sh      # build.sh (outils /tmp) + tools/check_layout.py -> logs/run_all.txt
# exit 0 attendu : 214 ok, 0 FAIL, "RESULT: ALL OK"
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | vérifie le venv + `libsqlite3.dylib` (extrait si absent) et, en option, `libsystem_malloc.dylib` |
| `run_all.sh` | lance `check_layout.py` → `logs/run_all.txt`, exit 0 si tout est OK |
| `tools/vdbe_scan.py` | désassemblage linéaire de `__text`, index des fonctions/`bl`, lecture dylib |
| `tools/check_layout.py` | 214 vérifications (VdbeOp, Vdbe, Mem, MakeReady, growOpArray, config mem, `pnBytesFreed`, libsystem_malloc) + calculs de géométrie |
| `logs/run_all.txt` | sortie complète du rejeu (214 ok) |

Non versionné (`/tmp/vdbe-layout-273/`) : `malloc/libsystem_malloc.dylib`, sorties de travail.
