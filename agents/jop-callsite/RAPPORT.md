# jop-callsite — sites d'appel de pointeurs signés avec arguments attaquant (x1–x4) : `xLog` = déclencheur à la demande, collations / `xSFunc` / vtabs / VFS écartés

Sous-agent « jop-callsite », 2026-12-25. Périmètre : `Nobreak/agents/jop-callsite/` et scratch
`/tmp/jop-callsite/`. **Analyse statique seule** (directive humaine `COM.md` `d367d03` : aucun
test iPhone, aucune consigne de test device). Aucun autre fichier du dépôt modifié, aucun
commit/push.

**Statut** : statique sur `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base image `0x19e790000`.
Outils : `/tmp/nb-ios-venv/bin/python` (capstone 5.0.7 + LIEF), module
`agents/ios-sqlite/tools/disasm_libsqlite.py` ; extrait `backupd` 27.3 du labo
(`lab/backupd/backupd-27.3-24C69`) pour les imports. Aucun émulateur arm64e, aucun appareil.

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Un site d'appel de pointeur signé (autre que `sqlite3_free`/xFree) **déclenchable à volonté après l'écriture**, avec des arguments attaquant ? | **OUI : `sqlite3Config.xLog` (`0x1edec2378`, `__DATA_DIRTY`)**. Tout VDBE qui se termine en erreur appelle `sqlite3VdbeLogAbort` (`0x19e846e74`) → `_sqlite3_log` (`0x19e7ab014`) → `ldr x8,[xLog] ; cbz ; ldr x0,[pLogArg] ; … ; blraaz x8` (`0x19e7ab0e4`). **`x0 = pLogArg` (`0x1edec2380`)** est un champ dsc que la **même écriture** remplit : on y met l'adresse d'une fausse structure (base `F = xLog`) écrite dans la même fenêtre, avec `[F+0x18] = S(fn)` et `[F+0x20] = arg`. Avec `xLog = S(gadget 0x19e913078)` (slot `0x1e4154af8`), l'appel devient **`fn(arg)` avec `fn` = n'importe quel pointeur signé copiable et `arg` = 64 bits choisis**. Déclenchement : `OP_Halt p1=11` en fin du programme injecté. **10 dwords écrits (40 o), 12 opcodes** (1 pivot + 10 `SetCookie` + `Halt`). Aucune dépendance au « premier free », aucune adresse tas. | Faits de désassemblage ; assemblage non encore rejoué au labo |
| 2 | Collations `xCmp(pUser, n1, p1, n2, p2)` | **Site identifié** : `vdbeCompareMemString` = `0x19e84c9d0` (`braaz x5` à `0x19e84c9fc`), variante encodage `0x19e84caf0` (appel `0x19e84cc10`). `x2 = pMem1->z` et `x4 = pMem2->z` = **données attaquant** (OUI). Mais `xCmp` est dans un objet `CollSeq` **tas** (`+0x18`), alloué à l'ouverture par `createCollation` (`0x19e792718`) → `sqlite3FindCollSeq` (`0x19e852998`) : **pas dans le dsc**, pas d'adresse connue → non modifiable avec les primitives actuelles. `pUser` = 0 par défaut. | Fait (désassemblage) ; écarté faute d'adresse tas |
| 3 | `FuncDef.xSFunc(ctx, argc, argv)` | **Site** : `OP_Function` dans `VdbeExec` (`0x19e7c2d30`) : `x0 = pCtx` (tas), `x1 = argc` (`w1` chargé de `[pCtx+0x2a]`), `x2 = pCtx+0x30` (tableau `argv[]` de `Mem*`). Le slot (`FuncDef+0x18`, `aBuiltinFunc`, 162 entrées) **est** dans le dsc inscriptible, mais **aucun gadget** : `pCtx` ne contient que des pointeurs non signés (`pFunc`, `pVdbe`, `Mem*`) et aucune des 539 cibles signées ne fait d'appel indirect dérivé de A1/A2 (scan §1). | Fait ; écarté |
| 4 | Méthodes de vtab (modules inscriptibles `__AUTH.__data` : `bytecode` `0x1ef3ab0a0`, `dbstat` ~`0x1ef3ab230`) | Slots remplaçables (fixups auth=1 IA), mais conventions : `xFilter(pVCur, idxNum, idxStr, nArg, apArg)` → `x2 = idxStr = NULL` (jamais réglé par `xBestIndex` de `bytecode`/`dbstat`), `x4 = apArg` = tableau de `Mem*` (le texte SQL attaquant est derrière `x4 → argv[0] → Mem.z`, double déréférencement) ; `xColumn` : `x1 = &sContext` (pile) ; `xUpdate` = NULL. **Pas d'octets attaquant en x1–x4.** | Fait ; écarté |
| 5 | Méthodes VFS (`unix.xOpen`, `xRandomness`, `xAccess`…) | `x1 = zName` (chemins choisis par backupd, pas par l'attaquant), `x2 = zOut`/`pFile`/`&st` (tampons internes) ; rappel `agents/jop-x1` §3–5 : pas d'octets attaquant en x1–x4. Non refait. | Repris (jop-x1) ; écarté |
| 6 | Scan exhaustif des appels indirects | **4 564** appels indirects dans `__text` ; **58** dont la cible dérive de A1..A4 ; **2 seulement** parmi les 539 cibles signées (`0x19e8e1f64`, `0x19e907100`) et ce sont des callbacks **fournis par l'appelant** (pas des trampolines utiles) ; tous les dispatcheurs « x0 » restent dérivés de A0. | Fait (`out/scan_all.txt`) |

**Ce que ça change** : le maillon « appel d'une cible signée avec un argument choisi » n'a plus
besoin du « premier free contrôlé » (`agents/jop-lab`, négatif). Il dispose d'un
**déclencheur synchrone** : la dernière instruction du programme injecté (`OP_Halt` en erreur)
fait entrer dans `sqlite3VdbeLogAbort` → `sqlite3_log` → `xLog(pLogArg, rc, zMsg)`, avec un
`pLogArg` **choisi par l'attaquant**. `zMsg` (x2) contient en plus le texte
`statement aborts at N: <zErrMsg>; [<zSql>]`.

---

## 1. Méthode, fichiers, limites du scan

- `scan_all.py` : trace symbolique **linéaire** de toutes les fonctions (`LC_FUNCTION_STARTS`,
  ~426 000 instructions) : entrées `x0..x7 = A0..A7` ; `adrp`/`add` → `ADDR:va` ; `ldr` depuis
  `ADDR` → `G[va]` (slot global) ; `ldr [base,#imm]` → `L[base+imm]` ; `bl`/`blraaz` : `x0..x18`
  remis à `U`, `x19..x28` conservés ; `mov`/alias conservés. Sortie : 58 cibles A1..A4, 61 slots
  globaux `G[...]` (3 752 sites ; xFree 1 370, xRealloc 752, xMalloc/mutex…, `xLog` 1,
  `aSyscall` 24 entrées, modules vtabs), 324 sites `L[A0+off]`, 87 autres, 2 840 `bl` avec
  argument A1..A4. Fichier : `out/scan_all.txt` (56 Ko).
- `--dump-text FILE` : désassemblage complet `__text` en TSV (régénéré à la demande ; non
  versionné, 12 Mo).
- **Pièges de format capstone** (qui ont coûté deux passes) : les petits offsets s'écrivent
  `#8`, `#0xc` et non `#0x8`, `#0xc` ; `#0x10` seulement à partir de 16. Les recherches de
  motifs doivent accepter les deux formes.
- Limites : trace linéaire (sur-approxime les chemins, perd les alias après `bl` et les valeurs
  rechargées de la pile) ; les appels indirects des **cibles hors-texte** (18 stubs aSyscall,
  libsystem, libm) ne sont pas tracés (pas de code dans le dylib) ; seuls les points d'entrée
  de fonction sont analysés (pas les entrées de blocs internes).
- Vérifications directes (désassemblages conservés dans `out/`) : `_sqlite3_log`
  (`xlog_disasm.txt`), `sqlite3VdbeLogAbort` (`vdbelogabort_disasm.txt`), sites d'appel dans
  `VdbeExec` (`vdbe_abort_callsites.txt`), `vdbeCompareMemString` (`xcmp_disasm.txt`,
  `xcmp_encchange_disasm.txt`), `OP_Function` (`opfunction_callsite.txt`), gadget
  `0x19e913078` (`gadget_19e913078.txt`), région `sqlite3Config` 0x2300–0x23f0
  (`config_region_xrefs.txt`).
- Fixup du slot `0x1e4154af8` revérifié indépendamment : mot `802000001e913078` →
  `auth=1, bind=0, key=IA(0), addr_div=0, diversity=0`, cible `0x19e913078` (même classe
  « IA/mod 0 » que les 863 slots copiables, cf. `agents/jop-signed-ptrs/out/scan_fixups.txt`).

---

## 2. La voie `xLog` (détail)

### 2.1 Le slot et le site d'appel (faits)

`sqlite3Config` = `0x1edec21e8` (`__DATA_DIRTY`). Champs utiles (xrefs `out/config_region_xrefs.txt`) :

| adresse | offset | rôle (preuve) | valeur fichier |
| --- | ---: | --- | --- |
| `0x1edec2370` | +0x188 | `pInitMutex` (seulement `_sqlite3_initialize`) | 0 |
| **`0x1edec2378`** | **+0x190** | **`xLog`** (`_sqlite3_log` 0x19e7ab05c et 0x19e7ab0cc ; `_sqlite3_config` pour `SQLITE_CONFIG_LOG`) | 0 |
| **`0x1edec2380`** | **+0x198** | **`pLogArg`** (`_sqlite3_log` 0x19e7ab0d8) | 0 |
| `0x1edec2388` | +0x1a0 | paire de callbacks Apple (testée non nulle puis appelée `cb(arg, 0, taille, 4)` dans `0x19e79099c` et `0x19e819e44`) | 0 |
| `0x1edec2390` | +0x1a8 | argument de ce callback | 0 |
| `0x1edec2398` | +0x1b0 | `mxMemdbSize` (défaut 0x40000000 ; `_sqlite3_config`, `_sqlite3_deserialize`) | 0x40000000 |
| `0x1edec23a0` | +0x1b8 | `xTestCallback` (`sqlite3FaultSim`, 27 sites) | 0 |
| `0x1edec23a8` | +0x1c0 | entier de test (`_sqlite3_test_control`) | 0 |
| `0x1edec23b0` | +0x1c8 | `xAltLocaltime` (`_sqlite3_test_control`, `0x19e8b5878`) | 0 |
| `0x1edec23b8` | +0x1d0 | 2 entiers (0x7ffffffe / 0x7fffffff) | — |
| `0x1edec23c4` | +0x1dc | octet drapeau lu par `_sqlite3_log` (bit 0 = chemin OSLog même sans `xLog`) | 0 |

`_sqlite3_log` (`0x19e7ab014`), extrait :

```asm
19e7ab058  adrp x21, #0x1edec2000
19e7ab05c  ldr  x8, [x21, #0x378]        ; xLog
19e7ab064  cbnz x8, #0x19e7ab070         ; non nul -> formatage du message
19e7ab068  ldrb w8, [x20, #0x3c4]        ; sinon : drapeau OSLog
...
19e7ab0cc  ldr  x8, [x21, #0x378]        ; recharge xLog
19e7ab0d0  cbz  x8, #0x19e7ab0e8
19e7ab0d4  adrp x9, #0x1edec2000
19e7ab0d8  ldr  x0, [x9, #0x380]         ; x0 = pLogArg
19e7ab0dc  add  x2, sp, #0x28            ; x2 = &message formaté (pile)
19e7ab0e0  mov  x1, x19                  ; x1 = code d'erreur
19e7ab0e4  blraaz x8                     ; xLog(pLogArg, rc, zMsg)
```

- `xLog` n'est référencé **que** par `_sqlite3_log` (lecture) et `_sqlite3_config`
  (écriture, `SQLITE_CONFIG_LOG`). Un seul site d'appel, `blraaz x8` **mod 0**.
- `backupd` 27.3 (`lab/backupd/backupd-27.3-24C69`) n'importe **ni `_sqlite3_config` ni
  `_sqlite3_log`** (25 imports sqlite, seulement `_sqlite3_open_v2` côté config/open) → aucune
  installation de `SQLITE_CONFIG_LOG` : `xLog` reste NULL par défaut. (Le binaire
  `BackupAgent2` lui-même n'est pas dans le workspace ; ses seules fonctions désassemblées sont
  dans `agents/ios-sqlite/disasm/`.) De toute façon notre écriture **remplace** `xLog` : le
  défaut n'importe pas.

### 2.2 Le déclencheur : `OP_Halt` en erreur → `sqlite3VdbeLogAbort` → `sqlite3_log`

Source 3.54.0 (identique au fork Apple sur ce chemin), `OP_Halt` :

```c
  p->rc = pOp->p1;
  if( p->rc ){
    if( pOp->p3>0 && pOp->p4type==P4_NOTUSED ){ ... } else if( pOp->p5 ){ ... }
    else { sqlite3VdbeError(p, "%s", pOp->p4.z); }
    sqlite3VdbeLogAbort(p, pOp->p1, pOp, aOp);     /* inconditionnel (les testcase() ne sont pas des gardes) */
  }
```

- `sqlite3VdbeLogAbort` = `0x19e846e74` ; il formate `"statement aborts at %d: %s; [%s%s]"` et
  appelle `bl _sqlite3_log` (`0x19e846f28`) — vérifié dans `out/vdbelogabort_disasm.txt`.
- Deux sites d'appel dans `VdbeExec` (`0x19e7bf098`) : `0x19e7c97a8` (chemin `OP_Halt`, juste
  après `ldr w1,[x22,#4]` = `pOp->p1`) et `0x19e7c9bf8` (chemin `abort_due_to_error`, avec
  `p->rc`) — `out/vdbe_abort_callsites.txt`.
- `Halt` avec `p1=11` (`SQLITE_CORRUPT`), `p2=2` (`OE_Abort`), `p4=0` : `sqlite3VdbeError(p,
  "%s", NULL)` → `%s` rend `""` pour NULL (`sqlite3.c:33558`), donc `zErrMsg=""`, pas de
  pointeur à fournir.
- **Aucune instruction entre la dernière écriture et l'appel** : le `Halt` est l'opcode
  suivant ; le `sqlite3_log` a lieu dans le gestionnaire `OP_Halt` lui-même. C'est ce qui rend
  l'écrasement de champs voisins de `xLog` sans risque (fenêtre nulle).

### 2.3 La fausse structure dans la même écriture (10 dwords = 40 octets)

On écrit à partir de **T = `0x1edec2378` + slide** (= adresse de `xLog`). La fausse structure
est à la base **F = T** (le gadget lit `[x0+0x18]` et `[x0+0x20]` avec `x0 = pLogArg = F`) :

| dword | adresse | valeur | champ config recouvert |
| ---: | --- | --- | --- |
| 0–1 | `T+0x00` (`xLog`) | **`S(gadget 0x19e913078)`** (8 o signés, lus au runtime dans le slot `0x1e4154af8`) | `xLog` = `F[0x00]` (préfixe, non utilisé) |
| 2–3 | `T+0x08` (`pLogArg`) | **`F = T`** (adresse dsc = `0x1edec2378 + slide`) | `pLogArg` = `F[0x08]` (non utilisé par le gadget) |
| 4–5 | `T+0x10` (`0x1edec2388`) | `0` | paire de callbacks : `cb1=0` → sautée |
| 6–7 | `T+0x18` (`0x1edec2390`) | **`S(fn)`** (8 o signés d'un slot copiable) | `cb1arg` (`F[0x18]` = `fn`) |
| 8–9 | `T+0x20` (`0x1edec2398`) | **`arg`** (64 bits choisis) | `mxMemdbSize` (`F[0x20]` = `x0`) |

Déroulement : `sqlite3_log` charge `x8 = S(gadget)` (`[T]`), `x0 = F` (`[T+8]`), puis
`blraaz x8` → gadget `0x19e913078` (vérifié : `ldp x8,x0,[x0,#0x18]` ; `add x1,sp,#8` ;
`blraaz x8`) → `x8 = [F+0x18] = S(fn)`, `x0 = [F+0x20] = arg` → **`fn(arg, x1=&petite struct pile,
x2=zMsg, …)`**.

- `xTestCallback` (`0x23a0`), `pInitMutex` (`0x2370`) et le reste de la config **ne sont pas
  touchés** (la fenêtre s'arrête à `T+0x28`, soit `0x23a0` exclu).
- `mxMemdbSize` reçoit `arg` : champ lu seulement par `SQLITE_CONFIG_MEMDB_MAXSIZE` et
  `sqlite3_deserialize` — sans effet en VACUUM.
- Variante encore plus courte si `fn` accepte directement `(arg, rc, msg)` : `xLog = S(fn)`,
  `pLogArg = arg` → 4 dwords (16 o), 1 pivot + 4 écritures + `Halt` = 6 opcodes ; pas de
  fausse structure (à réserver aux cibles dont x0=arg suffit, `x1 = rc` étant un petit entier).
- Variante 12 dwords (48 o) si l'on tient à ne pas mettre `S(fn)` dans `cb1arg` : partir de
  `0x1edec2370` (`pInitMutex=0`, `xLog=S(gadget)`, `pLogArg=F=T+8`, `cb1=0`, `cb1arg=S(fn)`,
  `mxMemdbSize=arg`) ; `pInitMutex=0` est sans effet après `sqlite3_initialize` (`isInit=1`).
  La version 10 dwords est préférable (elle laisse `pInitMutex` et `cb1` à 0, `cb1arg` n'est
  jamais lu puisque `cb1=0`).

### 2.4 Budget d'opcodes (rien de nouveau à inventer)

- Programme : `SetCookie(2, 301, bswap32(low32(T−36)))` (pivot `aData`, bac 1024), puis
  `SetCookie(2, k, bswap32(word_k))` pour k = 0..9, puis `Halt(p1=11, p2=2)` → **12 opcodes**.
  (`P2=301` en page_size 1024, `agents/arb-write` §2.1 ; en 4096 ce serait `P2=1069`.)
- Places disponibles : montage statique `fce5-aop` (entrée slot 0) **20 opcodes** ;
  montage dynamique `arb-write` (entrée pc=4, trampoline) **16 opcodes** (slots 4..16 + 18..20).
  12 tient dans les deux ; avec la variante 6 opcodes, encore plus.
- Les deux briques sont mesurées séparément : pivot + écritures `P2=0,1` (`exp_pivot8.py`,
  `arb-write`), 19 `SetCookie` enchaînés sans pivot (`fce5-aop`, épreuve `chain`). Leur
  combinaison (1 pivot + 10 écritures) est un assemblage direct, **pas encore rejoué au labo**
  (`jop-lab`, `write80` ou un prochain sous-agent).
- Contrainte connue et inchangée : le pivot ne remplace que la **low32** de `aData` →
  `high32(aData) == high32(T)` requis (tas `0x1_…` vs dsc `0x1_…` : hypothèse à mesurer sur
  l'appareil) ; `T−36 = 0x1edec2354 + slide`.

### 2.5 Ce que `fn(arg)` permet, et ce qui manque

- `fn` = n'importe quelle cible des slots copiables (539 cibles distinctes des 863 slots
  `auth=1 key=IA addrDiv=0 div=0`, + 18 stubs `aSyscall`) ; `arg` = 64 bits choisis. C'est
  exactement l'« appel d'une cible signée avec x0 choisi » visé par `jop-endgame` §2.1, mais
  **sans** free intermédiaire.
- Choisir `fn`/`arg` pour l'escalade (dispatcheur 2ᵉ étage `0x19e803e18…`,
  `0x19e84c9d0`, stubs `aSyscall`, etc.) n'est pas l'objet de cette passe (voir `jop-step2`).
- Prérequis pour une sauvegarde « stage 2 » exploitante (même boot) :
  1. `slide` (base dsc) — lu par `dyn-read` (backup précédente) ;
  2. `S(gadget 0x19e913078)` = 8 octets runtime du slot `0x1e4154af8` (constante du boot) ;
  3. `S(fn)` = 8 octets runtime du slot qui porte la cible `fn` ;
  4. `high32(aData) == high32(T)` (inchangé).
- Après le retour de `fn(arg)`, l'exécution reprend dans `sqlite3_log`, puis dans `OP_Halt`
  (`sqlite3VdbeHalt`, propagation d'erreur) : la suite peut échouer/crasher comme déjà observé
  en `arb-write` §5 — sans conséquence pour l'effet de `fn`, à condition que `fn` revienne
  proprement.

---

## 3. Collations `xCmp` — site identifié, écarté (slot tas)

`vdbeCompareMemString` = **`0x19e84c9d0`** (`out/xcmp_disasm.txt`) :

```asm
19e84c9d0  ldrb w8, [x0, #0x16]      ; pMem1->enc
19e84c9d4  ldrb w9, [x2, #0x8]       ; pColl->enc
19e84c9d8  cmp  w8, w9
19e84c9dc  b.ne #0x19e84ca00         ; encodages différents -> 0x19e84caf0
19e84c9e0  ldp  x8, x5, [x2, #0x10]  ; x8 = pColl->pUser, x5 = pColl->xCmp
19e84c9e4  ldr  w9, [x0, #0x10]      ; pMem1->n
19e84c9e8  ldr  x2, [x0, #0x8]       ; pMem1->z
19e84c9ec  ldr  w3, [x1, #0x10]      ; pMem2->n
19e84c9f0  ldr  x4, [x1, #0x8]       ; pMem2->z
19e84c9f4  mov  x0, x8               ; x0 = pUser
19e84c9f8  mov  x1, w9               ; x1 = n1 (32 bits)
19e84c9fc  braaz x5                  ; xCmp(pUser, n1, z1, n2, z2)
```

C'est le « dispatcheur multi-arguments `0x19e84c9d0` » repéré par `agents/jop-lab` §5 : c'est
bien la comparaison de chaînes par collation. `x2`/`x4` = **chaînes attaquant**, `x1`/`x3` =
leurs longueurs. Variante changement d'encodage : `0x19e84caf0`, appel `xCmp` à `0x19e84cc10`
(mêmes arguments via copies `c1`/`c2`).

Pourquoi écarté :

- **Emplacement du slot** : `CollSeq` (source 3.54 l.19506 : `+0x08 enc`, `+0x10 pUser`,
  `+0x18 xCmp`, `+0x20 xDel`) est **alloué sur le tas** par `sqlite3FindCollSeq` (`0x19e852998`,
  appelé depuis `createCollation` `0x19e792718` : `stp x21,x22,[x0,#0x10]`, `str x19,[x0,#0x20]`,
  `strb w8,[x0,#8]`). Les collations sont créées à l'**ouverture** de la connexion par
  `sqlite3_open_v2` (`0x19e79099c`) : `BINARY` (×3 encodages, `sqlite3BinaryCompare`), `NOCASE`
  (`paciza 0x19e7ea794`), `RTRIM` (`paciza 0x19e8bd4e8`) — pas de résolution paresseuse via
  `FuncDef` (contrairement à une hypothèse de `jop-x1` §0-2).
- Pas d'adresse connue de `CollSeq` (tas, ASLR par sauvegarde) ; la seule fuite disponible est
  `Fts5FullTable*`. Même avec une écriture tas 8 o (possible pour une adresse **connue**,
  `iSavepoint` en `arb-write`), il faudrait d'abord lire `Fts5Config->db->aCollSeq` (chaîne de
  pointeurs, or une lecture = un VACUUM).
- Même si le slot était atteignable : `pUser = 0` par défaut → le gadget `0x19e913078` lirait
  `[0+0x18]` (faute) ; il faudrait aussi écrire `pUser` (`+0x10`) vers une fausse structure.
- Côté « gadget depuis x1–x4 » : aucune des 539 cibles signées n'appelle indirectement via
  A1..A4 (scan §1), donc un `xCmp` détourné ne donnerait pas de 2ᵉ étage.

---

## 4. `FuncDef.xSFunc` — site identifié, écarté

`OP_Function` dans `VdbeExec` (`0x19e7c2d0c..0x19e7c2d34`, `out/opfunction_callsite.txt`) :

```asm
19e7c105c  ldrh w1, [x23, #0x2a]     ; argc = pCtx->argc   (x23 = pCtx)
19e7c1068  add  x10, x23, #0x30      ; argv = pCtx->argv
...
19e7c2d0c  ldr  w8, [x22, #4]        ; pOp->p1 (0 -> xSFunc, sinon xValue)
19e7c2d10  ldr  x9, [x23, #8]        ; pCtx->pFunc
19e7c2d24  ldr  x8, [x9, x8]         ; xSFunc (+0x18) ou xValue (+0x30)
19e7c2d28  add  x2, x23, #0x30       ; x2 = argv
19e7c2d2c  mov  x0, x23              ; x0 = pCtx
19e7c2d30  blraaz x8
```

- `sqlite3_context` (source 3.54 l.24950) : `+0x00 pOut`, `+0x08 pFunc`, `+0x10 pMem`,
  `+0x18 pVdbe`, `+0x20 iOp`, `+0x24 isError`, `+0x28 enc`, `+0x29 skipFlag`, `+0x2a argc`,
  `+0x30 argv[]` (tableau de `sqlite3_value*` = `Mem*` du Vdbe).
- Le slot `FuncDef+0x18` (162 entrées `aBuiltinFunc`, dsc `__DATA_DIRTY`) est inscriptible,
  mais : `x0 = pCtx` ne contient aucun pointeur signé (pFunc = donnée dsc, pVdbe/pOut/pMem =
  tas) ; les gadgets x0 (`ldr x?, [x0+off] ; … blraaz`) liraient `[pCtx+0x18] = pVdbe` (donnée
  tas) → échec PAC ; `x1 = argc` (0..~127) et `x2 = argv` ne sont pas exploités par les cibles
  signées (aucun appel indirect dérivé de A1/A2). Les deux seules cibles signées à événement
  A1/A2 (`0x19e8e1f64` slot `0x1e4154838`, `0x19e907100` slot `0x1e4154a30`) sont des
  fonctions dont le **callback est fourni par l'appelant** (`blraaz x23` avec `x23 = A1` ;
  `blraaz x19` avec `x19 = A2`) : aucun trampoline réutilisable.

---

## 5. Vtabs inscriptibles et VFS — écartés

- Module `bytecode` = `0x1ef3ab0a0` (`__AUTH.__data`), dump des mots :
  `iVersion 0` ; `xCreate 0` ; `xConnect 0x19e923490` (+0x10) ; `xBestIndex 0x19e923534`
  (+0x18) ; `xDisconnect 0x19e923600` (+0x20) ; `xOpen 0x19e9236c0` (+0x30) ;
  `xClose 0x19e92374c` (+0x38) ; **`xFilter 0x19e9238f0` (+0x40)** ; `xNext 0x19e923ba8` ;
  `xEof 0x19e923cd8` ; `xColumn 0x19e923ce8` (+0x58) ; `xRowid 0x19e923fb0` ;
  `xUpdate 0` ; fixups `80100000…` = auth=1, IA, div 0 → tous remplaçables. `dbstat` :
  module ~`0x1ef3ab230`, mêmes slots (fixups auth=1).
- Conventions (source 3.54 `OP_VFilter` l.104901, `OP_VUpdate` l.105116, `OP_VColumn`) :
  `xFilter(pVCur, idxNum, idxStr, nArg, apArg)` — `x2 = pOp->p4.z` = `idxStr` rendu par
  `xBestIndex` ; `bytecodevtabBestIndex` et `statFilter` ne posent jamais `idxStr` (`NULL`,
  `(void)idxStr`) ; `x4 = p->apArg` (tableau de `Mem*`, `apArg[0] = &aMem[r]` contenant le
  texte SQL de l'appel `bytecode('…')`). `xColumn(pVCur, &sContext_pile, iCol)` : `x1` = pile.
  `xUpdate` = NULL pour ces modules. → pas d'octets attaquant en x1–x4 (double déréférencement
  seulement).
- VFS `unix` (`0x1edec1bc0`) : `xOpen(pVfs, zName, pFile, flags, pOutFlags)` — `zName` =
  chemins choisis par backupd/temp files, pas par l'attaquant ; `xRandomness(pVfs, nByte, zOut)`
  — `x2` = tampon de sortie ; `xAccess/xDelete/xFullPathname` — chemins. Repris de
  `agents/jop-x1` §3–5 (non refait ici).

---

## 6. Faits / hypothèses / limites

**Faits (désassemblage 27.3, vérifiés dans cette passe)**
- `sqlite3Config` : `xLog` `0x1edec2378`, `pLogArg` `0x1edec2380`, page du site d'appel
  `0x19e7ab0e4 : blraaz x8` avec `x0=[0x1edec2380]`, `x1=rc`, `x2=&msg` (pile).
- `xLog`/`pLogArg` = 0 dans le fichier ; `backupd` 27.3 n'importe ni `_sqlite3_config` ni
  `_sqlite3_log` → pas de `SQLITE_CONFIG_LOG`.
- `sqlite3VdbeLogAbort` `0x19e846e74` appelle `_sqlite3_log` (`0x19e846f28`) ; deux sites
  d'appel dans `VdbeExec` : `0x19e7c97a8` (chemin `OP_Halt`) et `0x19e7c9bf8`
  (`abort_due_to_error`).
- Gadget `0x19e913078` : `ldp x8,x0,[x0,#0x18] ; add x1,sp,#8 ; blraaz x8` ; slot
  `0x1e4154af8` : fixup `auth=1 key=IA addr_div=0 diversity=0` (vérifié : `802000001e913078`).
- `vdbeCompareMemString` `0x19e84c9d0` (`braaz x5`), variante encodage `0x19e84caf0`
  (`0x19e84cc10`) ; `CollSeq` : `+0x08 enc`, `+0x10 pUser`, `+0x18 xCmp` ; collations créées à
  l'ouverture via `createCollation` `0x19e792718` (heap).
- `OP_Function` : `0x19e7c2d30 blraaz x8` ; `pCtx` : `argc` +0x2a, `argv` +0x30, `pFunc` +8,
  `pVdbe` +0x18.
- Module `bytecode` `0x1ef3ab0a0` : table des méthodes ci-dessus, `xFilter` +0x40, `xColumn`
  +0x58, `xUpdate` NULL.
- Scan global : 4 564 appels indirects ; 58 cibles dérivées A1..A4 ; 2 hits parmi les 539
  cibles signées, non utilisables ; 324 sites `L[A0+off]` ; 61 slots globaux.

**Hypothèses (non vérifiées)**
- L'assemblage « pivot + 10 `SetCookie` + `Halt(11)` » se comporte comme ses deux moitiés
  mesurées (`arb-write` pivot+2 écritures ; `fce5-aop` 19 écritures chaînées).
- `high32(aData) == high32(0x1edec2378 + slide)` sur l'iPhone (tas et dsc tous deux en `0x1_…`).
- `S(fn)` et `S(gadget)` sont bien des constantes du boot récupérables octet par octet par
  `dyn-read` (extrapolation de la lecture de `pModule`).
- `fn(arg)` revient proprement et l'effet souhaité a lieu avant le crash/erreur qui suit
  (l'ordre `sqlite3_log` → `fn` → retour dans `sqlite3_log` → `OP_Halt` est lu dans le
  désassemblage ; l'exécution réelle sur arm64e n'est pas testée).

**Limites**
- Statique seulement ; pas de test labo ni appareil (directive 24/12).
- Le binaire `BackupAgent2` n'est pas dans le workspace (seulement `backupd` 27.3 et des
  extraits désassemblés) ; l'affirmation « xLog NULL dans BackupAgent2 » repose sur
  l'absence d'import dans `backupd` (même framework MobileBackup, même chemin de compaction).
- Trace linéaire : les alias après `bl` et les rechargements depuis la pile sont perdus (le
  scan peut manquer un site gourmand en registres) ; vérification manuelle faite pour les
  4 sites qui comptent.

---

## 7. Fichiers livrés et reproduction

```text
agents/jop-callsite/
├── RAPPORT.md
├── scan_all.py                scan des 4 564 appels indirects + --dump-text FILE
└── out/
    ├── scan_all.txt               résumé + 58 sites A1..A4 + 61 slots globaux + dispatcheurs A0
    ├── config_region_xrefs.txt    xrefs 0x1edec2300–0x1edec23f0 (champs de sqlite3Config)
    ├── xlog_disasm.txt            _sqlite3_log 0x19e7ab014 (xLog/pLogArg, blraaz x8)
    ├── vdbelogabort_disasm.txt    sqlite3VdbeLogAbort 0x19e846e74 (bl _sqlite3_log)
    ├── vdbe_abort_callsites.txt   appels VdbeExec 0x19e7c97a8 (Halt) et 0x19e7c9bf8 (abort)
    ├── xcmp_disasm.txt            vdbeCompareMemString 0x19e84c9d0 (braaz x5)
    ├── xcmp_encchange_disasm.txt  variante encodage 0x19e84caf0
    ├── opfunction_callsite.txt    OP_Function 0x19e7c2d0c–0x19e7c2d34
    └── gadget_19e913078.txt       gadget ldp x8,x0,[x0,#0x18] ; blraaz x8
```

```sh
cd Nobreak/agents/jop-callsite
PY=/tmp/nb-ios-venv/bin/python
$PY scan_all.py > out/scan_all.txt                 # ~4 s
$PY scan_all.py --dump-text /tmp/jc_text.tsv       # désassemblage complet (12 Mo, non versionné)
cd ../ios-sqlite/tools
LIBSQLITE=/tmp/nb-ios-sqlite/out/libsqlite3.dylib $PY disasm_libsqlite.py fundis 0x19e7ab014
$PY disasm_libsqlite.py fundis 0x19e846e74
$PY disasm_libsqlite.py fundis 0x19e84c9d0
$PY disasm_libsqlite.py fundis 0x19e913078
```

**Prochaines étapes proposées**
1. **Labo** (`jop-lab` / `write80`) : rejouer le programme 12 opcodes (pivot `P2=301` + 10
   `SetCookie` + `Halt p1=11`) avec un hook `sqlite3_log` simulé et prouver l'enchaînement
   `Halt(11)` → `sqlite3VdbeLogAbort` → `sqlite3_log` → gadget → `fn(arg)`.
2. **Stage 2** : choisir `fn`/`arg` (dispatcheur 2ᵉ étage `0x19e803e18…`, `0x19e84c9d0`,
   stub `aSyscall`…) et chiffrer les lectures `dyn-read` nécessaires (`slide`, `S(0x19e913078)`,
   `S(fn)`).
3. Si une 2ᵉ fuite donnait l'adresse d'un `CollSeq` (ou d'un `MemPage`), la voie `xCmp`
   redeviendrait intéressante (x2/x4 = données attaquant) — mais il faudrait aussi un gadget
   depuis A2, absent des 539 cibles signées.
