# jop-lab — swap `xFree → gadget` au labo : quel premier `sqlite3_free` après l'écriture, tentatives de façonnage, démonstration de l'appel `fn(x0)`, scan multi-arguments

Sous-agent « jop-lab », 2026-12-24. Périmètre : `Nobreak/agents/jop-lab/` et scratch
`/tmp/jop-lab/`. Aucun autre fichier du dépôt modifié, aucun commit/push, aucun appareil touché
(directive humaine `COM.md` `d367d03` : labo Linux x86_64 + statique seulement).

**Statut** : laboratoire Linux x86_64, SQLite 3.54.0, modèle XZone simulé
(`agents/xzone-exploit`), binaire `-no-pie` **sans PAC**. Les pointeurs « signés » sont simulés
par des adresses de fonctions du binaire de labo. Rien n'est exécuté sur iPhone ; aucun exploit
arm64e n'est écrit.

---

## 0. Résumé

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Quel `sqlite3_free` arrive **le premier** après l'écriture du slot (payload dynamique arb-write : `SetCookie ×2` puis `Halt`, trigger + vtabs dans `vacuum_db`) ? | Le **bloc du curseur** du Vdbe « blob » (440 o = `VdbeCursor` + `BtCursor`, `aMem[0].zMalloc`), libéré par `releaseMemArray` dans `sqlite3_finalize` appelé par `blobSeekToRow` ← `fts5DataRead` ← `fts5SegIterNextPage` quand le `Halt` rend `SQLITE_DONE`. Son contenu (`+0x18` = `0xe7`, `+0x20` = `0`) **n'est pas contrôlable** (vérifié : changer le marqueur/payload ne change que les octets de pointeurs ASLR). | **Mesuré** |
| 1b | Et ensuite ? | n=2 : le bloc **`aOp` 1000 o écrasé = notre payload 901 o** (contenu contrôlé, `+0x18` = octets 24..31 = `nExec` de slot 0, `+0x20` = `nCycle`) ; n=3 : le `Vdbe` 344 o ; n=4 : chaîne d'erreur 72 o (`fts5: corruption found reading blob…`) ; puis `Vdbe`/`aOp`/`Fts5Iter`/`pBuf`… | **Mesuré** |
| 1c | Peut-on façonner le flux pour qu'un tampon **contrôlé** soit libéré en premier ? | Trois tentatives mesurées, **aucune ne donne un premier free contrôlé** : (v1) reprise du tail `NotExists→Halt` → crash dans `sqlite3VdbeExec` (l'`apCsr[0..2]` d'origine est dans les octets 864..887 écrasés par le payload) ; (v2) `OpenRead` p4=3 → crash dans `allocateCursor`/`sqlite3BtreeCursorZero` car `aMem[0].z = 0x…00000000` (invariant `z==zMalloc` violé) ; (v3) `OpenRead` avec `nField=6` (force `allocateCursor` à refaire l'allocation → libère l'ancien curseur **avant** le swap) puis `NotExists`/`Column`/`SetCookie ×2`/`ResultRow` → plus de finalize immédiat, mais la ré-exécution du Vdbe rejoue le pivot sur un `aData` déjà modifié → boucle de 610 frees (le 1er = objet 56 o non contrôlé) puis crash `btreeParseCell` | **Mesuré, négatif** |
| 2 | Si un tampon contrôlé est libéré, le gadget `0x19e913078` (simulé) appelle-t-il bien `fn([p+0x20])` ? | **Oui, démontré** (`exp_call.py`) : en plaçant `&nb_jop_target` dans les octets 24..31 et `0x1122334455667788` dans 32..39 du payload, le free n=2 (l'`aOp` = notre payload) déclenche `NBJOP_CALL → nb_jop_target(0x1122334455667788)` = `NBJOP_TARGET x=0x1122334455667788`. C'est le **2e** free : le 1er (curseur) demeurerait fatal sur arm64e. | **Démontré (labo)** |
| 2b | Chaîne vers un stub `aSyscall` à **plusieurs arguments contrôlés** ? | Scan statique de `libsqlite3` 27.3 : 2975 appels indirects avec arguments chargés en mémoire, 719 depuis la même base que la cible, **28 sites à ≥2 arguments issus de la même structure**. Familles : `0x19e803e18…` (10 dispatcheurs `fn=[p+0x48..]`, `x0=[p+0x20]`) ; `0x19e7fc7c0` (`fn=[x19+0x128]`, `x0=[x19+0x120]`) ; **`0x19e84c9d0`** : `fn=[B+0x18]`, `x0=[B+0x10]`, `x1=w9 ([A+0x10], 32 bits)`, `x2=[A+8]`, `x3=[X1+0x10]`, `x4=[X1+8]` (5 arguments dérivés de deux structures A/B, condition `[A+0x16]==[B+8]`). **Aucun site ne donne 3+ arguments pleinement contrôlés vers un stub** : `x1` est souvent tronqué en 32 bits (`ldr wN`), `x5`/pile non contrôlés. Piste : `0x19e84c9d0` + stub copié `_unlink`/`_access`/`_mkdir`/`_rmdir` (x0 = pointeur de chaîne choisi) ou `_pread` (x0=fd, x1 buf 32 bits → limité). | **Statique** |

**Conclusion** : le maillon « copie de pointeur signé dans `xFree` » **ne peut pas se déclencher**
dans le flux actuel : le premier `sqlite3_free` qui suit l'écriture est le bloc de curseur du
Vdbe blob (non contrôlé) → sur arm64e le gadget chargerait `fn = 0xe7` puis `blraaz` échouerait
(plantage de BackupAgent2). Le mécanisme d'appel `fn(x0)` lui-même est validé quand un tampon
contrôlé est libéré, et le scan fournit un dispatcheur multi-arguments candidat — mais il manque
soit un premier free contrôlé, soit un autre site d'appel de slot avec argument contrôlé.

---

## 1. Harnais et reproduction

Tout tourne dans `WORK=/tmp/jop-lab` (reconstruit depuis le dépôt + amalgame 3.54.0
`/tmp/nb-sq/sqlite-amalgamation-3540000`).

```sh
cd Nobreak
WORK=/tmp/jop-lab sh agents/jop-lab/build.sh      # sim_jop (XZone sim + patchs + patch_jop.py)
python3 agents/jop-lab/run_dyn.py --tag jd --trace 1 --max 40
python3 agents/jop-lab/exp_shape.py --tag sh1 --variant v1
python3 agents/jop-lab/exp_shape.py --tag sh2 --variant v2
python3 agents/jop-lab/exp_shape.py --tag sh3 --variant v3
python3 agents/jop-lab/exp_call.py --tag jc1
LIBSQLITE=/tmp/nb-ios-sqlite/out/libsqlite3.dylib /tmp/nb-ios-venv/bin/python \
  agents/jop-lab/scan_multi.py > agents/jop-lab/logs/scan_multi.txt
```

- `build.sh` enchaîne les patchs existants (`agents/xzone-exploit/patch_sim_xz.py`,
  `agents/fts5-filter/patch_f.py`, `agents/fce5-aop/dbg_patch.py`,
  `agents/arb-write/patch_arb.py`) puis `agents/jop-lab/patch_jop.py` ; binaire `sim_jop` =
  `sim_jop.c` (dérivé de `agents/arb-write/sim_arb.c`) + `agents/fts5-filter/xz_sim.c`.
- `patch_jop.py` (labo seul) :
  - `sqlite3BtreeUpdateMeta` : armement `nb_jop_armed=1` quand `idx==0` est écrit après un pivot
    `idx==301` (montage `page_size=1024`, cf. `agents/arb-write`) — équivalent temporel de
    l'écriture du slot `xFree` ; trace `NBJOP_ARMED` ;
  - `sqlite3_free` : si armé, `nb_jop_free_hook(p)` du pilote (trace ou appel) ;
  - traces `NBJOP_ALLOCCUR` (allocateCursor), `NBJOP_MEMREL`/`NBJOP_FINALIZE`/`NBJOP_FOP`/`NBJOP_FMEM`/`NBJOP_FBT`
    (releaseMemArray, finalize, ops/regs, backtrace), `NBJOP_VMGROW`/`NBJOP_ABT` (backtrace d'allocation).
- `sim_jop.c` : hook `nb_jop_free_hook(p)` décode comme le gadget arm64e `0x19e913078` :
  `fn = *(u64*)(p+0x18)`, `x0 = *(u64*)(p+0x20)` ; avec `NB_JOP_CALL=1`, si `fn == &nb_jop_target`,
  appelle `nb_jop_target(x0)` (cible de labo, adresse fixe `-no-pie`) et saute le free.
  Options : `NB_JOP_ARM`, `NB_JOP_CALL`, `NB_JOP_TRACE`, `NB_JOP_MAX`, `NB_JOP_BT`,
  `NB_JOP_MEMTRACE`, `NB_JOP_DUMP1`, `NB_JOP_ALLOCBT`.

---

## 2. Premier `sqlite3_free` après l'écriture (flux arb-write, non façonné)

Montage : `agents/arb-write/gen_dyn_fce5.py` (payload dynamique construit en SQL depuis la fuite
`bytecode()`), trigger + vtabs `tx`/`ty` dans `vacuum_db` ; programme injecté = trampoline
`Goto(8)` (slots 0..7), slot 8 `SetCookie(2, 301, low32(leak+0x40)−36)`, slot 9
`SetCookie(2, 0, low32(leak)+0x1234ABCD)`, slot 10 `Halt`. `run_dyn.py --tag jd`.

### 2.1 Séquence mesurée (armement = écriture `idx=0`)

`logs/first_frees_jd.txt` ; avec `NB_JOP_MEMTRACE=1` et `NB_JOP_BT=1` :

| n | taille | objet (preuve) | `+0x18` / `+0x20` | contrôlable ? |
| --- | ---: | --- | --- | --- |
| 1 | 440 | **bloc de curseur** `aMem[0].zMalloc` (`VdbeCursor` + `BtCursor`) du Vdbe « blob » ; pile `sqlite3_free ← sqlite3DbNNFreeNN ← releaseMemArray ← closeAllCursors ← sqlite3VdbeExec ← blobSeekToRow ← sqlite3_blob_reopen ← fts5DataRead ← fts5LeafRead ← fts5SegIterNextPage` ; libéré par `sqlite3_finalize(p->pStmt)` (blobSeekToRow, branche `rc != SQLITE_ROW` après notre `Halt` = `SQLITE_DONE`) | `0xe7` / `0` | **non** |
| 2 | 1000 | **`aOp` du Vdbe écrasé = notre payload 901 o** (`bytes=09000000…` = `Goto(8)`) ; pile `releaseMemArray → closeAllCursors`/`vdbeFreeOpArray` | octets 24..31 (`nExec` slot 0) / 32..39 (`nCycle` slot 0) | **oui** (payload) |
| 3 | 344 | `Vdbe` (`sqlite3VdbeDelete`) | — | non |
| 4 | 72 | chaîne d'erreur `fts5: corruption found reading blob 577243604582…` | — | non (texte fixe + n° de blob) |
| 5 | 8 | petite chaîne (`a\0`) | — | non |
| 6 | 1000 | `aOp` d'un autre Vdbe (`tx`/`ty_idx`, contenu = doclist/opcodes) | — | partiel |
| 7 | 368 | `Fts5Iter` | — | non |
| … | | `Fts5Iter`, `Mem` 392, `pBuf` 1024 (doclist `tx`), `pcache1` 87360, `Fts5Config`… | | |

- **Identification du n=1** : `NBJOP_FINALIZE` (premier finalize armé) montre `nOp=8 nMem=2
  zSql=(null)` ; les 8 opcodes d'origine (`NBREADY` avec `NB_DBG=1`, `logs` dans `/tmp/jop-lab/dbg.err`)
  sont `Init(0,1) ; Transaction(2,0,31) ; op 170 (p2=27, p4 dynamique) ; OpenRead(0,27,2,nField=3) ;
  NotExists(0,7,1) ; Column(0,2,1) ; ResultRow(1,0) ; Halt` = le Vdbe « blob » interne FTS5 sur
  `ty_data` (racine 27 de `vacuum_db`). `NBJOP_ALLOCCUR` (run v2) donne `aMem[0] szMalloc=440
  zMalloc=0x… z=0x…00000000` ; `NBJOP_MEMREL` montre `i=0 flags=0000 szMalloc=440` libéré par
  `else if( p->szMalloc ){ sqlite3DbNNFreeNN(db, p->zMalloc); }` (`releaseMemArray`).
  Le contenu de `free1.bin` (440 o : ints `0x4,0x1b,0x74,0x540,0x38d…` + pointeurs tas) est bien
  la structure `VdbeCursor`+`BtCursor`, pas un blob SQL.
- **Non-contrôlabilité** : deux runs avec marqueurs différents (`0x1234ABCD` / `0x22223333`,
  `NB_JOP_DUMP1`) → 45 octets diffèrent, **tous** dans des pointeurs ASLR (offsets 0x29..0x2d,
  0x51.., 0x99.., …) ; `+0x18` reste `0xe7`, `+0x20` reste 0. Le payload peut varier (kind write8,
  nrow…) : n=1 est le curseur du Vdbe blob, indépendant du contenu SQL.
- Conséquence arm64e : le gadget `0x19e913078` fait `ldp x8,x0,[x0,#0x18]` sur ce bloc →
  `x8 = 0xe7` → `blraaz x8` avec un pointeur non signé → échec d'authentification → SIGSEGV/brk
  dans BackupAgent2 (sauvegarde en échec, pas de panique).

---

## 3. Tentatives de façonnage (toutes mesurées, `exp_shape.py`)

Le payload a 901 o = 22,5 slots de 40 o ; `make_payload` force les octets 864..887 (=
`apCsr[0..2]`, zone `aOp+0x360`) à zéro, ce qui **détruit le pointeur de curseur d'origine** du
Vdbe blob. L'exécution reprend à `pc=4` (slot 4 = `Goto(8)`), donc les slots 0..7 servent de
trampoline.

| Variante | Programme (slots 8+) | Résultat mesuré |
| --- | --- | --- |
| **v1** | `SetCookie×2`, `Goto(14)`, `NotExists(0,17,1)`, `Column(0,2,1)`, `ResultRow(1,0)`, `Halt(17)` | `NBSEGV addr=0x28 rip=0x4aa2a1` dans `sqlite3VdbeExec` (chemin `OP_SeekRowid`/`OP_NotExists`, ligne 101968) : l'état du Vdbe après l'écrasement (`apCsr[0..2]` = octets 864..887 mis à 0 par le payload) ne permet pas de reprendre le tail ; `frees=0` |
| **v2** | `SetCookie×2`, `OpenRead(0, 27, db=2, p4.i=3)`, `NotExists(0,16,1)`, `Column(0,2,1)`, `ResultRow(1,0)`, `Halt` | `NBSEGV addr=0x…000000090 rip=0x487aba` dans `memset ← sqlite3BtreeCursorZero ← allocateCursor` : `NBJOP_ALLOCCUR iCur=0 nField=3 pMem=aMem[0] szMalloc=440 zMalloc=0x7b64…1dc0 z=0x7b0000000000` → `pMem->z != pMem->zMalloc` (l'invariant est un `assert` désactivé en release) ; `pCx->uc.pCursor = &pMem->z[off]` pointe sur une adresse invalide |
| **v3** | `OpenRead(0, 27, db=2, p4.i=6)` (nField=6 → `nByte > 440` → `allocateCursor` libère l'ancien bloc **avant** le swap et alloue neuf, `z=zMalloc`), `NotExists(0,17,1)`, `Column(0,2,1)`, `SetCookie(2,301,dyn)`, `SetCookie(2,0,dyn)`, `ResultRow(1,0)`, `Halt(17)` (P3_OFFS dynamiques = slots 11/12) | Pas de crash immédiat : `ResultRow` rend `SQLITE_ROW`, `blobSeekToRow` continue sans finalize. Mais le Vdbe rejoué à chaque page (pc=4 → `Goto(8)`) **re-exécute le pivot** avec un `aData` déjà modifié → ~130 paires `SetCookie` (idx 301/0 avec `aData=0x…8c8c` puis `rel_aData=-378756`) ; 610 frees après armement, le **1er** = petit objet 56 o `p=…f3b40` (`bytes=503bdf… 0d000000 05000000 … 80808080…`, non contrôlé), tous identiques ; puis `NBSEGV addr=0x60 rip=0x41d87f` (`btreeParseCell`/`saveAllCursors`, comme `arb-write` §2.5) |

**Ce que ça dit** : pour atteindre le free n=2 (l'`aOp` contrôlé) comme **premier** free, il
faudrait soit supprimer le bloc de curseur libéré par `releaseMemArray` (impossible sans
`sqlite3VdbeMemRelease` sur `aMem[0]`, qui est précisément un free), soit un garde-fou
idempotent dans le programme (v3) et un état mémoire tel que le prochain free soit contrôlé —
non obtenu ici. Pistes non explorées : `OP_Once`/registre-drapeau pour rendre v3 non répétitif ;
construire un Mem dynamique contrôlé dans le Vdbe (opcodes `OP_Blob`/`OP_Concat` avec pointeurs
dsc connus après le slide) et le libérer avant `Halt`.

---

## 4. Démonstration de l'appel gadget quand un tampon contrôlé est libéré (`exp_call.py`)

Payload standard (trampoline, `SetCookie×2`, `Halt`) avec **les octets 24..31 et 32..39 du
payload** (= champs `nExec`/`nCycle` du slot 0, non utilisés car slot 0 n'est jamais exécuté :
les entrées pc=4..7 sont des `Goto(8)`) mis à `&nb_jop_target` (= `0x4078f6`, adresse fixe
`-no-pie`, équivalent labo d'un pointeur signé copié) et `0x1122334455667788` (x0 choisi).
Le free n=2 (`aOp` 1000 o = notre payload) est intercepté par le hook :

```text
NBJOP_ARMED after write idx=0 val=3de83f22
NBJOP_FREE n=1 p=0x7a4710003dc0 sz=440 fn(q3)=00000000000000e7 x0(q4)=0000000000000000 bytes=0002…
NBJOP_FREE n=2 p=0x7a4710035800 sz=1000 fn(q3)=00000000004078f6 x0(q4)=1122334455667788 bytes=0900…f6784000000000008877665544332211…
NBJOP_CALL n=2 p=0x7a4710035800 -> nb_jop_target(0x1122334455667788)
NBJOP_TARGET x=0x1122334455667788 hits=1
NBJOP_SUMMARY armed=0 want=1 frees=2 call=1 target_hits=1 target_x=0x1122334455667788
```

→ la sémantique du gadget arm64e `0x19e913078` est reproduite et **l'appel `fn(x0)` avec `fn`
et `x0` choisis fonctionne** dès qu'un tampon libéré contient ces deux mots à `+0x18`/`+0x20`.
Limite : ici c'est le **2e** free ; le premier (bloc curseur) reste fatal sur arm64e
(§2). Log : `logs/exp_call_jc1.txt`.

---

## 5. Scan statique « dispatch multi-arguments » (`scan_multi.py`, libsqlite3 27.3)

Méthode : parcours linéaire des fonctions de `__text` (fenêtre 6000 o) ; pour chaque appel
indirect (`blraaz`/`braaz`/`blraa`/`br`/`blr`) dont la cible est chargée en mémoire
(`ldr xN,[xB,#off]`, âge ≤ 60 insns), on compte les registres d'argument `x0..x5` chargés en
mémoire dans les 25 insns précédentes, et combien partagent la base `xB` de la cible.
Sortie complète : `logs/scan_multi.txt` (sur-approximation linéaire, sans suivi de chemins).

Chiffres : **2975** appels indirects avec arguments chargés en mémoire ; **719** avec ≥1 argument
de la même base que la cible ; **28** avec ≥2. Les 28 se répartissent en familles :

| Site (fonction / appel) | Motif | Arguments | Remarque |
| --- | --- | --- | --- |
| `0x19e803e18` … `0x19e803e78` (10 variantes, aussi `0x19e83ec4c`…) | `ldr x0,[x0,#0x20] ; ldr x2,[x0,#0x48..0x88] ; braaz x2` | `x0=[p+0x20]`, cible=`[p+0x48..]` | dispatcheur 2e étage déjà connu (`jop-endgame` §2.1) : `[[p+0x20]+off]([p+0x20])` ; 1 seul argument contrôlé |
| `0x19e7fc550` / appel `0x19e7fc7c0` | `ldr x0,[x19,#0x120] ; ldr x1,[x19,#0x128] ; braaz x1` | `x0=[x19+0x120]`, cible=`[x19+0x128]` | `x19` = arg x0 de la fonction (structure à contrôler) ; 1 argument |
| **`0x19e84c9d0`** / appel `0x19e84c9fc` | `ldrb w8,[x0,#0x16]; ldrb w9,[x2,#8]; cmp; b.ne` puis `ldp x8,x5,[x2,#0x10]` ; `ldr w9,[x0,#0x10]` ; `ldr x2,[x0,#8]` ; `ldr w3,[x1,#0x10]` ; `ldr x4,[x1,#8]` ; `mov x0,x8; mov x1,x9; braaz x5` | **`fn=[B+0x18]`, `x0=[B+0x10]`, `x1=(u32)[A+0x10]`, `x2=[A+8]`, `x3=(u32)[X1+0x10]`, `x4=[X1+8]`** (A=x0, X1=x1, B=x2 ; condition `[A+0x16]==[B+8]`) | seul dispatcheur à ≥4 arguments dérivés d'objets ; `x1`/`x3` tronqués en 32 bits (`ldr wN`) |
| `0x19e806e5c`, `0x19e814560`, `0x19e8eb934`, `0x19e8fc7d8`, `0x19e8360d8`, `0x19e7ca204`… | rappels sur champs globaux/objets (`sqlite3Config`, `xFree` global `[0x1edec2290]`, `pModule` de vtab…) | `x0=[x8+0x18]`, `x1=[x8+0x290]`… | cibles = pointeurs globaux (non contrôlés) ; pas des dispatcheurs utiles |

**Ce qu'un enchaînement exigerait** (hypothèse, non démontrée) : appeler `0x19e84c9d0` avec
A, X1, B pointant vers des structures choisies en mémoire connue/écrite, `fn=[B+0x18]` = pointeur
signé copié (ex. stub `aSyscall` : `_access`, `_stat`, `_unlink`, `_mkdir`, `_rmdir`, `_readlink`,
`_lstat`, `_fcntl`, `_ftruncate`, `_fchmod`, `_fchown`, `_geteuid`, `_getcwd`, `_mmap`, `_munmap`,
`_read`, `_pread`, `_fstat`) :
- `_unlink(x0=[B+0x10])`, `_access(x0=[B+0x10], x1=(u32)[A+0x10])`,
  `_mkdir/_rmdir(x0=[B+0x10], x1=(u32)[A+0x10])`, `_readlink(x0=[B+0x10], x1=(u32)[A+0x10], x2=[A+8])`
  → **chemin/arguments choisis** (effet fichiers) ;
- `_pread(fd=[B+0x10], buf=(u32)[A+0x10], n=[A+8], off=[X1+0x10])` : `buf` limité à 32 bits
  (adresses tas/dsc iOS `0x1_…` ou `0x…` non couvertes par un `ldr w`) → inutilisable tel quel ;
- `_mmap(addr=[B+0x10], len=(u32)[A+0x10], prot=[A+8], flags=[X1+0x10], fd=[X1+8], off=x5?)` :
  `x5` (6e argument, pile) non contrôlé → non démontré.
Aucun site ne donne directement `x0..x2` pleinement 64 bits contrôlés vers un stub ; et rappel
`jop-endgame` §3 : **0 `svc`**, pas d'`execve/system/mprotect/dlopen` dans l'univers copiable,
donc même un `_mmap` réussi ne donnerait pas d'exécution de code (TXM/AMFI).

---

## 6. Faisabilité iOS et ce qui reste

1. **Copie du pointeur signé** (rappel `jop-endgame`) : lecture runtime des 8 octets du slot
   source (méthode `dyn-read`, ~4–8 sauvegardes par slot, même boot) + écriture 8 o
   (`arb-write`, 3 opcodes si `high32(aData)==high32(T)`, sinon 4). Le pointeur signé est
   **constant par boot** : il peut être lu dans une sauvegarde antérieure puis inscrit en dur
   dans le payload statique d'une sauvegarde ultérieure (comme le slide dsc).
2. **Le verrou mesuré ici** : dans le flux `VACUUM` + trigger actuel, le premier `sqlite3_free`
   après l'écriture est le bloc de curseur du Vdbe blob (non contrôlé) → le swap `xFree → gadget`
   échouerait à l'authentification PAC avant d'atteindre un tampon contrôlé. Il faut soit un
   autre **site d'appel** de slot avec argument contrôlé, soit un **ordonnancement** où un
   tampon contrôlé est libéré en premier (piste v3 + garde, ou Mem dynamique construit par
   opcodes puis libéré).
3. **Dsc COW / one-shot** : l'écriture du slot et son premier appel doivent tenir dans le même
   processus (`BackupAgent2 --oneshot`) ; non vérifié sur iOS.
4. **Géométrie XZone réelle/iOS** et offsets Apple VDBE (`MemPage.aData` P2=1069 en 4096,
   P2=301 en 1024 dans le modèle) restent des hypothèses de labo ; rien n'est testé sur iPhone
   (directive 24/12).
5. Même abouti, ce chemin donne un pied root dans BackupAgent2, pas le jailbreak complet
   (signature/noyau : cf. `agents/post-rce.md`).

---

## 7. Faits / hypothèses / limites

**Faits mesurés (labo)** : premier free = bloc curseur 440 o (pile complète), non contrôlable ;
2e free = `aOp` 1000 o = payload (contrôlé) ; 3e = `Vdbe` 344 o ; 4e = chaîne d'erreur 72 o ;
v1/v2 crash (raisons identifiées) ; v3 va au-delà mais boucle sur le pivot ; `exp_call` :
`fn(x0)` appelé avec `fn=&nb_jop_target`, `x0=0x1122334455667788` au free n=2 ; scan : 2975 /
719 / 28 sites, motif de `0x19e84c9d0` relevé.

**Hypothèses (non vérifiées)** : le comportement Apple 3.53.0 est le même (blob Vdbe 8 ops,
blobSeekToRow identique) ; la libération du curseur est le premier free dans le BackupAgent2
réel ; la sémantique du gadget `0x19e913078` (désassemblée par `jop-endgame`) correspond bien
au hook simulé ; `x19`/structures pour `0x19e84c9d0` seraient contrôlables via des écritures
8 o.

**Limites** : x86_64 sans PAC (pointeurs « signés » = adresses nues), XZone simulé
mono-thread, un seul montage (payload dynamique arb-write) ; le scan multi-arguments est une
trace linéaire sur-approximative (pas de suivi de chemins, `bl` non modélisés) ; aucun test
iPhone.

---

## 8. Fichiers livrés (`agents/jop-lab/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `patch_jop.py` | instrumentation labo (armement après `idx==0`, hook `sqlite3_free`, traces alloc/finalize/backtrace) |
| `sim_jop.c` | pilote VACUUM READONLY + hook gadget simulé (`fn=[p+0x18]`, `x0=[p+0x20]`) + cible `nb_jop_target` |
| `build.sh` | reconstruit `/tmp/jop-lab/sim_jop` |
| `run_dyn.py` | flux arb-write dynamique à travers `sim_jop` (`NB_JOP_*`) |
| `exp_shape.py` | variantes v1/v2/v3 du programme injecté après le swap |
| `exp_call.py` | démonstration `fn(x0)` via les octets 24..39 du payload (free n=2) |
| `scan_multi.py` | scan statique des dispatcheurs multi-arguments (libsqlite3 27.3) |
| `logs/first_frees_jd.txt`, `logs/exp_call_jc1.txt`, `logs/shape_v1v2v3.txt`, `logs/scan_multi.txt` | sorties de référence |

Scratch non versionné : `/tmp/jop-lab/` (`sim_jop`, `sqlite3_jop.c`, bases `*.db`, `*.err`).

**Prochaines étapes proposées** :
1. `v3` + garde d'idempotence (registre drapeau / `OP_Once`) pour stabiliser le flux
   `SQLITE_ROW` et mesurer les frees suivants ; ou créer/libérer un Mem dynamique contrôlé par
   opcodes (`OP_Blob`/`OP_Concat` avec chaînes dsc après slide) avant `Halt`.
2. Chercher un **autre site d'appel** de slot (`FuncDef.xSFunc`, `xLog`, collations, `xRandomness`)
   où l'argument est un pointeur vers des octets contrôlés (le gadget `0x19e913078` lit
   `[x0+0x18]`/`[x0+0x20]`, donc x0 = tampon façonné) ; croiser avec `scan_multi`.
3. Vérifier la validité de `0x19e84c9d0` (quel appelant ? quelles structures A/B ?) et si un
   enchaînement `dispatcheur → aSyscall` avec arguments 64 bits existe vraiment.
