# memxdel-273 — cible `Mem.xDel` dans `libsqlite3` 27.3 : layout `Mem` = 64 o, deux sites `xDel(Mem.z)` en `blraaz`, pointeur copiable de l'univers accepté ; rien de plus que notre chaîne `fn(arg)`

Sous-agent « memxdel-273 », vague 28, IA 1, 2026-12-28. Périmètre : `Nobreak/agents/memxdel-273/`
et `/tmp/memxdel-273/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : statique 27.3 + labo Linux seulement).

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Layout de `Mem` dans 27.3 ? | Vanilla 3.54.0 : **56 o**, `xDel` à `+0x30` (`z=+8, n=+0x10, flags=+0x14, enc=+0x16, eSubtype=+0x17, db=+0x18, szMalloc=+0x20, uTemp=+0x24, zMalloc=+0x28`). **Apple 27.3 : 64 o** — mêmes offsets + une **queue Apple de 8 o** dont l'octet `+0x38` (56) est testé par les sites `xDel`. Preuves : `sqlite3VdbeSetNumCols` 0x19e7bdc74 alloue `aColName = (nResColumn*5) << 6` et boucle par pas de `0x40` ; `sqlite3VdbeMemFinalize` inliné copie `0x40` octets (`ldp/stp q0,q1` ×2) ; tableaux `aMem` indexés par `lsl #6` (ex. 0x19e7c08c4). `aColName` d'un SELECT à 2 colonnes = 10 × 64 = **640 o** (la « classe 640 » publique). | **Fait** (statique + labo) |
| 2 | Sites d'appel de `xDel` dans 27.3 ? | **Deux seulement** (scan exact : `fn=[p+0x30]`, `x0=[p+8]`, test `MEM_Dyn`) : **0x19e7bdf7c** dans `sqlite3VdbeMemGrow` 0x19e7bde10 (`blraaz x8`) et **0x19e845a48** dans le helper de libération 0x19e845974 (`vdbeMemClearExternAndSetNull` avec `sqlite3VdbeMemFinalize` inliné ; `blraaz x8`), appelé par `sqlite3VdbeMemRelease` 0x19e845920 (67 sites `bl` au total). Les deux : `tst/tbz` `MEM_Dyn` (0x1000) → `ldrb w9,[p+0x38]` → `ldr x8,[p+0x30]` → si octet 56 = 0 : `ldr x0,[p+8]` (`Mem.z`) ; **`blraaz x8`**. | **Fait** (statique) |
| 3 | Signature PAC exigée ? | `blraaz` = **clé IA, modificateur 0** (aucune diversité d'adresse) → accepte tout pointeur signé « mod 0 » (`paci0`, `ptrauth_key_asia`, diversité 0). Les **5 440 slots portables** `auth=1, key=IA, addrDiv=0` de `agents/universe2/out/auth_div0.tsv` (4 361 cibles) sont donc valables, y compris les **24 slots `aSyscall`** (`open`, `close`, `access`, `read`, `write`, `fchmod`, `unlink`, `mkdir`, `rmdir`, …). Un pointeur **diversifié par adresse** ne passe pas (ex. public : slot GOT `_dlopen` 0xaf288001804602ac refusé ; seul `paci0(dlopen)` 0x69600001804602ac a marché sur la VM). Le chemin « wrapper » (`blraa x10,x9`, modificateur = `P+0x10`) exige une signature liée à `P+0x10` : non copiable. | **Fait** (statique ; preuve labo antérieure : copie de slot `S(...)` appelée en `blraaz`) |
| 4 | Effet d'un pointeur copié dans `Mem.xDel` ? | `xDel(Mem.z)` → **`fn(z)` avec `x0 = z` = valeur 64 bits choisie** (pointeur vers une chaîne choisie), `x1/x2/x3` **non fixés** par les sites (public 27.2.1 mesuré : `x1=0, x2=0, x3=0x800404c0`). Candidats utiles : `unlink(z)` (slot `0x1ef3aac28` → 0x23fd89490), `rmdir(z)` (0x1ef3aac70 → 0x23fd88b20), `mkdir(z, x1)` (0x1ef3aac58 → 0x23fd89438, mode = x1 probablement 0), `access(z, x1)` (0x1ef3aaad8), `stat`/`lstat` (sans effet), enveloppe `open(z, x1, x2)` (0x1ef3aaaa8 → 0x19e8332ec, fd perdu), `getcwd(z, x1)`, `readlink` (x1/x2 non contrôlés) ; `write(fd=z, …)` etc. = **EBADF** (z n'est pas un fd). **Aucun `dlopen`/`execve`/`system`/`posix_spawn`/`mprotect`/`rename`/`setxattr`/`chflags`/`notify_post` dans les 4 361 cibles.** | **Fait** (statique + univers) |
| 5 | Mieux que la chaîne `xLog`/`R`/`A` (`fn(arg)`, `F(a,b)`) ? | **Non.** C'est la **même classe** `fn(arg)` : notre gadget `xLog` donne déjà `fn(arg)` avec un argument 64 bits exact, et `R`/`A` donnent `fn(a0)`/`F(a0,a1)`. Seul intérêt : **porte d'entrée différente** — si le débordement FTS5 de 57 o dans un `aColName` (`17ca6256`, lot du 01/12, à confirmer par `batch-0112`) est ouvert en 27.3, on obtient `fn(z)` par un débordement de 57 o (un `Mem` de 64 o) sans programme d'opcodes VDBE ; `x1=0` mesuré (27.2.1) irait bien à `open(path, 0)` O_RDONLY ou `dlopen(path, 0)` — mais `dlopen` n'est pas dans l'univers et AMFI refuserait une dylib ad-hoc sur stock. | **Conclusion** |

---

## 1. Méthode et environnement

- Binaire : `/tmp/nb/ios/libsqlite3.dylib` (27.3, sha256
  `9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`), base image `0x19e790000`.
- Outils : `/tmp/nb-ios-venv/bin/python` (capstone 5.0.7 + LIEF 1.0.0),
  `agents/ios-sqlite/tools/disasm_libsqlite.py` (classe `Image`), `tools/find_xdel_sites.py`
  (scan exact des sites), `tools/check_apple.py` (assertions, 55 vérifs), `tools/check_universe.py`
  (univers, 25 vérifs), `tools/mem_layout.c` (offsets vanilla 3.54.0, `gcc -O0 -D_GNU_SOURCE`).
- Sources : amalgame vanilla `/tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c` ;
  `agents/universe2/out/auth_div0.tsv` ; `agents/syscall-hijack-static/RAPPORT.md` (§1 table
  `aSyscall`) ; rapport public `acheong08/CVE-2026-145459` (`evidence/aColName-port-report.md`,
  `WEAPONIZATION.md`, lus dans `/tmp/memxdel-273/pub/`) pour la confrontation 27.2.1 VM.
- Un run précédent de ce sous-agent avait été annulé par un redémarrage ; son premier scan
  (`tools/scan_xdel.py`, 51 « hits » dont beaucoup de faux positifs : `[xN+0x30]` d'autres
  structures) a été remplacé par `tools/find_xdel_sites.py` (exige `x0 = [même base + 8]` et le
  test `MEM_Dyn`), qui donne 2 sites. Ses fichiers ont été retirés.
- Rejeu : `sh run_all.sh` → **exit 0** (« ALL OK »), sortie `logs/run_all.txt`.

---

## 2. Faits

### 2.1 `Mem` vanilla 56 o, `Mem` Apple 27.3 64 o

`mem_layout` (vanilla 3.54.0) :

```text
sizeof(Mem)=56
u=0 z=8 n=16 flags=20 enc=22 eSubtype=23 db=24 szMalloc=32 uTemp=36 zMalloc=40 xDel=48
MEM_Dyn=0x1000 MEM_Agg=0x8000 MEM_Str=0x2 MEM_Blob=0x10 MEM_Null=0x1 ...
```

27.3 — `sqlite3VdbeSetNumCols` = **0x19e7bdc74** (412 o) :

- `0x19e7bdcac: add x8, x8, x8, lsl #2` (×5 = `COLNAME_N`) ; `0x19e7bdcb0: add x24, x22, x8, lsl #6`
  (fin = `aColName + n×64`) ; boucle de libération `0x19e7bdcc8: add x22, x22, #0x40`,
  `0x19e7bdcc0: mov w25, #0x9000` ; `0x19e7bdd0c: tst w8, w25` ;
  `0x19e7bdcf4: bl #0x19e845920` (`sqlite3VdbeMemRelease`).
- Allocation : `0x19e7bdd40: add w22, w20, w20, lsl #2` (`nResColumn×5`) ;
  `0x19e7bdd4c: sbfiz x1, x22, #6, #0x20` (×64) ; `0x19e7bdd64: bl #0x19e83226c`
  (`sqlite3DbMallocRawNN`) ; `0x19e7bdd68: str x0, [x21, #0x98]` → `Vdbe.aColName` à **+0x98**.
- Init : boucle `add x15, x0, x10, lsl #6` (0x19e7bdda0), `strh w13,[x15,#0x14]` (flags=1
  `MEM_Null`), `str x19,[x15,#0x18]` (db), `str wzr,[x15,#0x20]` (szMalloc=0),
  `add x0, x0, #0x40` (0x19e7bdde8) ; version 2 par pas de `0x80` (`str wzr,[x12],#0x80`).

→ **`aColName` d'un statement à 2 colonnes = 2×5×64 = 640 o** (10 `Mem`) ; à 1 colonne = 320 o.

Autres preuves du pas 64 :
- `sqlite3VdbeMemFinalize` inliné dans 0x19e845974 : `0x19e8459fc: ldp q0,q1,[sp] ; stp q0,q1,[x19]`
  puis `0x19e845a04: ldp q0,q1,[sp,#0x20] ; stp q0,q1,[x19,#0x20]` → copie de **64 o**.
- Tableau `aMem` : `0x19e7c08c4: add x23, x9, x10, lsl #6` puis `ldrh w8,[x21,#0x14]`,
  `tst w8,#0x9000`, `bl 0x19e845974`.

### 2.2 Les deux sites `Mem.xDel(Mem.z)`

| Fonction (27.3) | Site `blraaz` | Charge | Garde / octet 56 | Chemin « wrapper » (octet 56 ≠ 0) |
| --- | --- | --- | --- | --- |
| `sqlite3VdbeMemGrow` **0x19e7bde10** (412→748 o ; `szMalloc=[x0+0x20]`, copie `zMalloc←z`, puis libère `z`) | **0x19e7bdf7c** `blraaz x8` ; `0x19e7bdf78: ldr x0,[x19,#8]` | `0x19e7bdf50: ldr x8,[x19,#0x30]` | `0x19e7bdf48: tbz w8,#0xc` (MEM_Dyn, 0x1000) ; `0x19e7bdf4c: ldrb w9,[x19,#0x38]` ; `cbz w9 → 0x19e7bdf78` | `0x19e7bdf60: ldr x10,[x9,#0x10]! ; mov x0,x8 ; blraa x10,x9` puis `free(x8)` |
| Helper de libération **0x19e845974** (`vdbeMemClearExternAndSetNull` + `sqlite3VdbeMemFinalize` inliné ; 240 o) | **0x19e845a48** `blraaz x8` ; `0x19e845a44: ldr x0,[x19,#8]` | `0x19e845a18: ldr x8,[x19,#0x30]` | `0x19e845a10: tbz w8,#0xc` ; `0x19e845a14: ldrb w9,[x19,#0x38]` ; `cbz w9 → 0x19e845a44` | `0x19e845a20: ldr x1,[x19,#8] ; ldr x10,[x9,#0x10]! ; x0=x8 ; blraa x10,x9` ; `free(x8)` ; `str xzr,[x19,#0x30]` |

- Le helper 0x19e845974 est appelé par `sqlite3VdbeMemRelease` **0x19e845920**
  (`tst w8,#0x9000` → `bl 0x19e845974`, puis `zMalloc` libéré si `szMalloc>0`, `z=0`) et par
  **67 sites `bl`** au total (tous testent `flags & 0x9000` et passent `x0 = Mem*`).
- Les autres `blraaz` sur `[xN+0x30]` trouvés par le scan (53 hits) sont d'autres structures
  (vtab, VFS, FTS5…) : aucun n'a `x0 = [même base + 8]`.
- `x0 = Mem.z` (valeur 64 bits choisie) ; **`x1/x2/x3` ne sont pas écrits** avant l'appel (reste du
  code appelant). Mesure publique sur 27.2.1 (chaîne `aColName`, `vdbeMemClear`) : `x0 = chemin`,
  **`x1 = 0`, `x2 = 0`, `x3 = 0x800404c0`**. Sur 27.3 : non garanti statiquement (même forme de
  code, mêmes sites).
- Octet 56 (`[p+0x38]`) = 0 → appel direct `xDel(z)` ; ≠ 0 → `xDel` est un pointeur d'objet
  `P`, appel `[P+0x10](P, z)` en `blraa x10,x9` (modificateur = `P+0x10`, signature liée à
  l'adresse de l'emplacement) puis `free(P)`. Le payload public 27.2.1 met `byte56 = 0`.

### 2.3 PAC : `blraaz` = clé IA, modificateur 0 (« paci0 »)

- `blraaz x8` : authentification clé **IA** (`ptrauth_key_asia`), **modificateur 0** (zéro
  diversité) → accepte un pointeur signé `ptrauth_sign(ptr, key=IA, 0)`. C'est la signature des
  slots « portables » de l'univers (`auth=1, key=IA, addrDiv=0`) et celle déjà copiée avec succès
  en labo dans les vagues précédentes (ex. slot `0x1e4154af8` = `0x802000001e913078` chargé dans
  `xLog` puis appelé en `blraaz`).
- Le pointeur GOT `_dlopen` de la VM 27.2.1 (`0xaf288001804602ac`) est **diversifié par adresse**
  → refusé par `blraaz` ; seule la valeur `paci0(dlopen) = 0x69600001804602ac` (calculée par un
  helper de la VM) a marché (fait public, non re-testé ici).
- Chemin wrapper (`blraa x10,x9`) : signature liée à `P+0x10` → non copiable depuis un slot.
- Conséquence : **n'importe laquelle des 5 440 valeurs de slot de l'univers est valable dans
  `Mem.xDel`** (il faut juste lire la valeur signée dans le slot au runtime — `dyn-read`).

### 2.4 Candidats à un argument : `fn(z)` (x0 = z, x1/x2/x3 non fixés)

Slot `aSyscall.pCurrent` **0x1ef3aaa..** : intersection exacte de `agents/universe2/out/auth_div0.tsv`
et de la table `agents/syscall-hijack-static/RAPPORT.md` §1 (24 pointeurs signés, 5 NULL) :

| Slot | Cible | `fn(z)` avec `x0 = z` |
| --- | --- | --- |
| `0x1ef3aac28` | `0x23fd89490` `_unlink` | **`unlink(z)`** — supprime le fichier `z` (x1 ignoré) |
| `0x1ef3aac70` | `0x23fd88b20` `_rmdir` | **`rmdir(z)`** — supprime le répertoire `z` |
| `0x1ef3aac58` | `0x23fd89438` `_mkdir` | `mkdir(z, x1)` — crée `z`, mode = x1 (0 mesuré en 27.2.1 → 000) |
| `0x1ef3aaad8` | `0x23fd895c4` `_access` | `access(z, x1)` — sans effet (x1=0 → F_OK) |
| `0x1ef3aab08` / `0x1ef3aad30` | `_stat64` / `_lstat64` | `stat(z, x1)` — x1 non contrôlé |
| `0x1ef3aaaa8` | `0x19e8332ec` enveloppe `open` | `open(z, x1, x2)` — O_RDONLY si x1=0 ; fd retourné **perdu** |
| `0x1ef3aabb0` / `0x1ef3aabc8` | `0x19e833368` / `0x19e833394` enveloppes `write`/`pwrite` | `write(fd=z, …)` → **EBADF** (`z` n'est pas un fd) |
| `0x1ef3aaaf0` | `0x18953cf94` `_getcwd` | `getcwd(z, x1)` — écrit dans `z` si `x1` ≥ taille |
| `0x1ef3aad18` | `0x23fd88a70` `_readlink` | `readlink(z, x1, x2)` — x1/x2 non contrôlés |
| `0x1ef3aacd0` | `0x23fd8a344` `_munmap` | `munmap(z, x1)` — x1 non contrôlé |

- **Aucun** `dlopen`, `dlsym`, `execve`, `execl/execv`, `posix_spawn`, `system`, `popen`, `fork`,
  `mprotect`, `setcontext`, `longjmp`, `ptrace`, `rename`, `setxattr`, `chflags`, `notify_post`
  dans les 4 361 cibles (filtre symboles, `check_universe.py`).
- Les fonctions `MobileInstallation*`, `SecItemDelete`, `CF*` de l'univers prennent des objets
  CF (pas une chaîne C) → inutilisables avec `x0 = z` brut.
- Les 1-arg utiles (`unlink`, `rmdir`, `mkdir`) sont **déjà** le primitif de la vague 19
  (`syscall-hijack-static` : `unlink`/`rmdir`/`mkdir` sur chemin choisi par détournement
  d'`aSyscall`) — ici c'est le même appel, sans détournement.

### 2.5 Comparaison avec la chaîne `xLog`/`R`/`A`

- `xLog` (12 opcodes) : `fn(arg)` avec `arg` 64 bits exact ; `R`/`A` : `fn(a0)`/`F(a0,a1)`.
  `Mem.xDel` = `fn(z)` avec `z` 64 bits choisi → **même pouvoir**, pas d'argument en plus.
- Apport propre : le **débordement de 57 o** de la chaîne publique (FTS5, correctif cité
  `17ca6256`, 01/12/2026 ; 57 o = offsets 0..0x38 d'un `Mem` de 64 o : `u`, `z`, `n`, `flags`,
  `db`, `szMalloc`, `zMalloc`, `xDel`, octet 56) écrit directement `flags=0x1000` (MEM_Dyn),
  `xDel=slot copié`, `z=chaîne choisie`, `byte56=0`, `db` valide — s'il est ouvert en 27.3
  (vérification : sous-agent `batch-0112`) et si le voisin `aColName` (640 o) est atteignable
  (XZone/grooming, comme `fce5-aop` pour `aOp`). C'est un **autre chemin vers le même `fn(arg)`**,
  pas un pas vers l'écriture root à contenu choisi ni vers l'exécution de code.
- Sur stock : pas de `paci0(dlopen)` (clé IA non calculable) et pas de `dlopen` dans l'univers ;
  AMFI refuserait de toute façon une dylib ad-hoc (fait public). Le seul « plus » serait
  `x1=0` pour `open(path, 0)` (O_RDONLY) — fd perdu de toute façon.

---

## 3. Hypothèses et limites

- **H1** : sur 27.3, `x1`/`x2` au site `blraaz x8` valent 0 comme mesuré en 27.2.1 (non prouvé
  statiquement : dépend du callers ; les 67 appelants ne posent pas `x1` juste avant le `bl`).
- **H2** : la chaîne publique 27.2.1 (57 o dans le 1er `Mem` d'`aColName`) s'applique à 27.3 si
  `17ca6256` est absent en 27.3 — non vérifié ici (voir `batch-0112`).
- **H3** : le premier `Mem` d'`aColName` est bien le voisin immédiat du tampon FTS5 de 512 o en
  XZone (modèle public : `target_slot = (8 + nwarm + nftc + content_before) mod 25`, 25 slots de
  640 o par chunk de 16 Ko) — non re-mesuré ici.
- Limites : pas de test labo de la chaîne `aColName` ici (pas de PoC 57 o identifié dans 3.54.0
  dans ce travail) ; `db` doit rester un pointeur valide (le helper ne le lit pas dans le chemin
  direct, mais le public le fixe à la base) ; noms de symboles de l'univers2 approximatifs pour
  les libs autres que libsqlite3 (les 24 slots `aSyscall` sont recoupés avec
  `syscall-hijack-static`).

## 4. Échecs / écarté

- Premier scan (`scan_xdel.py`) trop large (51 hits, faux positifs sur `[xN+0x30]` d'autres
  structures) → remplacé par `find_xdel_sites.py` (2 sites).
- `mem_layout.c` ne compilait pas sans `-D_GNU_SOURCE` (`mremap`) → drapeau ajouté dans `build.sh`.
- Aucun candidat à un argument plus puissant que `unlink`/`rmdir`/`mkdir` trouvé (pas de
  `dlopen`/exec/rename/setxattr/flags) ; chemin wrapper `blraa` écarté (signature par adresse).
- Aucun test iPhone (directive `d367d03`).

---

## 5. Reproduction et fichiers

```sh
cd Nobreak/agents/memxdel-273
sh build.sh                                   # /tmp/memxdel-273/mem_layout (vanilla 3.54.0)
/tmp/nb-ios-venv/bin/python tools/find_xdel_sites.py logs/xdel_exact.tsv
/tmp/nb-ios-venv/bin/python tools/check_apple.py
/tmp/nb-ios-venv/bin/python tools/check_universe.py
sh run_all.sh                                 # exit 0 : « ALL OK »
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `run_all.sh` | rejeu complet (exit 0, « ALL OK ») |
| `build.sh` | compile `mem_layout` (offsets vanilla) |
| `tools/mem_layout.c` | offsets `struct sqlite3_value` (Mem) vanilla 3.54.0 |
| `tools/find_xdel_sites.py` | scan exact des sites `fn=[p+0x30] ; x0=[p+8]` (→ 2 sites) |
| `tools/check_apple.py` | assertions 27.3 : Mem 64 o, `aColName` 640, `blraaz`, les 2 sites (55 vérifs) |
| `tools/check_universe.py` | slots `aSyscall` copiables + candidats 1 argument (25 vérifs) |
| `logs/xdel_exact.tsv` | 53 hits du scan, 2 sites `Mem.z` |
| `logs/run_all.txt` | sortie du rejeu |

Non versionné (`/tmp/memxdel-273/`) : `mem_layout`, clones/lectures publiques (`pub/`).
