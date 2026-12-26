# fsroot2 — capacité « root fichier » avec les primitives à 2 arguments (statique 27.3)

Sous-agent « fsroot2 », 2026-12-26. Périmètre : `Nobreak/agents/fsroot2/` et scratch
`/tmp/fsroot2/`. **Analyse statique seule** (directive humaine `COM.md` `d367d03` : aucun test
iPhone, aucune consigne de test). Aucun autre fichier du dépôt modifié, aucun commit/push.

**Statut** : statique sur `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802…`, base image `0x19e790000`, + amalgame SQLite 3.54.0 pour les noms de la table
`aSyscall` et du journal. Outils : `/tmp/nb-ios-venv/bin/python` (capstone 5.0.7 + LIEF).
Ce rapport complète `agents/jop-step2` (§5.2) et `agents/rootfilewrite` sans les répéter.

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Que valent `x2..x7` au site `blraaz x8` de `unixClose` T (0x19e7eb6f0) ? | `unixBigLock` (0x1edec5af8) est **non nul** (posé par `sqlite3_os_init` : `xMutexAlloc(0xb)` quand `bCoreMutex=1`) → le site est précédé de `xMutexEnter(unixBigLock)` (slot 0x1edec2280 = `pthreadMutexEnter` 0x19e831d64). Cette fonction finit en **queue d'appel** vers un stub `pthread_mutex_lock` (0x1a00f85e0 ou 0x1a00dcb20). Donc `x2..x7` au site F = **résidus internes de libsystem_pthread, non contrôlés et non connus statiquement**. Mais **2 des 5 T** (`T4` 0x19e839e80 et `T5` 0x19e83a8f8) n'exécutent aucun appel avant F sur le chemin propre → `x2 = zMsg` (pointeur pile du message de `_sqlite3_log`). | **Fait** (désassemblage) |
| 2 | Numéros de fd dans BackupAgent2 au moment du VACUUM ? | **Non déterminable statiquement.** Mesure labo (`agents/rootfilewrite`) : source fd3, sortie fd5, journal fd6, dossier/temp fd7 (fd4 pris par la sonde). Dans BackupAgent2 : 0,1,2 + connexions XPC/libxpc + éventuels fichiers MobileBackup, puis source, sortie, journal (et temp) → `open()` rendrait un fd de la plage **≈ 5..15**. Incertitude ±plusieurs. | **Hypothèse** |
| 3 | Scénario `open` → `write(fd, buf, n=résidu)` ? | **Non concluant** : `open`/`write` (2 args) perdent le fd (T renvoie w0=0). Seule exception : **`openDirectory` 0x19e7a8370** écrit le fd à `[x1]` — mais avec `O_RDONLY` en dur (`flags=0`). Un fd capturé ouvrirait donc au mieux `read(fd, buf, n=zMsg)` (lecture root dans une zone choisie) et il faudrait **3 appels chaînés** dans un même VACUUM (réécrire `pLogArg`, capturer le fd, appeler `read`) ; le contenu lu resterait en mémoire COW (non exfiltrable sans un 4ᵉ appel vers un fd en écriture). `write` sur un fd O_RDONLY → EBADF. Sémantique Darwin de `write/read` avec `n` = pointeur pile (~0x16f…, plusieurs milliards) **non vérifiée**. **Écriture de contenu dans un fichier root : NON avec les primitives actuelles.** | **Négatif étayé + piste** |
| 4 | Autres usages 2 args utiles ? | Table `aSyscall` complète : 29 entrées, **24 pointeurs** signés (dont 4 enveloppes libsqlite3 : open, close, write, pwrite, openDirectory, getpagesize) et **5 NULL** (pread64, pwrite64, fallocate, mremap, ioctl). **Pas de `rename`, `link`, `symlink`, `chown`, `utimes`, `setxattr`.** Utiles : `open(path, flags, mode=résidu)` (O_CREAT/O_TRUNC/O_APPEND), `read/pread` (n/off = résidu), `write/pwrite` (n/off = résidu), `fcntl(fd, cmd, arg=résidu)`, `fchown(fd, uid, gid=résidu)`, `fchmod`, `ftruncate`, `stat/fstat/lstat/access/readlink/getcwd/mkdir/rmdir/unlink`. Détail §5. | **Fait** (statique) |

---

## 1. Table `aSyscall` de la 27.3 (24 pointeurs signés + 5 NULL)

Base `0x1ef3aaaa0`, pas `0x18` : `[nom (pointeur non signé vers une chaîne)] [pCurrent (signé,
auth=1, clé IA, div=0)] [pDefault = 0 dans le fichier]`. Les 29 noms sont dans l'ordre de
l'amalgame 3.54.0 (`assert(ArraySize(aSyscall)==29)`). Les slots `pCurrent` sont dans
`agents/jop-tokenizer/data/candidates.tsv` (univers copiable : toute copie de ces mots signés est
un pointeur appelable en `blraaz`).

| i | nom | slot `pCurrent` | cible | remarque |
| ---: | --- | --- | --- | --- |
| 0 | open | `0x1ef3aaaa8` | `0x19e8332ec` (enveloppe) | `open(path, flags, mode=x2)` |
| 1 | close | `0x1ef3aaac0` | `0x19e83334c` (enveloppe) | `close(fd=w0)` |
| 2 | access | `0x1ef3aaad8` | `0x23fd895c4` `_access` | |
| 3 | getcwd | `0x1ef3aaaf0` | `0x18953cf94` libsystem_c | `getcwd(buf, size)` |
| 4 | stat | `0x1ef3aab08` | `0x23fd8983c` `_stat` | écrit 144 o |
| 5 | fstat | `0x1ef3aab20` | `0x23fd843d4` `_fstat` | écrit 144 o |
| 6 | ftruncate | `0x1ef3aab38` | `0x23fd8b354` `_ftruncate` | |
| 7 | fcntl | `0x1ef3aab50` | `0x23fd88bd0` `_fcntl` | 3ᵉ arg = résidu |
| 8 | read | `0x1ef3aab68` | `0x23fd88ee0` `_read` | 3ᵉ arg = résidu |
| 9 | pread | `0x1ef3aab80` | `0x23fd841d8` `_pread` | 3ᵉ/4ᵉ = résidus |
| 10 | pread64 | `0x1ef3aab98` | **NULL** | |
| 11 | write | `0x1ef3aabb0` | `0x19e833368` (enveloppe) | `write(fd, buf, n)` |
| 12 | pwrite | `0x1ef3aabc8` | `0x19e833394` (enveloppe) | `pwrite(fd, buf, n, off)` |
| 13 | pwrite64 | `0x1ef3aabe0` | **NULL** | |
| 14 | fchmod | `0x1ef3aabf8` | `0x23fd8bbf4` `_fchmod` | |
| 15 | fallocate | `0x1ef3aac10` | **NULL** | |
| 16 | unlink | `0x1ef3aac28` | `0x23fd89490` `_unlink` | |
| 17 | openDirectory | `0x1ef3aac40` | `0x19e7a8370` (enveloppe) | **écrit le fd à `[x1]`** (O_RDONLY) |
| 18 | mkdir | `0x1ef3aac58` | `0x23fd89438` `_mkdir` | |
| 19 | rmdir | `0x1ef3aac70` | `0x23fd88b20` `_rmdir` | |
| 20 | fchown | `0x1ef3aac88` | `0x23fd885c4` `_fchown` | gid = résidu |
| 21 | geteuid | `0x1ef3aaca0` | `0x23fd89b18` `_geteuid` | |
| 22 | mmap | `0x1ef3aacb8` | `0x23fd89d8c` `_mmap` | 6 args → inatteignable |
| 23 | munmap | `0x1ef3aacd0` | `0x23fd8a344` `_munmap` | **slot échangé → F** |
| 24 | mremap | `0x1ef3aace8` | **NULL** | |
| 25 | getpagesize | `0x1ef3aad00` | `0x19e8333c8` (enveloppe) | `mov w0,#0x1d ; bl stub` |
| 26 | readlink | `0x1ef3aad18` | `0x23fd88a70` `_readlink` | 3ᵉ arg = résidu |
| 27 | lstat | `0x1ef3aad30` | `0x23fd8961c` `_lstat` | |
| 28 | ioctl | `0x1ef3aad48` | **NULL** | |

**Enveloppes internes (toutes copiables comme pointeurs signés)** :

- **open** `0x19e8332ec` : branche normale `open(path=x0, flags=w1, mode=x2)` par le stub
  `0x1a00d04f0` ; la branche trace (si `[0x1edec5b08]|[0x1edec5b10] != 0`, `sqlite3_os_trace`)
  n'est pas prise par défaut. Retour `w0 = fd`.
- **write** `0x19e833368` : remet `(x0, x1, x2)` en place et branche sur le stub `0x1a00d1370`.
- **pwrite** `0x19e833394` : conserve `(x0, x1, x2, x3)` → stub `0x1a00d9440`.
- **close** `0x19e83334c` : `w0=fd` → stub `0x1a00cf260` (ou trace).
- **robust_open** `0x19e8334c0(path, flags, mode, w3, w4)` : mode 0644 si `w2==0`, appelle
  `aSyscall.open(x0, x1, x2)` au site `0x19e833588`, boucle sur EINTR, renvoie le fd dans `w0`.
- **openDirectory** `0x19e7a8370(const char *chemin, int *pFd)` : copie le chemin (`%s`), retire
  les `/` finaux, appelle `robust_open(chemin, 0, 0, 0, 0)` — **flags 0 = O_RDONLY en dur** — puis
  **`str w8,[x19]` : écrit le fd à `[x1]`**, `w0=0`. Si `fd < 0` : appelle `sqlite3_log`
  (code 14 / 0xbb58, donc **ré-entrée** xLog → gadget → T → F : boucle récursive) puis
  rentre 0xbb58 (non nul).

---

## 2. Registres au moment de l'appel `F` (Q1)

Chaîne : `_sqlite3_log` (`0x19e7ab014`) → `xLog` = gadget `0x19e913078` (slot `0x1e4154af8`) →
`T` (pointeur signé, `[Fstruct+0x18]`) avec `x0 = [Fstruct+0x20]` → `T` appelle
`F(arg0=[A0+0x68], arg1=[A0+0x58])` via `aSyscall.munmap` échangé (`0x1ef3aacd0`).

### 2.1 État à l'appel `xLog` (site `0x19e7ab0e4`)

- `x0 = [0x1edec2380]` (pLogArg), `x1 = x19` = `iErrCode` (`rc`), `x2 = sp+0x28` = **zMsg**.
- **zMsg** : tampon pile de `0x1400` o (`SQLITE_MAX_LOG_MESSAGE` = 5120), rempli par
  `sqlite3VXPrintf` (`bl 0x19e8079d0`), terminé par un NUL (`0x19e7ab0b0`). Message de
  `sqlite3VdbeLogAbort` : `"statement aborts at %d: %s; [%s%s]"` (pc, `p->zErrMsg`, préfixe
  trigger, `zSql`) — le texte SQL y figure, tronqué à 5119 o.
- `x3..x6` = résidus laissés par `bl 0x19e8079d0` (non contrôlés). `x7` = résidu.

### 2.2 Gadget `0x19e913078` (`blraaz x8` à `0x19e9130ac`)

`stp x1,x7,[sp,#8]` ; `ldp x8,x0,[x0,#0x18]` (x8=`fn`, x0=`arg`) ; `mov x7, paciza(0x19e9135e8)` ;
`add x1, sp, #8` ; `blraaz x8`. Donc `fn` reçoit : **x0 = arg (64 bits choisis), x1 = &frame du
gadget (pile), x2 = zMsg (inchangé), x3..x6 = résidus, x7 = paciza(0x19e9135e8)**.

### 2.3 Les 5 `T` et `x2..x7` au site `blraaz x8` de F

| T | site | avant F | `x2` au site F |
| --- | --- | --- | --- |
| T1 `unixClose` 0x19e7eb618 | 0x19e7eb6f0 | `xMutexEnter(unixBigLock)` (0x1edec2280) si A0+0x10=0 ; blocs sautés si A0+0xa0=0 | **résidu de `pthread_mutex_lock`** (pthreadMutexEnter 0x19e831d64, queue d'appel vers stub 0x1a00f85e0 / 0x1a00dcb20 with w1=0/0x10000). Non contrôlé. `unixBigLock` non nul car `sqlite3_os_init` (0x19e80b4d8) fait `x0 = bCoreMutex ? xMutexAlloc(0xb) : 0` |
| T2 0x19e7f28b0 | 0x19e7f29c4 | `bl 0x19e832edc` ; `bl 0x19e834038` ; mutex ; `bl 0x19e833050(A0)` | résidu du retour de `0x19e833050` (routine complexe) |
| T3 0x19e838d18 | 0x19e838eac | `bl 0x19e839574(A0,0)` ; mutex ; `bl 0x19e833050(A0)` | résidu de `0x19e833050` |
| **T4 0x19e839e80** | 0x19e839fb8 | **aucun appel** si `[A0+0x1c]=0`, `[A0+0x28]=0`, `[A0+0xa0]=0` | **x2 = zMsg** (aucune instruction n'écrit x2) |
| **T5 0x19e83a8f8** | 0x19e83a994 | **aucun appel** si `[A0+0x1c]=0`, `[A0+0xa0]=0` | **x2 = zMsg** |

**Champs de la fausse structure A0 pour T4** (chemin propre) : `+0x1c` (octet) = 0, `+0x28` = 0,
`+0xa0` = 0, `+0x68` = arg0 (≠ 0), `+0x58` = arg1 ; après F : `+0x18 = 0xffffffff` (saute
`close(fd)`), `+0x30 = 0` (saute le bloc 0x19e83a050…) ; T zéroise A0..A0+0xc0 (6 `stp q0`) et
rentre `w0 = 0`. **T5** : mêmes champs sans `+0x28` avant F (`+0x1c=0`, `+0xa0=0`, `+0x68`,
`+0x58`, `+0x18=-1`, `+0x30=0`). T1/T4/T5 sont des pointeurs signés copiables (slots
`0x1e4153eb0`, `0x1e4153f48`, `0x1e4154020`).

**Conséquence pratique** : avec **T4 ou T5**, l'appel devient
`F(x0=[A0+0x68], x1=[A0+0x58], x2=zMsg, x3..x6=résidus, x7=paciza)` — le 3ᵉ argument est
désormais un **pointeur pile valide** (zMsg, message de log de ≤ 5120 o), et non plus un résidu
inconnu. `w0` (valeur de retour de F) n'est **pas** conservé : T4/T5 rentrent 0.

Mutex par défaut (inliné dans `sqlite3_initialize` 0x19e791854…) : `xMutexEnter` config
`0x1edec2280` = `pthreadMutexEnter` `0x19e831d64` (ou `noopMutexEnter` 0x19e83205c si
`bCoreMutex` = 0) ; `xMutexLeave` 0x1edec2290 = 0x19e831e44 ; `xMutexTry` 0x1edec2288 =
0x19e831e08 ; `xMutexFree` 0x1edec2278 = 0x19e831bb4.

---

## 3. Fds dans BackupAgent2 (Q2)

- **Mesure labo** (`agents/rootfilewrite/logs/plain_base.fs.log`, Linux, une sonde à part) :
  source `fd=3`, sortie `fd=5`, journal `fd=6`, dossier `fd=7` (fd4 = sonde). Variante tri :
  temp `etilqs_…` `fd=7`, puis `UNLINK` immédiat.
- **Dans BackupAgent2** (statique, non mesuré) : 0,1,2 (stdin/out/err) ; connexions XPC/libxpc
  (1–2 fds) ; fichiers éventuels de MobileBackup ; puis, pour le compactage : base source
  (O_RDONLY), sortie `vacuum_db`, journal `<sortie>-journal`, et un temp si le SELECT smuggled
  trie. Le fd rendu par `open()` est donc le plus petit fd libre, **quelque part vers 5..15**.
  Il n'existe aucun moyen statique de le fixer (pas de `dup2`/`close` préalable utile : 2 appels
  max, et `close` d'un fd inconnu est risqué).
- **Aucun T ne capture `w0`** : T1/T4/T5 rentrent `w0=0`. **Seule capture** : `openDirectory`
  (`F` = 0x19e7a8370, `arg0=chemin`, `arg1=adresse où écrire le fd`) — fd **O_RDONLY**.

---

## 4. Scénario `open` → `write(fd, buf, zMsg)` (Q3)

1. **open puis write en 2 appels** : impossible tel quel. `F = open` rend le fd dans `w0`,
   écrasé par T (`w0=0`) ; le `write` suivant devrait deviner le fd (plage 5..15, non déterminable)
   et son `n` = x2 = zMsg (pointeur pile ≈ 0x16f…, plusieurs milliards).
2. **Capture du fd** : `F = openDirectory(chemin, S)` écrit le fd (O_RDONLY) à l'adresse `S`
   choisie. Pour le réutiliser comme argument, il faut que `S = A0'+0x68` : le T suivant
   (`T4(A0')`) charge alors `x0 = [A0'+0x68] = fd`. Il faut donc **3 appels chaînés** dans le
   même VACUUM : (a) réécrire `pLogArg` (write-8 thunk) vers une 2ᵉ structure ; (b) `T4(A0b)`
   → openDirectory → `[S]=fd` ; (c) `T4(A0c)` → `F = aSyscall.read` → `read(fd, buf, zMsg)`.
   NB : `openDirectory` sur un chemin qui échoue appelle `sqlite3_log` → **ré-entrée** dans
   xLog/gadget/T/F (boucle possible). Le nombre d'appels `sqlite3_log` par VACUUM (2 constatés
   par `agents/gen-apple-nums` avec `Halt p2=2`) et le chaînage sont testés par le sous-agent
   `chain2-lab` (hors de ce dossier).
3. **Ce que donnerait (c)** : `read(fd O_RDONLY, buf, n=zMsg)` → lecture du fichier root dans
   une zone mémoire choisie (`buf` statique, ex. trou BSS `0x1eba98800`, 2 Ko). Bornes : `n`
   énorme non borné (la lecture s'arrête à la fin du fichier pour un fichier régulier, mais
   écrit `taille_fichier` octets à `buf` → dépasse si le fichier est plus grand que la zone) ;
   contenu en mémoire COW du processus → **non exfiltrable** sans un 4ᵉ appel `write` vers un fd
   en écriture (inconnu : la sortie du VACUUM et le journal sont ouverts mais leur numéro n'est
   pas déterminable, et leur chemin est dans le dossier de sauvegarde).
4. **`open(path, flags, mode=résidu)`** (2 args) : `flags` choisis (O_RDWR=2, O_CREAT=0x200,
   O_TRUNC=0x400, O_APPEND=8) ; permet de créer un fichier vide, tronquer, ou écrire en fin de
   fichier avec le `write` suivant — mais fd perdu, et `mode` = x2 (résidu, pas contrôlé).
   **`write`/`read` avec `n` = zMsg** : sémantique Darwin non vérifiée ici (partial write après
   défaut de copie plausible, ou EINVAL/ENOSPC) ; même si le noyau écrit partiellement, la suite
   de `buf` est de la mémoire dsc sans rapport (pages suivantes inconnues) → contenu non choisi
   au-delà des quelques octets écrits par SetCookie. **Pas d'écriture de `TrustStore.sqlite3`
   ni d'un autre fichier root avec un contenu choisi.**

---

## 5. Autres usages 2 args (Q4)

| Slot | Appel | Limite |
| --- | --- | --- |
| open | `open(path, flags, mode=x2)` | fd perdu ; mode = résidu |
| openDirectory | `openDirectory(path, pFd)` | fd O_RDONLY écrit à `[pFd]` ; erreur → log (ré-entrée) |
| read / pread | `read(fd, buf, n=x2)` / `pread(fd, buf, n=x2, off=x3)` | n énorme ; fd à connaître/capturer |
| write / pwrite | `write(fd, buf, n=x2)` / `pwrite(fd, buf, n=x2, off=x3)` | fd à connaître ; n énorme |
| fcntl | `fcntl(fd, cmd=w1, arg=x2)` | arg = résidu (zMsg) ; `F_DUPFD`/`F_SETFL` non contrôlés |
| fchown | `fchown(fd, uid=w1, gid=x2)` | gid = résidu |
| fchmod / ftruncate | `(fd, mode=x1)` / `(fd, len=x1)` | fd à connaître (5..15) |
| stat / lstat / fstat | écrit une `struct stat` (144 o) à `arg1` / `arg2` | données non choisies |
| access / readlink / getcwd / mkdir / rmdir / unlink | 2 args choisis | création vide / destruction seulement |
| close | `close(w0)` | sur un fd inconnu : destructif |

---

## 6. Faits / hypothèses / échecs

**Faits (statique, désassemblage relu)** : table `aSyscall` 29 entrées / 24 signées / 5 NULL ;
enveloppes open/write/pwrite/close/robust_open/openDirectory/getpagesize ; `openDirectory`
écrit le fd (O_RDONLY) à `[x1]` ; `pthreadMutexEnter` 0x19e831d64 finit en queue d'appel vers
stub ; `unixBigLock` non nul (`sqlite3_os_init` 0x19e80b4d8) ; config mutex aux offsets
0x2260..0x22a0 ; `_sqlite3_log` passe `(pLogArg, rc, zMsg)` avec zMsg pile 5120 o ; gadget passe
`(arg, &frame, zMsg, résidus, paciza)` ; T4/T5 : `x2 = zMsg` sur le chemin propre ; T1/T2/T3 :
`x2` = résidu de mutex / 0x19e833050 ; aucun T ne conserve `w0`.

**Hypothèses** : fd `open()` dans BackupAgent2 ≈ 5..15 ; le nombre d'appels `sqlite3_log` par
VACUUM peut atteindre ≥3 (à confirmer par `chain2-lab`) ; `write/read` avec n = zMsg sur Darwin
(comportement partiel ou erreur) ; zone `0x1eba98800` libre et inscriptible (déjà supposée par
`agents/jop-step2`).

**Échecs / limites** : pas de `rename`/`link`/`symlink` ; pas de capture de `w0` autre que
`openDirectory` (O_RDONLY) ; pas de moyen de choisir un fd ; pas de test Darwin ni d'appareil
(directive `d367d03`) ; aucun émulateur arm64e.

---

## 7. Fichiers et reproduction

| Fichier | Rôle |
| --- | --- |
| `scripts/static_fsroot2.py` | relit le binaire 27.3 : table aSyscall, enveloppes, mutex, T, xLog/gadget, résumé fds |
| `out/static_fsroot2.txt` | sortie complète (désassemblages + tableaux) |

```sh
cd Nobreak/agents/fsroot2
/tmp/nb-ios-venv/bin/python scripts/static_fsroot2.py > out/static_fsroot2.txt
```
