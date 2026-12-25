# rootfilewrite — écriture de fichier root à un chemin / dans un dossier choisis avec les primitives actuelles

Sous-agent « rootfilewrite », 2026-12-25. Périmètre : `Nobreak/agents/rootfilewrite/` et scratch
`/tmp/rootfilewrite/`. **Aucun autre fichier du dépôt modifié, aucun commit/push, aucun test
iPhone** (directive humaine `COM.md` `d367d03` : labo Linux + statique seulement).

**Statut** : laboratoire Linux x86_64 (SQLite 3.54.0, XZone simulé, binaire `-no-pie` sans PAC) +
statique sur le vrai `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256 `9e269802…`, base image
`0x19e790000`. Rien n'est exécuté sur un iPhone.

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | **Écriture de fichier root à un chemin choisi, avec contenu choisi** ? | **NON** avec les primitives actuelles. Aucune opération SQLite du chemin `VACUUM main INTO` ne permet de choisir un chemin ni un contenu ; les primitives mémoire (4 o / write-8 / appels signés **2 arguments**) ne donnent ni `write`/`pwrite` (3–4 arguments), ni `rename`/`link`/`symlink`, ni fd utilisable pour écrire. | **Négatif étayé** |
| 2 | **Fichier temporaire SQLite dans un dossier choisi** ? | **OUI en principe** : le pointeur global `sqlite3_temp_directory` (`0x1eba9a7d8`, `__common` du segment `__DATA`, inscriptible COW) est **remplaçable par l'écriture SetCookie** : labo 3/3 runs écrivent la chaîne de chemin (scratch) + le pointeur ; contrôle négatif = NULL. Effet mesuré (même état du pointeur) : un `VACUUM` avec tri crée `dossier_choisi/etilqs_<16 hex>` en root. **Mais** : nom **aléatoire** (64 bits, `sqlite3_randomness`), fichier **supprimé (unlink) immédiatement après l'open** (`unixOpen` Apple branche `SQLITE_OPEN_DELETEONCLOSE`), contenu = PMA de tri / pages de DB temp, aucun nom ni contenu choisis, rien ne reste sur disque. **Le tout n'est pas enchaînable dans le même processus au labo** : le VACUUM corrompu plante ensuite (`saveCursorKey → btreeParseCell`), avant tout 2ᵉ usage de SQLite. | **Démontré en deux moitiés séparées** (écriture du pointeur ✓ ; effet du pointeur ✓ ; enchaînement ✗) |
| 3 | Autres voies : `Pager.zJournal` / `zFilename`, fds ouverts + syscalls 2 args, `PRAGMA temp_store_directory`, `open` | **Négatif** : le journal `<out>-journal` est ouvert avant notre SQL (1re écriture de `vacuum_db`) et son nom n'est relu qu'à la fermeture pour un `unlink` (pas une écriture) ; le chemin de sortie `zOut` est consommé par l'`ATTACH` avant tout SQL attaquant ; `PRAGMA temp_store_directory` existe dans le binaire Apple mais n'est pas atteignable par le SQL smuggled (une seule instruction `CREATE`, pas de PRAGMA) ; `write`/`pwrite` demandent 3–4 arguments qu'aucun site signé ne fournit (`jop-step2`) ; les syscalls 2 args donnent `unlink`, `mkdir`, `rmdir`, `open` (fichier **vide**/troncature, mode résiduel), `ftruncate`, `fchmod`, `stat`, `fstat`, `access`, `getcwd`. | **Négatif** (sauf destruction/création vide) |
| 4 | Application à `trustd-private` (`agents/truststore-273`) ? | **Impasse** : impossible d'écrire `TrustStore.sqlite3` (pas de contenu), au mieux `unlink` (destruction) ⇒ aucun pas vers l'installation d'une ancre TLS. | **Négatif** |

**Ce que l'étape 2 donne côté fichiers, en root** (syscalls 2 arguments, `agents/jop-step2` §0) :
`unlink(chemin)`, `mkdir(chemin, mode)`, `rmdir(chemin)`, `open(chemin, flags, mode_résidu)`
(création d'un fichier **vide** ou troncature), `access`, `stat`, `lstat`, `fstat(fd, buf)`,
`ftruncate(fd, len)`, `fchmod(fd, mode)`, `getcwd` → **destruction / création de fichiers vides et
de dossiers**, jamais d'écriture de contenu.

---

## 1. Protocole et fichiers

Tout se rejoue avec `WORK=/tmp/rootfilewrite sh scripts/run_all.sh` (construit `sim_rfw` =
SQLite 3.54.0 + XZone simulé + chaîne de patchs `xlog-lab` + `patch_rfw.py`, `trace_fs.so` traceur
LD_PRELOAD, `vacflow` = `src/probe/vacuum_probe.c` non patché).

| Fichier (`agents/rootfilewrite/`) | Rôle |
| --- | --- |
| `scripts/build.sh` | Construit `sim_rfw`, `trace_fs.so` (traceur open/unlink/access/stat/rename) et `vacflow` (sonde VACUUM non corrompue) |
| `scripts/patch_rfw.py` | Instrumentation labo : désactive `O_TMPFILE` (parité iOS), trace `NBRFW_XOPEN` (unixOpen) et `NBRFW_TEMPNAME` (unixGetTempname) |
| `scripts/trace_fs.c` | Traceur LD_PRELOAD (`open`/`openat`/`unlink`/`access`/`stat`/`rename`) → `*.fs.log` |
| `scripts/sim_rfw.c` | Pilote (copie de `xlog-lab/sim_xlog.c` + `nb_rfw_path[64]`, sonde `NBXLOG_ADDR2`, `NBRFW_SET_TMPDIR`, `NBRFW_SEGV`, VACUUM 2 optionnel) |
| `scripts/gen_ff.py`, `common.py`, `xz_sim_brk.c`, `patch_xlog.py` | Copies/adaptations de `xlog-lab` (montage dynamique 901 o, XZone simulé) |
| `scripts/exp_plain.py` | Flux **non corrompu** : quels fichiers SQLite ouvre/crée/supprime pendant `VACUUM main INTO` |
| `scripts/exp_rfw.py` | Payload corrompu : écrit chaîne + pointeur `sqlite3_temp_directory` (pivot + `OP_SetCookie`) |
| `scripts/static_apple.py` | Faits statiques 27.3 (sections, symboles, xrefs, désassemblages `unixTempFileDir`, `unixGetTempname`, `unixOpen`, table `aSyscall`) |
| `logs/` | `static_apple.txt`, `plain_{base,union,sort}.{out,fs.log}`, `rw1|rw2|rw3|rwctl|rw_h0.{err,out,fs.log}`, `simulated_tmpdir.*`, `default_dir.*` |

Machine : 2 cœurs, 3 Go RAM. `/tmp/nb-sq/sqlite-amalgamation-3540000`, `/tmp/nb-ios-sqlite/out/libsqlite3.dylib`,
`/tmp/nb-ios-venv/bin/python` (capstone 5.0.7 + LIEF) déjà présents.

---

## 2. Flux non corrompu : ce que SQLite ouvre/écrit pendant `VACUUM main INTO` (labo)

Base piégée minimale : vue `pwn` + ligne `sqlite_schema` `CREATE TABLE IF NOT EXISTS pwn AS <SELECT>`
(astuce `src/probe/vacuum_probe.c`), connexion **neuve READONLY**, `VACUUM main INTO 'out'`.
Trace `LD_PRELOAD` (`logs/plain_*.fs.log`) :

| Variante | Fichiers/trace observés | Verdict |
| --- | --- | --- |
| `base` (`SELECT 42`) | `OPEN64 p_base.db flags=0xa0000` (O_RDONLY) ; `OPEN64 o_base.db flags=0xa0042` (O_RDWR\|O_CREAT) fd5 ; `OPEN64 o_base.db-journal flags=0xa0042` fd6 ; open du dossier (fsync) ; `UNLINK o_base.db-journal` ; `rc=0` | source (RO), sortie, **journal** — chemins fixés par l'appelant, pas par l'attaquant |
| `union` (petite table éphémère) | identique à `base` (aucun fichier temp) | la table éphémère reste en mémoire tant que rien ne déborde |
| `sort` (`ORDER BY` sur 120 000 lignes, 120 o) | `base` + `ACCESS /var/tmp mode=3 -> 0` puis `OPEN64 /var/tmp flags=0x490082 mode=0600` (fd7) : **1 fichier temporaire de tri** ; `rc=0` ; sortie = 20 Mo | un SELECT smuggled **peut** faire créer un fichier temporaire par SQLite (sorter) |

- Sous Linux, ce fichier temporaire est ouvert avec `O_TMPFILE` (sans nom) ; sur Darwin il n'y a pas
  d'`O_TMPFILE` : le build patché (`patch_rfw.py` désactive la branche) montre le chemin réel :
  `NBRFW_TEMPNAME /var/tmp/etilqs_…` puis `OPEN64 … flags=0xa00c2 mode=0600` puis
  **`UNLINK …` immédiat** (`logs/default_dir.*`).
- Le **journal** `o_x.db-journal` est ouvert dès la 1re écriture dans `vacuum_db` (création de la
  première table, passe 1), donc **avant** notre SQL ; il est supprimé à la fermeture
  (`sqlite3OsDelete`) ; son contenu est l'en-tête de journal (commentaire upstream : « Only the
  journal header is written »). Son nom est `<zOut>-journal` (chaîne dans le bloc `Pager`, tas).
- `zOut` (chemin de sortie de `VACUUM INTO`) vient de l'instruction `VACUUM main INTO '<chemin>'`
  préparée par `BackupAgent2` (`_sqlite3_db_copy_compact`) ; il est consommé par l'`ATTACH` au tout
  début de `sqlite3RunVacuum`, avant l'exécution du moindre SQL de schéma attaquant.

---

## 3. Écrasement de `sqlite3_temp_directory` par le programme Vdbe corrompu (labo)

Harnais `sim_rfw` (non-PIE, adresses fixes) : `&sqlite3_temp_directory = 0x5385c0`,
scratch `nb_rfw_path = 0x5383c0` (globals du binaire de labo ; équivalent iOS = zone inscriptible
du dsc, p. ex. le trou `__DATA.__bss` proposé par `agents/jop-step2`).

Payload dynamique 901 o (`exp_rfw.py`, montage `gen_ff.py`, framing OK, **16 opcodes** = slots 0–15
sur 21) : 8×`Goto(8)` (trampoline), `SetCookie(P1=2,P2=301,P3=bswap32(scratch−36))` (pivot
`aData` low32), `SetCookie(P2=0..3)` = les 4 dwords de `"/tmp/rfw_chosen\0"`, `SetCookie(P2=128,
P3=bswap32(low32(&scratch)))`, `SetCookie(P2=129, P3=bswap32(high32))`, `Halt(P1=11,P2=2)`.

Trace `logs/rw1.err` (sélection ; mêmes valeurs sur `rw2`, `rw3`) :

```text
NBSETCOOKIE iDb=2 idx=301 val=9c835300 ... aData=0x3edd27e0 ...      (pivot -> aData=0x53839c = scratch-36)
NBSETCOOKIE iDb=2 idx=0   val=2f746d70 ... aData=0x53839c ...        "/tmp"
NBSETCOOKIE iDb=2 idx=1   val=2f726677 ...                           "/rfw"
NBSETCOOKIE iDb=2 idx=2   val=5f63686f ...                           "_cho"
NBSETCOOKIE iDb=2 idx=3   val=73656e00 ...                           "sen\0"
NBSETCOOKIE iDb=2 idx=128 val=c0835300 ...                           low32(0x5383c0)
NBSETCOOKIE iDb=2 idx=129 val=00000000 ...                           high32
NBSEGV sig=11 addr=0x60 rip=0x41dbdb
NBRFW_SEGV tempdirp=0x5385c0 tempdir_after=0x5383c0 scratch="/tmp/rfw_chosen"
```

→ **`sqlite3_temp_directory` vaut bien `&scratch` (`0x5383c0`) et le scratch contient
`/tmp/rfw_chosen`** ; contrôle négatif `rwctl` (trampoline + `Halt` seul) :
`NBRFW_SEGV tempdirp=0x5385c0 tempdir_after=(nil) scratch=""`. **3/3 runs** (`rw1`, `rw2`, `rw3`).

**Limite mesurée** : juste après, le processus **plante** pendant le déroulement du VACUUM :
`btreeParseCell ← sqlite3BtreePayloadSize ← saveCursorKey ← sqlite3VdbeExec ← execSql
(sqlite3RunVacuum)` (addr2line sur `sim_rfw`) — c'est le plantage déjà connu de `arb-write` §5
(page 1 de `vacuum_db` détournée). Même avec `Halt P1=0` (`logs/rw_h0.*`) : même SEGV. Il est donc
**impossible au labo d'enchaîner un 2ᵉ usage de SQLite dans le même processus** après l'écriture
(pas de 2ᵉ VACUUM, pas de `NBRFW_TEMPDIR_AFTER`). Sur iPhone le comportement après le `Halt` est
inconnu (aucun test) ; le crash du labo est un artefact de ce montage.

---

## 4. Effet du pointeur : fichier temporaire dans le dossier choisi, puis `unlink` immédiat

Pour mesurer l'effet de l'état obtenu au §3 sans le crash, `sim_rfw` sait poser le même état au
démarrage (`NBRFW_SET_TMPDIR=/tmp/rfw_chosen` → `sqlite3_temp_directory = nb_rfw_path`) puis faire
un `VACUUM` sur la base à tri (`sortdb.db`, 120 000 lignes, sorter). `logs/simulated_tmpdir.*` :

```text
NBRFW_SET_TMPDIR path=/tmp/rfw_chosen sqlite3_temp_directory=0x5383c0
NBRFW_XOPEN name=(tmp) flags=0x101e pid=…
NBRFW_TEMPNAME /tmp/rfw_chosen/etilqs_30e5727293b70e32 (dir=/tmp/rfw_chosen)
VACUUM main INTO '…/osort120.db': rc=0 extended=0 err=(none)
NBRFW_TEMPDIR_AFTER value=0x5383c0 ptr=/tmp/rfw_chosen
--- trace fs :
ACCESS /tmp/rfw_chosen mode=3 -> 0
ACCESS /tmp/rfw_chosen/etilqs_30e5727293b70e32 mode=0 -> -1
OPEN64 /tmp/rfw_chosen/etilqs_30e5727293b70e32 flags=0xa00c2 mode=0600 -> fd=7
UNLINK /tmp/rfw_chosen/etilqs_30e5727293b70e32 -> 0
dossier /tmp/rfw_chosen après le run : vide
```

Sans le pointeur (`logs/default_dir.*`) : `NBRFW_TEMPNAME /var/tmp/etilqs_4f7c72f2d6cfbb42`, même
suite open → unlink immédiat. Noms différents à chaque run (64 bits aléatoires). **Aucun fichier ne
subsiste, le nom est imposé par SQLite, le contenu est celui du tampon de tri.**

---

## 5. Statique Apple 27.3 (`logs/static_apple.txt`)

- **Symboles** : `_sqlite3_temp_directory` = `0x1eba9a7d8`, `_sqlite3_data_directory` =
  `0x1eba9a7e0` ; section `__common` (`0x1eba9a7d8`, taille `0x10`) dans le segment **`__DATA`**
  (`0x1eba97e00`) — pas `__DATA_CONST` → inscriptible (COW par processus). Valeur initiale 0.
  `sqlite3_data_directory` n'a aucun xref (Windows seulement, comme upstream).
- **Chaînes / options** : `"etilqs_"` `0x19e93aa48`, `"SQLITE_TMPDIR"` `0x19e93b57e`,
  `"TMPDIR"` `0x19e93b58c`, `"temp_store_directory"` `0x19e93d0e1` ; options de compilation :
  `TEMP_STORE=1`, `STMTJRNL_SPILL=131072`, `MAX_ATTACHED=10`, `DEFAULT_LOOKASIDE=1200,40`.
- **Xrefs du global** (4) : setter du PRAGMA `temp_store_directory` `0x19e79e4f4` (libère l'ancien,
  `sqlite3_mprintf` puis `str [0x1eba9a7d8]` à `0x19e79e514`) et getter `0x19e79f318` (fonction
  `0x19e79cd60`) ; helper `0x19e834b30` (fonction `0x19e834af0`) ; **`unixTempFileDir`
  `0x19e834c28`** (`add x8,x8,#0x7d8` à `0x19e834c5c`).
- **`unixTempFileDir` `0x19e834c28`** : lit `[0x1eba9a7d8]` ; si non NULL : `stat` doit dire
  « dossier » (`(st_mode & 0xf000)==0x4000`) et `access(dir, 3)` (W|X) doit réussir, sinon passe
  aux candidats suivants (table de 7 entrées à `0x1edec21a8`, construite par `sqlite3_os_init`
  `0x19e80b3a8` : `getenv("SQLITE_TMPDIR")`, `getenv("TMPDIR")`, puis `/var/tmp`, `/usr/tmp`,
  `/tmp`, `.` — même ordre que la source 3.54).
- **`unixGetTempname` `0x19e8343f0`** : `sqlite3_randomness(8)` → `"%s/etilqs_%llx"` (chaîne
  `etilqs_` chargée à `0x19e834468`), boucle tant que `xAccess(nom)==0` (≤ 11 essais). Nom
  **non choisi**.
- **`unixOpen` `0x19e794bdc`** : chemin temporaire (`zName==0`) → appelle `unixGetTempname` à
  `0x19e794e74` (dans le tampon pile) ; puis, si `flags & SQLITE_OPEN_DELETEONCLOSE` (`w12 =
  flags & 8`, `cbnz w12` à `0x19e795168`) : charge `aSyscall[16].pCurrent` (`unlink`, slot
  `0x1ef3aac20`, `ldr x8,[x8,#0xc28]`) et l'appelle sur le nom temporaire à `0x19e795180` →
  **`unlink` juste après l'`open`** : le fichier temp n'a pas d'existence persistante sur iOS.
- **Table `aSyscall`** (`0x1ef3aaaa0` = `aSyscall[0]`, struct de 24 o : `zName`, `pCurrent`,
  `pDefault`) : 0 `open` (wrapper interne `0x1e8332ec`), 1 `close`, 2 `access`, 3 `getcwd`,
  4 `stat`, 5 `fstat`, 6 `ftruncate`, 7 `fcntl`, 8 `read`, 9 `pread`, 10 `pread64` (NULL),
  11 `write` (wrapper interne `0x1e833368`), 12 `pwrite` (`0x1e833394`), 13 `pwrite64` (NULL),
  14 `fchmod`, 15 `fallocate` (NULL), 16 `unlink`, 17 `openDirectory`, 18 `mkdir`, 19 `rmdir`,
  20 `fchown`, 21 `geteuid`, 22 `mmap`, 23 `munmap`, 24 `mremap` (NULL), 25 `getpagesize`,
  26 `readlink`, 27 `lstat`, 28 `ioctl` (NULL). → `write`/`pwrite` = 3–4 arguments (hors d'atteinte
  des appels signés à 2 arguments de `agents/jop-step2`) ; `open` = 3 arguments dont le 3ᵉ (mode)
  est un résidu (flags `O_CREAT` accepté → fichier vide, mode aléatoire & 0777).

---

## 6. Autres voies instruites (toutes négatives)

1. **`PRAGMA temp_store_directory`** : présent dans le binaire Apple (setter `0x19e79e4f4`), mais
   **pas atteignable** : le texte de schéma smuggled doit être une instruction `CREATE` unique
   (préparée une fois par `execSql`) ; pas de multi-instruction, `PRAGMA` interdit dans un
   SELECT/trigger. L'écriture directe du global (§3) produit le même état.
2. **`Pager.zJournal`** : chaîne allouée dans le bloc `Pager` (`sqlite3PagerOpen`, copie de
   `zFilename` + `-journal`), **tas** ; le fichier journal est ouvert à la 1re écriture de
   `vacuum_db` (avant notre SQL) ; la chaîne n'est relue qu'à la fermeture pour `sqlite3OsDelete`
   → un écrasement de son contenu donnerait au mieux un **`unlink` root d'un chemin choisi**
   (nécessiterait en plus de connaître l'adresse tas de la chaîne, non démontré), **pas une
   écriture**.
3. **`zOut` / chemin de sortie** : consommé par l'`ATTACH` avant tout SQL attaquant ; aucune
   réutilisation ensuite (`sqlite3BtreeGetFilename(pTemp)` sert seulement au paramètre d'URI
   `reserve`). Le fichier de sortie contient le contenu attaquant (la base compactée) mais son
   chemin et son nom sont choisis par `BackupAgent2` (`makeTemporaryFilePath`, dossier
   `MBCKFile-SQLite`).
4. **fds déjà ouverts + syscalls 2 args** : `ftruncate(fd, len)` (tronquer sortie/journal;
   source O_RDONLY → échoue), `fchmod(fd, mode)`, `fstat(fd, buf)` (écrit un `struct stat` connu
   à une adresse choisie), `fchown(fd, uid)` (gid = résidu) → aucun contenu de fichier.
5. **`open(path, flags, mode_résidu)`** (wrapper `posixOpen` = `aSyscall[0]`, signé, copiable) :
   `O_CREAT` → fichier **vide** root (ou `O_TRUNC` → troncature). Sans `write` ensuite (3 args
   indisponibles), pas de contenu ; le fd retourné n'est pas récupérable (le `fn(arg)` de
   `xLog`/`T→F` ne rend pas sa valeur à une 2ᵉ étape).
6. **Divers** : `rename`/`link`/`symlink` absents de `aSyscall` (et du reste de l'univers
   copiable) ; `sqlite_dbpage` (écriture de pages brutes) absent des options de compilation Apple
   (`ENABLE_DBSTAT_VTAB` oui, `ENABLE_DBPAGE_VTAB` non) ; aucune fonction SQL de libsqlite3
   n'écrit de fichier (chargement d'extensions omis : `OMIT_LOAD_EXTENSION`).
7. **`sqlite3_temp_directory` vers un fichier/dossier sensible** : `unixTempFileDir` exige
   `stat` = dossier et `access(W|X)` ; le fichier créé s'appelle `etilqs_<hex>` (aucun nom
   choisi) et est supprimé immédiatement (`unlink` après open, §5) : **aucun dépôt de fichier
   persistant** dans `/private/var/protected/trustd/private` ou ailleurs.

---

## 7. Application à la piste `trustd-private` (`agents/truststore-273`)

- Écrire `/private/var/protected/trustd/private/TrustStore.sqlite3` exigerait : (a) choisir le
  chemin exact, (b) fournir des octets SQLite valides (schéma `tsettings` v2 + ligne `tset`).
  **Aucune des deux** n'est possible avec les primitives actuelles (pas de contenu, pas de nom).
- Un `unlink` root de `TrustStore.sqlite3` (via `_unlink` de l'étape 2 si le chemin est passé) ne
  ferait que **détruire** le magasin (trustd retomberait sur ses ancres intégrées ou échouerait)
  — ce n'est pas une installation d'ancre.
- Conclusion : l'écriture de fichier root reste **le verrou manquant** pour exploiter la classe
  `trustd-private` ; ce n'est pas un contournement de signature ni une exécution de code.

---

## 8. Ce qui changerait le verdict (pistes ouvertes)

1. **Un site d'appel signé à ≥ 3 arguments-valeur** (ou un 2ᵉ appel chaîné exploitant le retour
   d'`open`) donnerait `write(fd, buf, n)` / `pwrite` → écriture de contenu dans un fd
   (fichier créé par `open(O_CREAT)` à chemin choisi). `agents/jop-step2` a scanné et n'en a pas
   trouvé : c'est la voie la plus directe si elle s'ouvre.
2. **Un appel `rename`/`link`** (absent de l'univers) ou `symlink` permettrait d'utiliser un
   fichier existant ; à chercher dans d'autres bibliothèques chargées si l'univers signé
   s'élargit (piste « tables signées des autres dylibs »).
3. **Survivre à l'écriture dans le même processus** (ne pas planter après le `Halt`) : même avec
   cela, le seul fichier créé par `sqlite3_temp_directory` reste un `etilqs_*` aléatoire
   immédiatement supprimé — aucun gain sans autre levier.
4. Rappel : même une écriture de fichier root ne donnerait ni exécution de code ni contournement
   de signature (cf. `agents/chain-ios` §0, `agents/post-root-273`).

---

## 9. Faits / hypothèses / limites

**Faits mesurés (labo, sorties dans `logs/`)**
- Flux non corrompu : fichiers ouverts/supprimés par `VACUUM main INTO` : source (RO), sortie,
  `<out>-journal` (ouvert avant notre SQL, supprimé à la fin), fichier temp de sorter seulement
  dans la variante `ORDER BY` 120k (`plain_*.fs.log`).
- Payload corrompu : 3/3 runs `sqlite3_temp_directory = &scratch`, scratch = `/tmp/rfw_chosen` ;
  contrôle = NULL ; SEGV `btreeParseCell` ensuite (même avec `Halt P1=0`).
- État du pointeur simulé : nom `etilqs_<random>` dans le dossier choisi, `open` puis `unlink`
  immédiat, dossier vide après, `rc=0` ; sans pointeur : `/var/tmp/etilqs_…`.
- Statique : sections, symboles, xrefs, `unixTempFileDir`/`unixGetTempname`/`unixOpen`/`aSyscall`
  conformes aux adresses citées (`static_apple.txt`).

**Hypothèses (non vérifiées)**
- Comportement identique de BackupAgent2 (processus one-shot, `TMPDIR` d'environnement inconnu) ;
  sur iOS `unixTempFileDir` essaierait `sqlite3_temp_directory` puis les variables d'environnement
  puis `/var/tmp`, etc.
- L'écriture du pointeur par le payload dynamique sur iOS suppose `high32(aData) == high32(dsc)`
  et la zone scratch dsc inscriptible (mêmes inconnues que `agents/arb-write`, `jop-step2`).
- Le crash `saveCursorKey` est propre au montage labo (page 1 de `vacuum_db` détournée) ; le
  comportement réel de BackupAgent2 après le `Halt` n'est pas connu.

**Limites**
- XZone simulé mono-thread, binaire `-no-pie` sans PAC ; aucun test iPhone (directive `d367d03`).
- Le « deuxième VACUUM » du §4 n'est pas exécuté dans le même processus que l'écriture corrompue
  (crash oblige) : les deux moitiés sont mesurées séparément.
- Le fichier temp de tri n'a pas été inspecté en contenu (nom aléatoire, supprimé à l'open).
- Aucun essai réel de `open`/`unlink`/`mkdir` de l'étape 2 (déjà statique dans `jop-step2`).
