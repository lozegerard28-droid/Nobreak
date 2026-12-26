# xfc-scan — `unixFileControl` (0x19e7f6b4c) de `libsqlite3.dylib` iOS 27.3 : 204 ops, 24 cas, chemin `_rename`, SPI « Replacement » et fonctions `apple_archive`

Sous-agent « xfc-scan », 2026-12-26. Périmètre : `Nobreak/agents/xfc-scan/` et scratch
`/tmp/xfc-scan/`. **Analyse statique seule** (directive humaine `COM.md` `d367d03` : aucun test
iPhone, aucune consigne de test). Aucun autre dossier du dépôt modifié, aucun commit/push.

**Statut** : statique sur `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base `0x19e790000`
(outils : `/tmp/nb-ios-venv/bin/python`, capstone 5.0.7 + lief ; amalgame 3.54.0 vanilla
`/tmp/nb-sq/sqlite-amalgamation-3540000/` pour comparer). Aucun émulateur, aucun appareil.

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Combien d'ops `xFileControl` sont traitées, et où ? | Table de saut à **0x19e7f8f38**, 204 entrées (op 1..204) → **24 cas distincts** : **16 ops vanilla** (1,2,3,4,5,6,10,12,13,16,18,20,34,40,43,44) + **8 ops Apple privées** (101,102,103,104,106,107,108,204). **180 ops** → cas par défaut 0x19e7f7dbc (`SQLITE_NOTFOUND` = 0xc). | **Fait** (table décodée, `ops_table.py` vérifie chaque cas) |
| 2 | Ops qui appellent une fonction sensible, ou utilisent `pArg` (x2) comme structure/chaîne, ou changent l'état du fichier ? | **18** : `munmap` (slot échangé) puis `aSyscall.mmap` **à 6 arguments** via 0x19e834538 (`unixMapfile`) ; **43** : `close(fd)` puis fd = −1 ; **2/3** : verrou proxy → 0x19e834db0 → 0x19e836148 → **`open`, `pread`, `pwrite`, `rename`** ; **103** : `pread` d'en-tête puis suppression (0x19e8384b8) ; **101/102** : SPI « Replacement » (`sqlite3_open_v2(zPath)`, `sqlite3_key_v3`, `sqlite3_exec`, `mkstemp "tmpsqlitetruncatedbXXXXXX"`, `ftruncate`, `unlink`) ; **5** : extension du fichier (`fstat` + `seekAndWrite`) ; **40** : `fcntl` F_GETLK/F_SETLK ; **20** : `stat(zPath)` ; **106** : annule une source dispatch sur `[pFile+0xa0]`. Détail §3. | **Fait** (désassemblage relu) ; sémantique exacte de 101/102 partielle (hypothèses §5) |
| 3 | Le chemin `_rename` : quel op, quels arguments ? | **Un seul `bl _rename` dans toute la fonction** : 0x19e8363ec, dans **0x19e836148**, appelé par **0x19e834db0**, appelé par **l'op 2 (GET_LOCKPROXYFILE)** quand `pFile->pMethods == 0x1e4153ce0` (une table `sqlite3_io_methods` « unix » iVersion 2, ≠ la table « unix » 0x1e4153ea8). C'est la création atomique du fichier de **verrou proxy** (verrou « host-exclusive » d'Apple) : `rename(temp = zProxy+"break", dest = zProxy)` où `zProxy = [pInode+8]` ; le contenu écrit avant le rename vient d'un `pread` de 0x411 octets sur le fd `[pInode[0]+0x18]`. `pArg` n'intervient pas dans ce chemin. Voir §4. | **Fait** (désassemblage) ; atteignabilité pratique : §5 |
| 4 | Les fonctions `__sqlite3_apple_archive` / `__sqlite3_apple_unarchive` / `__sqlite3_apple_archive_type` sont-elles appelables par SQL dans BackupAgent2 ? | **Non (aucune trace d'enregistrement SQL)** : exportées (0x19e800b18, 0x19e8025d8, 0x19e800730), **aucun pointeur** vers elles dans les sections de données de libsqlite3, **aucun `bl`/`b`** vers elles, absentes de la table des fonctions natives et des **5 440 slots signés** (`auth_div0.tsv` : 0 ligne). Un appelant externe seulement : `backupd` importe `_sqlite3_apple_archive`/`_sqlite3_apple_unarchive` (rapport `agents/backupd-environment.md` §2, non revérifié ici). Elles ne sont donc **pas** des fonctions SQL (`archive()`/`unarchive()` n'existent pas côté SQL) ; seul un appelant natif (backupd / MobileBackup au restore) les appelle. | **Fait** (statique) ; imports BackupAgent2 non revérifiés (binaire absent du dépôt) |
| 5 | Ce que l'op donne à la chaîne actuelle | `xFileControl` **est** une cible signée (7 slots : 0x1e4153c98, 0x1e4153d30, 0x1e4153dc8, 0x1e4153e60, 0x1e4153ef8, 0x1e4153f90, 0x1e4154068 → 0x19e7f6b4c, auth=1 clé IA div=0). Via `T→F`, on l'appelle `F(A0, op)` avec `x0 = A0` (fausse `unixFile` en scratch), `w1 = op` choisi, **`x2 = pArg = zMsg`** (tampon pile de `_sqlite3_log`, texte fixe au début). Les ops simples (écriture de drapeaux dans `A0`, `close`, `stat`, bit d'état) passent ; les ops qui lisent `pArg` comme structure (18 taille, 101 drapeaux, 102 `sqlite3*`, 103 `u32`+pointeur, 40) lisent du texte ASCII → échec ou crash ; **aucune ne donne d'écriture de fichier root avec contenu choisi** ni d'exécution de code (§6). Nouveauté : l'op 18 atteint un **appel `mmap` à 6 arguments** (mais `PROT_READ`, `MAP_SHARED`, `offset=0` fixes, taille bornée, fd = `[pFile+0x18]`). | **Fait** + hypothèses §5/§6 |

---

## 1. Méthode et artefacts

- Binaire : `/tmp/nb-ios-sqlite/out/libsqlite3.dylib` (sha256 ci-dessus). Scripts :
  `scripts/common.py` (charge `agents/jop-step2/scripts/lib.py` : Image, function starts, exports ;
  noms de stubs `agents/stubs-resolve/out/stub_symbols_all.tsv`), `scripts/step1_switch.py`
  (table de saut), `scripts/step2_cfg.py` (désassemblage annoté `out/xfc_disasm.txt` : 2 299
  instructions, tous les appels et chaînes ; `out/ops_to_cases.txt`), `scripts/dis_func.py`
  (désassemblage annoté d'une fonction), `scripts/ops_table.py` (table curatée des 24 ops,
  **vérifie que chaque adresse de cas == cible de la table de saut**), `scripts/run_all.sh`
  (rejoue tout, `run_all OK`).
- Lecture de la table de saut : prologue 0x19e7f6bac : `mov w24,#0xc ; sub w16,w1,#1 ;
  cmp w16,#0xcb ; b.hi default` → index 0..0xcb (204 entrées) ; `adrp 0x19e7f8000 + 0xf38` =
  0x19e7f8f38 ; `ldrsw x16,[x17,x16,lsl#2]` ; cible = `0x19e7f6bd4 + offset`.
- 7 tables `sqlite3_io_methods` « unix » (pas 0x98) portent 0x19e7f6b4c à +0x50 (`xFileControl`) :
  bases 0x1e4153c48 (iVersion 3), **0x1e4153ce0 (iVersion 2)**, 0x1e4153d78 (1), 0x1e4153e10 (1),
  0x1e4153ea8 (3, xClose = 0x19e7eb618 = T de `jop-step2`), 0x1e4153f28, 0x1e4154018 (1).
  Les 7 slots sont dans `agents/universe2/out/auth_div0.tsv` (lignes ~4137-4143).

---

## 2. Faits : prologue, validation, « fd invalidé »

- Prologue (0x19e7f6b4c) : `x19 = x0` ; canari pile ; lit la valeur globale `[0x1e0158968]`.
  Si `x0 == 0` ou `[x0] == 0` ou `[[x0]+0x10] != 0x19e79660c` (`unixRead`, comparé après
  `paciza`) → **dispatch générique** 0x19e7f6bac (w24 = 0xc initial, puis saut par la table).
  Sinon (vraie `unixFile` de la table « unix ») → 0x19e7f6c04 : op 106 → dispatch générique ;
  `[pFile+0x80] > 3` → dispatch générique ; sinon `[pFile+0xa8] == 0` → 0x19e7f7128 (teste
  `[pFile+0x40]` puis `[[pFile+0x40]]+0xa8`) ; si le fd est marqué « invalidé » :
  - op 101 avec `pArg != 0` et bit 7 de `*pArg` levé → 0x19e7f71b8 (mémorise `[pFile+0xa0]`,
    le met à 0, entre dans le corps de l'op 101) ;
  - **toute autre op** → journal `'denying fcntl on invalidated fd %d'` (0x19e93a9e3) avec
    `rc = 0x1b0a` et retour 0x1b0a.
- Le dispatch générique (0x19e7f6bac) est donc atteignable avec un **faux `unixFile`** en
  mettant `[A0] = 0` (pMethods NULL) ou un faux `pMethods` dont `+0x10 ≠ 0x19e79660c`.
- Sortie commune 0x19e7f7dbc : canari, retour `w24` (0 = `SQLITE_OK`, 0xc = `SQLITE_NOTFOUND`,
  1, 5, 0x1a, 0x15, 0x70a, 0xf0a, 0x1b0a, 0xc0ee… selon les cas). 0x19e7f7db8 = retour 0.

---

## 3. Les 24 ops traitées (table complète : `out/ops_table.tsv`)

Colonnes : op ; cas ; famille ; `pArg` (x2) ; résumé.

| op | cas | famille | `pArg` | effet (fait, désassemblage) |
| ---: | --- | --- | --- | --- |
| 1 | 0x19e7f6edc | LOCKSTATE | sortie int | `*(int*)pArg = [pFile+0x1c]` (eFileLock) |
| 2 | 0x19e7f6be0 | GET_LOCKPROXYFILE | sortie char* | si `pMethods == 0x1e4153ce0` : **0x19e834db0(pFile)** puis `*pArg = [pInode+0x18]` ou `':auto: (not held)'` ; sinon `*pArg = 0` |
| 3 | 0x19e7f6be0 (branche `w1!=2`) | SET_LOCKPROXYFILE | entrée char* | compare `*pArg` à `":auto:"` puis à `[pInode+0x18]` (strncmp 0x400) ; si différent et eFileLock == 0 → **queue 0x19e8354d0(pFile, pArg)** (copie le nom : malloc + memmove, `statfs`) ; sinon 5 |
| 4 | 0x19e7f6fc0 | LAST_ERRNO | sortie int | `*pArg = [pFile+0x20]` |
| 5 | 0x19e7f6fd0 | SIZE_HINT | entrée i64 | `*(u64*)pArg → [pFile+0x90]` ; si `[pFile+0x48] ≥ 1` : `fstat(fd=[pFile+0x18])` (slot 0x1ef3aab20) puis 0x19e833a00 (`seekAndWrite`, chaîne `'seekAndWrite: updated file size hint from %lld to actual size %lld'`) / 0x19e834538 : étend le fichier |
| 6 | 0x19e7f6e78 | CHUNK_SIZE | entrée int | `[pFile+0x48] = *(u32*)pArg` |
| 10 | 0x19e7f6f48 | PERSIST_WAL | entrée/sortie int | bit 2 de `[pFile+0x1e]` (négatif = lecture) |
| 12 | 0x19e7f6f68 | VFSNAME | sortie char* | `*pArg = sqlite3_mprintf("%s", pVfs->zName)` ; `pVfs = [pFile+8]`, `zName = [pVfs+0x18]` |
| 13 | 0x19e7f7080 | POWERSAFE_OVERWRITE | entrée/sortie int | bit 4 de `[pFile+0x1e]` |
| 16 | 0x19e7f7038 | TEMPFILENAME | sortie char* | `sqlite3_malloc(mxPathname)` (0x19e807130) ; 0x19e8343f0 : `sqlite3_snprintf("%s/etilqs_%llx%c", …)` (dossier `sqlite3_temp_directory`) ; `*pArg = tampon` |
| 18 | 0x19e7f6d84 | MMAP_SIZE | entrée/sortie i64 | `*(i64*)pArg` borné par `[0x1edec2330]` → `[pFile+0x60]` ; `*pArg = ancienne` ; si `[pFile+0x68] != 0` : **slot `munmap` 0x1ef3aacd0([pFile+0x68],[pFile+0x58])** ; puis **queue 0x19e834538(pFile, −1)** : `fstat(fd=[pFile+0x18])` → `aSyscall.mmap(0, len, 1, 1, fd, 0)` (§4.1) |
| 20 | 0x19e7f6e88 | HAS_MOVED | sortie int | `stat([pFile+0x38] = zPath, &st)` (slot 0x1ef3aab08) ; `*pArg = ([st+8] != [[pFile+0x10]+8])` |
| 34 | 0x19e7f6e48 | LOCK_TIMEOUT | entrée/sortie int | `[pFile+0x84] = min(*(u32*)pArg, 0x7fffffff)` ; `*pArg = ancienne` |
| 40 | 0x19e7f6cb8 | EXTERNAL_READER | sortie int | `*pArg = 0` ; si `[pFile+0x40] != 0` : `fcntl(fd, 0x5c = F_GETLK, flock*)` puis `fcntl(fd, 7 = F_SETLK, flock*)` (slot 0x1ef3aab50) ; `*pArg = (l_type != 2)` |
| 43 | 0x19e7f6f90 | NULL_IO | ignoré | **`close([pFile+0x18])`** (slot 0x1ef3aaac0) puis `[pFile+0x18] = −1` |
| 44 | 0x19e7f6fb0 | BLOCK_ON_CONNECT | entrée int | `[pFile+0x88] = *(u32*)pArg` |
| 101 | 0x19e7f70e0 | Apple « Replacement SPI » (opération) | entrée u32 | lit `*(u32*)pArg` (bits 0-6, bit 0, bit 7) ; 0x19e834c28 (chemin dossier temp : `confstr`) ; 0x19e8371e8(pFile, drapeaux, &out) : **`sqlite3_open_v2(zPath=[pFile+0x38], flags|6, zVfsName=[pVfs+0x18])`**, `sqlite3_key_v3(db,"",[pFile+0xb8],[pFile+0xb0])` si clé, `BEGIN EXCLUSIVE` / `PRAGMA main.journal_mode` / `COMMIT` / `sqlite3_file_control` ; branches : `mkstemp "tmpsqlitetruncatedbXXXXXX"`, `pragma page_size=1024`, `pragma auto_vacuum=0`, `pragma journal_mode=wal`, `lseek`, `ftruncate`, `unlink` `-wal`/`-journal` (§4.2) |
| 102 | 0x19e7f70a0 | Apple « Replacement SPI » (clé) | entrée pointeur | exige `pArg != 0` ; 0x19e80659c(pArg) valide un pointeur `sqlite3*` (journal `'API call with %s database connection pointer'`, cas `unopened`/`NULL`/`invalid`) ; compare la clé `[pFile+0xb0]` octets à `[pFile+0xb8]` (memcmp) ; sinon journal `'Replacement SPI only supports encrypted databases when keys match'`, retour 0xc0ee |
| 103 | 0x19e7f6c54 | Apple (en-tête / réparation) | entrée u32 + pointeur | `w1 = *(u32*)pArg`, 2e argument = `pArg+4` ; **queue 0x19e834784(pFile, w1, pArg+4)** : `pread([pFile+0x18], 0x64)` teste l'en-tête `'SQLite format 3'` ; si en-tête ok → 0x19e8384b8(…) ; sinon rc 0x1a ; écrit un statut dans `*out` |
| 104 | 0x19e7f6e6c | Apple (répertoire) | ignoré | 0x19e834af0(pFile) (vérifications `access`, journal `' is not a directory'`, os_log) ; retourne 0xc (`SQLITE_NOTFOUND`) |
| 106 | 0x19e7f70f0 | Apple (surveillance fd) | ignoré | si pFile est unix et `[pFile+0x80] ≤ 3` : **0x19e832ff8(pFile+0xa0)** (`dispatch_source_cancel_and_wait`) ; sinon retourne 1 (`SQLITE_ERROR`) |
| 107 | 0x19e7f6ca8 | Apple (longueur de clé) | entrée int | `[pFile+0xb0] = *(u32*)pArg` |
| 108 | 0x19e7f6e3c | Apple (pointeur de clé) | entrée pointeur | `[pFile+0xb8] = pArg` |
| 204 | 0x19e7f6d70 | Apple (bit d'état) | sortie int | `*pArg = bit 8 de [pFile+0x1e]` |

Les **180 autres ops** (7..9, 11, 14, 15, 17, 19, 21..33, 35..39, 41, 42, 45..100, 105, 109..203)
vont au défaut 0x19e7f7dbc avec `w24 = 0xc` (`SQLITE_NOTFOUND`). Remarque : contrairement à
l'amalgame 3.54.0 (qui traite 31/32/33 `*_ATOMIC_WRITE` et 45 `FILESTAT`), Apple 27.3 ne les
traite pas (absents de la table).

---

## 4. Détail des chemins sensibles

### 4.1 Op 18 → `aSyscall.mmap` à 6 arguments (0x19e834538, « unixMapfile »)

`0x19e834538(pFile, nByte)` (fait, désassemblage `out/f_19e834538.txt`) :
- `[pFile+0x4c] > 0` → retour 0. Si `nByte < 0` (bit 63) → `fstat([pFile+0x18], &st)` puis
  `nByte = st.st_size` (champ `[sp+0x90]`).
- `x20 = min(nByte, [pFile+0x60])` ; si `x20 == [pFile+0x50]` → retour 0.
- `x21 = [pFile+0x18]` (fd), `x22 = [pFile+0x68]` (ancien `pMapRegion`), `x24 = [pFile+0x58]`.
- Si `x22 != 0` : `munmap` partiel puis re-`mmap` à `x22 + (x20 & ~(pagesize−1))`.
- Si `x22 == 0` (0x19e8346d0) : **`aSyscall.mmap(0, x20, 1, 1, x21, 0)`** (slot 0x1ef3aacb8),
  soit `PROT_READ | MAP_SHARED`, offset 0, fd = `[pFile+0x18]`, taille `x20`.
- Si le retour ≠ −1 : `[pFile+0x68] = ptr`, `[pFile+0x50] = [pFile+0x60] = x20` ; si −1 :
  journal `'os_unix.c:%d: (%d) %s(%s) - %s'` avec `"mmap"`.
- L'op 18 fait d'abord `munmap([pFile+0x68],[pFile+0x58])` via le **slot échangé 0x1ef3aacd0**
  (le même que `jop-step2` échange contre `F`) si `[pFile+0x68] != 0`, puis appelle 0x19e834538.
- **Conséquence** : la chaîne dispose maintenant d'un **site `mmap` à 6 arguments** (valeur,
  taille, prot, flags, fd, offset) mais `prot=1` et `flags=1` sont **en dur** dans le code (pas
  des champs de `pFile`), `offset=0`, et la taille vient de `min(fstat(fd).st_size,
  [pFile+0x60])` (ou de `[pFile+0x60]` fixé par l'op 18 via `pArg`). Seuls `fd` et la taille
  sont influenceables. Pas de `MAP_FIXED`, pas de `PROT_EXEC`, pas d'écriture.

### 4.2 Ops 101/102 : « Replacement SPI » (Apple privé) et chiffrement SQLite

- Chiffrements : `libsqlite3.dylib` 27.3 exporte `_sqlite3_key_v3` 0x19e83100c, `_sqlite3_key`,
  `_sqlite3_key_v2`, `_sqlite3_rekey*` (fork Apple avec chiffrement de base, type SQLCipher).
- Ops 107/108 stockent dans la fausse `unixFile` la longueur (`+0xb0`) et le pointeur (`+0xb8`)
  de la clé ; 102 vérifie la clé contre celle d'un `sqlite3*` (`pArg`) ; 101 est l'opération
  (« SPI de remplacement ») : elle ouvre `zPath` (`[pFile+0x38]`) via `sqlite3_open_v2` avec
  `flags = [pFile+0x7c] | 6` et le nom de VFS `[pVfs+0x18]`, applique la clé, pose des hooks
  dans la structure `sqlite3` (0x19e8371e8), puis exécute selon les branches
  `BEGIN EXCLUSIVE`, `PRAGMA journal_mode`, `COMMIT`, `pragma page_size=1024`,
  `pragma auto_vacuum=0`, `pragma journal_mode=wal`, `BEGIN DEFERRED`, `PRAGMA schema_version`,
  `sqlite3_file_control(db,"main",…)`, `lseek`, `ftruncate` sur `-journal`/`-wal`, `unlink`.
- **Hypothèse** (non prouvée) : ces ops servent à MobileBackup (remplacement/compaction d'une
  base, éventuellement chiffrée) — le message « Replacement SPI only supports encrypted
  databases when keys match » et la présence de `__sqlite3_db_copy_compact` chez backupd
  vont dans ce sens. La chaîne complète des cas 101/102 n'a pas été épuisée (≈ 700
  instructions) ; seules les parties citées ont été relues.

### 4.3 Ops 2/3 et le verrou proxy : le seul `_rename`

- **0x19e834db0(pFile)** (appelé par l'op 2, `out/f_19e834db0.txt`) : `pInode = [pFile+0x28]`,
  `proxyFile = [pInode]`, `zProxy = [pInode+8]`, drapeau `[pInode+0x28]`, compteur retries
  `[pInode+0x2c]`. Appelle **0x19e836148(pFile, &id16, 1)** deux fois, construit un chemin
  `confstr(_CS_DARWIN_USER_TEMP_DIR) + "/sqliteplocks/" + SHA256(...) hex + "-" + basename`
  (≈ 0x19e834f58-0x19e8351a0 : `confstr` 0x10001, `"sqliteplocks"`, accès 0x1ef3aaad8, SHA-256
  `CC_SHA256_Init/Update/Final`, `strrchr`), `futimes`, `write` du slot 0x19e7e1160 + `fsync`.
- **0x19e836148(pFile, x1=id16*, w2=1)** (`out/f_19e836148.txt`) :
  1. boucle : `xLock(proxyFile, 1)` (via `[proxyFile]->[+0x38]`) ; attend `SQLITE_BUSY` (5),
     incrémente `[pInode+0x2c]`, compare `fstat(proxy fd)` (ino/taille) entre tentatives,
     `nanosleep` ;
  2. retry == 2 : `pread(fd, buf 0x411, 0)` (slot 0x1ef3aab80), vérifie `len ≥ 0x12`,
     `buf[0] == 2`, UUID 16 octets `buf+1` == `*x1` ; sinon journal
     `'ERROR: sqlite database is locked because it is in use by another host …'` ;
  3. retry == 3 : `zPath = [pInode+8]` → `strlcpy` (max 0x400) + `"break"` →
     **`open("…break", 0x20000a02|0x9000000, …)`** via 0x19e8334c0 → `pread(fd=[pInode[0]+0x18],
     buf 0x411)` → **`pwrite(fd, buf, len, 0)`** sur le nouveau fichier → **`rename("…break",
     zPath)` à 0x19e8363ec** ; en cas d'échec : `unlink` + `close` ; journaux
     `'path error (len %d)'`, `'read error (len %d)'`, `'write failed (%d)'`,
     `'rename failed (%d)'`.
- **Pourquoi c'est le seul rename** : le désassemblage complet de 0x19e7f6b4c (2 299
  instructions) ne contient qu'un `bl #0x1a00d9490` (`_rename`) — celui-ci (0x19e8363ec). Les
  fonctions 0x19e834db0/0x19e836148/0x19e8354d0/0x19e834784 **ne sont pas des cibles signées**
  (0 ligne dans `auth_div0.tsv`) : on ne les atteint que par l'op 2/3.
- **Ce qu'il faudrait pour s'en servir** : un faux `pFile` (A0) → `[A0] = 0x1e4153ce0` (pour que
  l'op 2 entre dans la branche proxy) → `[A0+0x28]` = fausse structure `pInode` en scratch →
  `[pInode]` = faux `unixFile` « proxy » dont `[+0x18]` est un fd, `[+0x38]` un pointeur de
  table `io_methods` valide (`xLock` à +0x38), `[pInode+8]` = chaîne `zProxy` ; il faut en
  outre que `xLock` renvoie 5 trois fois de suite, que `fstat`/`pread` sur les fd choisis
  réussissent, que `open("…break", O_RDWR|O_CREAT|O_EXCL…)` réussisse. C'est une chaîne
  d'objets factices lourde, et le contenu du fichier renommé est **celui lu sur un fd**
  (`buf 0x411`), pas une donnée choisie. **Pas une écriture de fichier root à contenu choisi.**

### 4.4 Fonctions `apple_archive` (réponse à la question 4)

- `__sqlite3_apple_archive_type` 0x19e800730 : `open(path)` + `pread(0x64)` sur un chemin
  fourni en argument, lit l'en-tête (`'SQLite format 3'`, `'SQLite ARCHIVE_APPLE_1'` sinon
  chiffré) ; journaux `"open('%s') failed with errno %d"`, `"pread('%s') failed returning %ld
  bytes with errno %d"`, `"sql_read_archive_header('%s') failed with errno %d"`.
- `__sqlite3_apple_archive` 0x19e800b18 : appelle `archive_type`, `sqlite3_open_v2`, gère
  `"%s-wal"`, `"%s-journal"`, `stat`, `fprintf("sqlite3_open_v2 open failed with %d")`,
  `"Source file '%s' is not an SQLite database file, or is encrypted.  Type is %d"`,
  `"Unknown operation type %ld"`, `"Compression method %ld not currently supported for
  operationType %ld"`, et charge paresseusement `libcompression.dylib` (`dlopen`
  "/usr/lib/libcompression.dylib", `dlsym` `compression_stream_init/process/destroy` à
  0x19e8032e4, function pointers stockés à 0x1eba98e0/0xe8/0xf0).
- `__sqlite3_apple_unarchive` 0x19e8025d8 : `"%s-wal"`, `"%s-journal"`, `truncate`, `__pipe`,
  `dispatch_queue_create("decompressor")`, `read`, `fcntl`, `mkstemp
  "tmpsqlitearchiveXXXXXX"` (0x19e803404), etc.
- **Aucun xref interne** : pas de pointeur (mot brut ou mot signé) vers ces 3 adresses dans les
  sections de données de libsqlite3 (seules les entrées du trie d'exports en `__LINKEDIT`),
  aucun `bl`/`b` (scan linéaire de `__text` + capstone détail), absentes des 5 440 slots
  signés. Pas d'entrée dans une table de fonctions natives ⇒ **pas de fonction SQL**.
- Seul appelant connu : `backupd` (import `_sqlite3_apple_archive`/`_sqlite3_apple_unarchive`,
  cf. `agents/backupd-environment.md` §2 ; non revérifié ici). `agents/apple-353` note que
  `_sqlite3_apple_unarchive` exécuterait le SQL de schéma via `sqlite3_exec` au restore : ce
  n'est atteignable que par un appelant natif, pas par notre VDF/VACUUM.

---

## 5. Ce que la chaîne actuelle peut réellement donner avec `xFileControl`

Forme d'appel disponible (`agents/jop-step2`, `agents/chain2-lab`) : `F(arg0, arg1)` avec
`arg0 = [A0+0x68]` (64 bits), `arg1 = [A0+0x58]` (64 bits, `w1 =` bas 32 bits), **`x2 = zMsg`**
(tampon pile `_sqlite3_log`, 0x1400 o, texte `'statement aborts at %d: %s; [<début SQL>]…'`,
écrit par `sqlite3VdbeLogAbort` ; cf. `agents/fsroot2`). Avec `F = 0x19e7f6b4c` :

- `A0` est une zone scratch connue et inscriptible (20 dwords + write-8) : `[A0] = 0` suffit à
  entrer dans le dispatch générique ; les champs `[A0+0x18]` (fd), `[A0+0x38]` (zPath),
  `[A0+8]` (pVfs), `[A0+0x1e]` (drapeaux), `[A0+0x60]`, `[A0+0x68]`, `[A0+0x58]`, `[A0+0x28]`
  (pInode), `[A0+0x7c]`, `[A0+0xb0]`, `[A0+0xb8]` sont choisis par nous.
- **`pArg` = zMsg n'est pas façonnable** : son début est du texte fixe. C'est le verrou de
  toutes les ops riches.
- Ops utilisables telles quelles (sans `pArg` valide ou avec un simple entier) :
  - 43 `NULL_IO` : `close(fd)` + `fd = −1` (déjà connu comme `close` à 1 arg) ;
  - 20 `HAS_MOVED` : `stat(zPath choisi, &st)` → écrit dans zMsg (ino comparaison) ;
  - 1/4/34/204 : écrivent dans le tampon zMsg (sans effet utile) ; 6/10/13/44/107/108 :
    modifient `A0` (notre propre mémoire) ;
  - 12/16 : `sqlite3_mprintf`/`sqlite3_malloc` d'une chaîne (pVfs) et stockent le pointeur
    dans zMsg (allocation perdue) ;
  - 18 : le chemin `*(i64*)pArg = "statemen"` (énorme) → borné par `[0x1edec2330]` ; écrit
    `[A0+0x60]`, `munmap([A0+0x68],[A0+0x58])` si non nul, puis **0x19e834538(A0, −1)** :
    `fstat(fd)` → `mmap(0, min(st_size, [A0+0x60]), PROT_READ, MAP_SHARED, fd, 0)` — mappe un
    fd existant en lecture, stocke le pointeur dans `[A0+0x68]` ; **pas de lecture/exfiltration**
    ensuite dans le même VACUUM ;
  - 2 : exige `[A0] == 0x1e4153ce0` et tout le graphe proxy (faux pInode, faux proxyFile, fd,
    xLock…) → **non réaliste** avec ~20 dwords ; de plus le rename ne donne qu'un contenu
    recopié d'un fd.
- Ops inutilisables via `pArg = zMsg` : 40 (lit `[pFile+0x40]` → chaîne d'objets), 101
  (drapeaux `0x74617473` = `"stat"`, puis `0x19e834c28()` + `sqlite3_open_v2(zPath, …)` avec
  `pVfs`/`zPath` factices : **la seule piste sérieuse** — voir §6), 102 (`pArg` doit être un
  `sqlite3*` valide), 103 (`w1 = 0x74617473` puis `x1 = 0x74617473` passé comme pointeur à
  0x19e8384b8 → crash).
- Limite d'ordonnancement : 1 appel `F(arg0,arg1)` par VACUUM (ou 2 × write-8 via `chain2-lab`
  route B ; ou 1 write-8 + 1 `fn(arg)` 1 argument via route A — dans ce dernier cas `w1 =
  bas(&pile)`, pas l'op).

---

## 6. Faits / hypothèses / échecs / limites

**Faits (statique, relus)** : table de saut 204 entrées à 0x19e7f8f38 (24 cas, 180 défauts) ;
0x19e7f6b4c = `xFileControl` des 7 tables `io_methods` « unix » (slot +0x50) ; prologue et
garde « invalidated fd » (journal 0x19e93a9e3, rc 0x1b0a) ; table des 24 ops §3 ; un seul
`_rename` (0x19e8363ec) dans 0x19e836148 via 0x19e834db0 ← op 2 avec `pMethods == 0x1e4153ce0` ;
`rename(zProxy+"break", zProxy)` ; `aSyscall.mmap(0, len, 1, 1, fd, 0)` à 0x19e8346d0 dans
0x19e834538 (appelé par l'op 18) ; `close(fd)` + `fd=−1` (op 43) ; op 103 → 0x19e834784
(`pread` 0x64, test `'SQLite format 3'`) ; ops 101/102 = « Replacement SPI » (chaînes
0x19e93aa06, 0x19e93aebc `tmpsqlitetruncatedbXXXXXX`, `sqlite3_key_v3`, `pragma …`) ;
`__sqlite3_apple_archive*` exportées sans xref interne ni slot signé ; `_sqlite3_key_v3` et
`__sqlite3_db_copy_compact` exportés.

**Hypothèses (non vérifiées)** : 0x1e4153ce0 = table `io_methods` du VFS « unix-afp »/proxy
(iVersion 2 ; non identifiée par son nom, les pointeurs vers les tables et les noms `unix*`
n'ont pas été retrouvés par simple balayage des mots chaînés dans les données) ; sémantique
exacte des branches 101/102 (partiellement lue) ; `backupd` appelle `apple_archive` au
backup/restore (d'après le rapport d'environnement, binaire non réanalysé ici).

**Échecs / négatifs** : `pArg` non contrôlable (zMsg) ⇒ aucune op riche atteignable
proprement ; pas de `write`/`pwrite`/`rename`/`link`/`unlink` à chemins choisis par op ;
pas d'op qui écrive une chaîne dans un fichier ; `mmap` sans `PROT_EXEC`/`MAP_FIXED` ;
`0x19e834c28` (dossier temp) non détaillé au-delà de ses appels (`malloc`, `confstr`, `free`).

**Limites** : pas d'émulateur arm64e (le comportement réel de `xLock`/`fcntl` sur fd choisis
n'est pas simulé) ; lecture statique sans exécution ; `__sqlite3_apple_archive*` non
désassemblées en entier (seuls appels/chaînes listés).

---

## 7. Fichiers livrés et reproduction

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `scripts/common.py` | accès binaire, stubs, mots signés |
| `scripts/step1_switch.py` | table de saut → `out/switch_table.txt` |
| `scripts/step2_cfg.py` | désassemblage annoté → `out/xfc_disasm.txt`, `out/ops_to_cases.txt` |
| `scripts/dis_func.py` | désassemblage d'une fonction (appels + chaînes) |
| `scripts/ops_table.py` | table des 24 ops, recoupée avec la table de saut → `out/ops_table.tsv` |
| `scripts/run_all.sh` | rejoue tout (`run_all OK`) |
| `out/` | sorties (`xfc_disasm.txt`, `ops_table.tsv`, `f_*.txt`, `switch_table.txt`, …) |

```sh
cd Nobreak/agents/xfc-scan && sh scripts/run_all.sh   # PY=/tmp/nb-ios-venv/bin/python par défaut
```
