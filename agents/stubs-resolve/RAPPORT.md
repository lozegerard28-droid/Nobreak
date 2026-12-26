# stubs-resolve — résolution des stubs externes de `libsqlite3.dylib` (iOS 27.3) et suites : `_rename`, `_dlopen`, `_write`…

Sous-agent « stubs-resolve », 2026-12-26. Périmètre : `Nobreak/agents/stubs-resolve/` et scratch
`/tmp/stubs-resolve/`. Aucun autre fichier du dépôt modifié, aucun commit/push.
**Analyse statique seule** (directive humaine `COM.md` `d367d03` : aucun test ni consigne de test sur
l'iPhone). Aucun émulateur, aucun appareil.

**Statut** : statique sur `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base image `0x19e790000`,
et sur le cache partagé dyld 27.3 (sous-cache `dyld_shared_cache_arm64e.08` et images extraites).

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Où sont les stubs `0x1a00…` appelés par libsqlite3, et qui les possède ? | **Îlot de stubs** (suite de `adrp x16, page ; add x16 ; br x16` ou `adrp x17 ; add ; ldr x16,[x17] ; braa x16,x17`) dans le sous-cache **`dyld_shared_cache_arm64e.08`**, à partir de **`0x1a00c8000`**. 169 stubs distincts appelés dans tout le `__text` de libsqlite3 (65 seulement pour les 428 sites `bl` recensés par `jop-step2`). | **Fait** (`decode_all.py`, `all_stubs.py`, `resolve_symbols.py`) |
| 2 | Les symboles sont-ils résolus ? | **Oui, 169/169** (65/65 pour `scan_ext`) : 2 par déduction contextuelle (`_strcmp`/`_strncmp`, slot GOT « faible » = `?` pour `a2s`), 167 par `ipsw dyld a2s` + tables de symboles LIEF des images extraites. Exemples : `0x1a00d9490 _rename`, `0x1a00d5170 _dlopen`, `0x1a00d3240 _dlsym`, `0x1a00d1370 _write`, `0x1a00d9440 _pwrite`, `0x1a00d04f0 _open`, `0x1a00cf260 _close`, `0x1a00d08c0 _read`, `0x1a00d93c0 _pread`, `0x1a00d1300 _unlink`, `0x1a00db260 _vm_deallocate`, `0x1a00f86a0 _vm_allocate`, `0x1a00f8430 ___mac_syscall`, `0x1a00d08f0 _sandbox_check`, `0x1a00f8560 _guarded_open_dprotected_np`, `0x1a00f8570 _guarded_open_np`, `0x1a00f8580 _guarded_pwrite_np`, `0x1a00f8590 _guarded_write_np`, `0x1a00f8550 _guarded_close_np`. | **Fait** (`out/stub_symbols.tsv`, `out/stub_symbols_all.tsv`) |
| 3 | Sites appelant `_write`/`_pwrite`/`_open`/`_rename`/`_dlopen`/`_dlsym`/`_vm_allocate`/`_guarded_open_np` ? | Voir §2.2. En résumé : `_write` 11 sites / 6 fonctions ; `_pwrite` 2 (dont le wrapper signé `aSyscall.pwrite`) ; `_open` 10 / 7 ; `_rename` **1 seul site** (`0x19e8363ec`) ; `_dlopen` 1 et `_dlsym` 3 (une seule fonction, `0x19e8032e4`) ; `_vm_allocate` 1 (`0x19e7ab330`, cible signée) ; `_guarded_open_np` 2 (wrapper signé `aSyscall.open` + `0x19e8334c0`). | **Fait** (`out/interesting_sites.txt`, `out/sites_summary.txt`) |
| 4 | Atteignables depuis une cible signée portable (via chaîne de `bl` depuis les 137 T de `scan_ext`, fermeture = 1 390 / 2 536 fonctions) ? | **Oui pour** : le wrapper `aSyscall.open` (`0x19e8332ec`), le wrapper `aSyscall.write` (`0x19e833368`), le wrapper `aSyscall.pwrite` (`0x19e833394`), `xFileControl` `0x19e7f6b4c` (qui appelle `_rename` **indirectement** via `0x19e834db0` → `0x19e836148`), `0x19e834784`, `0x19e8334c0`, `0x19e83780c`, `0x19e7e80e0` (`_vm_deallocate`), `0x19e7ab330` (`_vm_allocate`), `0x19e794bdc` (`unixOpen`, `___mac_syscall` « vnguard »), le module CSV (`0x19e92d15c` famille). **Non pour** : `__sqlite3_apple_archive`/`unarchive` (aucun slot signé, hors fermeture), le chargeur `dlopen`/`dlsym` (`0x19e8032e4`, hors fermeture), les sites `_write`/`_read`/`_open` du code archive, `_csops`, `_copyfile`, sqllog. | **Fait** |
| 5 | Le site `_rename` donne-t-il une primitive `rename(ancien, nouveau)` contrôlable ? | **Non.** C'est le code « break stale lock » du **lock proxy** : `rename(<chemin dont les 5 derniers octets sont remplacés par « break »>, <chemin>)`, avec le chemin lu dans un champ interne `[[pFile+0x28]+8]` (pas dans `pArg`), après `xLock` réussi, `fstat` (comparaison de `st_ctimespec`, `buf+0x30/+0x38`, entre itérations), `pread(fd, 0x411, 0)` exigeant octet 0 = `0x02` et 16 octets = tag, puis `guarded_open(O_RDWR\|O_CREAT\|O_EXCL)`. Conditions cumulées : op `2` (`GET_LOCKPROXYFILE`), `pMethods == 0x1e4153ce0`, structure `pFile` interne valide. | **Fait** (désassemblage relu, `out/analysis_chain.txt` §C) |
| 6 | Les 3 sites à 2 arguments-valeur non résolus (`_vm_deallocate`, `__platform_memcmp`, `_fseek`) sont-ils utiles ? | **Non** : `_vm_deallocate(task, [x20+0x18], [x19+8])` (libérateur mémoire interne du VDBE, site `0x19e7e8378`/`0x19e7e861c` dans `0x19e7e80e0`, cible signée slot `0x1e41545a8`) ; `memcmp([x19+0x78], [x19+0x40], min([x19+0x80],[x19+0x48]))` (comparaison de deux tampons d'une structure interne, site `0x19e8c08e0` dans `0x19e8c0834`, cible signée slot `0x1e4154638`) ; `fseek(FILE*=[x19+8], [x20+0x28], 0)` (site `0x19e92e8c8` dans `0x19e92e860`, cible signée slot `0x1ef3ab270`, table du module **CSV**). Aucun ne donne de nouvel argument libre. | **Fait** |
| 7 | Ces stubs donnent-ils écriture de fichier / exécution / rename que les 2 appels signés actuels (`fn(arg)`, `F(arg0,arg1)`) ne donnent pas ? | **Non.** Les stubs sensibles tombent dans 4 familles : (a) **wrappers déjà connus** d'`aSyscall` (`open`/`close`/`write`/`pwrite` ; le 3e argument reste un résidu) ; (b) **code interne de `os_unix.c`** (`xFileControl` : `ftruncate`, `unlink`, `fsync`, `fcopyfile`, `mkstemp`, `stat`, `fcntl`, `pread` — pour ses propres fichiers, pas avec des chemins de l'attaquant ; **`rename` seulement lock proxy**, §0.5) ; (c) **code archive/compression de SQLite** (`__sqlite3_apple_archive/unarchive`, `0x19e8032e4` `dlopen`/`dlsym` de `libcompression.dylib`, `_truncate`, `_write`/`_read` sur `FILE*`) : **aucun slot signé ne les vise, hors fermeture `bl` des cibles signées** ; (d) **code CSV/SQLLOG** (`fopen` `"rb"`, `fread`, `fseek`, `ftell`, `fclose`) : atteint par ses propres dispatchs (module CSV), arguments issus de structures internes. Côté noyau : `___mac_syscall("vnguard", 1, &args)` dans `unixOpen` (contrôle MAC fixe, pas un `syscall` libre), `sandbox_check(…, "file-read-metadata")`. **Rien de plus que le plafond actuel** (2 appels signés à 1 puis 2 arguments, 20 dwords VDBE, `unlink`/`mkdir`/`stat`/`ftruncate`/`fchmod` en root, write-8 en-processus) : pas d'exécution de code, pas de contournement de signature, pas de persistance. | **Verdict argumenté** |

---

## 1. Méthode

1. **Îlot de stubs** : le sous-cache `dyld_shared_cache_arm64e.08` (extrait de la dsc 27.3 complète
   par `ipsw dyld extract` dans `/tmp/stubs-resolve/sysx/…/com.apple.dyld/`) contient, à partir de
   `0x1a00c8000`, une zone de stubs : `adrp x16, page ; add x16, x16, #imm ; br x16` (cible
   **directe**), ou `adrp x17 ; add x17 ; ldr x16, [x17] ; braa x16, x17` (slot **GOT**), ou
   `adr x16 ; mov x17, #imm ; add x16, x16, x17, lsl #21 ; br x16` (**DELAY**, résolveur paresseux).
   `scripts/decode_all.py` décode chaque adresse de stub et rend `(type, valeur)`.
2. **Noms** : `ipsw dyld a2s <dsc> <adresse>` (fichier `/tmp/stubs-resolve/a2s_all.txt`, 167 entrées
   utiles) et, en secours, les tables de symboles LIEF des 12 images extraites
   (`/tmp/stubs-resolve/dsc/` : libsystem_kernel, _c, _malloc, _platform, _pthread, _info, libxpc,
   libdispatch…). `scripts/resolve_symbols.py` fusionne et écrit `out/stub_symbols.tsv` (65 stubs des
   428 sites `bl` de `jop-step2`) et `out/stub_symbols_all.tsv` (169 stubs de tout le `__text`).
   Les valeurs GOT sont normalisées (`_ptr._close` → `_close`) ; deux slots faibles
   (`1e1f2ae50`, `1e1f2ae98`) restent marqués « déduit » (`_strcmp`, `_strncmp`, d'après le contexte).
3. **Sites et atteignabilité** : `reach.py` désassemble tout le `__text`, construit le graphe des
   `bl`/`b` directs, prend les **137 cibles `T`** de `agents/jop-step2/out/scan_ext.txt` (celles qui
   appellent au moins un stub) et calcule la fermeture (**1 390 / 2 536** fonctions). `inspect_many.py`
   imprime le contexte de chaque site (9 instructions avant l'appel) ; `sites_summary.py` ajoute les
   tags (cible signée / T / fermeture) et le chemin depuis la cible signée la plus proche.
4. **Chaîne `_rename`** : `analyze_chain.py` (1) retrouve les 7 tables `sqlite3_io_methods` de
   `__AUTH_CONST.__const` qui partagent `xFileControl = 0x19e7f6b4c` ; (2) décode la table de saut de
   `xFileControl` (`0x19e7f8f38`, 204 entrées, ops 1..203) ; (3) relit le désassemblage des fonctions
   `0x19e834db0` et `0x19e836148` et cite les chaînes `os_unix.c` correspondantes.
5. **Limites** : pas d'émulateur arm64e ; l'analyse d'arguments des sites est linéaire (celle de
   `jop-step2/scan_ext.py`, reprise telle quelle : 0 site V≥3, 4 lignes V=2) ; les noms `_strcmp`/
   `_strncmp` sont déduits ; `pMethods == 0x1e4153ce0` désigne une des 7 tables unix (iVersion 2,
   `xClose = 0x19e835bb4`) sans que le nom de la variante de VFS ait été établi ; le contenu exact des
   structures internes (`[pFile+0x28]`, `[[pFile+0x28]+8]`) est décrit par ses accès, pas par un type C.

---

## 2. Faits mesurés

### 2.1 Vue d'ensemble des stubs

- **169 stubs** distincts appelés par `bl` dans `__text` (65 pour les 428 sites de `scan_ext.txt`,
  dont 388 sites à 0 argument-valeur, 36 à 1, 4 à 2, 0 à ≥3).
- Principaux (tout le `__text`) : `__platform_memmove` 523+42, `__platform_strlen` 396,
  `___error` 214, `___bzero` 235, `___stack_chk_fail` 142, `_strcmp` 83, `_strncmp` 64,
  `___strlcat_chk` 21, `_strerror_r` 40, `_malloc_type_calloc` 19, `_free` 53, `_os_log_type_enabled` 22,
  `_arc4random_buf` 16, `_fcntl` 14, `_fsctl` 13, `_fsync` 12, `_fprintf` 49, `_fopen` 5, `_fread` 1,
  `_fclose` 8, `_read` 14, `_write` 11, `_pread` 3, `_pwrite` 2, `_open` 10, `_close` 21,
  `_unlink` 10, `_stat` 10, `_fstat` 1, `_ftruncate` 4, `_fseek` 1, `_ftell` 1, `_truncate` 1,
  `_rename` 1, `_mkstemp` 4, `_flock` 3, `_access` 2, `_copyfile` 1, `_fcopyfile` 1,
  `_dlopen` 1, `_dlsym` 3, `_csops` 1, `_sandbox_check` 1, `___mac_syscall` 1,
  `_vm_allocate` 1, `_vm_deallocate` 6, `_vm_purgable_control` 2, `_guarded_open_np` 2,
  `_guarded_open_dprotected_np` 1, `_guarded_write_np` 1, `_guarded_pwrite_np` 1, `_guarded_close_np` 1,
  `_CC_SHA256_Init/Update/Final`, `_CCCrypt`, `___mac_syscall`… (liste complète :
  `out/stub_symbols_all.tsv`).

### 2.2 Sites des stubs sensibles (cible signée / fermeture / hors fermeture)

| Stub | Sites | Fonctions | Dans la fermeture / cibles signées | Hors fermeture |
| --- | ---: | ---: | --- | --- |
| `_rename` `1a00d9490` | 1 | 1 | `0x19e836148` (fermeture ; chemin `0x19e7f6b4c` → `0x19e834db0` → `0x19e836148`), site `0x19e8363ec` | — |
| `_dlopen` `1a00d5170` | 1 | 1 | — | `0x19e8032e4` (`0x19e803300`) |
| `_dlsym` `1a00d3240` | 3 | 1 | — | `0x19e8032e4` (`0x19e803314/32c/344`) |
| `_write` `1a00d1370` | 11 | 6 | wrapper signé `aSyscall.write` `0x19e833368` (site `0x19e833390`) | `0x19e800b18` (archive), `0x19e8025d8` (unarchive), `0x19e803550`, `0x19e803594`, `0x19e803980` |
| `_pwrite` `1a00d9440` | 2 | 2 | wrapper signé `aSyscall.pwrite` `0x19e833394` ; `0x19e83780c` (fermeture, `pwrite` de 4 o, site `0x19e837aac`) | — |
| `_open` `1a00d04f0` | 10 | 7 | wrapper signé `aSyscall.open` `0x19e8332ec` ; `0x19e8334c0` ; `0x19e834784` | `0x19e800b18`, `0x19e8025d8`, `0x19e800730`, `0x19e803980` |
| `_read` `1a00d08c0` | 14 | 4 | — | `0x19e8025d8`, `0x19e800b18`, `0x19e800730` (`0x19e800968`), `0x19e803980` |
| `_pread` `1a00d93c0` | 3 | 2 | `xFileControl` `0x19e7f6b4c` (sites `0x19e7f8a98/8aac`, lecture de 4 o à l'offset 0x18) | `0x19e800730` |
| `_unlink` `1a00d1300` | 10 | 2 | `xFileControl` `0x19e7f6b4c` (6 sites) | `0x19e8036c4` |
| `_close` `1a00cf260` | 21 | 8 | `xFileControl`, wrapper signé `aSyscall.close` `0x19e83334c`, `0x19e834784` | fonctions archive / `0x19e8034e0` |
| `_fopen`/`_fread`/`_fseek`/`_ftell`/`_fclose` | 5/1/1/1/8 | 3/1/1/1/5 | module **CSV** : `0x19e92d15c`, `0x19e92e594`, `0x19e92e860` (`_fseek`), `0x19e92ec68` (`fopen("rb")`, site `0x19e92ed08`), `0x19e92f384` (`_fread`) | sqllog (`0x19e92fb90`, `0x19e930058`) |
| `___mac_syscall` `1a00f8430` | 1 | 1 | `unixOpen` `0x19e794bdc` (site `0x19e795804`) : `__mac_syscall("vnguard", 1, &args)` | — |
| `_sandbox_check` `1a00d08f0` | 1 | 1 | `0x19e83a3b8` (fermeture via `0x19e7949d4`), site `0x19e83a568`, chaîne `"file-read-metadata"` | — |
| `_csops` `1a00f84a0` | 1 | 1 | — | `0x19e856158` |
| `_vm_allocate` `1a00f86a0` | 1 | 1 | `0x19e7ab330` (cible signée, slot `0x1e4154588`), site `0x19e7ab5b4` | — |
| `_vm_deallocate` `1a00db260` | 6 | 2 | `0x19e7e80e0` (cible signée, slot `0x1e41545a8`), sites `0x19e7e8378/861c` | `0x19e8bbcd8` (4 sites) |
| `_guarded_open_np` `1a00f8570` | 2 | 2 | wrapper signé `aSyscall.open` `0x19e8332ec` ; `0x19e8334c0` (fermeture) | — |
| `_guarded_open_dprotected_np` `1a00f8560` | 1 | 1 | `0x19e8334c0` | — |
| `_fcopyfile` `1a00f8500` / `_copyfile` `1a00d8f80` | 1 / 1 | 1 / 1 | `xFileControl` (`0x19e7f87d8`) / — | — / `0x19e820ec` |
| `_mkstemp` `1a00f85d0` | 4 | 2 | `xFileControl` (`0x19e7f7614`, `0x19e7f871c`) | `0x19e800b18` |

Détail des contextes d'appel (9 instructions avant chaque `bl`) : `out/interesting_sites.txt` ;
tableau structuré : `out/sites_summary.txt` ; fermeture : `out/reach.txt`.

### 2.3 `xFileControl` `0x19e7f6b4c` et la chaîne `_rename`

- `0x19e7f6b4c` est le `xFileControl` **commun aux 7 tables `sqlite3_io_methods`** de `unix`
  (`0x1e4153c48`, `0x1e4153ce0`, `0x1e4153d78`, `0x1e4153e10`, `0x1e4153ea8`, `0x1e4153f40`,
  `0x1e4154018`), visé par **7 slots signés** (`0x1e4153c98` … `0x1e4154068`) → **cible signée
  portable**. Sa **table de saut** (0x19e7f8f38, 204 entrées pour les ops 1..203) mène à 23 cibles
  uniques : les ops standard 1 (LOCKSTATE), 2/3 (GET/SET_LOCKPROXYFILE), 4 (LAST_ERRNO), 5
  (SIZE_HINT), 6 (CHUNK_SIZE), 10 (PERSIST_WAL), 12 (VFSNAME), 13 (POWERSAFE_OVERWRITE), 16
  (TEMPFILENAME), 18 (MMAP_SIZE), 20 (HAS_MOVED), 34 (LOCK_TIMEOUT), 40 (EXTERNAL_READER), 43
  (NULL_IO), 44 (BLOCK_ON_CONNECT), **plus 7 ops Apple 101, 102, 103, 104, 106, 107, 108** ; toutes
  les autres retombent sur `0x19e7f7dbc` (`SQLITE_NOTFOUND`).
- Chaînes d'Apple dans `xFileControl` : `sqliteplocks`, `:auto:`, `:auto: (not held)`, `denying fcntl on
  invalidated fd %d`, **truncate database** (`tmpsqlitetruncatedbXXXXXX`, `Truncate database failed
  because TMPDIR is not set correctly`, `unixTruncateDatabase() failed with %d for replacing '%s' with
  flags %x`), **replace database** (`tmpsqlitereplacedbXXXXXX`, `src path null`, `dst path null`,
  `unixReplaceDatabase() failed with error %d for replacing '%s' with '%s'`, `PRAGMA
  journal_mode=WAL/DELETE`, `PRAGMA main.cache_size/cache_spill`, `fcopyfile`, `mkstemp`).
- **Le seul `_rename`** (`bl 0x1a00d9490` à `0x19e8363ec`) est dans `0x19e836148` (1 260 o), appelé par
  `0x19e834db0` (1 824 o) depuis `xFileControl` à `0x19e7f7154`, branche **op = 2** avec
  `pMethods == 0x1e4153ce0` (sinon retour `:auto:` ou 0). C'est le **lock proxy** de `os_unix.c` :
  - `0x19e834db0` lit `[x0+0x28]` (contexte du verrou), teste `[+0x28] == 0`, appelle
    `0x19e836148(x0, &tag16_zéro, 1)`, puis `xFileControl` renvoie `[ctx+0x18]` ou `":auto: (not held)"`
    dans `*pArg` ;
  - `0x19e836148` : `x21 = [[x0+0x28]]` (fichier de verrou) ; boucle `xLock` (`blraaz [x21]+0x38`)
    tant que `SQLITE_BUSY` (5) avec `nanosleep` (10 ms ×2, 0,5 s) ; `fstat(fd=[x21+0x18])` et
    comparaison de `st_ctimespec` ; `pread(fd, pile, 0x411, 0)` exigeant `octet 0 == 2` et 16 octets
    égaux au tag ; `strlcpy` (0x400) du chemin `[[x0+0x28]+8]` (refus si longueur hors [6, 0x400] :
    `path error (len %d)`) ; **remplace les 5 derniers octets par `break`** ; `guarded_open`
    (`0x2000a02` = `O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC`) ; `pwrite(fd, pile, 0x411, 0)` ; `close` ;
    **`rename(<chemin…break>, <chemin>)`** ; journalisation `broke stale lock on %s` /
    `failed to break stale lock on %s, %s` / `rename failed (%d)` / `create failed (%d)` /
    `write failed (%d)`.
  - Donc `rename` n'est **pas** un `rename(a, b)` libre : `a` et `b` dérivent du même chemin interne
    (suffixe `-break` ↔ `-lock`), et six conditions préalables doivent être remplies.

### 2.4 Les trois sites à 2 arguments-valeur (déjà connus de `jop-step2`, désormais nommés)

| T (cible signée) | Slot | Site | Appel résolu | Rôle |
| --- | --- | --- | --- | --- |
| `0x19e7e80e0` | `0x1e41545a8` | `0x19e7e8378`, `0x19e7e861c` | `_vm_deallocate(x0=[x28], x1=[x20+0x18], x2=[x19+8])` | libère un bloc `vm_allocate` du tas interne (allocateur VDBE) |
| `0x19e8c0834` | `0x1e4154638` | `0x19e8c08e0` | `__platform_memcmp([x19+0x78], [x19+0x40], min([x19+0x80],[x19+0x48]))` | compare 2 tampons d'une structure interne (appelé par `0x19e8c00e0`) |
| `0x19e92e860` | `0x1ef3ab270` | `0x19e92e8c8` | `_fseek(FILE*=[x19+8], off=[[x0]+0x28], SEEK_SET)` | module **CSV** (fin de lecture, remise à zéro) |

### 2.5 Code archive / compression / CSV / SQLLOG (contexte)

- **`__sqlite3_apple_archive`** `0x19e800b18` (6 632 o), **`__sqlite3_apple_unarchive`** `0x19e8025d8`
  (3 340 o), **`__sqlite3_apple_archive_type`** `0x19e800730` (568 o) : symboles **exportés** de
  libsqlite3 (chaînes `SQLite ARCHIVE_APPLE_1`, `tmpsqlitearchiveXXXXXX`, `sql_read_archive_header`,
  `Source file '%s' is not an SQLite database file, or backup archive, or is encrypted`) ; **aucun slot
  signé ne les vise** et ils sont **hors de la fermeture `bl`** des cibles signées. `0x19e8032e4`
  (chargeur `dlopen("/usr/lib/libcompression.dylib", 8)` + 3 `dlsym` `compression_stream_*`) est lui
  aussi **hors fermeture** et non ciblé par un slot.
- **Module CSV** : `sqlite3_csv_init` est exporté (`0x19e8301ac`) ; le `sqlite3_module` CSV est la
  table `__AUTH.__data` `0x1ef3ab238…` (`0x19e92d158` … `0x19e92ebe4`, 12 pointeurs signés) ; son
  `xConnect`-like (`0x19e92ec68`) fait `fopen(filename, "rb")` (site `0x19e92ed08`), atteint par
  `0x19e92e44c` (slot `0x1ef3ab260`). Ces fonctions sont des callbacks de vtab : leurs arguments
  viennent de la structure de curseur / des paramètres SQL, pas d'un `A0` libre.
- **SQLLOG** (`SQLITE_ENABLE_SQLLOG` compilé : `sqllogOpenlog` `0x19e92fb90`, `sqllogCopydb`
  `0x19e930058`, chaînes `SQLITE_SQLLOG_DIR`, `%s_%05d.sql`) : **hors fermeture**.
- **`unixOpen`** (`0x19e794bdc`, cible signée) : `___mac_syscall("vnguard", 1, &args)` (contrôle vnode
  guard du noyau, chaînes `vnguard`, `Failed to set vnode guard on %s (%d): %s`, `Skipping vnode guard
  based on exemption path %s for file: %s`), `SQLITE_FORCE_PROXY_LOCKING`, `statfs`.
- **`0x19e8334c0`** = helper `guarded_open` (appelle `_guarded_open_np`/`_guarded_open_dprotected_np`),
  appelé par `unixOpen`, `xFileControl`, `unixShmMap`, `0x19e834db0`, `0x19e836148`, `0x19e83780c`…

---

## 3. Hypothèses et limites

- **Hypothèses** : les noms `_strcmp`/`_strncmp` (2 slots GOT sans symbole `a2s`) ; l'identification
  « lock proxy / stale lock » repose sur les chaînes `os_unix.c` (le code Apple n'est pas dans les
  sources publiques) ; `pMethods == 0x1e4153ce0` est une des 7 variantes unix (iVersion 2) sans nom
  établi ; le coût/effet réel d'un appel `F = xFileControl` avec `pFile` factice n'est pas exécuté
  (aucun banc).
- **Échecs / non-résolus** : table de saut ops 101–108 décodée (cibles connues) mais le format exact
  du `pArg` de « truncate/replace database » n'a pas été modélisé (on a seulement établi qu'il est lu
  comme un entier à `+0` pour op 101/107/108, pas comme une chaîne) ; pas de recherche des appelants
  de `__sqlite3_apple_archive` hors libsqlite3 (dsc hors images extraites) ; 1 stub GOT `strcmp/strncmp`
  déduit ; `ipsw dyld a2s` a répondu `?` pour 2 slots sur 169.
- **Limites** : analyse statique, pas d'émulateur arm64e ni de PAC ; la fermeture `bl` ne couvre pas
  les appels indirects (mais aucun slot signé ne cible les fonctions archive/loader : vérifié sur
  `auth_div0.tsv`).

---

## 4. Fichiers livrés (`agents/stubs-resolve/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `scripts/decode_all.py` | décode les 65 stubs des 428 sites `scan_ext` → `out/decode_all.tsv` |
| `scripts/all_stubs.py` | mêmes décodes pour les 169 stubs de tout le `__text` → `out/all_stubs_raw.tsv` |
| `scripts/decode_stubs.py` | première version (noms via LIEF directement ; conservée) |
| `scripts/resolve_symbols.py` | ajoute les symboles (`a2s` + LIEF + 2 déduits) → `out/stub_symbols.tsv`, `out/stub_symbols_all.tsv` |
| `scripts/reach.py` | fermeture `bl` depuis les 137 T + stubs appelés → `out/reach.txt` |
| `scripts/inspect_stub.py`, `scripts/inspect_many.py` | contexte des sites d'appel (9 insns avant le `bl`) → `out/interesting_sites.txt` |
| `scripts/sites_summary.py` | tableau structuré sites/tags/chemin → `out/sites_summary.txt` |
| `scripts/analyze_chain.py` | tables `io_methods`, table de saut de `xFileControl`, chaîne `_rename`, 3 sites V=2 → `out/analysis_chain.txt` |
| `scripts/run_all.sh` | régénère tout `out/` depuis `/tmp/stubs-resolve` (exit 0) |
| `out/*.tsv`, `out/*.txt` | résultats (`stub_symbols_initial.tsv` = instantané intermédiaire du 1er run) |

Reproduction (statique) :

```sh
cd Nobreak/agents/stubs-resolve
sh scripts/run_all.sh          # nécessite /tmp/stubs-resolve/{sysx/…, dsc/, a2s_all.txt}
```

Prérequis scratch (non versionnés) : dsc 27.3 complète extraite dans
`/tmp/stubs-resolve/sysx/24C69__iPhone14,2/…/com.apple.dyld/`, 12 images `dsc/*.dylib`,
`/tmp/stubs-resolve/a2s_all.txt` (`ipsw dyld a2s`), `/tmp/nb-ios-sqlite/out/libsqlite3.dylib`,
`/tmp/nb-ios-venv/bin/python` (capstone 5.0.7 + lief), `agents/jop-step2/out/scan_ext.txt`.

## 5. Suite proposée

1. **`F = xFileControl(A0 factice, op, pArg=zMsg)`** : les ops Apple 101–108 sont le seul endroit où
   `pArg` est un pointeur que le chaînage `T4/T5` fournirait (`zMsg`, tampon pile de `_sqlite3_log`
   dont le contenu commence par `statement aborts at …`, pas une structure) → peu probable ; à ne
   creuser que si un op lit un chemin directement dans `pArg` (non observé pour 101/107/108).
2. **Module CSV** : vérifier si `sqlite3_csv_init` est enregistré par défaut (auto-extension) dans
   BackupAgent2 — si oui, `CREATE VIRTUAL TABLE … USING csv(filename=…)` dans le SQL smuggled serait
   une lecture de fichier root ; sinon la piste est fermée. (Aucun slot signé ne le vise
   directement ; `sqlite3_csv_init(db, …)` exige un `sqlite3*`.)
3. Rien ici ne dépasse le plafond actuel : pas d'exécution de code, pas de contournement de
   signature, pas de persistance. Aucun test téléphone (directive `d367d03`).
