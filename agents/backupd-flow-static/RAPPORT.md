# backupd-flow-static — flux de compaction SQLite dans `BackupAgent2` (iOS 27.3 / 24C69) : chemins, sort du fichier produit, réouverture SQLite, échecs et reprise

Sous-agent « backupd-flow-static » (vague 20), 2026-12-26. Périmètre :
`Nobreak/agents/backupd-flow-static/` et scratch `/tmp/backupd-flow-static/`.
**Analyse statique seule** (directive humaine `COM.md` `d367d03` : aucun test iPhone, aucune consigne
de test). Aucun autre dossier du dépôt modifié, aucun commit/push.

**Statut** : statique sur `/usr/libexec/BackupAgent2` d'iOS 27.3 (24C69), 1 168 944 octets, base
image `0x100000000` (`Nobreak/../lab/plists/24C69__iPhone14,2/usr/libexec/BackupAgent2`), avec
capstone 5.0.7 + LIEF (`/tmp/nb-ios-venv/bin/python`) et la carte de fixups
`ipsw macho info <binaire> --fixups` (9 379 lignes). Complète `agents/backupd-profile.md` (écrit
pour `backupd`, l'agent iCloud) avec le **flux réellement exécuté par `BackupAgent2`** (sauvegarde
locale, processus one-shot root), au niveau des fonctions qui appellent la compaction.

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | D'où viennent `path` (source) et `toPath` (destination) ? | `path` = `[MBFile absolutePath]` = `rootPath` du domaine (+ montage du snapshot) + `relativePath` (chemin scanné sur l'appareil). `toPath` = **`MBTemporaryPath()`** (0x10001eafc) : `mkdtemp("/private/var/tmp/backupd-XXXXXXXXXXXXXXX")` (0x10001ec8c, paresseux, global 0x100104770) puis `mktemp("/private/var/tmp/backupd-XXXX/XXXXXXXXXXXXXXX")` (bloc 0x10001edac). **Aucune entrée de l'hôte** : pas de `../` possible ; les 15+15 caractères sont aléatoires. | **Fait** (désassemblage) |
| 2 | Que fait-on du fichier produit après `_sqlite3_db_copy_compact` ? | `compactSQLiteDatabaseAtPath:toPath:error:` (0x100075e4c) : `lstat(toPath)`, **`lchown(toPath, uid/gid de la source)`**, **`lchmod(toPath, mode de la source)`**, copie de la classe de protection (`getWithPathFSR:` / `setWithPathFSR:`), `sqlite3_close(db)`, `removeJournalsForSQLiteFileAtPath:toPath`, retour 1. L'appelant (`fileHandleWithPath:flags:mode:error:` 0x10001d898) passe `toPath` aux plugins (`backingUpSQLiteFileCopyAtPath:temporaryPath:`), **puis rouvre `toPath` en lecture** (`_fileHandleWithPath:flags:0x100:mode:0:error:`), l'enveloppe dans un `MBSQLiteFileHandle` (original + copie) et le rend dans un `MBBackupFileHandle`. | **Fait** |
| 3 | Y a-t-il une **deuxième ouverture SQLite** du fichier produit dans le même processus ? | **Oui, une seule, conditionnelle** : `-[MBiTunesStorePlugin backingUpSQLiteFileCopyAtPath:temporaryPath:]` (0x1000839e4) — si et seulement si `path == "/var/mobile/Library/com.apple.itunesstored/kvs.sqlitedb"` : `sqlite3_open_v2(temporaryPath, &db, 2 /*READWRITE*/, 0)` puis `sqlite3_exec(db, "delete from kvs_value where domain not in ('com.apple.itunesstored', 'com.apple.mobile.iTunes.store'); vacuum;", 0,0,0)` puis `sqlite3_close(db)` (ni rc ni erreur testés). Aucune autre réouverture SQLite ni deuxième compaction du fichier produit. | **Fait** |
| 4 | En cas d'échec de compaction ? | `compactSQLiteDatabaseAtPath:toPath:error:` supprime `toPath` et ses journaux (`removeJournalsForSQLiteFileAtPath:toPath` + `removeSQLiteFileAtPath:toPath`) ; `_compactSQLiteDatabaseAtPath:file:error:` (0x10001d6bc) tire un **nouveau** `MBTemporaryPath()` et appelle **`copySQLiteFileAtPath:toPath:error:`** (0x100076884). Si la copie échoue aussi → `nil` → `fileHandleWithPath` log `"Failed to compact/copy SQLite database at %@ (%@): %@"`, marque la base (`_markDatabaseWithSQLiteCompactionFailure:error:` 0x100011488 : `kMBNotUploadedDatabaseIndexFlag`), renvoie une `MBError` code 9 → `openWithPath:flags:mode:` (0x10000cc58) renvoie `-1` avec `errno`. | **Fait** |
| 5 | Reprise / retry dans le même processus ? | Mécanisme de retry du script de sauvegarde : `_shouldRetry` (0x10001cab8 : domaines modifiés non vide **et** `retryCount == 0`) → `_retry` (0x10001cb24 : `retryCount += 1`, `setInt:forName:`, log `"Retrying backup (attempt %lu of %d, modified domains: {%@})"`, nouveau `MBDriveScript`). **`isFinalRetry` = `retryCount == 1`** (0x10001cb08) : quand c'est le dernier essai, `fileHandleWithPath` **saute toute détection SQLite/compaction** (0x10001da7c → 0x10001daa4). Donc au plus **1 nouvel essai, sans compaction**. Après un crash (SIGSEGV), aucun retry : le processus est one-shot (`--oneshot`). | **Fait** |
| 6 | Où et quand le fichier produit est-il supprimé ? | À la fermeture du `MBSQLiteFileHandle` : `closeWithError:` (0x10007840c) ferme la copie, puis appelle `+[MBSQLiteFileHandle removeSQLiteFileAtPath:[copie path] error:]` (0x100077e5c → `NSFileManager removeItemAtPath:`) → **le fichier temporaire est supprimé à la fermeture du handle**. Les dossiers `backupd-*` sous `/private/var/tmp` sont nettoyés par `-[MBPersona(Helpers) _removeTemporaryDirectories]` (0x1000546e0, préfixe `"backupd-"`) / `removeTemporaryDirectoriesForAllPersonae` (0x10005495c) ; **aucun appelant direct trouvé dans BackupAgent2** (méthodes publiques de `MBPersona`). | **Fait** |
| 7 | Conséquence pour la chaîne CVE-2026-145459 | Le crash (SIGSEGV dans `sqlite3VdbeHalt`) tue le processus **pendant** `_sqlite3_db_copy_compact` : ni le plugin, ni le fallback, ni la suppression ne s'exécutent. Le fichier de sortie partiel reste dans `/private/var/tmp/backupd-<aléa>/<aléa>` (répertoire 0700 root, nom aléatoire), jusqu'au nettoyage persona. **Si un payload se terminait proprement**, le plugin rouvrirait la copie en **écriture** pour `kvs.sqlitedb` seulement et lancerait `delete …; vacuum;` : second point d'exécution SQL potentiel (schéma forgé de la copie à vérifier au labo). | **Fait + hypothèse** |

---

## 1. Chaîne d'appel vérifiée (numérotation)

```
MBOpenWithEngine (helper C 0x10000b9e4, passé en option par -mapOptions: 0x10000b7fc à 0x10000b8f8)
  └─ -[<classe writer> openWithPath:flags:mode:]                       0x10000cc58
       │   (echec : log "Failed to open %@: %@", errno = errnoForError:, retour -1)
       ├─ -[MBDriveBackupEngine fileHandleWithPath:flags:mode:error:]   0x10001d898
       │    ├─ -[MBDriveBackupEngine _fileHandleWithPath:flags:mode:error:]  0x10001d5e4  (handle original ; chiffre si engine.encrypted)
       │    ├─ isFinalRetry (0x10001da78) / lstat SF_DATALESS (0x10006f1f8) 0x10001da90
       │    ├─ +[MBSQLiteFileHandle isSQLiteFileHandle:result:error:]   stub 0x10009b9e0 @ 0x10001db90
       │    ├─ -[MBDriveBackupEngine _compactSQLiteDatabaseAtPath:file:error:]  0x10001d6bc
       │    │    ├─ MBTemporaryPath()                                   0x10001eafc  @ 0x10001d78c
       │    │    ├─ +[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]  0x100075e4c @ 0x10001d7bc
       │    │    │     ├─ sqlite3_open_v2(src, &db, 1 READONLY, 0)      0x100076220
       │    │    │     ├─ removeAllSQLiteFilesAtPath:toPath              0x100076358
       │    │    │     ├─ _sqlite3_db_copy_compact(toPath, db, 0)       0x100076368 (retry BUSY 0x1000764d8)
       │    │    │     ├─ lstat / lchown / lchmod / protection class     0x10007657c / 0x1000765ac / 0x1000765f0 / 0x100076744
       │    │    │     ├─ sqlite3_close(db)                              0x100076028
       │    │    │     └─ removeJournalsForSQLiteFileAtPath:toPath       0x1000760b8
       │    │    └─ (si echec) MBTemporaryPath() + copySQLiteFileAtPath:toPath:error:  0x100076884 @ 0x10001d80c
       │    ├─ [x24 != nil] plugins : -[MBiTunesStorePlugin backingUpSQLiteFileCopyAtPath:temporaryPath:]  0x1000839e4 (stub via helper 0x10002d7e8)
       │    │        └─ si path == /var/mobile/Library/com.apple.itunesstored/kvs.sqlitedb :
       │    │             sqlite3_open_v2(toPath, &db, 2 READWRITE) 0x100083aa8
       │    │             sqlite3_exec(db, "delete from kvs_value where domain not in ('…','…'); vacuum;") 0x100083afc
       │    │             sqlite3_close(db) 0x100083b04
       │    ├─ [echec plugin] closeWithError: + removeItemAtPath:toPath (0x10001dc7c) + erreur -> nil
       │    ├─ -[MBDriveBackupEngine _fileHandleWithPath:flags:0x100:mode:0:error:] (toPath, lecture) 0x10001de78
       │    ├─ +[MBSQLiteFileHandle SQLiteFileHandleWithOriginalFileHandle:copiedFileHandle:]  0x1000781bc @ 0x10001debc
       │    └─ -[MBBackupFileHandle initWithEngine:fileHandle:file:]    0x10009a980 @ 0x10001db14
       └─ _addFile:                                                     0x10000cc94
```

- `_compactSQLiteDatabaseAtPath:file:error:` a **un seul appelant** (via stub 0x100094de0) :
  `fileHandleWithPath:flags:mode:error:` à 0x10001dbc4. Vérifié par scan de tous les `bl`
  (`out/flow_callers3.txt`).
- `compactSQLiteDatabaseAtPath:toPath:error:` (0x100075e4c) a **un seul appelant** (via stub
  0x100097ca0) : `_compactSQLiteDatabaseAtPath:file:error:` à 0x10001d7bc.
- `fileHandleWithPath:flags:mode:error:` (stub 0x10009cc80 : `0x100099c80`) n'est appelé que par
  `openWithPath:flags:mode:` (0x10000cc58) à 0x10000cc84.
- `openWithPath:flags:mode:` n'a qu'un appelant : le helper C 0x10000b9e4 (0x10000ba3c), dont
  l'adresse est placée dans le dictionnaire d'options de `-mapOptions:` (0x10000b7fc → 0x10000b8f8,
  à côté de `initWithFileHandleFactory:`) : c'est la fabrique de descripteurs de lecture des
  fichiers à envoyer.
- Dans `fileHandleWithPath`, `x19` = `path`, `x25` = `MBFile`, `x26` = engine, `x27` = handle
  original, `x24` = chemin temporaire (`toPath`). Le contrôle `isSQLiteFileHandle` n'est fait que
  si `!isFinalRetry && !SF_DATALESS(path)` (0x10001da74–0x10001da9c).

---

## 2. Chemins (question 1)

### 2.1 `toPath` = `MBTemporaryPath()` — 0x10001eafc

- `0x10001eafc` : fonction C `NSString *MBTemporaryPath(void)` (chaîne d'assertion
  `"NSString *MBTemporaryPath(void)"` à 0x1000acaa0, `__assert_rtn` à 0x10001ec10).
- Elle appelle `0x10001ed68` (initialisation paresseuse : `dispatch_once` → `0x10001ec8c`) puis
  `dispatch_sync` sur une file série avec le bloc `0x10001edac`.
- `0x10001ec8c` : `mkdtemp("/private/var/tmp/backupd-XXXXXXXXXXXXXXX")` (chaîne à 0x1000ac97b),
  résultat `strdup` dans le global `0x100104770` ; erreurs : `"Unable to create
  /private/var/tmp/backupd-XXXXXXXXXX directory (mkdtemp)"` / `"(strdup)"`. **Le dossier est créé
  par `mkdtemp` (mode 0700), une seule fois par processus, sous `/private/var/tmp`**.
- Bloc `0x10001edac` : `snprintf(buf, 0x401, "%s/XXXXXXXXXXXXXXX", global)` (format à 0x1000aca74),
  `mktemp(buf)` (0x10001edfc) → `NSString` → retourné par `MBTemporaryPath()` ; en cas d'échec,
  log `"mktemp failed: %{errno}d"`. `mktemp(3)` ne crée pas le fichier (nom réservé).
- Résultat : **`/private/var/tmp/backupd-<15 aléatoires>/<15 aléatoires>`**, nom non choisi,
  non prévisible, sans entrée utilisateur.
- Appelants de `MBTemporaryPath()` (scan `out/flow_callers.txt`) : `_compactSQLiteDatabaseAtPath:file:error:`
  (0x10001d78c et 0x10001d7d8), `_resumeAfterFailureUploading` (0x100012850), `manifestDBWithDrive:…`
  (0x100039124), `_extractWithManifest:…` (0x10005c238), `initWithBatchSize:` (0x10007a210).

### 2.2 `path` = `[MBFile absolutePath]`

- `-[MBFile absolutePath]` (0x10004b210) : `[domain rootPath]` (+ ajustement montage snapshot
  0x10006d0f8 si `snapshotPath` non nul) puis `stringByAppendingPathComponent: relativePath`
  (ivars +0x88 domaine, +0x98 relativePath, +0xa0 snapshotPath). Le `relativePath` vient du
  scanner de l'appareil (`MBFileScanner`), pas de l'hôte.
- Le seul chemin comparé en dur dans tout le flux SQLite est la chaîne
  `"/var/mobile/Library/com.apple.itunesstored/kvs.sqlitedb"` (0x1000ee020) dans
  `MBiTunesStorePlugin`. Un chemin contenant `../` n'est pas fabriqué ici.

---

## 3. `+[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]` — 0x100075e4c (détail)

1. `x22 = error` doit être non nul (sinon assertion 0x100076880). `stat(src)` (0x100075eec) ; en
   échec : `posixErrorWithPath:format:` `"stat failed at %@: %{errno}d"` → erreur.
2. Branche d'erreur (0x100075f98→0x1000760b8) : log `"Failed to compact SQLite database at %@: %@"`,
   `*error = …`, puis `removeJournalsForSQLiteFileAtPath:toPath` (stub 0x10009dea0) et
   `removeSQLiteFileAtPath:toPath` (stub 0x10009e000 = `+[MBSQLiteFileHandle
   removeSQLiteFileAtPath:error:]` 0x100077e5c → `NSFileManager removeItemAtPath:`) → **efface le
   fichier de sortie et ses journaux**, retourne 0.
3. Succès : log `"Compacting SQLite database at %@ to %@ (%lld bytes)"` (os_log type 1) ;
   `sqlite3_open_v2(src, &db, 1 /*SQLITE_OPEN_READONLY*/, NULL)` (0x100076220) ; en échec :
   `errorWithCode:path:format:` avec `sqlite3_errmsg(db)`.
4. `removeAllSQLiteFilesAtPath:toPath` (0x100076358) puis `_sqlite3_db_copy_compact(toPath, db, 0)`
   (0x100076368) — c'est le `VACUUM "main" INTO '<toPath>'` de `libsqlite3`.
5. Si rc != 0 :
   - rc == 5 (`SQLITE_BUSY`) et durée écoulée < 1,0 s : log `"Waiting for busy SQLite database at
     %@"`, `[NSThread sleepForTimeInterval:…]` (constante 0x1000a7000+0x450), de nouveau
     `removeAllSQLiteFilesAtPath:toPath`, de nouveau `_sqlite3_db_copy_compact` (0x1000764d8), boucle
     tant que rc == 5 et < 1 s ;
   - rc == 14 ou autre : `MBError` codes 11/13/100 (0x1000765c8, 0x100076630) ;
   - puis erreur → branche 2 (suppression de `toPath`).
6. Si rc == 0 : log `"Created compacted SQLite file from %@ to %@"` (os_log type 2) ;
   `lstat(toPath)` (0x10007657c) ; si type VREG : `lchown(toPath, st_uid, st_gid de la source)` puis
   `lchmod(toPath, st_mode de la source)` (0x1000765ac, 0x1000765f0) — **le fichier temporaire
   prend le propriétaire et les droits de la base source** ; `getWithPathFSR:error:` puis
   `setWithPathFSR:value:error:` (classe de protection, 0x10007669c, 0x100076744) ; log
   `"Finished compacting SQLite database at %@ in %0.3fs (%lld bytes)"` ;
   `sqlite3_close(db)` (0x100076028) ; `removeJournalsForSQLiteFileAtPath:toPath` (0x1000760b8) ;
   retour 1.
7. Pas d'autre PRAGMA (`journal_mode`, `user_version`) dans cette fonction de BackupAgent2.

---

## 4. Réouverture SQLite du fichier produit — `MBiTunesStorePlugin` (question 3)

`-[MBiTunesStorePlugin backingUpSQLiteFileCopyAtPath:temporaryPath:]` — 0x1000839e4 (seul IMP de ce
sélecteur ; classe identifiée par les chaînes voisines `MBiTunesStorePlugin`,
`com.apple.itunesstored`, `com.apple.itunesstored.token`).

```
x19 = arg1 (path)          x20 = arg2 (temporaryPath)
if (![x19 isEqualToString:@"/var/mobile/Library/com.apple.itunesstored/kvs.sqlitedb"]) return nil;
log "Deleting unneeded domains from %@"
sqlite3_open_v2([x20 fileSystemRepresentation], &db, 2 /*SQLITE_OPEN_READWRITE*/, NULL)   // 0x100083aa8
sql = [NSString stringWithFormat:@"delete from kvs_value where domain not in ('%@', '%@'); vacuum;",
                                   @"com.apple.itunesstored", @"com.apple.mobile.iTunes.store"];
sqlite3_exec(db, [sql UTF8String], 0, 0, 0)       // 0x100083afc — rc non testé
sqlite3_close(db)                                 // 0x100083b04
return nil
```

- Chaînes (CFConstantString, décodées via fixups + rebase `0x100000000 + low32`) :
  - 0x1000ee020 : `"/var/mobile/Library/com.apple.itunesstored/kvs.sqlitedb"` (55 o)
  - 0x1000ee040 : `"delete from kvs_value where domain not in ('%@', '%@'); vacuum;"` (63 o)
  - 0x1000ee060 : `"com.apple.itunesstored"` ; 0x1000ede20 : `"com.apple.mobile.iTunes.store"`
- Appel : dans `fileHandleWithPath`, `[settingsContext plugins]` → `objectEnumerator` → helper
  0x10002d7e8 (bloc 0x10002d858 → `performSelector:withObject:withObject:` sur chaque plugin) avec
  les arguments `(path, toPath)` (0x10001dc20–0x10001dc3c) ; le résultat non nul = erreur → le
  `toPath` est supprimé (`removeItemAtPath:`, 0x10001dc7c) et le handle renvoyé est `nil`.
- **C'est la seule deuxième ouverture SQLite du fichier produit dans le processus** : dans tout
  `BackupAgent2`, `sqlite3_open_v2` (stub 0x1000947bc) n'a que 5 sites d'appel —
  `calculateFreeListRatioForDatabase:outRatio:error:` (0x100075a60), `compactSQLiteDatabaseAtPath:toPath:error:`
  (0x100076220, source READONLY), `copySQLiteFileAtPath:toPath:timeout:error:` (0x100076dd4, 0x100076e9c,
  source) et `backingUpSQLiteFileCopyAtPath:temporaryPath:` (0x100083aa8, **copie READWRITE**).
  `sqlite3_exec` (stub 0x10009476c) a **un seul site d'appel dans tout le binaire** : 0x100083afc
  (ce même plugin). Les autres manipulations de `toPath` sont des ouvertures de fichier brutes :
  `_fileHandleWithPath:flags:0x100:mode:0:error:` à 0x10001de78 (lecture) — pas de `sqlite3_open`
  ni de `isSQLiteFileHandle` dessus.

---

## 5. Échec, fallback et reprise (questions 4–5)

- `-[MBDriveBackupEngine _compactSQLiteDatabaseAtPath:file:error:]` 0x10001d6bc :
  1. `[sqliteErrorInjector errorIfMatches:file.relativePath]` (0x10001d708) — injection d'erreur de
     test.
  2. `[engine isDeviceTransferEngine]` (0x10001d778) : si vrai → pas de compaction (`x25 = nil`).
  3. `toPath1 = MBTemporaryPath()` ; `compactSQLiteDatabaseAtPath:toPath1:error:` (x26 = succès).
  4. Si succès → retourne `toPath1` (x22 = x25).
  5. Si échec → `toPath2 = MBTemporaryPath()` (0x10001d7d8) ; `copySQLiteFileAtPath:toPath:error:`
     (stub 0x1000980a0 → 0x100076884 → 0x10007688c) ; succès → retourne `toPath2` ; sinon retourne
     `nil` (x22 = 0) et `*error` rempli.
- `fileHandleWithPath` sur `nil` (0x10001dd2c) : `closeWithError:` du handle original, log
  `"Failed to compact/copy SQLite database at %@ (%@): %@"` (0x10001dda4), puis
  `_markDatabaseWithSQLiteCompactionFailure:error:` (stub 0x100095780 → 0x100011488) :
  `[file fileID]` → `setFlags:mask:forFileID:` (drapeau `kMBNotUploadedDatabaseIndexFlag`),
  `addObject:[file domain]` ; log `"Failed to set kMBNotUploadedDatabaseIndexFlag for %@:%@: %@"` en
  cas d'échec. Puis `MBError` code 9 (0x10001de3c, `errorWithCode:path:format:`), retour `nil`.
- `openWithPath:flags:mode:` (0x10000cc58) sur `nil` : log `"Failed to open %@: %@"`, `errno =
  errnoForError:`, retour `-1`. C'est le callback de lecture de fichier (fabrique d'options
  `mapOptions:`), donc l'erreur remonte à l'ÉCRITURE du fichier dans la sauvegarde.
- `hasCorruptSQLiteDBs` (0x10000329c) est consulté par `_resume` (0x1000119d8, sites 0x1000121e0 et
  0x100012208) et `_shouldRestoreContentWithFile:quiet:` (0x100029bc8) : le drapeau posé ci-dessus
  est relu lors d'une reprise (`_resumeAfterFailureUploading` 0x10001260c, qui appelle aussi
  `MBTemporaryPath()` à 0x100012850).
- Retry : `_backupAfterPreflight` (0x100010820) : `_prepareForUpload` → `_upload` →
  `_shouldRetry` (0x100010868) → `_retry` (0x100010874) → `_scan` … ; `_upload` (0x100018c40)
  consulte aussi `_shouldRetry` (0x100018dac).
  - `_shouldRetry` (0x10001cab8) : `[self.<set domaines modifiés> count] != 0` **et**
    `retryCount == 0` (ivar lue à `self+[0x100101780]`).
  - `isFinalRetry` (0x10001cb08) : `retryCount == 1`.
  - `_retry` (0x10001cb24) : `retryCount += 1` (0x10001cb64), `setInt:forName:` (0x10001cb8c), log
    `"Retrying backup (attempt %lu of %d, modified domains: {%@})"`, nouveau `MBDriveScript`
    (`initWithScript:delegate:` 0x10001cd1c), `removeAllContainers` (0x10001cd6c) …
  - Dans `fileHandleWithPath` (0x10001da74) : `[engine isFinalRetry]` vrai → saut direct à
    0x10001daa4 (**aucune** détection SQLite ni compaction sur le dernier essai).
- `BackupAgent2` est lancé `--lockdown --oneshot -v` (plist `com.apple.mobilebackup2`) : **un
  processus par session de sauvegarde** ; une mort du processus (SIGSEGV dans `VdbeHalt`) n'est
  suivie d'aucune reprise dans le même processus ; le prochain essai est une nouvelle session.

---

## 6. Nettoyage des fichiers temporaires (question 4/6)

- `MBSQLiteFileHandle closeWithError:` 0x10007840c : `[copiedFileHandle closeWithError:]` (ivar
  +0xac0), `[super closeWithError:]`, puis `[self fileHandle]` → `[path]` →
  `+[MBSQLiteFileHandle removeSQLiteFileAtPath:path error:]` (0x10007849c). `removeSQLiteFileAtPath:error:`
  (0x100077e5c) = `[[NSFileManager defaultManager] removeItemAtPath:path error:]`. → **la copie
  temporaire est supprimée à la fermeture du handle SQLite** (en fonctionnement normal).
- `+[MBSQLiteFileHandle removeAllSQLiteFilesAtPath:]` (0x100078154) : `removeJournalsForSQLiteFileAtPath:`
  + `removeSQLiteFileAtPath:` (appelé avant chaque `db_copy_compact` sur `toPath`).
- `removeJournalsForSQLiteFileAtPath:error:` (0x100077f10) : `NSFileManager removeItemAtPath:` sur
  les variantes journaux (`-journal`, `-wal`, `-shm`) du chemin.
- Dossier `backupd-*` : `-[MBPersona(Helpers) _removeTemporaryDirectories]` (0x1000546e0, catégorie
  `MBPersona` : méthodes voisines `index`, `allPersonae`, `removeBackupSnapshotsForAllPersonae`,
  `removeTemporaryDirectoriesForAllPersonae`) énumère le dossier tmp du point de montage du volume
  et supprime (`removeItemAtPath:`) les entrées dont le nom commence par `"backupd-"` (constante
  CFString 0x1000ead40, `hasPrefix:` à 0x1000547d4) ; log `"Removing temporary directory at
  %{public}@"`. `removeTemporaryDirectoriesForAllPersonae` (0x10005495c) boucle sur les personae.
  **Aucun appelant (bl direct ni stub objc) dans BackupAgent2** : ces méthodes sont publiques sur
  `MBPersona` et appelées depuis l'extérieur (autre processus/framework) ou via un selector non
  résolu statiquement ; je ne peux pas dire ici à quel moment elles tournent.

---

## 7. Ce que ça change pour la chaîne (faits + hypothèses)

**Faits**
- Le seul fichier écrit par la compaction de BackupAgent2 est
  `/private/var/tmp/backupd-<aléa>/<aléa>` (répertoire root 0700 créé par `mkdtemp`), puis il prend
  l'uid/gid/mode de la base source (`lchown`/`lchmod`) et la classe de protection de la source.
- Après un `VACUUM INTO` réussi, la copie est : (a) remise aux plugins (`MBiTunesStorePlugin` la
  rouvre en **READWRITE** et exécute `delete from kvs_value …; vacuum;` **si** `path ==
  /var/mobile/Library/com.apple.itunesstored/kvs.sqlitedb`), (b) rouverte en lecture brute
  (`_fileHandleWithPath:flags:0x100:`), (c) enveloppée (`MBSQLiteFileHandle` original+copie,
  `MBBackupFileHandle`) et relue pour l'envoi, (d) supprimée à la fermeture du handle.
- En cas d'échec : sortie effacée, nouvel essai par copie simple (`copySQLiteFileAtPath`), puis
  `kMBNotUploadedDatabaseIndexFlag` et erreur code 9 ; au plus un retry du script, qui **saute** la
  compaction SQLite (`isFinalRetry`).
- Le crash de notre payload (SIGSEGV dans `sqlite3VdbeHalt`) survient **dans**
  `_sqlite3_db_copy_compact` : rien de ce qui précède (plugin, fallback, fermeture, suppression,
  retry) ne s'exécute ; le fichier partiel reste dans le dossier `backupd-<aléa>` jusqu'à
  nettoyage par `MBPersona`.

**Hypothèses (à tester au labo, pas fait ici)**
- Si un payload se termine **sans crash** (VDBE rc=0 puis `sqlite3VdbeReset` → `xSqllog` ; Halt
  sans crash), le `VACUUM INTO` finit, la copie est refermée et `_sqlite3_db_copy_compact` revient
  0 → le plugin `MBiTunesStorePlugin` rouvre alors la copie en **écriture** et exécute
  `delete …; vacuum;` → **second point d'exécution SQL dans le même processus** (connexion neuve,
  READWRITE, sans `defensive`), à condition que le schéma de la copie (`sqlite_schema`) porte
  encore la ligne forgée après `VACUUM` (les lignes `type='table'/'view'` copiées par VACUUM : à
  vérifier sur 3.54.0). Cela ne concernerait que la base `kvs.sqlitedb` (chemin exact exigé) ; pour
  toute autre base, la copie n'est rouverte qu'en lecture brute (pas de parsing SQLite).
- Le nom aléatoire du dossier/fichier temporaire et le `mktemp` ne permettent pas de viser un chemin
  précis ; `lchown`/`lchmod` depuis la source donnent au fichier temporaire le propriétaire de la
  source (ex. mobile) dans un dossier root 0700.

---

## 8. Limites / non vérifié

- Statique uniquement (pas de labo, pas d'appareil) ; analyse du seul `BackupAgent2` 24C69 (la
  version 27.3.1 a en plus le filtre `MBShouldCompactFileAtRelativePath` déjà décrit dans
  `backupd-profile.md` §4 ; non réanalysée ici).
- Le nom de la classe du writer qui expose `openWithPath:flags:mode:` (0x10000cc58) et celui de la
  méthode contenant `_removeTemporaryDirectories` (catégorie `MBPersona(Helpers)`) n'ont pas été
  résolus par la table de classes (seulement par les méthodes voisines / chaînes d'assertion).
- Les appelants de `MBTemporaryPath` hors flux de compaction (`manifestDBWithDrive:…`,
  `_extractWithManifest:…`, `initWithBatchSize:`, `_resumeAfterFailureUploading`) n'ont pas été
  détaillés.
- Le sort du fichier partiel après un crash (reste jusqu'à quand) dépend d'un nettoyage externe non
  tracé ; pas de test.
- Le comportement de `VACUUM INTO` sur la ligne `sqlite_schema` forgée (schéma de la copie) est une
  question de laboratoire, hors périmètre statique.

---

## 9. Reproduction

```sh
cd Nobreak/agents/backupd-flow-static
sh run_all.sh          # ~10 s : 3 scans + assertions, "run_all OK", exit 0
```

- `scripts/scan.py` : une passe sur les 2 459 fonctions (`FunctionStarts`) ; appelants (`bl`) des
  fonctions clés et des stubs objc → `out/flow_callers.txt`, `out/methods_all.txt`.
- `scripts/scan2.py` : 2e passe (appelants par fonction, résolution de stubs/GOT) →
  `out/flow_callers2.txt`.
- `scripts/scan3.py` : appelants **par sélecteur** (stubs objc + IMP directs) →
  `out/flow_callers3.txt`.
- `out/dis/fun_<adresse>.txt` : désassemblages annotés (capstone) des fonctions citées.
- Le fichier de fixups se régénère par
  `/tmp/ios-sqlite/bin/ipsw macho info <BackupAgent2> --fixups > /tmp/backupd-flow-static/fixups_backupagent2.txt`
  (`run_all.sh` le fait si absent).
