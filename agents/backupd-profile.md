> **Rapport d'agent archivé le 2026-12-22.** Version de travail : `lab/backupd/prof/RAPPORT.md`.

# backupd (iOS 27.3 / 27.3.1, iPhone14,2) — traitement SQLite et compaction

Analyse statique de `lab/backupd/backupd-27.3-24C69` et `lab/backupd/backupd-27.3.1-24C101`
(désassemblage complet 27.3 : `/tmp/mb/a27_full.txt`, 645 010 lignes ; extraits 27.3.1 : `lab/backupd/dis/`).
Toutes les adresses sont des VA (base 0x100000000).

> Note d'adressage : pour `MBDriveBackupEngine`, `ipsw class-dump --re -V` donne des adresses
> décalées de quelques centaines d'octets par rapport aux labels du désassemblage complet
> (ex. `_compactSQLiteDatabaseAtPath:file:error:` : class-dump 0x1001ce020, label réel 0x1001cddf0).
> Les adresses de ce rapport sont celles des labels/prologues du désassemblage complet.

## 1. Résumé

- Toute compaction SQLite passe par **`+[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]`**
  (27.3 : 0x1001679d0), qui fait `sqlite3_open_v2(src, READONLY)` + `_sqlite3_db_copy_compact(dst, db, 0)`
  (= `VACUUM "main" INTO '<dst>'`, puis PRAGMA journal_mode=wal / user_version).
- Il y a **4 sites d'appel** de cette méthode en 27.3 :
  1. `-[MBCKFile _compactSQLiteDatabaseAtPath:temporaryDirectory:account:error:]` (iCloud, stash/prepare)
  2. `-[MBCKFile _scrubSQLiteDatabaseWithEngine:temporaryDirectory:error:]` (iCloud, scrub)
  3. `_MBCompactSQLiteFileForiCloudBackup` (iCloud, upload des assets modifiés — `MBUploadAssets.m`)
  4. `-[MBDriveBackupEngine _compactSQLiteDatabaseAtPath:file:error:]` (sauvegarde « drive » : local / transfert)
- En 27.3.1, Apple n'ajoute **qu'un filtre** `MBShouldCompactFileAtRelativePath(domainName, relativePath)`
  (0x1001677f4). Scan exhaustif des instructions `BL` de `__TEXT.__text` (décodage des mots 32 bits) : exactement **4 sites
  d'appel** — 0x100091128 (`-[MBCKFile isSQLiteFile]`), 0x1000fed4c (`MBUploadAssets.m`), 0x100152d8c
  (`-[MBFileScanner _foundFile:…]`), 0x1001ce660 (`-[MBDriveBackupEngine fileHandleWithPath:…]`).
  Le code SQLite lui-même est inchangé (libsqlite3 identique 27.3 / 27.3.1).
- **Dictionnaire du filtre (décodé) :**
  - `HomeDomain` → `Library/MessagesMetaData`
  - `MediaDomain` → `Library/SMS/Attachments`, `Library/SMS/Parts`, `Library/SMS/StickerCache`, `Library/SMS/Recents`
  - (Racine de `MediaDomain` = `/var/mobile`, comme `HomeDomain` : cf. domaines de sauvegarde iOS ;
    `MediaDomain/Library/SMS/Attachments/...` est bien le domaine de sauvegarde des pièces jointes Messages.)
  - Domaine absent du dict → **1 (on compacte)**. Feature flag `os_feature_enabled_impl("MobileBackup",
    "CompactMediaAttachments")` actif → **1 (on compacte tout)**.
- **Critère « fichier SQLite »** : magic 16 octets `"SQLite format 3\0"` (pread), fichier **régulier**
  (fgetattrlist `ATTR_CMN_OBJTYPE == VREG`), non **dataless** (`SF_DATALESS`), chemin ≤ 1008 octets.
  **L'extension du fichier n'est pas testée** à cet endroit.

## 2. Critère « fichier SQLite »

### 2.1 `+[MBSQLiteFileHandle isSQLiteFileAtPath:result:error:]` — 0x100167068 (27.3)

1. Refuse si `path.length > 1024 - len("/private") - len("-journal")` (= 1008) :
   log `"File path too long to handle as a SQLite file: %@"`, `result=0`, retourne 1.
2. Appelle `sub_1001707e8(path)` : `lstat()` ; si succès, renvoie
   `(st_flags >> 30) & 1` = bit **`SF_DATALESS` (0x40000000)** (offset 0x77 du `struct stat`, `ldrb [sp,#0xa7]`
   + `ubfx #6,#1`). Si dataless → `result=0`, retourne 1. (Si `lstat` échoue → renvoie 0 et continue.)
3. Ouvre le fichier avec `+[MBBasicFileHandle basicFileHandleWithPath:flags:mode:error:]` (flags `0x100`).
4. Appelle `+[MBSQLiteFileHandle isSQLiteFileHandle:result:error:]`.

### 2.2 `+[MBSQLiteFileHandle isSQLiteFileHandle:result:error:]` — 0x1001671d4 (27.3)

- `fgetattrlist(fd, &attrlist, buf, 8, 0)` avec `commonattr = 0x8` (`ATTR_CMN_OBJTYPE`, constante à
  0x10028e178 : `05 00 00 00 08 00 00 00`), puis vérifie `*(u32 *)(buf+4) == 1` (`VREG`).
  En cas d'erreur : `"fgetattrlist failed at %@: %@"`.
- `pread(fd, buf16, 16, 0)` : doit lire 16 octets ; compare aux deux mots
  `0x662074694c5153` / `0x000000332074616d` = **`"SQLite format 3\0"`**.
- Si oui : `*result = 1`, retourne 1. Sinon `*result = 0`, retourne 1 (ou 0 + NSError sur erreur d'E/S).

### 2.3 Extensions / suffixes (MobileBackup, hors backupd)

- `MBSQLitePathExtensions` (MobileBackup 27.3, 0x2309f44cc, block 0x2309f4504) =
  `@[ @"db", @"sqlite", @"sqlite3", @"sqlitedb" ]` (CFStrings : 0x26c07fb90 « db », 0x26c07fbb0 « sqlite »,
  0x26c07fbd0 « sqlite3 », 0x26c07fbf0 « sqlitedb »).
- `MBSQLiteJournalSuffixes` (0x2309e5e28, block 0x2309e5e74) = `@[ @"-journal", @"-wal", @"-shm" ]`.
- Ces listes servent à MobileBackup (`+[MBDomain _relativePathsByAddingSQLiteJournals:]`,
  `-[NSString(MobileBackup) mb_pathHasSQLiteJournalSuffix]`) et au scanner (suffixe `-wal`), **pas** à
  la détection dans backupd (`isSQLiteFileAtPath` ne regarde que le magic).

## 3. Chemins d'appel en 27.3

### 3.1 Sauvegarde iCloud — phase « prepare / stash » (`MBCKFile`)

```
-[MBCKFile prepareForUploadWithEngine:error:]                     0x100090550
   ├─ [file isSQLiteFile]                                        (0x1000905d0)
   ├─ [file isDataless] / canOpenWhenLocked:
   ├─ temp dir "MBCKFile-SQLite" (MBTemporaryDirectory userTemporaryDirectoryForPersona:identifiedBy:error:)
   └─ -[MBCKFile _createTemporarySQLiteCopyWithEngine:temporaryDirectory:error:]   0x100091a34
        ├─ -[MBCKFile _compactSQLiteDatabaseAtPath:temporaryDirectory:account:error:]  0x1000911a0
        │     ├─ +[MBSQLiteFileHandle calculateFreeListRatioForDatabase:outRatio:error:]
        │     ├─ [MBRemoteConfiguration shouldForceVacuumForSQLiteBackup:]
        │     ├─ +[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]   ← 0x10009130c (VACUUM)
        │     └─ fallback +[MBSQLiteFileHandle copySQLiteFileAtPath:toPath:error:]  ← 0x10009135c
        ├─ -[MBCKFile _scrubSQLiteDatabaseWithEngine:temporaryDirectory:error:]   0x100091588
        │     └─ +[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]   ← 0x100091764 (VACUUM)
        └─ delegate backingUpSQLiteFileCopyAtPath:temporaryPath:                  ← 0x100091dd8
```

- `-[MBCKFile isSQLiteFile]` (0x1000910c0) est un getter **paresseux avec cache** : il appelle
  `+[MBSQLiteFileHandle isSQLiteFileAtPath:result:error:]` sur `absolutePath` et stocke le résultat
  dans son bitfield `_is.SQLiteFile`. En 27.3.1 il appelle d'abord le filtre (voir §4).
- `-[MBCKFile isSQLiteFile]` est utilisé par : `prepareForUploadWithEngine:`, `changeTypeForFullBackup:`,
  `recordRepresentation`, `encodeWithFileAtPath:encodingMethod:hasSnapshot:destinationDirectory:account:device:error:`,
  `MBManifest queueUploadOfFileChange:batchSave:engine:skipped:error:`, `MBPeerTransferDrive` (3 fonctions),
  `MBCKDomainStatistics updateWithFile:`, `-[MBBackupFileHandle isSQLiteFile]`.
- `-[MBBackupFileHandle isSQLiteFile]` (0x1001b09f0) relaie vers `MBSQLiteFileHandle isSQLiteFile`.

### 3.2 Sauvegarde iCloud — phase « upload des assets modifiés » (`MBUploadAssets.m`)

- Fonction `sub_1000fe84c` (0x1000fe84c, chaînes `"MBUploadAssets.m"`, `"=upload assets= ..."`,
  `"_uploadModifiedAssetsForDomain_block_invoke"`) :
  - `+[MBSQLiteFileHandle isSQLiteFileAtPath:result:error:]` ← 0x1000fec78
  - si SQLite : `shouldForceVacuumForSQLiteBackup:` ↔ 0x1000feeb0 ; `SQLiteSpaceSavingsThresholdWithDefaultValue:`
    ; puis bloc `sub_1000ffc4c` (0x1000ffc4c) qui appelle **`_MBCompactSQLiteFileForiCloudBackup`**
    (0x10016a094, appel à 0x1000ffc88) ; `backingUpSQLiteFileCopyAtPath:temporaryPath:` (0x1000ff2f8) ;
    compression ; log final :
    `"=upload assets= Uploading processed SQLite database at %@ instead of the original database at %@:%@ compression:%d ext:%@"`.
  - `_MBCompactSQLiteFileForiCloudBackup` (0x10016a094) :
    - `shouldScrubSQLiteFileCopyAtRelativePath:domain:` → si oui : `copySQLiteFileAtPath:toPath:error:`
      (0x10016a268) + `scrubSQLiteFileCopyAtRelativePath:copyTemporaryPath:domain:` (0x10016a304)
    - `+[MBSQLiteFileHandle calculateFreeListRatioForDatabase:outRatio:error:]` (0x10016a480)
    - si ratio > seuil / forcé (branche `b.le` vers 0x10016a5d4) : `makeTemporaryFilePath` + `+[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]`
      ← **0x10016a538** (VACUUM) ; en échec : log `"Failed to compact SQLite database at %@, attempting to copy and checkpoint instead: %@"`
      puis `copySQLiteFileAtPath:toPath:error:` (0x10016a680)
    - sinon : log `"Not vacuuming db at %@ with freelist ratio of %.2f"` + `copySQLiteFileAtPath:toPath:error:`
  - C'est ce chemin qui produit le log `"=upload assets= Failed to process sqlite file %@:%@: %@"`.

### 3.3 Sauvegarde locale / drive / transfert (`MBDriveBackupEngine` + `MBPeerTransferDrive.m`)

```
-[MBDriveBackupEngine fileHandleWithPath:flags:mode:error:]       0x1001ce020
   ├─ -[MBDriveBackupEngine _fileHandleWithPath:flags:mode:error:] 0x1001cdd18   (MBBasicFileHandle ou MBEncryptedFileHandle)
   ├─ si (!isFinalRetry && !dataless) : +[MBSQLiteFileHandle isSQLiteFileHandle:result:error:]  ← 0x1001ce318
   └─ si SQLite : -[MBDriveBackupEngine _compactSQLiteDatabaseAtPath:file:error:]  ← 0x1001ce34c
        -[MBDriveBackupEngine _compactSQLiteDatabaseAtPath:file:error:]            0x1001cddf0
           ├─ [sqliteErrorInjector errorIfMatches:file.relativePath]  ("Simulated SQLite compaction error")
           ├─ si isDeviceTransferEngine → pas de compaction
           ├─ +[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]  ← 0x1001cdef0 (VACUUM)
           ├─ fallback +[MBSQLiteFileHandle copySQLiteFileAtPath:toPath:error:] ← 0x1001cdf40
           └─ +[MBSQLiteFileHandle SQLiteFileHandleWithOriginalFileHandle:copiedFileHandle:] (0x100169d74)
              puis MBBackupFileHandle initWithEngine:fileHandle:file:
```

- Appelants visibles de `-[MBDriveBackupEngine fileHandleWithPath:flags:mode:error:]` :
  `sub_100138bd0` (0x100138ce4) et `sub_100139820` (0x100139a70), tous deux dans **`MBPeerTransferDrive.m`**
  (logs `"Failed to open the file at %@ (i:%u): %@"`). Aucun autre selref direct dans le binaire.
- `_compactSQLiteDatabaseAtPath:file:error:` : 0x1001cddf0 (label du désassemblage complet).
- `fileHandleWithPath:flags:mode:error:` : 0x1001ce020 (et non 0x1001ce784 comme l'affiche class-dump).
- `_fileHandleWithPath:flags:mode:error:` : 0x1001cdd18 (et non 0x1001cddf0).

### 3.4 Scanner (`MBFileScanner`)

- `-[MBFileScanner _foundFile:snapshotPath:context:stats:]` (0x100152b0c) :
  - `+[MBSQLiteFileHandle isSQLiteFileAtPath:result:error:]` ← 0x100152de4 ;
    si non-SQLite : log `"=scanning= Not backing up SQLite file: %@"` ;
  - fichier `-wal` : mémorise le `lastModifiedDate` du WAL (`"=scanning= Saving last modified date of SQLite file's WAL (%lu): %@ (%@)"`) ;
  - fichier SQLite : `+[MBSQLiteFileHandle lastModifiedForSQLiteFileAtPath:time:error:]` ← 0x1001532b8,
    puis `setLastModified:` sur le MBFile (et `fileScanner:isFileAddedOrModified:context:`).
  - En 27.3.1 : filtre appelé à 0x100152d8c ; s'il renvoie 0 → branche directe
    `"=scanning= Backing up file directly: %@"` (0x10015318c), aucun traitement SQLite/WAL.

## 4. Filtre ajouté en 27.3.1 : `MBShouldCompactFileAtRelativePath`

### 4.1 Code (helper 0x1001677f4, 27.3.1)

```
if (data_1003e6ef0 != -1) dispatch_once(&data_1003e6ef0, block 0x1003877b0 -> sub_1001679b4)
dict = data_1003e6ee8          // NSConstantDictionary (0x1003a5490)
arr  = [dict objectForKeyedSubscript:domainName]   // NSString *domainName (x0)
if (arr == nil) return 1;                          // domaine inconnu => on traite SQLite
if (os_feature_enabled_impl("MobileBackup", "CompactMediaAttachments")) return 1;
for (NSString *prefix in arr) {
    NSRange r = [relativePath rangeOfString:prefix options:9];  // casse/diacritiques ignorés
    if (r.location == 0 && (relativePath.length == r.length || [relativePath characterAtIndex:r.length] == '/'))
        return 0;                                  // chemin égal ou sous-dossier => NE PAS traiter SQLite
}
return 1;
```

- `sub_1001679b4` (block `dispatch_once`) écrit `0x1003a5490` dans `data_1003e6ee8` (octet `__bss`).
- 0 = sauter le traitement SQLite ; 1 = traiter (comme en 27.3).

### 4.2 Dictionnaire décodé (NSConstantDictionary à 0x1003a5490, dans `__objc_dictobj`)

Preuves : `ipsw macho info backupd-27.3.1-24C101 --fixups` (voir `dict_fixups_extract.txt`).

- Objet dict 0x1003a5490 : `_flags=1`, `_count=2`, `_keys=0x1003a5168`, `_values=0x1003a5178`.
- `_keys` (0x1003a5168) :
  - [0] CFString 0x10038a408 : cstr 0x1002df408 = **`HomeDomain`** (len 10)
  - [1] CFString 0x100387fc8 : cstr 0x1002d45a7 = **`MediaDomain`** (len 11)
- `_values` (0x1003a5178) :
  - [0] NSConstantArray 0x1003a5958 : count=1, items=0x1003a5160 → CFString 0x100399b88
    (« Library/MessagesMetaData », len 24)
  - [1] NSConstantArray 0x1003a5940 : count=4, items=0x1003a5140 → CFStrings
    0x100399b08 (« Library/SMS/Attachments », len 23), 0x100399b28 (« Library/SMS/Parts », len 16),
    0x100399b48 (« Library/SMS/StickerCache », len 23), 0x100399b68 (« Library/SMS/Recents », len 19)

Soit, en ObjC :

```objc
@{
  @"HomeDomain":  @[ @"Library/MessagesMetaData" ],
  @"MediaDomain": @[ @"Library/SMS/Attachments", @"Library/SMS/Parts",
                     @"Library/SMS/StickerCache", @"Library/SMS/Recents" ],
}
```

(`MediaDomain` a pour racine `/var/mobile`, comme `HomeDomain` ; les pièces jointes Messages sont
sauvegardées sous `MediaDomain/Library/SMS/...`.)

### 4.3 Sites d'appel du filtre en 27.3.1

| Site 27.3.1 | Contexte | Effet si le filtre renvoie 0 |
|---|---|---|
| 0x100091128 | `-[MBCKFile isSQLiteFile]` | `isSQLiteFile = NO` (cache) → plus de copie/compaction SQLite dans `prepareForUpload`, `recordRepresentation`, `queueUploadOfFileChange`, `encodeWithFileAtPath`, `MBPeerTransferDrive`, stats… |
| 0x100152d8c | `-[MBFileScanner _foundFile:snapshotPath:context:stats:]` | saute `isSQLiteFileAtPath` / `lastModifiedForSQLiteFileAtPath` / log WAL ; log `"=scanning= Backing up file directly: %@"` |
| 0x1001ce660 | `-[MBDriveBackupEngine fileHandleWithPath:flags:mode:error:]` | saute `isSQLiteFileHandle` + `_compactSQLiteDatabaseAtPath:file:error:` ; construit `MBBackupFileHandle` avec le handle brut |
| 0x1000fed4c | `sub_1000fe84c` (`MBUploadAssets.m`) | saute `isSQLiteFileAtPath` + compactage/compression SQLite ; upload du fichier tel quel |

- Vérification exhaustive : 4 `BL` vers 0x1001677f4 dans tout `__TEXT.__text` de 27.3.1, ce sont les 4 ci-dessus.
- En 27.3.1, quand le filtre renvoie 0, `-[MBDriveBackupEngine fileHandleWithPath:...]` ne compacte pas
  et `MBUploadAssets` n'appelle pas `_MBCompactSQLiteFileForiCloudBackup`. Pour tout autre domaine/chemin
  (AppDomain, autres fichiers HomeDomain, etc.) le comportement reste celui de 27.3 : compaction VACUUM.

## 5. Adresses utiles (27.3)

| Élément | Adresse |
|---|---|
| `+[MBSQLiteFileHandle isSQLiteFileAtPath:result:error:]` | 0x100167068 |
| `+[MBSQLiteFileHandle isSQLiteFileHandle:result:error:]` | 0x1001671d4 |
| `+[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]` | 0x1001679d0 |
| `sub_1001707e8` (test `SF_DATALESS`) | 0x1001707e8 |
| `+[MBSQLiteFileHandle SQLiteFileHandleWithOriginalFileHandle:copiedFileHandle:]` | 0x100169d74 |
| `-[MBCKFile isSQLiteFile]` | 0x1000910c0 |
| `-[MBCKFile prepareForUploadWithEngine:error:]` | 0x100090550 |
| `-[MBCKFile _compactSQLiteDatabaseAtPath:temporaryDirectory:account:error:]` | 0x1000911a0 |
| `-[MBCKFile _scrubSQLiteDatabaseWithEngine:temporaryDirectory:error:]` | 0x100091588 |
| `-[MBCKFile _createTemporarySQLiteCopyWithEngine:temporaryDirectory:error:]` | 0x100091a34 |
| `_MBCompactSQLiteFileForiCloudBackup` | 0x10016a094 |
| `sub_1000fe84c` (`MBUploadAssets.m`) | 0x1000fe84c |
| `-[MBFileScanner _foundFile:snapshotPath:context:stats:]` | 0x100152b0c |
| `-[MBDriveBackupEngine _fileHandleWithPath:flags:mode:error:]` | 0x1001cdd18 |
| `-[MBDriveBackupEngine _compactSQLiteDatabaseAtPath:file:error:]` | 0x1001cddf0 |
| `-[MBDriveBackupEngine fileHandleWithPath:flags:mode:error:]` | 0x1001ce020 |

## 6. Non vérifié / limites

- Analyse statique uniquement (pas de device, pas d'exécution).
- Les noms `sub_*` (sub_1000fe84c, sub_1000ffc4c, sub_1001707e8, sub_100138bd0, sub_100139820) sont
  descriptifs (déduits des chaînes/du code) ; aucun symbole n'est présent dans le binaire.
- Le désassemblage annoté peut manquer des appels ObjC si le selref n'est pas résolu localement ;
  les 4 appels à `compactSQLiteDatabaseAtPath:toPath:error:` et les 4 sites du filtre sont ceux
  trouvés par recherche des annotations `; "sélecteur"` et des `bl` directs.
