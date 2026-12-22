> **Rapport d'agent archivé le 2026-12-22.** Version de travail : `lab/backupd/env/RAPPORT.md`.

# Contexte d'exécution de backupd / BackupAgent2 — iPhone14,2, iOS 27.3 (24C69) et 27.3.1 (24C101)

Sous-agent « backupd-env », 22/12/2026. Périmètre : plists LaunchDaemons, binaires, entitlements,
profil sandbox, services et déclenchement. Aucune exécution sur appareil.

## 1. Fichiers extraits (IPSW 27.3 = 24C69, IPSW 27.3.1 = 24C101)

Racine : `lab/plists/24C69__iPhone14,2/` (idem `24C101__iPhone14,2/` pour BackupAgent2).

- `System/Library/LaunchDaemons/com.apple.backupd.plist`
- `System/Library/LaunchDaemons/com.apple.mobilebackup2.plist`
- `System/Library/LaunchDaemons/com.apple.nanobackupd.plist`
- `System/Library/LaunchDaemons/com.apple.SecureBackupDaemon.plist`
- `System/Library/LaunchDaemons/com.apple.mobile.cache_delete_mobile_backup.plist`
- `System/Library/PrivateFrameworks/MobileBackup.framework/Info.plist`
- `System/Library/PrivateFrameworks/MobileBackup.framework/Domains.plist`
- `System/Library/PrivateFrameworks/MobileBackup.framework/CompatibilityVersions.plist`
- `System/Library/PrivateFrameworks/MobileBackup.framework/XPCServices/MBHelperService.xpc/Info.plist`
- `System/Library/PrivateFrameworks/MobileBackup.framework/PlugIns/*/Info.plist`
- `usr/libexec/BackupAgent2` (24C69 et 24C101)
- `System/Library/Sandbox/Profiles/com.apple.doorsd.sb` (seul `.sb` trouvé à cet emplacement ; sans rapport)
- Aucun `*backup*` dans `/System/Library/LaunchAgents/`.
- `/usr/libexec/backupd` n'existe pas : backupd est dans `MobileBackup.framework`.

Dérivés : `lab/backupd/env/entitlements-backupd-27.3.plist`,
`lab/backupd/env/entitlements-BackupAgent2-27.3.plist`,
`lab/backupd/env/sandbox-MobileBackup-27.3.sb`, `lab/backupd/env/SHA256SUMS.txt`.

Méthode : `/tmp/ipsw/ipsw extract --remote --files --ranged -o lab/plists --pattern '<regex>' <URL IPSW>`.
Les extractions par ranges ont téléchargé ~590 Mo (non stockés) pour les motifs larges.

## 2. Programmes et services (plists)

### com.apple.backupd (daemon iCloud / MobileBackup)
- `ProgramArguments` : `/System/Library/PrivateFrameworks/MobileBackup.framework/backupd`
  (le binaire analysé = `lab/backupd/backupd-27.3-24C69`).
- **Pas de clé `UserName`** → lancé en **root** par launchd.
- `MachServices` : `com.apple.backupd`, `com.apple.backupd.installcoordination`.
- `ProcessType` = Adaptive ; `EnablePressuredExit` = true ; `EnableTransactions` = true.
- `LaunchEvents` : `com.apple.alarm` ; notifications notifyd
  (`com.apple.security.octagon.trust-status-change`,
  `com.apple.security.secureobjectsync.circlechanged`,
  `com.apple.security.secureobjectsync.viewschanged`,
  `AppleLanguagePreferencesChangedNotification`) ;
  activités XPC `com.apple.backupd.wifi`, `com.apple.backupd.onBattery`,
  `com.apple.backupd.cellular` (Delay 3153600000, Repeating false).
- Chaînes du binaire : Mach/notifications `com.apple.backupd.*`
  (`com.apple.backupd.ck.notifications`, `com.apple.backupd.ck.operations`,
  `com.apple.backupd.batchSave/Fetch/Delete`, `com.apple.backupd.account.notifications`,
  `com.apple.backupd.backupOnCellularEnablement`, `com.apple.backupd.installcoordination`, …).

### com.apple.mobilebackup2 (sauvegarde locale via lockdownd)
- `ProgramArguments` : `/usr/libexec/BackupAgent2 --lockdown --oneshot -v`.
- **Pas de clé `UserName`** → **root**.
- `MachServices` : `com.apple.lockdown.mobilebackup2` (service utilisé par lockdownd
  quand un hôte demande une sauvegarde/restauration locale, USB ou Wi-Fi).
- `POSIXSpawnType` = Adaptive.

### Autres (hors chemin d'exploitation)
- `com.apple.nanobackupd` : `NanoBackup.framework/nanobackupd`, `UserName` = mobile (montre).
- `com.apple.SecureBackupDaemon` : `CloudServices.framework/Helpers/com.apple.sbd` (trousseau/objets sécurisés).
- `com.apple.mobile.cache_delete_mobile_backup` : `MobileBackup.framework/MobileBackupCacheDeleteService`.
- `MBHelperService.xpc` (dans MobileBackup.framework) : `ServiceType` = System, `_RoleAccount` = **mobile**.
  Rôle non analysé (helper secondaire du framework).

### Binaires qui contiennent la logique de compaction SQLite
- `backupd` (`com.apple.backupd`, PROJECT:MobileBackup-60000) : contient les classes
  `MBDriveBackupEngine`, `MBFileScanner`, `MBSQLiteFileHandle`, `MBCKFile`, … et importe
  `_sqlite3_db_copy_compact`, `_sqlite3_apple_archive/unarchive` (libsqlite3.dylib).
- `BackupAgent2` (PROJECT:MobileBackup-3039.60.5, 24C69 : 1 168 944 o, sha256 `c861df7f…`) :
  contient **aussi** ses propres `MBDriveBackupEngine`, `MBFileScanner`, `MBSQLiteFileHandle`
  (19 occurrences dans le class-dump) et importe `_sqlite3_db_copy_compact`, `_sqlite3_exec`,
  `_sqlite3_open_v2`, etc. Chaînes `=scanning= Backing up SQLite file: %@`,
  `-[MBDriveBackupEngine _compactSQLiteDatabaseAtPath:file:error:]`, etc.
  → la sauvegarde locale (BackupAgent2) a sa propre copie du code vulnérable, tout comme backupd.
- `MobileBackup.framework/MobileBackup` (dylib 528 384 o) : ne définit pas `MBSQLiteFileHandle`
  (0 occurrence) et n'a pas de LC_CODE_SIGNATURE (pas d'entitlements embarqués).
- **27.3.1** : `BackupAgent2` 24C101 = 1 144 352 o, sha256 `de2bcf30…`, et contient les nouvelles
  chaînes `CompactMediaAttachments`, `Library/MessagesMetaData`, `Library/SMS/Attachments`,
  `Library/SMS/Parts`, `Library/SMS/Recents`, `Library/SMS/StickerCache`,
  `=scanning= Backing up file directly: %@` ; il importe toujours `_sqlite3_db_copy_compact`.
  → le correctif « restriction de dossiers » de 27.3.1 couvre **backupd et BackupAgent2** (local + iCloud).

## 3. Entitlements

### backupd (`com.apple.backupd`, 106 clés ; extrait)
- Sandbox / durcissement : `com.apple.private.sandbox.profile` = **`MobileBackup`** ;
  `com.apple.security.hardened-process` = true ; `com.apple.rootless.install` = true.
- Fichiers : `com.apple.security.temporary-exception.files.absolute-path.read-write` = **`/var/`** ;
  `com.apple.security.exception.files.home-relative-path.read-write` =
  `['/Media/Recordings/', '/Library/Recordings/']`.
- Stockage : `com.apple.private.security.storage.MobileBackup`, `.MessagesMetaData`,
  `.FileProvider`, `.ManagedConfiguration`, `.DoNotDisturb`, `.eligibilityd`, `.trustd-private` ;
  `com.apple.private.imcore.imdpersistence.database-access` = true.
- Conteneurs / installation : `com.apple.private.MobileContainerManager.allowed` = true,
  `.otherIdLookup` = true ; `com.apple.private.InstallCoordination.allowed` = true ;
  `com.apple.private.mobileinstall.allowedSPI` = `[CopySafeHarbors, Install, InstallForLaunchServices,
  CreateSerializedPlaceholder, Lookup, ProcessRestoredContainer, RegisterSafeHarbor, RemoveSafeHarbor,
  Uninstall, UninstallForLaunchServices]` ; `com.apple.private.coreservices.canmaplsdatabase` = true ;
  `com.apple.private.appstored` = `[Restore]` ; `com.apple.private.mis.profiles.write` = true.
- VFS / snapshots : `com.apple.private.vfs.snapshot`, `.open-by-id`, `.dataless-manipulation` ;
  `com.apple.private.security.datavault.controller` ; `com.apple.storage.nandtaskscheduler`.
- TCC : `com.apple.private.tcc.allow` = `[kTCCServiceMediaLibrary, kTCCServicePhotos]`.
- Trousseau : `com.apple.private.keychain-backup-client`, `com.apple.keystore.devicebackup`,
  `com.apple.keystore.keybag.create/load`, `keychain-access-groups` = `[apple, appleaccount]`, `restore-keychain`.
- Réseau / cloud : `com.apple.developer.icloud-services` = `[CloudKit]`, `aps-environment` = production,
  `com.apple.private.cloudkit.systemService/spi/packages/...`.
- lockdown : `com.apple.private.lockdown.finegrained-get/set/remove` (clés `com.apple.mobile.backup/*`, etc.).
- Divers : `com.apple.private.vfs.*`, `com.apple.private.xpc.launchd.userspace-reboot`,
  `com.apple.private.security.storage.*`, `FairPlay-Classic-Client`, `com.apple.CommCenter.fine-grained`, etc.

### BackupAgent2 (`com.apple.BackupAgent`, 62 clés ; extrait)
- Mêmes bases : sandbox **`MobileBackup`**, hardened-process, `com.apple.rootless.install` = true,
  `com.apple.private.security.storage.*` (dont `.MessagesMetaData`, `.MobileBackup`, `.FileProvider`,
  `.ManagedConfiguration`, `.DoNotDisturb`, `.eligibilityd`, `.trustd-private`),
  `home-relative-path.read-write` = `['/Media/Recordings/', '/Library/Recordings/']`.
- **Pas** d'exception `temporary-exception.files.absolute-path.read-write` (contrairement à backupd) ;
  pas de `imdpersistence`, pas de `InstallCoordination.allowed`, pas de `com.apple.private.appstored`.
- `backupd-connection-initiate` = true (peut ouvrir une connexion XPC vers backupd).
- Conteneurs / installation : `MobileContainerManager.allowed` + `.otherIdLookup` ;
  `mobileinstall.allowedSPI` = `[Archive, RemoveArchive, CopySafeHarbors, Install, InstallForLaunchServices,
  Uninstall, UninstallForLaunchServices, Lookup, ProcessRestoredContainer, RegisterSafeHarbor, RemoveSafeHarbor]` ;
  `canmaplsdatabase` = true ; `mis.profiles.write` = true.
- `allow-obliterate-device` = true ; `com.apple.private.CacheDelete` ; `com.apple.private.CoreAuthentication.SPI` ;
  `com.apple.private.tcc.allow` = `[kTCCServiceMediaLibrary, kTCCServicePhotos]` ; keychain backup ; lockdown.

## 4. Sandbox « MobileBackup »

- Profil `MobileBackup` trouvé dans le kernelcache 27.3 (`lab/13pro/27.3-24C69/kernelcache.bin`,
  type `collection`) via `ipsw sb list … --type all` ; décompilé en
  `lab/backupd/env/sandbox-MobileBackup-27.3.sb` (83 lignes) avec
  `ipsw sb dec kernelcache.bin MobileBackup -O …`.
- Contenu : `(version 1) (allow default)`. Seuls quelques refus ciblés :
  `file-mknod`, montages/démontages hors `${HOME}`/`${FRONT_USER_HOME}` et dans `/private/var/PersonaVolumes/...`,
  accès à `/private/var/run/mobile_image_mounter` (lecture/écriture/unlink), `job-creation`,
  `qtn-exec-no-quarantine` (sauf entitlement `user-selected.executable`), `system-kas-info`.
- Conclusion : sandbox **très permissive** (allow-default) ; les limites réelles viennent
  des entitlements et des permissions Unix (root).

## 5. Déclenchement des sauvegardes

- **iCloud** : `com.apple.backupd` (root) est lancé à la demande par launchd via les activités XPC
  `com.apple.backupd.wifi` / `.onBattery` / `.cellular`, `com.apple.alarm`, des notifications
  (Octagon, cercle de trousseau, langue) et le Mach service `com.apple.backupd`.
  `BackupAgent2` a l'entitlement `backupd-connection-initiate` (peut demander une sauvegarde/restauration à backupd).
- **Locale (PC/Mac)** : l'hôte (Apple Devices, iTunes, `idevicebackup2`) passe par lockdownd →
  Mach service `com.apple.lockdown.mobilebackup2` → `/usr/libexec/BackupAgent2 --lockdown --oneshot -v`
  (root). BackupAgent2 contient sa propre copie de MBFileScanner / MBSQLiteFileHandle /
  MBDriveBackupEngine et fait la compaction SQLite lui-même.
- Le code de compaction SQLite (et le correctif 27.3.1) existe donc dans **les deux** binaires root.

## 6. Ce que donnerait une exécution de code dans backupd / BackupAgent2

Faits (entitlements + plists + sandbox) :
- **uid 0** (pas de `UserName` dans les plists), sandbox `MobileBackup` en `allow default`.
- backupd : exception sandbox **lecture-écriture sur `/var/`** ; BackupAgent2 : sandbox allow-default + root
  (pas d'exception `/var/` explicite, mais mêmes `security.storage.*`).
- Accès aux données utilisateur et aux conteneurs (`MobileContainerManager.allowed`, `otherIdLookup`),
  aux bases LaunchServices (`canmaplsdatabase`), aux bases/pièces jointes Messages (`MessagesMetaData`,
  `imdpersistence.database-access` pour backupd), aux snapshots APFS (`vfs.snapshot`), au trousseau de
  sauvegarde (`keychain-backup-client`, `keystore.devicebackup`), TCC Photos/MediaLibrary contourné.
- Possibilité d'installer/désinstaller via les SPI MobileInstallation (`Install`, `Uninstall`,
  `Archive`, `RegisterSafeHarbor`, …) et, pour backupd, `InstallCoordination.allowed` ;
  `com.apple.rootless.install` = true.
- Ce que cela **ne donne pas directement** (d'après les seuls entitlements) : pas de contournement
  de signature AMFI/CoreTrust, pas d'accès kernel/TXM, pas d'écriture sur le volume système scellé (SSV).
  Pour TrollStore, il faudrait transformer ce contexte root en installation persistante d'apps non signées
  (via MobileInstallation/InstallCoordination + conteneurs) — travail distinct, non vérifié ici.

## 7. Limites / restes

- Pas de test sur appareil ; conclusions tirées des plists, entitlements, chaînes et class-dump.
- Le rôle exact de `MBHelperService.xpc` (rôle mobile) n'a pas été analysé.
- `com.apple.private.sandbox.profile = MobileBackup` : le profil décompilé est une collection du
  kernelcache 27.3 (24C69) ; non comparé à 27.3.1 (probablement identique).
- Les plists LaunchDaemons de 27.3.1 n'ont pas été extraits (seul BackupAgent2 24C101 l'a été).
