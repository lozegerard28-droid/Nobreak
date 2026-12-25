# post-root-273 — root dans BackupAgent2 : ce que cela permet vers le jailbreak ou la persistance sur iOS 27.3

Sous-agent « post-root-273 », 2026-12-25. Périmètre : `Nobreak/agents/post-root-273/` et scratch
`/tmp/post-root-273/`. **Aucun test sur iPhone** (directive humaine `COM.md` `d367d03` : recherche
statique/documentaire seule). Aucun autre fichier du dépôt modifié, aucun commit/push.

Méthodes : relecture des plists d'entitlements et du profil sandbox déjà versionnés
(`lab/backupd/env/`), **désassemblage du kernelcache 27.3 (24C69)** pour le mécanisme « rootless »
(AMFI + sandbox), documentation publique (gist backup/restore, Apple, ipsw-diffs, blogs).

---

## 0. Réponse courte

| Question | Réponse | Niveau de preuve |
| --- | --- | --- |
| root dans BackupAgent2 = jailbreak ou TrollStore ? | **Non.** Ni contournement de signature (AMFI/CoreTrust), ni exécution de code non signé, ni persistance après reboot, ni noyau. Le contexte est celui d'un *root helper* complet (root + SPI d'installation + conteneurs + LaunchServices) qui ne sert **que** le jour où un bypass de signature existe. | Faits (entitlements, sandbox, docs) |
| (a) `com.apple.rootless.install` | Sur 27.3, AMFI le reconnaît (ainsi que son alias `com.apple.private.security.install`) et pose dans les drapeaux de credence du processus le **bit 0x8**. Le kext sandbox accepte ce bit (ou 0x80000000, `datavault.controller`) pour ne pas refuser l'accès à un fichier portant l'xattr `com.apple.rootless` (sinon violation `forbidden-rootless-xattr`). Ce n'est **pas** un bypass de signature : il relaxe seulement une protection de fichiers de `/private/var` pour un processus déjà signé Apple. backupd **et** BackupAgent2 l'ont tous les deux. | **Fait** (désassemblage kernelcache 27.3) ; portée exacte des chemins non vérifiée (pas de rootfs 27.3 extrait) |
| (a) `mobileinstall.allowedSPI` / `InstallCoordination.allowed` | Permettent d'appeler MobileInstallation (Install, Uninstall, InstallForLaunchServices, RegisterSafeHarbor, Archive/RemoveArchive, Lookup, ProcessRestoredContainer…) sans UI. **On ne peut pas** faire accepter ni lancer une app non signée : `installd`/`libmis` valide la signature à l'installation, AMFI au lancement. Une app signée dont on modifie le binaire ou les ressources du bundle ne passe plus. Seules les **données** (conteneurs, hors bundle) sont modifiables. `InstallCoordination.allowed` n'est que dans backupd (pas BackupAgent2). | Faits (plists + `agents/post-rce.md`, TN3125, Apple Wiki) |
| (b) `/var` et persistance | backupd : exception sandbox explicite `/var/` ; BackupAgent2 : sandbox `MobileBackup` en `(allow default)` + root. Les fichiers « rootless » (xattr `com.apple.rootless`) et les classes de stockage (109 entitl. legacy, 80 noms `com.apple.rootless.storage.<X>`) restreignent les écritures ; BackupAgent2 a `rootless.install` + 7 classes (`MobileBackup` entre autres). **Aucune persistance au reboot** : SSV scellé, cache launchd scellé (`/System/Library/xpc/launchd.plist`, source tierce), `(deny job-creation)` dans le sandbox, `/var/jb` ignoré par launchd stock. Seule « persistance » : la base piégée est recompactée à **chaque** sauvegarde (ré-exécution), pas au démarrage. | Faits (plists, sandbox, kernelcache) + sources tierces à revérifier |
| (c) restauration par backupd / protocole MobileBackup (PC) | La restauration hôte écrit par **domaines** : conteneur de données d'une autre app (`AppDomain-<bundleid>`), conteneurs système partagés (`SysContainerDomain-…`, `SysSharedContainerDomain-…`), préférences (`ManagedPreferencesDomain` **sans liste blanche** → écrase `/var/mobile/Library/Preferences`), `KeychainDomain` (fichiers `keychain-backup.plist`, `TrustStore.sqlite3`), `InstallDomain`… La faille de traversée `Sparserestore` (CVE-2024-44252) qui écrivait n'importe où dans `/var` est **fermée depuis 18.2 bêta 3** (plus de `/`, `..` ni `.` dans le nom de domaine). Donc : oui pour écrire dans le conteneur d'une autre app et dans des réglages globaux, non pour sortir des domaines légitimes sur 27.3 ; **pas d'exécution de code**. Nécessite un hôte appairé (USB/Wi-Fi) et une sauvegarde complète pour le trousseau. | Faits (gist leminlimez 28/10/2026, historique des correctifs, Apple) + non revérifié sur 27.3 |
| (d) hotd0g (VoiceShortcuts.xpc) + root | hotd0g donne à une app ordinaire (mobile) lecture/écriture de `Containers`, `Media` et `Library` (hors Keychain, TCC, Health) via `siriactionsd` → `PhotosFileProvider` → inode. Avec un root dans BackupAgent2, **cela n'ajoute rien** en accès (le root couvre tout, y compris Trousseau/TCC). C'est un vecteur **complémentaire** : dépôt d'une base piégée dans `Library`/`SMS` ou dans le conteneur d'une autre app sans sauvegarde PC, et exfiltration ; l'app hotd0g reste une app sideloadée (7 jours, pas de persistance). | Faits (README hotd0g, presse 15–20/12/2026 ; Test B appareil 23/12) |

**Conclusion** : rien ne transforme le root dans BackupAgent2 en jailbreak ou en persistance sans
un bypass CoreTrust/AMFI ou une faille noyau. Élément **nouveau** de cette passe : la protection
« rootless » d'iOS 27 des fichiers de `/private/var` (xattr + classes de stockage) et le drapeau
0x8 posé par AMFI pour `com.apple.rootless.install` : BackupAgent2 peut, en principe, écrire des
fichiers que `root` seul ne peut pas écrire (état de daemons plus privilégiés : TCC, trustd,
amfid, Lockdown, mis-profiles, MobileGestaltCache…). Quels fichiers exactement portent ces
protections sur 27.3 n'a pas pu être vérifié (pas de rootfs extrait) → piste n°2 (§ 3).

---

## 1. Faits (sources et preuves)

### 1.1 Entitlements exacts (27.3, `lab/backupd/env/entitlements-*.plist`)

| Point | backupd (106 clés) | BackupAgent2 (62 clés) |
| --- | --- | --- |
| uid / sandbox | root, `MobileBackup`, `security.hardened-process` | idem |
| `com.apple.rootless.install` | **true** | **true** |
| `com.apple.private.security.install` | absent | absent |
| classes de stockage (entitlements) | `com.apple.private.security.storage.MobileBackup`, `.MessagesMetaData`, `.FileProvider`, `.ManagedConfiguration`, `.DoNotDisturb`, `.eligibilityd`, `.trustd-private` | idem (mêmes 7 classes) |
| `com.apple.private.mobileinstall.allowedSPI` | CopySafeHarbors, Install, InstallForLaunchServices, CreateSerializedPlaceholder, Lookup, ProcessRestoredContainer, RegisterSafeHarbor, RemoveSafeHarbor, Uninstall, UninstallForLaunchServices | Archive, RemoveArchive, CopySafeHarbors, Install, InstallForLaunchServices, Uninstall, UninstallForLaunchServices, Lookup, ProcessRestoredContainer, RegisterSafeHarbor, RemoveSafeHarbor |
| `com.apple.private.InstallCoordination.allowed` | **true** | **absent** |
| exception sandbox `/var/` | `temporary-exception.files.absolute-path.read-write = /var/` | **absente** (mais sandbox allow-default) |
| `com.apple.private.coreservices.canmaplsdatabase`, `mis.profiles.write`, `MobileContainerManager.allowed` + `.otherIdLookup`, `security.datavault.controller`, `vfs.snapshot`, `vfs.dataless-manipulation`, `tcc.allow [MediaLibrary, Photos]`, `keychain-backup-client`, `restore-keychain` | true | true |
| `com.apple.private.vfs.open-by-id` | true | **absent** |
| clés en plus (backupd seulement) | `imcore.imdpersistence.database-access`, `keystore.devicebackup`, `keybag.create/load`, `lockassertion.restore_from_backup`, `stash.access`, `appstored [Restore]`, `install.distributor-info-source`, CloudKit, `lockdown.userspace-reboot`, `persona.setbundle`… | — |
| clés en plus (BackupAgent2 seulement) | — | `allow-obliterate-device`, `backupd-connection-initiate`, `CoreAuthentication.SPI`, `nfcd.seshat`, `coretelephony.Identity.get`, `cdp.utility`, `visualvoicemail.vmstore.client` |
| absents des deux | `platform-application`, `no-sandbox`, `get-task-allow`, `dynamic-codesigning`, `cs.debugger`, `task_for_pid-allow`, `persona-mgmt`, `cs.allow-jit`, toute clé `amfi.*` | idem |

(Comparaison recalculée par script sur les deux plists ; `com.apple.private.imcore.imdpersistence.database-access`
n'est que dans backupd. `agents/post-rce.md` indiquait « mêmes security.storage.* » : c'est exact,
mais backupd a en plus `imdpersistence` et `trustd-private` est dans les deux.)

### 1.2 Sandbox `MobileBackup` (27.3, `lab/backupd/env/sandbox-MobileBackup-27.3.sb`)

`(allow default)`, puis refus ciblés : `file-mknod` ; montages/démontages hors `${HOME}` ;
`/private/var/run/mobile_image_mounter` ; `file-write-unlink` de `/private`, `/private/var`,
`/private/var/run` ; `file-write-setugid` (sauf répertoires) ; **`(deny job-creation)`** ;
`qtn-exec-no-quarantine` ; `system-kas-info`. Les règles de ce profil ne mentionnent pas
`rootless` : la protection rootless est un contrôle du kext sandbox, indépendant du profil (§ 1.3).

### 1.3 NOUVEAU — le mécanisme « rootless » d'iOS 27 (kernelcache 27.3, 24C69)

Preuves reproductibles : `tools/probe_rootless_kernel.py` → `sources/probe_rootless_kernel.out`
(chaînes, désassemblage annoté, listes). Kernelcache non versionné : `lab/13pro/27.3-24C69/kernelcache.bin`.

**a) AMFI (`com.apple.driver.AppleMobileFileIntegrity`, fonction à `0xfffffff008efdef0`)**
lit huit noms d'entitlements par paires (ancien/nouveau nom) et pose des bits dans le mot de
drapeaux de credence `[x26]` :

| Entitlement (l'un **ou** l'autre) | Bit(s) posé(s) |
| --- | --- |
| `com.apple.private.security.install` / `com.apple.rootless.install` | `0x8` |
| `com.apple.private.security.install.heritable` / `com.apple.rootless.install.heritable` | `0x8` + `0x800000` |
| `com.apple.private.security.restricted-nvram-variables.heritable` / `com.apple.rootless.restricted-nvram-variables.heritable` | `0x8000` + `0x800000` |
| `com.apple.private.security.datavault.controller` / `com.apple.rootless.datavault.controller` | `0x80000000` |

C'est la seule occurrence de `com.apple.rootless.install` dans le kernelcache (2 chaînes, lues
par cette fonction). Un processus signé Apple portant `com.apple.rootless.install` obtient donc
le bit `0x8` — pas plus.

**b) Sandbox (`com.apple.security.sandbox`, `rootless.c`, fonction à `0xfffffff009ff82d8`)** :
appel sur la chaîne `com.apple.rootless` ; si le retour est 0, lecture des drapeaux de credence
et test `(flags & 0x80000008)` ; s'ils sont absents → journalisation/refus
`forbidden-rootless-xattr` (retour 1). Autrement dit, l'accès à un objet protégé par l'xattr
`com.apple.rootless` n'est refusé que si le processus n'a **ni** le bit `0x8` (install/rootless.install)
**ni** `0x80000000` (datavault.controller). Chaînes voisines dans `rootless.c` :
`com.apple.rootless`, `com.apple.rootless.restricted-block-devices(.read)`,
`failed to derive storage class`, `path not configured as static storage class`,
`POSIX permissions prevent removal of xattr`, `failed to remove xattr`,
`"unknown storage class type" @%s:%d`, et le message os_log
`"%s set rootless flags on %s with flags=0x%lx"` (`0xfffffff007954be2`).
*Limite* : le premier appel (stub sur `com.apple.rootless`) n'a pas pu être résolu (stub externe
du kext sandbox) ; on ne sait pas s'il teste l'xattr, une exemption ou une extension.

**c) Classes de stockage** : le kernelcache contient une table de classes, chacune avec un nom
court + `com.apple.private.security.storage.<Nom>` (legacy) + `com.apple.rootless.storage.<Nom>`
(nouveau) : **109 entitles legacy** et **80 noms rootless** (ex. `TCC`, `trustd`, `amfid`,
`mis-profiles`, `Lockdown`, `MobileContainerManager`, `Messages`, `MessagesMetaData`,
`MobileGestaltCache` (legacy), `preferences` (legacy), `WebClips`, `Shortcuts`, `Safari`,
`AppBundles`, `AppDataContainers`, `ProtectedSystemContainers`, `os_eligibility`, etc. — listes
complètes dans `sources/probe_rootless_kernel.out` § 3). `com.apple.private.security.storage.MobileBackup`
existe en legacy **seulement** (pas de nom `rootless.storage.MobileBackup`) ; backupd et
BackupAgent2 le portent. Les deux familles d'entitlements sont acceptées par le kext (les chaînes
sont côte à côte dans la table).

**Interprétation (à confirmer sur rootfs)** : depuis iOS 26/27, une partie de `/private/var`
(état de daemons comme TCC, trustd, amfid, mis-profiles, Lockdown…) est protégée par
xattr/classes ; un `root` ordinaire ne peut pas y écrire, un processus BackupAgent2 (bit 0x8 +
7 classes) probablement oui. C'est un pouvoir **de plus** que « root simple » : altérer l'état de
daemons plus privilégiés (data-only). Ce qui n'est **pas** vérifié : quels fichiers portent
réellement l'xattr/quelle classe sur 27.3 (aucun rootfs 27.3 extrait dans le lab), et si le bit
0x8 suffit pour toutes les classes ou seulement pour l'xattr (la fonction de dérivation de
classe n'a pas été analysée jusqu'au bout).

### 1.4 SSV, launchd, persistance (rappel sourcé)

- `/` est scellé (SSV) : `/System`, `/bin`, `/usr`, `/Library/LaunchDaemons` non modifiables,
  même avec root + `rootless.install` (`rootless.install` n'est pas une clé SSV ; cf. § 1.3 :
  c'est un drapeau de credence pour les contrôles de fichiers du volume de données).
- launchd iOS 26/27 lit ses jobs dans le cache scellé `/System/Library/xpc/launchd.plist`
  (sources tierces iDroid / Scion / hakios citées dans `agents/post-rce.md`, non revérifiées ici).
- `(deny job-creation)` dans le sandbox `MobileBackup` : pas de `launchctl bootstrap` à chaud ;
  `com.apple.private.xpc.launchd.userspace-reboot` (backupd seul) ne crée pas de job.
- `/var/jb/…/LaunchDaemons` n'est lu que par un launchd de jailbreak.
- Seule ré-exécution : la base SQLite piégée reste dans un dossier sauvegardé → `VACUUM INTO`
  root à chaque sauvegarde (locale ou iCloud) tant qu'elle est là.

### 1.5 Restauration (hôte PC → appareil) : domaines et portée

Source principale : leminlimez, « A deep dive into the iOS backup/restore system » (gist,
28/10/2026), + `Domains.plist` (iOS 16.4) reproduit dedans.

- Domaines simples = un chemin racine + listes `RelativePathsToBackupAndRestore` /
  `RelativePathsNotToRestore`… ; domaines à suffixe : `AppDomain-<bundleid>`,
  `AppDomainGroup-<group>`, `AppDomainPlugin-<bundleid>.<plugin>`,
  `SysContainerDomain-<nom>`, `SysSharedContainerDomain-<nom>`.
- `HomeDomain` = `/var/mobile` avec listes (blanc/noir) ; `MediaDomain`, `CameraRollDomain` ;
  `ManagedPreferencesDomain` = écrase/ajoute dans `/var/mobile/Library/Preferences` **sans
  restrictions** (c'est ce qu'utilisent Cowabunga Lite / Nugget pour les réglages) ;
  `SystemPreferencesDomain` = `/var/preferences` ; `MobileDeviceDomain` = `/var/MobileDevice` ;
  `KeychainDomain` = `/var/Keychains` (`keychain-backup.plist`, `keychain-ota-backup.plist`,
  `TrustStore.sqlite3`) ; `InstallDomain` = `/var/installd` (`Library/MobileInstallation/BackedUpState`) ;
  `HealthDomain`, `BooksDomain`…
- Les conteneurs `SysContainerDomain`/`SysSharedContainerDomain` correspondent à des dossiers
  système (ex. `systemgroup.com.apple.mobilegestaltcache`, `…configurationprofiles`,
  `…installcoordinationd`, `…lsd.iconscache`) ; certaines opérations de dossier permettaient
  encore d'écrire dans `Caches` (méthode Nugget) — **fermé en 18.2 bêta 3** avec le reste du
  chemin `..`/`.`/`/` (Sparserestore, CVE-2024-44252, corrigé une 1re fois en 18.1 bêta 5).
- `TrollRestore` (iOS 17.0) a utilisé cette traversée + un lien de inode pour remplacer le
  binaire d'une app système (Tips) — possible seulement avec le bug CoreTrust (17.0), corrigé
  dès 17.0.1.
- Aucun élément public ne montre une écriture hors domaine sur 18.2+ (donc 27.x) via la
  restauration. Le protocole exige un hôte **appairé** (confiance + sauvegarde complète pour le
  trousseau chiffré).
- Conséquence : un sauvegarde/restauration pilotée du PC peut **modifier les données** d'autres
  apps (y compris apps système) et des préférences, pas exécuter du code ni modifier un binaire.

### 1.6 hotd0g (contexte)

`lostfnm/hotd0g` (11/12/2026, 0-day jusqu'à 27.3 RC) : app ordinaire → `siriactionsd` (XPC
`com.apple.siri.VoiceShortcuts.xpc`) : `resolveBookmarkData:` sans le contrôle
`allowFileBookmarksAccess` → extension sandbox → `PhotosFileProvider` (traversée de chemin) →
conteneurs d'autres apps ; + lookup d'inode (`LocalStorage` / `fid=`) → `/private/var/mobile/Library`.
Portée : lecture/écriture de ce qui appartient à `mobile` sous `Containers`, `Media`, `Library` ;
**hors** : Trousseau, TCC, Health. Pas de root, pas de noyau, pas d'injection. L'appli doit être
installée (sideload, 7 jours) — pas de persistance. Correctif annoncé en 27.4 bêta 1 (source
presse), l'appareil cible reste en 27.3.

---

## 2. Réponses détaillées (a)–(d)

### (a) Que permettent exactement `rootless.install`, `mobileinstall.allowedSPI`, `InstallCoordination.allowed` ?

- `com.apple.rootless.install` : lue par AMFI, alias de `com.apple.private.security.install` →
  bit de credence `0x8` (§ 1.3). Conséquence : les contrôles du kext sandbox qui refusent un
  fichier `com.apple.rootless` à un processus sans ce bit (`forbidden-rootless-xattr`)
  l'acceptent. Ce n'est ni une modification de signature, ni une écriture sur le volume scellé,
  ni un droit d'exécuter du code non signé. C'est le même rôle que SIP « install » sur macOS
  (les installeurs Apple peuvent écrire des fichiers protégés).
- `mobileinstall.allowedSPI` : autorise les opérations MobileInstallation listées. `Install` /
  `InstallForLaunchServices` / `Uninstall` passent par `installd` et `libmis`
  (`MISValidateSignatureAndCopyInfo`) : une app non signée, ad-hoc ou avec entitlement hors
  profil échoue (`ApplicationVerificationFailed`, `0xe8008015`). `RegisterSafeHarbor`,
  `CopySafeHarbors`, `canmaplsdatabase`, `ProcessRestoredContainer`, `AddArchive/RemoveArchive`
  = gestion des conteneurs/entrées LaunchServices, pas d'exception de signature.
- `InstallCoordination.allowed` (backupd seulement) : accès au service d'installation
  (coordination de mises à jour/restauration) ; même contrôle final `installd`/AMFI.
- **Réutiliser une app signée avec un contenu modifié ?** Non pour ce qui est scellé par la
  signature (binaire principal, extensions, ressources listées dans `CodeResources`). Oui pour
  les **données** du conteneur (hors bundle) qui ne sont pas couvertes par la signature : c'est
  ce que fait le root, ou une restauration `AppDomain-<bundleid>`. Remplacer le binaire d'une
  app système « staged » (`/private/var/staged_system_apps/…`, chemin vu dans ipsw-diffs 27.x)
  se heurte de toute façon à AMFI au lancement (CDHash non signé).
- `mis.profiles.write` : écrit des profils de provisionnement via `misagent` ; un profil doit
  être signé en CMS par Apple → impossible d'en forger un (pas d'entitlements en plus).

### (b) `/var` : accès du root, fichiers consommés par des daemons privilégiés, launchd

- Accès : backupd = root + sandbox allow-default + exception `/var/` ; BackupAgent2 = root +
  allow-default (pas d'exception explicite, mais aucune règle `deny` générale sur `/var`).
  S'ajoutent les contrôles independants du sandbox : SSV (volume système) et rootless/classes
  de stockage (§ 1.3). BackupAgent2 porte `rootless.install` (bit 0x8) et 7 classes
  `com.apple.private.security.storage.*` : `MobileBackup`, `MessagesMetaData`, `FileProvider`,
  `ManagedConfiguration`, `DoNotDisturb`, `eligibilityd`, `trustd-private` — donc a priori accès
  en écriture à ses propres zones + tout fichier seulement protégé par l'xattr. (Il n'a ni
  `InstallCoordination.allowed`, ni `vfs.open-by-id`, ni `imdpersistence`, que backupd a en plus.)
- Fichiers consommés par des daemons plus privilégiés (candidats, **non vérifiés sur rootfs**) :
  classes listées dans le kernelcache = `TCC` (base TCC), `trustd`/`trustd-private` (trustd,
  trousseau), `amfid`, `mis-profiles`, `Lockdown`, `MobileGestaltCache`, `preferences`,
  `AppBundles`/`AppDataContainers`, `ProtectedSystemContainers`, `Safari`, `Shortcuts`,
  `WebClips`, `MobileContainerManager`, `MobileDocuments`, `os_eligibility`… La base
  `com.apple.private.security.storage.TCC` etc. sont les verrous posés précisément pour empêcher
  qu'un daemon compromis écrive dans le stockage d'un autre ; savoir si le bit 0x8
  (`rootless.install`) les ouvre toutes n'est pas établi par cette passe.
- launchd : voir § 1.4 — pas de création de job, pas de plist lisible au boot hors cache scellé.
- À noter : la « persistance » d'exécution existe seulement **par événement** (chaque sauvegarde
  recompile la base piégée → le SQL root s'exécute de nouveau).

### (c) Restauration d'une sauvegarde par backupd (côté PC)

Voir § 1.5. En résumé :
- **oui** : écrire dans le conteneur de données d'une autre app (`AppDomain-<bundleid>`), dans
  des conteneurs système partagés (`SysSharedContainerDomain-…`), dans les préférences
  (`ManagedPreferencesDomain` sans liste blanche ; `HomeDomain` avec listes), dans
  `SystemPreferencesDomain` (`/var/preferences`), et dans des fichiers du trousseau
  (`KeychainDomain` : `TrustStore.sqlite3`, `keychain-backup.plist`) lors d'une restauration
  complète ; c'est un pouvoir d'**altération de données**, pas d'exécution de code.
- **non** : sortir des domaines (traversée `..`, `/`, `.`) — fermé depuis 18.2 bêta 3 ; rien de
  public depuis pour 18.2–27.x.
- Prérequis : hôte appairé, sauvegarde (chiffrée pour le trousseau) ; côté appareil c'est
  BackupAgent2/backupd root qui écrit.
- Avec un root dans BackupAgent2, la restauration n'ajoute rien (le root écrit déjà), sauf si
  l'on songe à un scénario « PC malveillant » sans exploit : auquel cas c'est le même pouvoir
  que Cowabunga Lite/Nugget (réglages) ou TrollRestore (binaire système, impossible sans le bug
  CoreTrust + traversée).

### (d) hotd0g + root

- hotd0g = accès `mobile` à `Containers`/`Media`/`Library` (hors Trousseau/TCC/Health) depuis une
  app sandboxée. Combiné à root : **aucun gain de privilège** (root a déjà tout, ls Trousseau et
  TCC en plus via ses entitlements).
- Ce que hotd0g apporte au scénario : un moyen de **déposer** la base piégée dans
  `Library/SMS/…` (chemin du vecteur in-the-wild supposé de CVE-2026-145459) ou dans le conteneur
  d'une autre app, et d'exfiltrer des données, sans sauvegarde PC préalable. C'est une brique
  d'entrée, pas de sortie vers le jailbreak.

---

## 3. Pistes classées (vers le jailbreak final / la persistance)

| # | Piste | Prérequis | Effet si ça marche | Blocage | Preuve |
| --- | --- | --- | --- | --- | --- |
| 1 | **Bypass CoreTrust/AMFI** (0-day) | trouver la faille (notes 06/07 d'IA 3 : aucune) | TrollStore-like : le root helper est prêt (MobileInstallation SPI, `canmaplsdatabase`, MCM, `InstallCoordination` pour backupd, `rootless.install`) ; installation en état « System » + conteneurs + persistance possible | verrou principal, hors de cette passe | Faits (entitlements) + `agents/post-rce.md` § 4–5 |
| 2 | **Écriture data-only dans l'état « rootless » de daemons privilégiés** (TCC, trustd, amfid, mis-profiles, Lockdown, MobileGestaltCache, preferences…) via `rootless.install` + classes | root dans BackupAgent2 ; connaître xattr/classe des fichiers cibles | modifier l'état d'un daemon plus privilégié (confiance, politiques, réglages) ; **pas démontré** ; nécessite un chemin d'exploitation data-only de ce daemon | pas de rootfs 27.3 extrait → fichiers/classes inconnus ; la portée exacte du bit 0x8 vs classes n'est pas établie ; SSV peut couvrir une partie | **Nouveau** (désassemblage kernelcache § 1.3) ; hypothèse pour l'effet |
| 3 | Remplacer le binaire d'une app système « staged » (`/private/var/staged_system_apps/…`) | root + écriture hors SSV (xattr ?) | lancer un binaire modifié avec ses entitlements | AMFI refuse l'exécution d'un binaire non signé (même mur que 1) ; launch constraints | Faits (AMFI) + chemins vus dans ipsw-diffs 27.x |
| 4 | Restauration PC → conteneurs d'autres apps / préférences / fichiers trousseau | hôte appairé, sauvegarde | altération de données d'autres apps ; réglages | pas d'exécution de code ; traversée fermée depuis 18.2 b3 | Faits (gist, historique) ; non revérifié 27.3 |
| 5 | Profils de provisionnement (`mis.profiles.write`) | profil signé Apple | rien de plus | signature CMS Apple infalsifiable | Faits (TN3125) |
| 6 | Persistance au reboot | écriture dans le cache launchd scellé ou job launchd | job au boot | SSV + `(deny job-creation)` + cache scellé ; `/var/jb` ignoré | Faits (sandbox, sources tierces) |
| 7 | Exfiltration (Trousseau, Messages, données apps) | root | valeur pour une attaque, pas pour le jailbreak | — | Faits (entitlements) |

---

## 4. Spéculatif / non vérifié (à ne pas compter comme acquis)

- Quels fichiers de `/private/var` portent l'xattr `com.apple.rootless` et à quelle classe de
  stockage (pas de rootfs 27.3 dans le lab ; le kernelcache ne donne que les tables de noms).
- La portée exacte du bit `0x8` (`rootless.install`) : il évite le refus `forbidden-rootless-xattr`
  (§ 1.3 b) mais on n'a pas établi s'il vaut override pour les classes `storage.<X>` autre que
  celles portées par le processus (la fonction « derive storage class » n'a pas été suivie).
- Le premier appel de la fonction rootless du sandbox (stub externe sur `com.apple.rootless`)
  n'est pas résolu : sa sémantique exacte (xattr ? exemption ?) reste à confirmer.
- La lecture « launchd lit `/System/Library/xpc/launchd.plist` » vient de projets tiers
  (iDroid, Scion, hakios), pas de nos binaires 27.3.
- La restauration sur 27.3 : les domaines et listes sont ceux de `Domains.plist` (iOS 16.4) et du
  gist (28/10/2026) ; pas de vérification sur un IPSW 27.3 (rootfs non extrait).
- `InstallCoordination.allowed` de backupd (service `com.apple.backupd.installcoordination` du
  plist launchd) : pas analysé ; aucune évidence qu'il permette d'installer une app non signée.
- Le vecteur in-the-wild (SMS/pièces jointes) reste une hypothèse de `agents/mobilebackup-fix`.

---

## 5. Sources

**Internes (dépôt)** : `lab/backupd/env/entitlements-{backupd,BackupAgent2}-27.3.plist`,
`lab/backupd/env/sandbox-MobileBackup-27.3.sb`, `lab/plists/24C69__iPhone14,2/…/com.apple.mobilebackup2.plist`
et `com.apple.backupd.plist`, `agents/post-rce.md`, `agents/backupd-environment.md`,
`agents/mobilebackup-fix/RAPPORT.md`, `agents/chain-ios/RAPPORT.md`, `docs/state-of-play.md` §2.3 ;
kernelcache `lab/13pro/27.3-24C69/kernelcache.bin` + `agents/kernel-274-diff/parse_fileset.py`.

**Web** :
- leminlimez, « A deep dive into the iOS backup/restore system » — https://gist.github.com/leminlimez/c602c067349140fe979410ef69d39c28 (28/10/2026)
- Apple, TN3125 « Inside Code Signing: Provisioning Profiles » — https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles
- The Apple Wiki, « MobileInstallation » — https://theapplewiki.com/wiki/MobileInstallation ; « Rootless » — https://theapplewiki.com/wiki/Rootless ; « TrollStore » — https://theapplewiki.com/wiki/TrollStore
- lostfnm, hotd0g — https://github.com/lostfnm/hotd0g ; Malwarebytes 16/12/2026 — https://www.malwarebytes.com/blog/bugs/2026/12/unpatched-iphone-flaw-hotd0g-lets-apps-spy-on-other-apps ; nextjailbreak 20/12/2026 — https://nextjailbreak.com/hotd0g-ios-27-3-sandbox-escape-facet-tools
- blacktop/ipsw-diffs, `iOS/27_0_24A5355q_vs_27_0_24A5370h/Entitlements.md` — https://github.com/blacktop/ipsw-diffs/blob/main/iOS/27_0_24A5355q_vs_27_0_24A5370h/Entitlements.md (mention `com.apple.rootless.storage.*`, `com.apple.rootless.install` pour applekeystored)
- Constantin Clerc, CVE-2026-86886 (containermanagerd, corrigé en 27.0/26.7) — https://cclerc.ch/blog/2026/11/05/containermanagerd.html (hors 27.3, non exploitable)
- hrtowii, « Making a semi-jailbreak in a week » — https://www.hrtowii.dev/blog/making-a-semi-jailbreak-in-a-week ; Scion `docs/ios27/SILEO.md` (contexte rootless, hors stock)
- CVE-2024-44252 / Sparserestore / TrollRestore — https://github.com/JJTech0130/TrollRestore ; https://support.apple.com/en-us/121563

**Fichiers livrés** : `RAPPORT.md` ; `tools/probe_rootless_kernel.py` ;
`sources/probe_rootless_kernel.out` (sortie de référence : AMFI, sandbox, listes de classes).
