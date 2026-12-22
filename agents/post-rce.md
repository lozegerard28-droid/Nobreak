> **Rapport d'agent archivé le 2026-12-22.** Version de travail : `lab/exploit/post-rce/RAPPORT.md`.

# Post-RCE — Que donne une exécution de code root dans backupd / BackupAgent2 ? (iOS 27.3, iPhone 13 Pro)

Sous-agent « post-rce », 22/12/2026. Analyse documentaire et statique uniquement : **aucun test sur appareil, aucune exécution de code obtenue**. Les primitives amont (SQL smuggling par `VACUUM`, heap overflow FTS5 CVE-2026-154739) sont au stade labo Linux (`lab/sqlite/`).

## 0. Réponse courte

Une exécution de code dans `backupd` (sauvegarde iCloud) ou `BackupAgent2` (sauvegarde locale) donnerait une compromission **root (uid 0)**, dans un sandbox `MobileBackup` très permissif (`allow default`), avec de nombreux entitlements privilégiés : conteneurs d'apps, Messages, LaunchServices, MobileInstallation / InstallCoordination, trousseau de sauvegarde, écriture dans `/var/` (backupd), etc.

Cela **ne suffit pas** pour un TrollStore ni pour des apps non signées permanentes :

1. il manque un contournement de signature **CoreTrust/AMFI** (ou une faille noyau + contournement SPTM/TXM) pour exécuter du code non signé avec des entitlements arbitraires ;
2. il manque un mécanisme de **persistance** après reboot (volume scellé SSV, launchd, `deny job-creation`).

Ce que ça apporte : un contexte « root + droits d'installation » (le rôle de *root helper* de TrollStore serait déjà rempli), un accès total aux données et aux conteneurs, et une plateforme pour la recherche. Ce n'est ni la faille de signature ni la persistance.

## 1. Faits : le contexte d'exécution (d'après `lab/backupd/env/`)

### 1.1 Processus et uid

| Service | Binaire | `UserName` | MachServices |
| --- | --- | --- | --- |
| `com.apple.backupd` | `/System/Library/PrivateFrameworks/MobileBackup.framework/backupd` | absent → **root** | `com.apple.backupd`, `com.apple.backupd.installcoordination` |
| `com.apple.mobilebackup2` | `/usr/libexec/BackupAgent2 --lockdown --oneshot -v` | absent → **root** | `com.apple.lockdown.mobilebackup2` |

- Preuves : `lab/plists/24C69__iPhone14,2/System/Library/LaunchDaemons/com.apple.backupd.plist` et `com.apple.mobilebackup2.plist` ; `lab/backupd/env/RAPPORT.md`.
- `BackupAgent2` est le chemin de la **sauvegarde locale** (lockdownd, USB ou Wi-Fi) ; `backupd` celui de la sauvegarde iCloud. Les deux embarquent leur propre copie de `MBFileScanner`, `MBSQLiteFileHandle`, `MBDriveBackupEngine` et importent `_sqlite3_db_copy_compact` (donc la compaction SQLite vulnérable).

### 1.2 Sandbox `MobileBackup` (décompilé du kernelcache 27.3, 24C69)

Fichier : `lab/backupd/env/sandbox-MobileBackup-27.3.sb` (83 lignes).

- `(allow default)` : presque tout est permis.
- Refus ciblés : `file-mknod` ; montages/démontages hors `${HOME}`/`${FRONT_USER_HOME}` ; `file-read*`/`file-write*` sur `/private/var/run/mobile_image_mounter` ; `file-write-unlink` de `/private`, `/private/var`, `/private/var/run` ; `file-write-setugid` limité aux répertoires ; `qtn-exec-no-quarantine` (sauf entitlement `user-selected.executable`) ; `system-kas-info` ; et surtout **`(deny job-creation)`** (ligne 76).
- `(deny job-creation)` bloque la création de jobs launchd (voir § 3).

### 1.3 Entitlements (extraits de `lab/backupd/env/entitlements-*.plist`)

`backupd` : 106 clés. `BackupAgent2` : 62 clés. Principales capacités utiles ici :

| Domaine | backupd | BackupAgent2 |
| --- | --- | --- |
| Root / conteneurs | `MobileContainerManager.allowed`, `.otherIdLookup` | idem |
| Installation | `mobileinstall.allowedSPI` = `[CopySafeHarbors, Install, InstallForLaunchServices, CreateSerializedPlaceholder, Lookup, ProcessRestoredContainer, RegisterSafeHarbor, RemoveSafeHarbor, Uninstall, UninstallForLaunchServices]` ; `InstallCoordination.allowed` ; `appstored [Restore]` ; `install.distributor-info-source` | `mobileinstall.allowedSPI` = `[Archive, RemoveArchive, CopySafeHarbors, Install, InstallForLaunchServices, Uninstall, UninstallForLaunchServices, Lookup, ProcessRestoredContainer, RegisterSafeHarbor, RemoveSafeHarbor]` |
| LaunchServices | `coreservices.canmaplsdatabase` | idem |
| Fichiers | exception sandbox `absolute-path.read-write` = **`/var/`** ; `home-relative-path.read-write` = `/Media/Recordings/`, `/Library/Recordings/` ; `rootless.install` | `home-relative-path.read-write` = `/Media/Recordings/`, `/Library/Recordings/` ; `rootless.install` ; **pas** d'exception `/var/` explicite |
| Données système | `security.storage.MobileBackup`, `.MessagesMetaData`, `.FileProvider`, `.ManagedConfiguration`, `.DoNotDisturb`, `.eligibilityd`, `.trustd-private` ; `imcore.imdpersistence.database-access` | mêmes `security.storage.*` (sauf `imdpersistence`) |
| VFS | `vfs.snapshot`, `vfs.open-by-id`, `vfs.dataless-manipulation` ; `security.datavault.controller` | `vfs.snapshot`, `vfs.dataless-manipulation` ; `security.datavault.controller` |
| Trousseau / comptes | `keychain-backup-client` ; `keystore.devicebackup`, `keybag.create/load`, `lockassertion(.restore_from_backup)`, `stash.access` ; `restore-keychain` ; `keychain-access-groups [apple, appleaccount]` ; `accounts.allaccounts`, `appleaccount.fullaccess`, `authkit.client.private` | `keychain-backup-client` ; `restore-keychain` ; `keychain-access-groups [apple, appleaccount]` |
| lockdown / réglages | `lockdown.finegrained-get/set/remove` (liste restreinte, p. ex. `com.apple.mobile.backup/*`) ; `mis.profiles.write` ; `managedconfiguration.*` ; `security.hardened-process` | `lockdown.finegrained-get/set/remove` (même liste) ; `mis.profiles.write` ; `security.hardened-process` |
| TCC | `tcc.allow` = `[kTCCServiceMediaLibrary, kTCCServicePhotos]` | idem |
| Cloud | `aps-environment`, CloudKit (`systemService`, `spi`, `packages`, …), `masquerade` | — |
| Divers | `xpc.launchd.userspace-reboot` ; `usermanagerd.persona.fetch/setbundle/background` ; `lockdown.allow-save-value` ; `FairPlay-Classic-Client` | `backupd-connection-initiate` ; `allow-obliterate-device` ; `usermanagerd.persona.fetch` |

**Absents des deux listes** (vérifié par script sur les plists) : `platform-application`, `com.apple.private.security.no-sandbox`, `get-task-allow`, `dynamic-codesigning`, `com.apple.private.cs.debugger`, `task_for_pid-allow`, `com.apple.private.persona-mgmt`, toute clé `amfi.*` / `cs.allow-*`, `com.apple.private.cs.allow-jit`.
(`usermanagerd.persona.*` concerne les personas de données, pas le droit `com.apple.private.persona-mgmt` de lancer un binaire en uid 0.)

Ces deux binaires sont des binaires plateforme signés Apple : leurs entitlements s'appliquent déjà. Une RCE dans backupd hérite de **cette** liste, pas plus.

## 2. Ce que permettrait concrètement une RCE root dans backupd

### 2.1 Accès aux données et aux fichiers (le pouvoir immédiat)

- Lecture/écriture des conteneurs d'apps et des groupes (`MobileContainerManager`), et de `/var/` pour backupd ; Messages et pièces jointes (`MessagesMetaData`, `imdpersistence.database-access`) ; FileProvider ; photos/média (TCC `Photos`/`MediaLibrary` accordé d'office) ; réglages lockdown listés ; snapshots APFS (`vfs.snapshot`) ; base LaunchServices (`canmaplsdatabase`).
- Trousseau : `keychain-backup-client`, `keystore.devicebackup`, `keybag.create/load`, `restore-keychain` → accès aux sauvegardes de trousseau et aux clés de sauvegarde (impact confidentiel fort).
- C'est le vrai pouvoir immédiat : exfiltrer/modifier des données utilisateur et système avec uid 0, sans sandbox gênant.

### 2.2 Installation et gestion d'apps via les SPI autorisés

- `backupd` peut appeler MobileInstallation pour `Install`, `InstallForLaunchServices`, `Uninstall`, `Lookup`, `ProcessRestoredContainer`, `RegisterSafeHarbor`, `CopySafeHarbors`, `CreateSerializedPlaceholder` ; et parler à `InstallCoordination` (`InstallCoordination.allowed`). `BackupAgent2` a en plus `Archive`/`RemoveArchive`.
- **Ce que ça permet** : installer/désinstaller sans passer par l'UI ni demander l'autorisation de l'utilisateur, enregistrer des apps dans LaunchServices (état « System »), réparer des conteneurs restaurés, contourner les invites.
- **Ce que ça ne permet pas** : faire accepter ou lancer une app non signée, ni une app avec des entitlements hors de son profil de provisionnement.

Les contrôles restants :

1. **À l'installation** : c'est `installd` qui installe, et il valide le bundle via `libmis` — `+[MICodeSigningVerifier _validateSignatureAndCopyInfoForURL:withOptions:error:]` → `MISValidateSignatureAndCopyInfo`. Une app non signée ou ad-hoc échoue en `MIInstallerErrorDomain` 13 (`ApplicationVerificationFailed`, codes `0xE8008014` / `0xE800801C` / `0xE8008018`) ; un entitlement absent du profil échoue en `0xe8008015`. Les jailbreaks qui installent des IPA non signées patchent précisément ce contrôle (AppSync et équivalents), séparément du noyau.
2. **Au lancement** : AMFI/CoreTrust (noyau) vérifie la signature CMS et le cdhash ; pour les apps à l'état « User », FrontBoard refait en plus un contrôle `libmis` (c'est pour ça que TrollStore installe ses apps en « System »).
3. **Les entitlements** : chaque entitlement réclamé doit figurer dans le profil signé par Apple (allowlist ; TN3125). Un profil de développeur/entreprise ne peut pas contenir `platform-application`, `com.apple.private.security.no-sandbox`, etc. `mis.profiles.write` ne permet pas de forger un profil : le profil est signé en CMS par Apple.

- `canmaplsdatabase`, `InstallForLaunchServices`, `RegisterSafeHarbor` donnent l'écriture/rafraîchissement de l'enregistrement LaunchServices et de l'état System/User : c'est une partie de ce que fait le *root helper* de TrollStore, mais cela ne change rien à la validation de signature au lancement.
- Sources : Apple TN3125 ; Apple Wiki « MobileInstallation » (contrôle de signature à l'installation, patché séparément par les jailbreaks) ; OWASP MASTG-TECH-0056 ; recherche vphone-cli sur le contrôle `installd`/`libmis` ; étude `healthkit-entitlement-study` (ad-hoc/unsigné → `ApplicationVerificationFailed` ; entitlement hors profil → `0xe8008015`).

**Conclusion § 2** : les entitlements d'installation de backupd = un *root helper* d'installation tout prêt, mais il manque une signature valide ou un bypass CoreTrust. Et attention : même si le code s'exécute dans backupd, ce n'est pas un shell root généralisé — le processus est `hardened` (sans `dynamic-codesigning`, `get-task-allow`, `cs.debugger`) ; les pages non signées et les dylibs non signées sont refusées (TXM/AMFI ; depuis iOS 26, `vm_protect(... VM_PROT_EXEC)` exige `com.apple.private.cs.debugger`, cf. `research/notes/01-anatomie.md`). Ce serait du ROP/payload dans backupd, pas le lancement de nos binaires.

## 3. Persistance après reboot

- **SSV (iOS 15+)** : le volume système `/` est scellé cryptographiquement ; le noyau rejette toute donnée système non signée par Apple (Apple, « Signed system volume security »). `/System`, `/bin`, `/usr`, `/Library` (dont `/Library/LaunchDaemons`) ne sont pas modifiables.
- **launchd sur iOS 26/27** : d'après les projets qui font tourner iOS 26/27 (iDroid, Scion, hakios), launchd ne scanne plus les répertoires de plists : il lit son cache de jobs dans **`/System/Library/xpc/launchd.plist`**, chargé par `launchd_cache_loader` et vérifié via `SecStaticCode` + AMFI/trust cache (sauf boot-arg `launchd_unsecure_cache=1`). Ce cache est sur le volume scellé → non modifiable sans contournement SSV/TXM. *(Observation tierce, non revérifiée dans nos binaires 27.3.)*
- `/var/jb/Library/LaunchDaemons` n'est lu que par un launchd de jailbreak (injection par le jailbreak, comme Dopamine) ; sur iOS stock, `/var/jb` n'est jamais chargé par launchd.
- **Créer un job launchd à chaud** : `launchctl bootstrap` est refusé aux processus sandboxés. Le code source de launchd (`apple-oss-distributions/launchd`, `src/core.c`) fait `sandbox_check(ldc->pid, "job-creation", SANDBOX_FILTER_NONE) > 0` → `BOOTSTRAP_NOT_PRIVILEGED`. Or le sandbox `MobileBackup` contient `(deny job-creation)` (ligne 76 du profil), et les enfants héritent du sandbox. Le droit `com.apple.private.xpc.launchd.userspace-reboot` de backupd ne sert qu'à redémarrer userspace.
- **`com.apple.rootless.install`** : sur macOS il contourne les vérifications SIP de fichiers ; il ne contourne pas la signature du volume scellé (SSV) ni AMFI. Sur iOS, aucune source ne montre qu'il permet d'écrire sur le volume scellé ni d'exécuter du code non signé ; c'est une permission de type « rootless » sur des fichiers de données protégés (`SF_RESTRICTED` / xattr `com.apple.rootless`). À ne pas compter comme un bypass SSV.
- **Seule « persistance » liée à notre primitive** : `backupd`/`BackupAgent2` retraitent la base SQLite piégée à chaque sauvegarde ; le code se réexécute donc à chaque sauvegarde (si le fichier est toujours là), pas au démarrage, et cela ne fait tourner aucune app.

**Conclusion § 3** : sans faille noyau/SPTM (pour patcher launchd, injecter un dylib ou modifier le trust cache) ou faille de signature, un accès root userland dans backupd ne survit pas au reboot.

## 4. Pourquoi TrollStore exige plus — état au 22/12/2026

- **TrollStore 2.x (officiel)** = faille CoreTrust « multiple signer » (CVE-2023-41991), corrigée en iOS 17.0.1. Support officiel : iOS 14.0 bêta 2–16.6.1, 16.7 RC (20H18), 17.0. Rien de public au-delà.
- Le bug CoreTrust fait classer un binaire non-App Store comme signé App Store (policy flag) : AMFI l'exécute alors avec **tous** ses entitlements. FrontBoard fait en plus un contrôle `libmis` au lancement des apps « User » ; TrollStore installe donc ses apps en « System » et s'appuie sur un helper de persistance.
- **iOS 17.6 / 18** : restriction `com.apple.private.persona-mgmt` — un processus non root ne peut plus lancer de binaire root. Pour nous ce ne serait pas un obstacle (backupd est déjà root), mais le verrou de signature reste entier.
- **TrollStore Lite** (2.1, 2024, dépôt Havoc) : réservé aux appareils **jailbreakés** ; il s'appuie sur le bypass de signature du jailbreak (ou sur AppSync pour installer en « User »). Ne marche pas sur iOS stock.
- **Aucune faille CoreTrust/AMFI publique connue pour 17.0.1 → 27.x** au 22/12/2026. Nos notes (session 9) : alfiecg24 (2025) « CoreTrust is pretty strong now » ; le bug des signataires multiples est neutralisé ; le fork `embabyty/TrollStore27` est écarté (pas de nouvel exploit, re-signature qui casse le helper, `CS_EXECSEG_MAIN_BINARY` jamais écrit, erreur 181). Piste interne : diff CoreTrust/AMFI 27.3 ↔ 27.4 bêta 1 (+16 o de stubs CoreTrust, +128 o AMFI) à analyser ; rien de concluant.

## 5. Ce qu'il faudrait pour transformer la RCE backupd en TrollStore / jailbreak

- **Option A — TrollStore « pur »** : trouver un bypass CoreTrust/AMFI sur 27.3 (comparable à CVE-2023-41991) pour signer les binaires en « App Store » avec entitlements arbitraires. Alors seulement, une RCE root dans backupd (ou le root helper classique) pourrait installer/registrer les apps : les SPI MobileInstallation/InstallCoordination sont déjà dans backupd, `canmaplsdatabase` permet l'enregistrement LaunchServices, le sandbox `MobileBackup` est très permissif. Sans ce bypass : impossible de lancer une app non signée.
- **Option B — jailbreak** : faille noyau (KRW) + contournement SPTM/TXM sur A15 (et PAC) → patch AMFI/TXM, injection trust cache, patch launchd, `/var/jb` → TrollStore Lite ou installeur maison. C'est la piste P2–P6 des notes ; la RCE backupd n'en remplace aucune étape.
- **Option C — sans jailbreak** : LiveContainer + SideStore (rafraîchissement 7 jours), compte Apple Developer payant (365 jours), ou distribution officielle (App Store / TestFlight / entreprise). Voir `research/notes/04-sans-mac.md` § 1.1.

**Valeur réelle de la RCE backupd aujourd'hui** : (1) un pied root userland sur 27.3, avec accès aux données et aux SPI d'installation — utile pour la recherche (LaunchServices, conteneurs, Messages, trousseau de sauvegarde, tester MobileInstallation, attaquer d'autres daemons XPC) ; (2) le rôle de root helper déjà résolu si un bypass de signature apparaît plus tard ; (3) une cible d'exploit pour elle-même (FTS5), qui donnerait ce pied root.

## 6. Limites / non vérifié

- Aucun test sur appareil ; aucun code exécuté dans backupd ; l'exploit arm64e du FTS5 n'existe pas dans nos travaux (seulement SQL smuggling + crash ASan Linux dans `lab/sqlite/`).
- L'effet exact de `com.apple.rootless.install` et de `mis.profiles.write` sur iOS 27.3 n'est pas documenté publiquement ; les affirmations reposent sur les docs SSV/TN3125 et le contenu des entitlements.
- Le chargement des jobs launchd via `/System/Library/xpc/launchd.plist` sur iOS 26/27 vient de projets tiers (iDroid, Scion, hakios) ; pas revérifié dans nos binaires 27.3.
- La restriction `persona-mgmt` et l'état des contournements publics viennent de sources web consultées le 22/12/2026.

## 7. Sources

- Apple, « Signed system volume security » — https://support.apple.com/guide/security/signed-system-volume-security-secd698747c9/web
- Apple, TN3125 « Inside Code Signing: Provisioning Profiles » — https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles
- The Apple Wiki, « TrollStore » — https://theapplewiki.com/wiki/TrollStore
- The Apple Wiki, « CoreTrust » — https://theapplewiki.com/wiki/CoreTrust
- The Apple Wiki, « MobileInstallation » — https://theapplewiki.com/wiki/MobileInstallation
- The Apple Wiki, « Rootless » — https://theapplewiki.com/wiki/Rootless
- alfiecg24, « The State of iOS Jailbreaking in 2025 » (diapos, 20/05/2025) — https://raw.githubusercontent.com/alfiecg24/Presentations/main/The%20State%20of%20iOS%20Jailbreaking%20in%202025.pdf
- idownloadblog, « How to install and use TrollStore Lite » (04/09/2024) — https://www.idownloadblog.com/2024/09/04/how-to-install-trollstore-lite
- nextjailbreak, « TrollStore vs TrollStore Lite » (10/10/2026) — https://nextjailbreak.com/trollstore-vs-trollstore-lite-comparison
- OWASP MASTG-TECH-0056 (installation et vérification de signature) — https://github.com/OWASP/mastg/blob/master/techniques/ios/MASTG-TECH-0056.md
- Lakr233, vphone-cli, « The two gates between Xcode and a vphone guest » — https://lakr233.github.io/vphone-cli/research/Guest/xcode_install_signature_gate.html
- healthkit-entitlement-study, findings (26/08/2026) — https://github.com/DaniellowJar/healthkit-entitlement-study/blob/main/docs/findings.md
- deepwiki, ipainstaller « Code Signing & Entitlements » — https://deepwiki.com/autopear/ipainstaller/5.2-code-signing-and-entitlements
- apple-oss-distributions/launchd, `src/core.c` — https://github.com/apple-oss-distributions/launchd/blob/main/src/core.c
- tiann/iDroid, `tools/fwprep/launchd.go` et PR #2829 — https://github.com/tiann/iDroid/blob/main/tools/fwprep/launchd.go
- Scion-Project, `docs/ios27/SILEO.md` — https://github.com/Scion-Project/scion-kernel/blob/main/docs/ios27/SILEO.md
- hrtowii, « Making a semi-jailbreak in a week » — https://www.hrtowii.dev/blog/making-a-semi-jailbreak-in-a-week
- Microsoft Security Blog, « Analyzing CVE-2024-44243 » (entitlement `com.apple.rootless.install`, macOS) — https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions
- Sources internes : `lab/backupd/env/RAPPORT.md`, `lab/backupd/env/entitlements-backupd-27.3.plist`, `lab/backupd/env/entitlements-BackupAgent2-27.3.plist`, `lab/backupd/env/sandbox-MobileBackup-27.3.sb`, `lab/plists/24C69__iPhone14,2/System/Library/LaunchDaemons/*.plist`, `research/notes/01-anatomie.md`, `research/notes/03-pistes.md`, `research/notes/04-sans-mac.md`.
