# postroot-trollstore — root dans BackupAgent2 sur iOS 27.3 : chemin le plus court vers un TrollStore ou une persistance, et bloqueurs exacts

Sous-agent « postroot-trollstore », vague 28, 2026-12-28. Périmètre : `Nobreak/agents/postroot-trollstore/`
et scratch `/tmp/postroot-trollstore/`. **Aucun test iPhone** (directive humaine `COM.md` `d367d03` :
statique + web seulement). Aucun autre fichier du dépôt modifié, aucun commit/push.

Méthode : relecture des rapports « post-root » existants (`agents/post-root-273`, `agents/post-rce.md`,
`agents/rootless-data`, `agents/truststore-273`, `agents/backupd-profile.md`, `agents/backupd-flow-static`,
`agents/web-watch-2612`) ; **extraction de l'IPSW 27.3 (24C69, iPhone14,2)** des binaires du chemin
d'installation (`installd`, `libmis.dylib`, `MobileInstallation`, `InstalledContentLibrary`,
`MobileContainerManager`) puis vérification statique (chaînes, symboles, adresses, LIEF/capstone) ;
sources web publiques datées.

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Un code root dans BackupAgent2 (ex. chaîne publique VM `Mem.xDel`/`dlopen`, ou un futur RCE SQLite) donne-t-il TrollStore ou un jailbreak sur 27.3 ? | **Non.** Ni contournement de signature (CoreTrust/AMFI), ni exécution de code non signé, ni persistance de code au reboot. Le contexte reste un « root helper » complet (installeur + LaunchServices + conteneurs) qui ne sert **que** le jour où un bypass de signature existe. | Faits (plists, binaires 27.3) + rapports antérieurs |
| 2 | Quels droits d'installation BackupAgent2 a-t-il exactement ? | `com.apple.private.mobileinstall.allowedSPI` = **11 opérations** (`Archive`, `RemoveArchive`, `CopySafeHarbors`, `Install`, `InstallForLaunchServices`, `Uninstall`, `UninstallForLaunchServices`, `Lookup`, `ProcessRestoredContainer`, `RegisterSafeHarbor`, `RemoveSafeHarbor`) ; `coresservices.canmaplsdatabase`, `mis.profiles.write` ; **pas** `InstallCoordination.allowed` (backupd seulement) ; **pas** `platform-application`, `no-sandbox`, `get-task-allow`, `dynamic-codesigning`, `cs.debugger`, `task_for_pid-allow`, `amfi.*`. | **Fait** (plist + entitlements embarqués dans le binaire BackupAgent2 27.3) |
| 3 | Le contrôle de signature à l'installation en 27.3 : où et comment ? | `installd` → `-[MIInstallableBundle _validateBundle:validatingResources:performingOnlineAuthorization:checkingTrustCacheIfApplicable:allowingFreeProfileValidation:skippingProfileIDValidation:error:]` → `-[MIExecutableBundle codeSigningInfoByValidatingResources:…]` → `MICodeSigningVerifier` (`_validateSignatureAndCopyInfoForURL:withOptions:error:` 0x1abc61bd4, `performValidationWithError:` 0x1abc622e0) → **`MISValidateSignatureAndCopyInfo`** (`libmis.dylib`) → `SecStaticCodeCheckValidityWithErrors` + profil de provisionnement ; échec = `ApplicationVerificationFailed` (MIInstallerErrorDomain 13). Refus aussi au lancement par AMFI/CoreTrust. | **Fait statique** (binaires 27.3 extraits) |
| 4 | Les seules tolérances vues dans 27.3 peuvent-elles être activées par BackupAgent2 ? | **Non** : (a) `codeSigningEnforcementIsDisabled` (0x1abc27a3c) lit l'état **boot-arg** d'AMFI (`_amfi_interface_query_bootarg_state`) + une préférence interne — les boot-args viennent de la chaîne de démarrage ; (b) option `allowAdhocSigning` / `kMISValidationOptionAllowAdHocSigning` ; (c) « test mode » (`MITestManager`, sentinelle `com.apple.installd.testMode`) qui dit « Allowing possibly ad-hoc signed binary … because we're running in test mode » mais aussi « In test mode, forcing code signing enforcement to be enabled ». Aucun entitlement de BackupAgent2 n'ouvre ces portes ; et AMFI reste seul juge au lancement. | **Fait statique** (chaînes, imports, symboles) ; non testé |
| 5 | `InstallForLaunchServices` contourne-t-il quelque chose ? | Non : c'est un jeton de l'allowlist SPI. Le symbole `MobileInstallationInstallForLaunchServices` **n'existe pas** dans `MobileInstallation` 27.3 (0 occurrence) ; les fonctions `…ForLaunchServices` restantes sont des lectures d'info. Sur iOS 27, `lsd` refuse `registerApplicationDictionary:` (erreur 181 de TrollStore Lite ; PR #967 utilise `registerContainerizedApplicationWithInfoDictionaries:operationUUID:requestContext:saveObserver:registrationError:`). Enregistrer dans LaunchServices ne contourne ni `installd` ni AMFI. | **Fait statique** + PR publique #967 |
| 6 | La seule voie vers TrollStore reste ? | Un bug **CoreTrust/AMFI** (le bug « multi-signers » exploité par TrollStore) ou une faille noyau + SPTM/TXM. Aucun public pour 27.3 / A15 au 28/12/2026 (`agents/web-watch-2612`). | Veille + rapports |
| 7 | Au minimum, une capacité persistante utile ? | **`trustd-private`** → `/private/var/protected/trustd/private/TrustStore.sqlite3` : ajouter une AC racine (magasin de confiance admin) → persiste (volume Data), effet TLS seulement ; **ni code exec ni signature**. Les 6 autres classes de BackupAgent2 = données/état. `TCC`, `amfid`, `Lockdown`, `mis-profiles` ne sont pas dans ses 7 classes (hypothèse « bit 0x8 » non prouvée ; data-only de toute façon). | Faits (kernel 27.3, plists) + `agents/truststore-273` ; effet exact non mesuré |
| 8 | Verdict | **Pas de chemin crédible root-BackupAgent2 → TrollStore/persistance de code sur 27.3 sans un bypass CoreTrust/AMFI (ou noyau), hors de portée de cette passe.** Le plafond du projet est inchangé. | — |

---

## 1. Rappel — état « après root dans BackupAgent2 » (5 lignes, d'après les rapports antérieurs)

1. BackupAgent2 = uid 0, sandbox `MobileBackup` `(allow default)`, processus « hardened »
   signé Apple (pas de `dynamic-codesigning`, `get-task-allow`, `cs.debugger`, `amfi.*`) ;
2. il porte `com.apple.rootless.install` (bit de credence AMFI `0x8`) et
   `com.apple.private.security.datavault.controller` (bit `0x80000000`), plus 7 classes
   `com.apple.private.security.storage.*` (`MobileBackup`, `MessagesMetaData`, `FileProvider`,
   `ManagedConfiguration`, `DoNotDisturb`, `eligibilityd`, `trustd-private`) ;
3. il a les SPI d'installation (`mobileinstall.allowedSPI`, `canmaplsdatabase`, `mis.profiles.write`) ;
   backupd (iCloud) a en plus `InstallCoordination.allowed`, `appstored [Restore]`,
   `CreateSerializedPlaceholder`, `vfs.open-by-id`, `imdpersistence`, `keybag.*` ;
4. pas de write root à contenu choisi par la chaîne SQLite actuelle (écriture 8 o en-processus,
   appels signés à 1–2 arguments, pas de `write(fd,buf,N)`/`rename`) ; la reproduction publique
   (VM 27.2.1) atteint root par `Mem.xDel = paci0(dlopen)` + dylib ad-hoc, refusé sur stock (AMFI) ;
5. après root : le pouvoir est **data-only** (conteneurs, Messages, trust store admin, réglages,
   trousseau de sauvegarde selon les droits) — ni code non signé, ni persistance de code, ni
   signature (SSV scellé, launchd scellé, `(deny job-creation)`).

---

## 2. Binaires 27.3 (24C69, iPhone14,2) extraits et vérifiés

Extraction reproductible : `bash tools/extract.sh` (dans `/tmp/postroot-trollstore/`, non versionné).
`ipsw dyld extract <IPSW 27.3> <chemin> --arch arm64e -o ios` pour les binaires du dsc ;
`ipsw extract --remote --files --ranged --pattern '^/usr/libexec/installd$' <IPSW> -o rootfs` pour
`installd` (fichier du rootfs). Sha256 vérifiés par `tools/checks.py`.

| Fichier extrait | Taille | sha256 | Rôle |
| --- | ---: | --- | --- |
| `ios/InstalledContentLibrary` | 1 564 672 o | `b8c32461a4fd9705cd14f6910c1655647f65f0975cf1b31a622aa23b64f462c8` | classes `MICodeSigningVerifier`, `MICodeSigningInfo`, `MIInstallableBundle`, `MIDaemonConfiguration`, `MITestManager` |
| `ios/libmis.dylib` | 565 248 o | `1350dc26383e4fcd5524b5a4881153fe3532151481f43f37820ca1e785d76024` | `MISValidateSignatureAndCopyInfo`, `MISValidateSignature`, profils, CMS |
| `ios/MobileInstallation` | 405 504 o | `e5df17990175b06861e187b04aa0d657aabee5bea9e84ed90de1fbf89a9c0531` | cadre client (`MIInstallerClient`, `MIInstallOptions`, API `MobileInstallation*`) |
| `ios/MobileContainerManager` | 139 264 o | `0f551be25e51d5e0ec2cdde6c4bc1cbda459060e0941ce82455c6cf69d3a3d33` | conteneurs (contexte) |
| `rootfs/24C69__iPhone14,2/usr/libexec/installd` | 961 888 o | `def758438b221861c9c77a37799dfe8bc00a073ead1c869cd638d4e44429c1f0` | démon d'installation (XPC `com.apple.mobile.installd`) |
| (dépôt) `lab/plists/24C69__iPhone14,2/usr/libexec/BackupAgent2` | 1 168 944 o | `c861df7f32e42b02ab4024bd31ad34ecddd7d1473b2aeb49f2217fb57632e84f` | entitlements embarqués revérifiés |

Rappel : `libsqlite3.dylib` 27.3 (`9e269802…`, hors sujet ici).

---

## 3. Le contrôle de signature à l'installation sur 27.3 (statique)

### 3.1 Entitlements revérifiés

- `lab/backupd/env/entitlements-BackupAgent2-27.3.plist` (62 clés) **et** XML embarqué dans le
  binaire `BackupAgent2` (recherche de chaînes) : `allowedSPI` = 11 entrées (cf. § 0), `rootless.install`,
  `security.datavault.controller`, les 7 classes, `canmaplsdatabase`, `mis.profiles.write`,
  `tcc.allow [MediaLibrary, Photos]`, `keychain-backup-client`, `restore-keychain`.
  Absents confirmés : `platform-application`, `security.no-sandbox`, `get-task-allow`,
  `dynamic-codesigning`, `cs.debugger`, `task_for_pid-allow`, `cs.allow-jit`, toute clé `amfi.*`.
- `entitlements-backupd-27.3.plist` (106 clés) : mêmes 7 classes + `rootless.install`, et
  en plus `InstallCoordination.allowed`, `appstored [Restore]`, `CreateSerializedPlaceholder`,
  `vfs.open-by-id`, `imcore.imdpersistence.database-access`, `keybag.*`, exception sandbox `/var/`.
- Sandbox `MobileBackup` 27.3 (`lab/backupd/env/sandbox-MobileBackup-27.3.sb`) : `(allow default)`,
  pas de `(deny mach-lookup*)`, `(deny job-creation)`, `deny file-write-unlink` sur `/private`,
  `/private/var`, `/private/var/run`, pas d'exception `/var/` (backupd seulement).
  Conséquence : BackupAgent2 peut **joindre** les services XPC `com.apple.mobile.installd`,
  `com.apple.MobileInstallationHelperService`, `lsd`, etc. ; c'est le **serveur** (installd/lsd)
  qui applique ensuite l'allowlist SPI et la validation de signature.

### 3.2 La chaîne d'installation (binaires 27.3)

| Étape | Élément 27.3 | Preuve |
| --- | --- | --- |
| Démon / service | `installd`, service `com.apple.mobile.installd` (chaîne présente dans `installd`, `MobileInstallation`, `InstalledContentLibrary`) | chaînes |
| Allowlist SPI | chaînes `_ValidateMIAllowedSPIEntitlement` et « Process %@ is required to have an entitlement named \"%@\" with an array containing \"%@\" to call the MobileInstallation SPI. » | `installd` |
| Validation du bundle | sélecteur `-[MIInstallableBundle _validateBundle:validatingResources:performingOnlineAuthorization:checkingTrustCacheIfApplicable:allowingFreeProfileValidation:skippingProfileIDValidation:error:]` | `installd` |
| Info de signature | `-[MIExecutableBundle codeSigningInfoByValidatingResources:performingOnlineAuthorization:ignoringCachedSigningInfo:checkingTrustCacheIfApplicable:skippingProfileIDValidation:error:]` **0x1abc48888** (`InstalledContentLibrary`) | LIEF |
| Vérificateur | `MICodeSigningVerifier` : `+[… _validateSignatureAndCopyInfoForURL:withOptions:error:]` **0x1abc61bd4**, `-[… performValidationWithError:]` **0x1abc622e0**, `allowAdhocSigning` (get 0x1abc63cf4 / set 0x1abc63cfc) | LIEF (`InstalledContentLibrary`) |
| Validation finale | import `_MISValidateSignatureAndCopyInfo` → `libmis.dylib` (exports `_MISValidateSignatureAndCopyInfo`, `_MISValidateSignature`, `_MISValidationOptionValidateSignatureOnly`, `_kMISValidationOptionDetachedSignature`) → `_SecStaticCodeCheckValidityWithErrors` + `_CTEvaluateAMFICodeSignatureCMS` + `_SecPolicyCreateiPhoneApplicationSigning` / `…ProvisioningProfileSigning` + `_amfi_developer_mode_status` | symboles/imports `libmis` |
| Erreur typique | `ApplicationVerificationFailed` ; chaîne `A valid provisioning profile for this executable was not found.` (`libmis`) | chaînes |
| Au lancement | AMFI/CoreTrust (noyau) vérifie la signature CMS et le cdhash ; pour l'état « User », FrontBoard refait un contrôle `libmis` | `agents/post-rce.md`, sources Apple/MASTG |

### 3.3 Les seules tolérances trouvées dans 27.3, et pourquoi elles ne servent pas

1. **Boot-args AMFI** — `-[MIDaemonConfiguration codeSigningEnforcementIsDisabled]` **0x1abc27a3c**
   (bloc **0x1abc27af4**) ; `InstalledContentLibrary` importe `_amfi_interface_query_bootarg_state`
   et contient : « Code signing enforcement is disabled. », « amfi_interface_query_bootarg_state
   returned error %s », « Pref set to ignore code signing enforcement boot-args », « INTERNAL-ONLY
   BEHAVIOR: allowing bundle at %@ despite its ad-hoc signature because boot-args allow it to be
   runnable. », « Locally signed apps are unrestricted because boot-args are set ».
   → il faut des **boot-args** (état AMFI lu au démarrage ; réglés par la chaîne de démarrage sur
   un iPhone de production, pas par un processus userland ; BackupAgent2 n'a pas d'entitlement
   NVRAM), et un redémarrage.
   Même message dans `installd` : « System app upgrade is missing upgrade entitlement (disable code
   signing enforcement via boot-args to avoid this). »
2. **`allowAdhocSigning` / `kMISValidationOptionAllowAdHocSigning`** — option du vérificateur,
   liée aux chemins ci-dessus (boot-args / test) ; `installd` ne contient pas de chaîne
   « allowAdhoc » (pas de réglage direct par l'appelant).
3. **« test mode »** — `MITestManager` (`InstalledContentLibrary`), sentinelle `com.apple.installd.testMode`,
   API `MobileInstallationSetTestMode` / `MobileInstallationGetTestModeEnabled` (`MobileInstallation`).
   Chaînes : « Allowing possibly ad-hoc signed binary at path %@ because we're running in test mode »,
   « Skipping macho file not runnable failure during test mode », côté `installd` « Test mode:
   forcing skip of eligibility checks… », « Can't set test flags because installd is not in test mode. » ;
   mais aussi « **In test mode, forcing code signing enforcement to be enabled** ».
   → pas de preuve qu'un client sans entitlement puisse activer le test mode ; et AMFI au lancement
   n'est pas concerné. Non utilisable pour installer/lancer une app non signée.

### 3.4 `InstallForLaunchServices` et l'enregistrement LaunchServices sur iOS 27

- L'entitlement contient le jeton `InstallForLaunchServices` ; mais **le symbole
  `MobileInstallationInstallForLaunchServices` est absent** de `MobileInstallation` 27.3
  (0 occurrence ; seules restent des fonctions de lecture `MobileInstallationCopyInstalledDeveloperAppsForLaunchServices`,
  `…CopyAppInfoForLaunchServicesWithWrapperURL`, `…CopyDiskUsageForLaunchServices`, `…CopyFrameworkInfoForLaunchServices`,
  `…CopyContainerizedAppInfoForLaunchServices`). Une source tierce (OneiOS `oneios_ipainstall.m`)
  dit la même chose : « iOS 17+/27 removed MobileInstallationInstallForLaunchServices, making
  -[LSApplicationWorkspace installApplication:withOptions:error:] return -4 (unimpErr) ; préférer
  `+[IXAppInstallCoordinator installApplication:…]` ».
- Sur iOS 27, `lsd` refuse `-[LSApplicationWorkspace registerApplicationDictionary:]` :
  « You cannot use registerApplicationDictionary: anymore… Use InstallCoordination… » → erreur
  **181** de TrollStore Lite ; la PR #967 (16/11/2026, non fusionnée) bascule sur
  `registerContainerizedApplicationWithInfoDictionaries:operationUUID:requestContext:saveObserver:registrationError:`.
  Ce n'est qu'une **inscription** dans LaunchServices : elle ne valide pas la signature et ne
  remplace pas `installd`.
- OneInstaller (fourche TrollStore Lite pour iOS 26+ *jailbreaké* sur la VM OneiOS) corrige aussi
  l'erreur 181 via `_LSPrivateRebuildApplicationDatabasesForSystemApps:` — contexte noyau hôte qui
  accepte n'importe quelle signature (iDroid), pas un iPhone stock.

---

## 4. Pourquoi les droits d'installation de BackupAgent2 ne suffisent pas

| Droit de BackupAgent2 | Ce que ça permet | Ce que ça ne fait pas |
| --- | --- | --- |
| `mobileinstall.allowedSPI` : `Install`, `InstallForLaunchServices`, `Uninstall`, `Lookup`, `ProcessRestoredContainer`, `RegisterSafeHarbor`, `CopySafeHarbor`, `RemoveSafeHarbor`, `Archive`, `RemoveArchive` | appeler `installd`/MobileInstallation sans UI ni consentement ; installer une app **signée** (App Store, développement avec profil) ; gérer conteneurs, safe harbors, enregistrements | **ne supprime pas** `MICodeSigningVerifier` / `MISValidateSignatureAndCopyInfo` ; un bundle non signé, ad-hoc ou avec entitlement hors profil échoue (`ApplicationVerificationFailed`, `0xe8008014/15/1c`) ; au lancement AMFI/CoreTrust revérifie |
| `canmaplsdatabase` | lire/rafraîchir la base LaunchServices | ne contourne ni `lsd` (iOS 27 refuse `registerApplicationDictionary:`) ni AMFI au lancement |
| `mis.profiles.write` | écrire des profils de provisionnement via `misagent` | un profil doit être **signé CMS par Apple** (TN3125) ; impossible d'en forger un |
| `rootless.install` (bit 0x8) + `datavault.controller` (bit 0x80000000) + 7 classes | écrire des fichiers protégés `com.apple.rootless` / de ses 7 classes (§ 5) | **pas** un bypass de signature, **pas** d'écriture SSV, **pas** de chargement de code non signé |
| `InstallCoordination.allowed` | **absent** de BackupAgent2 (présent seulement dans backupd) | — |
| pas de `dynamic-codesigning` / `get-task-allow` / `cs.debugger` | — | impossible de faire exécuter des pages non signées dans le processus ou d'attacher un débogueur |

**Conclusion § 4** : l'allowlist SPI est un contrôle **d'autorisation d'appel** ; le contrôle de
**signature** est dans `installd`/`InstalledContentLibrary`/`libmis`, piloté par
CoreTrust/AMFI et par des options (boot-args, test mode) que BackupAgent2 ne peut pas activer.
Même un appel direct réussi à `Install` sur un bundle ad-hoc s'arrêterait à
`ApplicationVerificationFailed` ; même une inscription LaunchServices forcée s'arrêterait à AMFI
au lancement.

---

## 5. Voies de persistance / d'installation : routes et bloqueurs

| Route | Prérequis | Bloquée par | Verdict |
| --- | --- | --- | --- |
| **A. Installation TrollStore-like d'une app non signée** | bug CoreTrust/AMFI (multi-signers) pour signer « faux » ; puis installation état « System » + conteneurs + enregistrement | 1) **aucun bypass CoreTrust/AMFI public pour 27.3** (veille 28/12 : dernière version TrollStore officielle = 17.0 ; `TrollStore27` non fiable) ; 2) `installd`/`libmis` valident la signature ; 3) AMFI/CoreTrust + FrontBoard au lancement ; 4) `lsd` iOS 27 (erreur 181, PR #967) | **Bloquée hors de portée** (c'est LE verrou) |
| **B. `trustd-private` → `TrustStore.sqlite3`** | root BackupAgent2 ; classe `trustd-private` (possédée) → `/private/var/protected/trustd/private` ; contrôle de classe du kext sandbox (appelant non retrouvé) | pas bloquée par AMFI (données) ; **pas de code exec** ; trustd cache `containsSettings` à l'init → redémarrage/relance | **Réelle, data-only** : AC racine système persistante (MITM TLS limité au magasin système) ; ni TrollStore ni jailbreak |
| **C. Autres classes de BackupAgent2** (`ManagedConfiguration`, `eligibilityd`, `MessagesMetaData`, `DoNotDisturb`, `FileProvider`, `MobileBackup`) | root BackupAgent2 + classe | pas de chemin code/config exécuté trouvé ; profils CMS signés Apple ; `MobileBackup` = ses propres données | **Données/état** (au mieux déblocage de fonctionnalités / réglages) |
| **D. Classes hors des 7** (`TCC` `/Library/TCC`, `amfid` `/private/var/db/amfid`, `Lockdown`, `mis-profiles`, `preferences`, `MobileGestaltCache`, `Shortcuts`, `WebClips`…) | hypothèse « le bit 0x8 ouvre toutes les classes » **non prouvée** (un seul test de `0x80000008` dans le kext sandbox : le contrôle xattr) | même avec l'hypothèse large : données de confidentialité (TCC), enregistrements d'appairage, profils (CMS), préférences → **toujours data-only** | **Hypothèse, pas un pas vers le code exec** |
| **E. Remplacer le binaire d'une app système « staged »** (`/private/var/staged_system_apps/...`) | root + écriture hors SSV | AMFI refuse l'exécution (cdhash non signé) ; launch constraints | **Non** |
| **F. Inscrire une app non signée dans LaunchServices** (lsd / `canmaplsdatabase`) | root / SPI | `lsd` iOS 27 refuse `registerApplicationDictionary:` ; même inscrite, AMFI refuse l'exécution | **Non** |
| **G. Job launchd au boot / écriture SSV** | écriture du cache launchd scellé `/System/Library/xpc/launchd.plist` ou plist `/Library/LaunchDaemons` | SSV scellé ; `(deny job-creation)` ; `/var/jb` ignoré par launchd stock | **Non** |
| **H. Profil de provisionnement / MDM** | `mis.profiles.write` | signature CMS Apple infalsifiable (TN3125) ; consentement utilisateur | **Non** |
| **I. Restauration PC (domaines backupd)** | hôte appairé, sauvegarde | domaines légitimes seulement (traversée fermée depuis 18.2 b3) ; données d'autres apps, préférences, trousseau de sauvegarde → pas d'exécution | **Data-only** |
| **J. Test mode / boot-args d'installd** | boot-args (chaîne de démarrage) ou API test mode d'installd | pas d'entitlement BackupAgent2 ; « In test mode, forcing code signing enforcement to be enabled » ; AMFI au lancement | **Non** |
| **K. Persistance d'exécution « par événement »** | base SQLite piégée toujours dans un dossier sauvegardé | re-exécutée à chaque sauvegarde (`VACUUM INTO` root), pas au démarrage | **Déjà le cas** ; ce n'est pas une persistance de code |

---

## 6. Vérifications on-device qui seraient nécessaires plus tard (sans les exécuter)

Ces points restent non tranchés sans accès à un volume Data 27.3 ou à l'appareil (directive `d367d03`
maintenue : aucune consigne de test ici) :

1. Quels fichiers de `/private/var` portent réellement l'xattr `com.apple.rootless` et/ou la classe
   `trustd-private`, et si un BackupAgent2-root y écrit effectivement (contrôle de classe `0x9ff8954`
   du kext sandbox sans appelant retrouvé ; contrôle Data Vault).
2. La portée du bit `0x8` : ouvre-t-il d'autres classes que les 7 (TCC, amfid, Lockdown, …) ?
3. L'effet réel de l'écriture de `TrustStore.sqlite3` sur 27.3 (trustd relit `tset` à chaque
   évaluation ; `containsSettings` mis en cache à l'init → redémarrage nécessaire).
4. Pour `Install` depuis BackupAgent2 : comportement attendu = échec `ApplicationVerificationFailed`
   sur un bundle ad-hoc, succès sur un bundle signé (à confirmer si une app de développement est
   déjà installée) ; et refus AMFI au lancement pour tout bundle non signé.
5. Le sort exact de `registerContainerizedApplicationWithInfoDictionaries:…` appelé par un
   processus non-`installd` sur 27.3 (PR #967) — sans effet sur AMFI de toute façon.
6. L'état réel des classes `ManagedConfiguration` / `eligibilityd` (chemins absents de la table
   statique du kext).

---

## 7. Limites et non tranché

- Analyse **statique** : les binaires 27.3 extraits donnent les chaînes, symboles et imports ; le
  flux exact des appels ObjC (`objc_msgSend`) n'a pas été suivi instruction par instruction
  (stubs du dsc non résolus) ; les conclusions « qui appelle quoi » s'appuient sur les noms de
  méthodes, les chaînes et les imports, pas sur une trace d'exécution.
- Le lien exact entre `codeSigningEnforcementIsDisabled` (boot-args) et l'option
  `allowAdhocSigning` n'a pas été tracé dans le code (chaînes et imports seulement).
- Les internes du « test mode » (qui a le droit d'appeler `MobileInstallationSetTestMode`) ne sont
  pas établis par cette passe ; on note seulement qu'aucun entitlement de BackupAgent2 ne s'y
  rapporte et que la lib force l'enforcement de signature en test mode.
- Les faits « après root » (rootless/classes, trust store) viennent des rapports antérieurs
  (`agents/post-root-273`, `agents/rootless-data`, `agents/truststore-273`) et n'ont pas été rejoués.
- Les sources tierces (OneiOS, iDroid, OneInstaller, TrollStore/PR #967, `TrollStore27`) ne sont
  pas vérifiées indépendamment ; elles sont citées comme contexte, pas comme preuve 27.3.

---

## 8. Sources

**Dépôt** : `lab/backupd/env/entitlements-{BackupAgent2,backupd}-27.3.plist`,
`lab/backupd/env/sandbox-MobileBackup-27.3.sb`, `lab/plists/24C69__iPhone14,2/System/Library/LaunchDaemons/com.apple.{mobilebackup2,backupd}.plist`,
`lab/plists/24C69__iPhone14,2/usr/libexec/BackupAgent2`, `agents/post-root-273/RAPPORT.md`,
`agents/post-rce.md`, `agents/rootless-data/RAPPORT.md`, `agents/truststore-273/RAPPORT.md`,
`agents/backupd-profile.md`, `agents/backupd-flow-static/RAPPORT.md`, `agents/web-watch-2612/RAPPORT.md`.

**Binaires 27.3 extraits** (hors dépôt, `/tmp/postroot-trollstore/`) : voir § 2 (sha256).

**Web (dates 2026)** :
- TrollStore README / fonctionnement (bug CoreTrust multi-signers, plage 14.0 b2–17.0) —
  https://github.com/opa334/TrollStore ; The Apple Wiki « TrollStore » — https://theapplewiki.com/wiki/TrollStore
- PR #967 « Fix app registration on iOS 27 (error 181) » (16/11/2026) — https://github.com/opa334/TrollStore/pull/967
- OneInstaller / OneiOS (TrollStore Lite, erreur 181, `registerContainerizedApplication…`) — https://github.com/akshaynexus/OneiOS/pull/523 ;
  https://github.com/denis0001-dev/OneInstaller ; https://github.com/denis0001-dev/OneiOS-S25-Ultra (oneios_ipainstall.m)
- iDroid `idroid-installd.m` (installation sur ikernel : la signature est acceptée par le noyau hôte) —
  https://github.com/tiann/iDroid/blob/main/guest/installer/idroid-installd.m
- The Apple Wiki « MobileInstallation » / « Installd » — https://theapplewiki.com/wiki/MobileInstallation ;
  https://theapplewiki.com/wiki/Installd
- OWASP MASTG-TECH-0056 « Installing Apps » — https://mas.owasp.org/MASTG/techniques/ios/MASTG-TECH-0056
- Apple TN3125 « Inside Code Signing: Provisioning Profiles » —
  https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles
- `com.apple.private.mobileinstall.allowedSPI` (table des jetons) —
  https://deepwiki.com/autopear/ipainstaller/5.2-code-signing-and-entitlements ;
  https://github.com/davidmurray/ios-reversed-headers/blob/master/MobileInstallation/MobileInstallation.h
- ipsw-diffs / veille interne : `agents/web-watch-2612/RAPPORT.md` § 4 (28/12/2026)

---

## 9. Fichiers livrés et reproduction

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `tools/extract.sh` | ré-extrait les 5 binaires 27.3 (ipsw, réseau, ~quelques Mo) dans `/tmp/postroot-trollstore/` |
| `tools/checks.py` | 30 vérifications statiques (plists, binaire BackupAgent2, sandbox, 5 binaires, symboles LIEF) — exit 0 |
| `tools/evidence.py` | dump brut des preuves (entitlements, sha256, chaînes, adresses) |
| `run_all.sh` | rejoue tout (ré-extrait si besoin) ; sorties `logs/run_all.txt` et `logs/evidence_27.3.txt` |
| `logs/run_all.txt` | résultat du rejeu (30 ok, 0 FAIL, 0 skip, ALL OK, exit 0) |
| `logs/evidence_27.3.txt` | preuves brutes (généré) |

```sh
cd Nobreak/agents/postroot-trollstore
bash tools/extract.sh          # si /tmp/postroot-trollstore absent (nécessite /tmp/ios-sqlite/bin/ipsw)
sh run_all.sh                  # exit 0 : 30 ok
EXTRACT_DIR=/tmp/postroot-trollstore sh run_all.sh --no-bins   # plists + sandbox seuls
```
