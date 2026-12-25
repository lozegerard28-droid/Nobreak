# rootless-data — protection « rootless » / Data Vault d'iOS 27.3 : classes, chemins, ce que BackupAgent2-root peut modifier, et ce que ça donne

Sous-agent « rootless-data », 2026-12-25. Périmètre : `Nobreak/agents/rootless-data/` et scratch
`/tmp/rootless-data/`. **Recherche statique (kernelcache 27.3), sources publiques et lecture du
dépôt ; aucun test iPhone** (directive humaine `COM.md` `d367d03`). Aucun autre fichier du dépôt
modifié, aucun commit/push.

Question : depuis un root dans BackupAgent2 portant le bit de credence `0x8`
(`com.apple.rootless.install`), quelles données « rootless » de daemons plus privilégiés (ou de
l'état de sécurité) peuvent être modifiées, et l'une d'elles donne-t-elle un pas réel (code exec
plus privilégié, TCC/privacy élargi, bypass de vérification, persistance) sur 27.3 ?

**Statut des preuves** : *kernel 27.3* = lu par désassemblage du kernelcache 27.3 (24C69,
iPhone14,2) ; *const 27.3* = chaînes du kext sandbox 27.3 ; *public* = doc/OSS Apple ou sources
tierces ; *hypothèse* = non vérifié.

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Mécanisme « rootless » d'iOS 27 | Trois briques : (a) **AMFI** transforme l'entitlement `com.apple.rootless.install` (alias `com.apple.private.security.install`) en bit de credence `0x8`, `.heritable` en `0x800008`, `datavault.controller` en `0x80000000` ; (b) le **kext sandbox** (`rootless.c`) lit l'xattr `com.apple.rootless` du vnode : si présent et cred sans `0x80000008` → violation `forbidden-rootless-xattr` ; (c) une fonction vérifie l'entitlement de **classe** `com.apple.rootless.storage.<C>` **ou** `com.apple.private.security.storage.<C>` ; en plus, conversion « data vault » du chemin (`failed to convert data vault`, `com.apple.rootless.datavault.metadata`). | **kernel 27.3** |
| 2 | Quels chemins sont protégés par quelle classe ? | Le kext sandbox 27.3 contient la table statique des chemins des classes (p. ex. `TCC → /Library/TCC`, `trustd-private → /private/var/protected/trustd/private`, `Lockdown → /private/var/root/Library/Lockdown`, `amfid → /private/var/db/amfid`, `mis-profiles → /private/var/MobileDevice/ProvisioningProfiles`…). 128 chaînes relevées (`sources/class_paths_273_strings.txt`, § 2). | **const 27.3** ; appariement classe→chemin déduit du nom et de l'ordre (haute confiance, pas 100 %) |
| 3 | Classes de BackupAgent2 (`entitlements-BackupAgent2-27.3.plist`) | **7** : `MobileBackup`, `MessagesMetaData`, `FileProvider`, `ManagedConfiguration`, `DoNotDisturb`, `eligibilityd`, `trustd-private` — les mêmes que backupd. Plus `com.apple.rootless.install` (bit `0x8`). | **fait** (plist du dépôt) |
| 4 | Le bit `0x8` ouvre-t-il **toutes** les classes ? | **Non établi.** Le seul test du mot `0x80000008` dans le kext sandbox est le contrôle xattr (`0x9ff82c8`). Une fonction de contrôle par nom de classe existe (`0x9ff8954`) et aucune exemption par drapeau n'y est visible — mais son site d'appel n'a pas été retrouvé (appel indirect/autre kext). Lecture prudente : `rootless.install` n'ouvre que les fichiers taggés `com.apple.rootless` *sans* exigence de classe ; les 7 classes restent la limite réelle. Lecture large (non prouvée) : il ouvrirait aussi les classes, et BackupAgent2 pourrait écrire TCC, amfid, Lockdown… | **hypothèse** (deux lectures ; § 4) |
| 5 | Ce que BackupAgent2-root peut modifier, et effet | Tableau § 3. **Seule classe à effet de sécurité net : `trustd-private`** → `/private/var/protected/trustd/private` (magasin de confiance admin + configuration admin de trustd ; sur iOS `TrustStore.sqlite3`). Écrire là = modifier les racines/stratégies de confiance TLS du système (MITM possible des connexions qui s'appuient sur la confiance système). Les 6 autres classes (`DoNotDisturb`, `MessagesMetaData`, `FileProvider`, `ManagedConfiguration`, `eligibilityd`, `MobileBackup`) = données d'app/état, piste « déblocage de fonctionnalités » au mieux spéculative. | **public** (source OSS trustd) + **const 27.3** + **hypothèse** pour l'effet |
| 6 | Un pas vers le code exec ou le jailbreak ? | **Non.** Aucune de ces écritures ne donne d'exécution de code, de contournement de signature ni de persistance au reboot (SSV scellé, launchd scellé, `deny job-creation`). C'est un pouvoir **data-only post-root**, utile seulement après une RCE root dans BackupAgent2 (et notre chaîne SQLite ne donne pour l'instant qu'une écriture mémoire en-processus, pas une écriture de fichier root). | **verdict** |
| 7 | Effet de bord utile pour une autre piste (hotd0g) | La même table explique ce que hotd0g (uid 501, jeton `Library`) **ne peut pas** lire/écrire : les dossiers de classe sous `/Library` (`TCC`, `Safari`, `Calendar`, `Health`, `Notes`, `Mail`, `MessagesMetaData`, `WebClips`, `IdentityServices`, `PrivacyAccounting`, `AppleMediaServices`, `FaceTime`…) sont refusés à un processus sans l'entitlement de classe — cohérent avec « hotd0g hors TCC/Trousseau/Health » (`agents/post-root-273`). | **const 27.3** + **hypothèse** |

---

## 1. Mécanisme vérifié dans le kernelcache 27.3 (faits)

Sources : `agents/post-root-273/sources/probe_rootless_kernel.out` (entitles AMFI, contrôle xattr,
listes de classes) et cette passe (`tools/kernel_disasm.py`, `tools/kernel_flag_xrefs.py`,
`sources/kernel_rootless_evidence.txt`).

### 1.1 AMFI → drapeaux de credence

- `com.apple.private.security.install` / `com.apple.rootless.install` → bit **`0x8`** ;
  `.heritable` → `0x800008` ; `restricted-nvram-variables.heritable` → `0x80008000` ;
  `datavault.controller` → **`0x80000000`** ; `get-task-allow` → `0x2a00`.
  (fonction AMFI `0xfffffff008efdef0`, déjà dans `post-root-273`.)

### 1.2 Kext sandbox `com.apple.security.sandbox` (27.3, 24C69)

- **Contrôle xattr** `0xfffffff009ff82c8` (déjà vu) : `vnode_hasxattr(vnode, "com.apple.rootless")` ;
  si absent → rien ; si présent : lit les drapeaux de credence (`0xfffffff009ffb938`) et teste
  `0x80000008` (`mov w8,#8 ; movk w8,#0x8000,lsl16 ; tst w0,w8`). Bit présent → autorisé ;
  sinon violation sandbox `forbidden-rootless-xattr` (`0x9ff8354`) et retour 1.
- **Contrôle de classe par entitlement** `0xfffffff009ff8954` : appelle la recherche d'entitlement
  `0xfffffff009ff89f0` avec la chaîne `"com.apple.rootless.storage."` (0xfffffff007a33901) puis,
  en repli, `"com.apple.private.security.storage."` (0xfffffff007a3391d), concaténée au nom de
  classe porté par la structure (`+0x130`). C'est exactement la règle « classe » décrite par la
  doc publique (§ 5).
- **Conversion / dérivation de classe** (`rootless.c`) : messages `failed to derive storage class`,
  `path not configured as static storage class`, `failed to convert data vault on %s: %s: %d`,
  `failed to get id for static storage class "%s"`, `com.apple.rootless.datavault.metadata`,
  `msengagementd.classicdatavault`. Donc : à l'accès, le sandbox attache au vnode une classe
  (xattr `com.apple.rootless` ou table de chemins statiques, § 2) et/ou le convertit en « data
  vault ».
- Aucune autre occurrence du mot `0x80000008` dans le kext sandbox (un seul test : `0x9ff82fc`).
- La fonction `0x9ff8954` n'a **aucun appelant direct trouvé** dans `__text` du kext sandbox
  (`bl`/`b` ni référence de donnée dans ses sections) : soit appel indirect, soit appel depuis un
  autre composant du kernelcache. → le lien exact entre le drapeau `0x8` et le contrôle de classe
  reste **non tranché**.

### 1.3 Data Vault (public)

- Apple (doc `fileflags/dataVault`, iOS 27.0+) : l'attribut `UF_DATAVAULT` = « File requires an
  entitlement for reading and writing » ; Apple Platform Security : protection **indépendante du
  sandbox** de l'app.
- Observation tierce (ios-atlas, iPhone 11 iOS 26.0.1 `23A355`) : un shell root avec
  `platform-application=true` et `com.apple.private.security.no-sandbox=true` reçoit **EPERM** sur
  73 répertoires protégés (`stat`/`find`/`getattrlist`), chemins non publiés → cohérent avec Data
  Vault / classes, et confirme que « être root » ne suffit pas.
- HackTricks (macOS) et tccx : la règle « classe » est : écrire un fichier de classe *C* exige
  l'entitlement `com.apple.rootless.storage.C` (ancien nom) ou `com.apple.private.security.storage.C`
  (nom actuel) — « ni root, ni setuid » ; `com.apple.rootless.install` est l'entitlement large des
  installateurs (« write to SIP-protected paths »). TCC.db exige la classe `TCC` (seul `tccd` l'a).

---

## 2. Table statique des chemins de classes (const 27.3)

Relevé dans `__TEXT.__const` du kext sandbox 27.3 (zone `0xfffffff00797a000`–`0xfffffff00797b000`,
données de profil compilées, chaque chaîne précédée d'un octet de tag) :
`sources/class_paths_273_strings.txt` (128 chaînes, brut). Les chemins relatifs sont sous
`$HOME` = `/private/var/mobile` (ou `/private/var/root` quand indiqué). Appariement
classe→chemin **déduit** (nom de la classe + ordre de la liste des 80 classes) ; à confirmer sur
volume Data.

| Classe (`com.apple.private.security.storage.<C>` / `com.apple.rootless.storage.<C>`) | Chemin(s) relevé(s) dans le kext 27.3 |
| --- | --- |
| `DoNotDisturb` | `/Library/DoNotDisturb` |
| `Weather` | `/Library/Weather` |
| `SoundProfileAsset` | `/Library/com.apple.bluetooth.services.cloud/CachedRecords/SoundProfileAsset` |
| `fpsd` | `/private/var/db/fpsd/dvp` |
| `IntelligencePlatform` | `/Library/IntelligencePlatform` (+ `/Library/com.apple.aiml.instrumentation`) |
| `DumpPanic` | `/private/var/db/DumpPanic` |
| **`trustd-private`** | **`/private/var/protected/trustd/private`** |
| **`trustd`** | **`/private/var/protected/trustd`** |
| `clipserviced` | `/Library/com.apple.ClipServices.clipserviced` |
| `sessionkitd` | `/Library/sessionkitd` |
| `ContactlessReader` | `/Library/ContactlessReader` |
| `PineBoard` | `/Library/Caches/com.apple.PineBoard`, `/Library/Application Support/com.apple.PineBoard` |
| `kbd` | `/Library/Keyboard/TypologyVault` |
| `Biome` | `/private/var/db/biome`, `/Library/Biome` |
| `SiriReferenceResolution` | `/Library/Assistant/SiriReferenceResolution` |
| `SiriInference` | `/Library/com.apple.siri.inference` |
| `SiriVocabulary` | `/Library/Assistant/SiriVocabulary` |
| `SecureElementService` | `/Library/SecureElementService` |
| `sysdiagnose.sysdiagnose` / `.springboard` / `.ScreenshotServicesService` | `/private/var/db/sysdiagnose/com.apple.sysdiagnose`, `…/com.apple.springboard`, `…/com.apple.ScreenshotServicesService` |
| `managedassets` | `/Library/ManagedAssets`, `/private/var/MobileAsset/AssetsV2/manifests` |
| `BulletinDistributor` | `/Library/BulletinDistributor` |
| `MobileContainerManager` | `/private/var/root/Library/MobileContainerManager`, `/Library/MobileContainerManager` |
| `Lockdown` | `/private/var/root/Library/Lockdown` |
| `triald` | `/Library/Trial` |
| **`TCC`** | **`/Library/TCC`** |
| `Safari` | `/Library/Safari` |
| `ExposureNotification` | `/Library/ExposureNotification` |
| `Calendar` | `/Library/Calendar` |
| `Suggestions` | `/Library/PersonalizationPortrait`, `/Library/Suggestions`, `…/Metadata/com.apple.IntelligentSuggestions` |
| `CoreRoutine` | `/Library/Caches/com.apple.routined` |
| `CoreFollowUp` | `/Library/CoreFollowUp` |
| `MobileDocuments` | `/Library/Mobile Documents` |
| `CognitiveHealth` | `/Library/CognitiveHealth` |
| `CarrierBundles` | `/Library/CountryBundles`, `/Library/Carrier Bundles` |
| `HomeAI` | `/Library/Caches/com.apple.HomeAI` |
| `StatusKit` | `/Library/StatusKit` |
| `Spotlight` | `/Library/Spotlight` |
| `SensorKit` | `/Library/com.apple.private.SensorKit` |
| `SpeechPersonalizedLM` | `/Library/Assistant/SpeechPersonalizedLM` |
| `TPM` | `/private/var/db/tpm-authority` |
| `Cryptex` | `/private/var/db/com.apple.security.cryptexd` |
| `Wireless` | `/private/var/networkd/db`, `/private/var/wireless/Library/Preferences` |
| `SoC` | `/private/var/db/SoC` |
| `geod` | `/Library/Caches/com.apple.geod/Vault` |
| `demo_backup` | `/private/var/demo_backup` |
| `familycircled` | `/Library/Caches/FamilyCircle` |
| `erm` | `/private/var/erm` |
| `replicatord` | `/Library/replicatord` |
| `chronod` | `/Library/chronod` |
| `adprivacyd` | `/Library/Caches/com.apple.ap.adprivacyd` |
| `Shortcuts` | `/Library/Shortcuts` |
| `CallHistory` | `/Library/CallHistory` |
| `Health` | `/Library/Health` |
| `HomeKit` | `/Library/homed` |
| `Voicemail` | `/Library/Voicemail` |
| `PhotosLibraries` | `/Library/Photos` |
| `Notes` | `/Library/Notes` |
| **`MessagesMetaData`** | **`/Library/MessagesMetaData`** |
| `Messages` | `/Library/SMS/` (`Escrow`, `Attachments`, `Parts`…), `/Library/Caches/com.apple.MobileSMS` |
| `PrivacyAccounting` | `/Library/PrivacyAccounting` |
| `IdentityServices` | `/Library/IdentityServices` |
| `idcredd` | `/Library/idcredd` |
| `WebClips` | `/Library/WebClips` |
| `Mail` | `/Library/Mail` |
| `AppleMediaServices` | `/Library/AppleMediaServices` |
| `FaceTime` | `/Library/FaceTime` |
| `AppStoreCache` | `/Library/Caches/com.apple.AppStore` |
| `ProtectedSystemContainers` / `AppDataContainers` | `/private/var/containers/Data/ProtectedSystem`, `/private/var/PersonaVolumes/…/Containers/Data/…` |
| `mis-profiles` | `/private/var/MobileDevice/ProvisioningProfiles` (+ `/private/var/db/MobileIdentityData`) |
| `automation-mode` | `/private/var/db/com.apple.dt.automationmode` |
| **`amfid`** | **`/private/var/db/amfid`** |
| `coreduet_knowledge_store` | `/Library/CoreDuet` |
| `secureconfig` (legacy) | `/private/var/db/secureconfig/` |

Notes : `MobileBackup`, `FileProvider`, `ManagedConfiguration`, `eligibilityd` ne figurent **pas**
dans cette table statique (leur chemin vient d'ailleurs : conteneurs/dossiers à classe posée par
xattr, ou règles dédiées). Les deux chemins trustd sont confirmés par Apple (§ 5). La chaîne
`/private/var/protected/sfanalytics` (classe `SFAnalytics` legacy) et
`/private/var/protected/trustd/SharedAssets/…` (profils sandbox, `all.sb` l. 2393) complètent le
tableau.

---

## 3. Ce que BackupAgent2-root peut modifier (ses 7 classes) et effet

Prérequis général : une **écriture de fichier root** dans BackupAgent2 (pas seulement l'écriture
mémoire de la chaîne SQLite). BackupAgent2 = uid 0, sandbox `MobileBackup` `(allow default)`,
`com.apple.rootless.install`, 7 classes (`entitlements-BackupAgent2-27.3.plist`).

| Classe | Chemin / donnée | Daemon consommateur | Effet si BackupAgent2 écrit | Niveau |
| --- | --- | --- | --- | --- |
| **`trustd-private`** | `/private/var/protected/trustd/private` — « administrative configuration and admin trust store » ; sur iOS `TrustStore.sqlite3` (source OSS) | `trustd` (vérification TLS/certificats du système) | **Modifier le magasin de confiance système** : ajouter une AC racine (MITM des connexions qui font confiance au magasin système), altérer/retirer des ancres ou la configuration admin. Persiste (volume Data). Ne donne ni code exec ni contournement de signature (les certificats pinnés et les vérifications CMS/Apple ne dépendent pas de ce fichier). | **piste réelle** ; effet exact non mesuré |
| `eligibilityd` | `/private/var/db/eligibilityd`, `/private/var/db/os_eligibility` (chemin absent de la table statique) | `eligibilityd`, puis Siri/features | Changer les plist d'éligibilité (fonctionnalités selon région/appareil) : déblocage de fonctionnalités au mieux ; aucune exécution de code. | **spéculatif** |
| `ManagedConfiguration` | données de profils/MDM (chemin exact non relevé) | `managedconfigurationd` / `remotemanagementd` | Altérer des réglages gérés/profils : impact configuration, pas de code exec ; les profils doivent être signés CMS pour être installés par les voies normales. | **spéculatif** |
| `MessagesMetaData` | `/private/var/mobile/Library/MessagesMetaData` | Messages (`imagent`/`IMDPersistenceAgent`) | Altération de métadonnées de Messages (données) ; c'est précisément un des 5 chemins exemptés par le correctif 27.3.1 (`agents/mobilebackup-fix`). | **données** |
| `DoNotDisturb` | `/private/var/mobile/Library/DoNotDisturb` | `SpringBoard`/DND | État « Ne pas déranger » : données. | **données** |
| `FileProvider` | stockage File Provider (iCloud Drive, fournisseurs tiers) | `fileproviderd` | Altération de fichiers/documents. | **données** |
| `MobileBackup` | dossiers de sauvegarde/restauration (staging, Manifest) | `backupd`/`BackupAgent2` | Données de sauvegarde ; pas de persistance au reboot. | **données** |

Hors de ces 7 classes, si la lecture « large » du bit `0x8` était vraie (§ 4), s'ajouteraient
`TCC` (`/private/var/mobile/Library/TCC` → forger des autorisations de confidentialité),
`amfid` (`/private/var/db/amfid`), `Lockdown` (enregistrements d'appairage),
`mis-profiles` (profils de provisionnement), `WebClips`, `Shortcuts`, `Safari`, etc.

---

## 4. Le bit `0x8` (`com.apple.rootless.install`) : ce qui est établi et ce qui ne l'est pas

**Établi (kernel 27.3)**
- AMFI pose `0x8` quand l'entitlement `com.apple.rootless.install` (ou l'alias
  `com.apple.private.security.install`) est présent.
- Le contrôle xattr `com.apple.rootless` (`0x9ff82c8`) laisse passer tout cred portant `0x80000008`
  (`0x8` ou `0x80000000`).
- Une fonction distincte (`0x9ff8954`) vérifie l'entitlement de classe
  (`com.apple.rootless.storage.<C>` ou `com.apple.private.security.storage.<C>`).

**Non établi**
- Si le bit `0x8` dispense aussi du contrôle de **classe**. Aucun test du mot `0x80000008` hors du
  contrôle xattr ; pas d'appelant retrouvé pour `0x9ff8954`.
- Si le contrôle final (Data Vault, ex. `vnode_datavault_check` côté VFS/APFS) consulte les mêmes
  drapeaux de credence ou seulement les entitles de classe.

**Lecture prudente (retenue)** : `rootless.install` sert aux installateurs pour poser des fichiers
`com.apple.rootless` ; la règle des classes reste « entitlement par classe » (doc tccx + source OSS
trustd + plists : BackupAgent2 n'a que 7 classes). Sinon, la liste de 7 classes n'aurait pas de sens.

**Lecture large (hypothèse, non prouvée)** : le bit `0x8` ouvre toutes les classes ; alors
BackupAgent2-root pourrait écrire TCC.db, l'état d'amfid, Lockdown, etc. (data-only ; toujours ni
code exec ni persistance).

**Ce qui tranchenait** : un test appareil bénin (écrire un fichier de classe `TCC` depuis
BackupAgent2, ou `stat`/xattr sur `/private/var/mobile/Library/TCC/TCC.db`) — impossible sans
révocation de la directive ; ou retrouver le site d'appel de `0x9ff8954` (appel indirect, ou autre
kext) et le contrôle Data Vault de XNU dans le kernelcache.

---

## 5. Sources publiques utilisées

- Apple, doc `fileflags/dataVault` (iOS 27.0+) : « File requires an entitlement for reading and
  writing » — <https://developer.apple.com/documentation/system/fileflags/datavault>.
- Apple OSS `Security/trust/trustd/trustdFileLocations.m` : hiérarchie Data Vault de trustd —
  `/var/protected/trustd` (écriture = entitlement), `/var/protected/trustd/private` (lecture +
  écriture = entitlement ; « administrative configuration and admin trust store »),
  `/var/protected/trustd/private/<UUID>` (trust store utilisateur, caches OCSP).
  Sur iOS : `TrustStore.sqlite3` est dans le dossier privé.
  <https://github.com/apple-oss-distributions/Security/blob/main/trust/trustd/trustdFileLocations.m>
- tccx, « SIP filesystem protection ("rootless") » : règle d'entitlement par classe, TCC.db
  seulement par `tccd`, `rootless.install` = entitlement large des installateurs.
  <https://tccx.readthedocs.io/en/latest/sip-filesystem-protection.html>
- HackTricks (macOS), SSV / DataVault : `UF_DATAVAULT` (`0x80`) ; `com.apple.rootless.install` =
  « write to SIP-protected paths ».
- ios-atlas, « Data Volume Type Boundary » (iPhone 11, iOS 26.0.1) : 73 répertoires EPERM même
  pour root + no-sandbox.
- `agents/post-root-273/RAPPORT.md` (plists 27.3, entitles, sandbox, kernelcache).

---

## 6. Verdict

1. **Aucun pas vers le code exec, la signature ou la persistance** : ces données sont *data-only*,
   l'écriture demande déjà un root/RCE dans BackupAgent2, et rien ne survit au reboot hors volume
   Data (SSV et cache launchd scellés, `deny job-creation`).
2. **Une seule piste a un poids de sécurité réel : `trustd-private`** (magasin de confiance système
   et configuration admin de trustd). C'est le seul accès « en plus » que BackupAgent2 a par rapport
   à un root nu, avec une cible sensible et persistante. Effet concret à qualifier (quels fichiers
   exactement sur 27.3 — `TrustStore.sqlite3` certainement d'après la source OSS ; quel impact
   pratique sur TLS/App Store : non mesuré).
3. `eligibilityd` / `ManagedConfiguration` : déblocage de fonctionnalités ou de réglages au mieux
   (spéculatif) ; le reste = données.
4. Si la lecture large du bit `0x8` se vérifiait, la piste deviendrait **TCC.db** (autorisations de
   confidentialité forgées pour hotd0g) — à ne considérer que comme hypothèse de travail.
5. Pour la piste hotd0g (uid 501) : la table § 2 liste les dossiers sous `/Library` protégés par
   classe, donc **hors de portée** du jeton `Library` (TCC, Safari, Calendar, Health, Notes, Mail,
   MessagesMetaData, WebClips…) — cohérent avec les limites constatées.

---

## 7. Limites

- **Pas de rootfs/volume Data 27.3** : les xattrs `com.apple.rootless`, les flags `UF_DATAVAULT` et
  les classes réellement posées sur chaque fichier ne sont pas observables ; l'IPSW ne contient
  que le volume système. L'appariement classe→chemin du § 2 est déduit des chaînes compilées
  (ordre/nom), à confirmer.
- Le site d'appel de la fonction de contrôle de classe (`0x9ff8954`) et le contrôle Data Vault de
  XNU n'ont pas été retrouvés dans le temps de cette passe.
- `all.sb` (profils sandbox 27.3, `sources/` non versionné) n'encode pas les classes : seules
  3 références à des entitles `storage.*` y figurent (NanoTimeKit, os_eligibility) ; les profils ne
  portent pas la règle rootless.
- Aucun test sur iPhone (directive). Les srcs tierces (ios-atlas, tccx, HackTricks) portent sur
  macOS ou iOS 26.0.1, pas 27.3.

---

## 8. Fichiers livrés (`agents/rootless-data/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `sources/class_paths_273_strings.txt` | chaînes brutes de la table des chemins de classes (kext sandbox 27.3, `0xfffffff007979f00`–`0xfffffff00797b120`, 128 lignes) |
| `sources/kernel_rootless_evidence.txt` | extraits de désassemblage : contrôle xattr `0x9ff82c8`, contrôle de classe `0x9ff8954`, constantes `0x80000008`, messages `rootless.c` |
| `tools/kernel_disasm.py`, `tools/kernel_const_strings.py`, `tools/kernel_flag_xrefs.py`, `tools/README.md` | reproduction (capstone + `parse_fileset` de `agents/kernel-274-diff`, kernelcache `lab/13pro/27.3-24C69/kernelcache.bin`) |

Reproduction :

```sh
cd Nobreak
/tmp/nb-ios-venv/bin/python agents/rootless-data/tools/kernel_const_strings.py \
    0xfffffff007979f00 0xfffffff00797b120
/tmp/nb-ios-venv/bin/python agents/rootless-data/tools/kernel_disasm.py \
    0xfffffff009ff82c8 0xfffffff009ff8370 | head -60
/tmp/nb-ios-venv/bin/python agents/rootless-data/tools/kernel_disasm.py \
    0xfffffff009ff8954 0xfffffff009ff89f0 | head -20
```

Scratch non versionné : `/tmp/rootless-data/` (profils décompilés `all.sb`, `baseline.sb`,
`sandbox.cpp` d'un émulateur tiers).
