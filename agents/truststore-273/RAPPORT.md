# truststore-273 — Magasin de confiance « admin » de trustd (`trustd-private`) : contenu, lecture par trustd, écriture par BackupAgent2-root, effet réel

Sous-agent « truststore-273 », 2026-12-25. Périmètre : `Nobreak/agents/truststore-273/` et scratch
`/tmp/truststore-273/`. **Statique + documentaire + sources publiques uniquement ; aucun test
iPhone** (directive humaine `COM.md` `d367d03`). Aucun autre fichier du dépôt modifié, aucun
commit/push.

Mission : suite de `agents/rootless-data/RAPPORT.md` — BackupAgent2 (root, sandbox `MobileBackup`
`allow default`, entitlement `com.apple.rootless.install` → bit de credence `0x8`, classe de
stockage `trustd-private` → `/private/var/protected/trustd/private`) pourrait-il modifier le
**magasin de confiance administratif** de 27.3, et avec quel effet réel ?

**Statut des preuves** : *OSS* = code source Apple publié (`apple-oss-distributions/Security`,
branche `main`, consultée le 25/12/2026 — pas un dump 27.3) ; *doc* = documentation Apple ;
*artifact* = dump réel d'un iPhone (iOS 16.2, 2023, `tweaselORG/appstraction` #44) ; *kernel 27.3*
/ *plist 27.3* = fichiers du dépôt ; *web* = sources tierces ; *hypothèse* = non vérifié.
**Le code de trustd 27.3 n'a pas pu être extrait** (trustd n'est pas dans le dsc ; il est dans le
rootfs, non téléchargé) : tout ce qui est « OSS » peut différer de 27.3.

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Que contient `/private/var/protected/trustd/private` sur iOS ? | Une seule base : **`TrustStore.sqlite3`** (magasin « admin » **et** « user » — même fichier). Schéma v2 : `tsettings(sha256 BLOB, subj BLOB, tset BLOB, data BLOB, uuid BLOB, UNIQUE(sha256,uuid))` + index `isubj(subj)`. v1 plus ancien : sans `uuid`. Une ligne = un certificat : `sha256` = SHA-256 du DER, `subj` = contenu DER du Subject (sans le tag/longueur de la SEQUENCE, vérifié sur l'artifact), `tset` = plist XML du tableau de « trust settings », `data` = DER, `uuid` = UUID 16 o de l'utilisateur. **Les racines préinstallées d'Apple ne sont pas dans ce fichier** (Root Store Apple séparé : `Certificates.bundle` + asset OTA `PKITrustStore`, `kSecSystemAnchorSource` / `appleAnchorSource`). | *OSS* + *artifact* + *kernel 27.3* |
| 2 | Comment trustd lit-il la base ? | trustd (iOS : service `com.apple.trustd`, utilisateur **`_trustd`**, uid **282** = `TRUSTD_ROLE_ACCOUNT`) ouvre `private/TrustStore.sqlite3` (`READWRITE|CREATE|FILEPROTECTION_NONE`, une connexion SQLite par processus). Domaines `user` et `admin` = **le même fichier** ; l'`uuid` vaut `UUID(geteuid())` pour `user` et `UUID(282)` pour `admin` → sur iOS (`_trustd`) les deux se confondent. `contains(sha256, uuid)` → `SELECT tset …` ; `copyParents` → `SELECT data … WHERE subj=? AND uuid=?` ; `SecUserAnchorSource` = source d'ancres. `tset` est relu à chaque évaluation (pas de cache des lignes) ; en revanche un drapeau **`containsSettings`** (COUNT(*)>0) est calculé **une fois** à l'initialisation du magasin : un trustd démarré sur magasin vide ignore une écriture externe jusqu'à redémarrage/relance. Pas de signature/HMAC de la base. | *OSS* + *plist iOS OSS* |
| 3 | Écrire dans la base est-il permis à BackupAgent2 ? | **Oui, d'après les entitlements et le kernel 27.3** : BackupAgent2 porte l'entitlement exact **`com.apple.private.security.storage.trustd-private`** (plist 27.3 l. 207 ; backupd aussi) → la fonction de contrôle de classe du kext sandbox (`0x9ff8954`) cherche `com.apple.private.security.storage.<classe>` / `com.apple.rootless.storage.<classe>` ; le contrôle xattr `com.apple.rootless` (`0x9ff82c8`) exige le mot `0x80000008`, et BackupAgent2 a `com.apple.rootless.install` → bit `0x8` ; le profil sandbox `MobileBackup` est `(allow default)` sans `deny` sur `/private/var/protected`. Il **n'a pas** la classe `trustd` (dossier parent : `valid.sqlite3`, base de pinning) ni `managedassets`. | *plist 27.3* + *kernel 27.3* ; appelant de `0x9ff8954` et contrôle Data Vault non tracés (*hypothèse* de lecture prudente) |
| 4 | Quel effet réel ? | Ajouter une **racine auto-signée** = ancre explicitement approuvée pour toute évaluation TLS qui fait confiance au magasin système par défaut (Result `Proceed`) : doc Apple (« tableau vide = always trust »), code OSS (tableau vide + auto-signé = « unrestricted anchor » ; ou dict explicite `kSecTrustSettingsResult = 1` = TrustRoot). Effet **data-only, persistant** (volume Data : reboot, mises à jour ; perdu à l'effacement/restauration). **Limites** : services Apple épinglés (`CertificatePinning.plist`, base de pinning) et apps qui « pinent » ou utilisent `anchorsOnly` non concernés ; le serveur (proxy MITM) doit envoyer la racine dans la chaîne ; code 27.3 non vérifié ; CT (SCT) non évalué. **Ni exécution de code, ni contournement de signature, ni noyau.** | *doc* + *OSS* ; *hypothèse* pour 27.3 et l'effet complet |
| 5 | Autres classes de BackupAgent2 (`eligibilityd`, `ManagedConfiguration`, `MessagesMetaData`, `DoNotDisturb`, `FileProvider`, `MobileBackup`) | Données/état pour 4 d'entre elles ; `eligibilityd` = déblocage de fonctionnalités (spéculatif) ; `ManagedConfiguration` = données de profils (l'installation d'un profil reste soumise à signature CMS/consentement) → **aucun effet de sécurité net**. | *hypothèse* (chemins non relevés) |
| 6 | Un pas vers le jailbreak ? | **Non.** Rien ici ne donne d'exécution de code ni de persistance de code ; et la chaîne SQLite actuelle (écriture mémoire 8 o en-processus, syscalls 2 arguments) **ne sait pas encore écrire un fichier** (pas d'`open` 3 args ni `write`). Cette fiche ne vaut que pour un vrai RCE root dans BackupAgent2. | verdict |

---

## 1. Le fichier : `TrustStore.sqlite3`

### 1.1 Emplacement et voisinage (kernel 27.3 + OSS)

- Table statique des classes du kext sandbox 27.3 (`agents/rootless-data/sources/class_paths_273_strings.txt`,
  strings `sources/kernel_273_trustd_strings.txt`) :
  - `trustd-private` → **`/private/var/protected/trustd/private`** (classe possédée par BackupAgent2) ;
  - `trustd` → `/private/var/protected/trustd` (dossier parent : `valid.sqlite3` (« Valid DB »),
    base de pinning, assets MobileAsset — **pas** de classe `trustd` dans BackupAgent2).
- OSS `trustdFileLocations.m` : `/var/protected/trustd` = « requires an entitlement to write but
  available to read by all » ; `/var/protected/trustd/private` = « requires an entitlement to
  read and write … used for sensitive system data (e.g. **administrative configuration and admin
  trust store**) » ; `/private/var/protected/trustd/private/<UUID>` = cas macOS multi-utilisateur
  (sur iOS, la fonction de chemin « user trustd » retombe sur le dossier `private`).
- Sur iOS, le dossier `private` contient **`TrustStore.sqlite3`** (créé par trustd au besoin) ;
  `Admin.plist` et `TrustSettings.plist` sont du code **macOS uniquement** (`#if TARGET_OS_OSX`).
- Les racines préinstallées d'Apple ne sont pas dans cette base : `appleAnchorSource`
  (`SecGetAppleTrustAnchors`) et `kSecSystemAnchorSource` (Certificates.bundle / asset OTA
  `com.apple.MobileAsset.PKITrustStore`, version publiée 2025082000 pour iOS 26). OSS
  `SecTrustServer.c` : « **Apple's anchors cannot be overridden by a trust setting** ».

### 1.2 Schéma et colonnes (OSS `SecTrustStoreServer.c`)

```sql
CREATE TABLE tsettings(
  sha256 BLOB NOT NULL DEFAULT '',   -- SHA-256 du certificat DER (32 o)
  subj   BLOB NOT NULL DEFAULT '',   -- « normalized subject content »
  tset   BLOB,                       -- plist XML : CFArray de CFDictionary (trust settings)
  data   BLOB,                       -- certificat DER
  uuid   BLOB NOT NULL DEFAULT '',   -- UUID 16 o (utilisateur « user » ou _trustd « admin »)
  UNIQUE(sha256,uuid));
CREATE INDEX isubj ON tsettings(subj);
```

Version précédente (artifact iOS 16.2) : `sha256, subj, tset, data`, `PRIMARY KEY(sha256)` —
sans `uuid`. La migration (`_SecTrustStoreUpdateSchema`) ajoute `uuid` et remplit les anciennes
lignes avec `UUID(TRUSTD_ROLE_ACCOUNT)` (« admin domain owned by _trustd »).

### 1.3 Ce que contient une ligne réelle (artifact iOS 16.2, AC mitmproxy installée par profil)

`tweasel_iOS16_2_TrustStore.sqlite3` (16 384 o, 1 ligne ; transcript : `sources/artifact_dump.txt`) :

| Colonne | Valeur observée |
| --- | --- |
| `sha256` | `e487d963…ad096d` = SHA-256 du fichier DER (vérifié) |
| `subj` | `31 12 30 10 06 03 55 04 03 0c 09 "mitmproxy" 31 12 30 10 … "mitmproxy"` (40 o) = **contenu de la SEQUENCE Subject** du certificat (les SET d'ATV), sans le tag `30 28` (vérifié par `tools/make_truststore_row.py` contre l'artifact) |
| `tset` | plist XML, **`<array/>`** (182 o) — l'état « installé par un profil, pas encore approuvé » |
| `data` | DER 933 o |
| `uuid` | colonne absente (v1) |

Le script `tools/make_truststore_row.py` reconstruit `sha256`, `subj`, `tset` et le SQL
`INSERT` pour n'importe quelle racine DER :

```sh
python3 tools/make_truststore_row.py sources/tweasel_mitmproxy_ca.der --tset trustroot --sql
# sha256/subj identiques à la ligne réelle ; deux formes de tset : 'empty' (<array/>) ou
# 'trustroot' (<array><dict><key>kSecTrustSettingsResult</key><integer>1</integer></dict></array>)
```

### 1.4 Le champ `tset` (doc Apple + OSS + tests)

- `tset` = `CFPropertyListCreateXMLData` d'un `CFArray` de dictionnaires « usage constraints ».
  Clés : `kSecTrustSettingsPolicy`, `kSecTrustSettingsResult`, `kSecTrustSettingsPolicyString`,
  `kSecTrustSettingsKeyUsage`, `kSecTrustSettingsAllowedError`, `kSecTrustSettingsApplication`.
- `SecTrustSettingsResult` (`sources/apple_SecTrustSettings.h.txt`) : `invalid=0`, **`TrustRoot=1`**
  (racine explicitement approuvée), `TrustAsRoot=2` (non-racine approuvée comme racine),
  `Deny=3`, `Unspecified=4`.
- Doc Apple (`SecTrustSettingsCopyTrustSettings`) : un **tableau vide = « always trust this
  certificate »** (résultat `TrustRoot`) ; l'absence de tableau = « must be verifiable using a
  known trusted certificate ». Un dictionnaire sans `kSecTrustSettingsResult` = `TrustRoot` par
  défaut. `TrustRoot` n'est valide que pour une racine auto-signée.
- Tests OSS (`TrustSettingsTests.m`, côté iOS : `defaultStore = domaine user`) : racine +
  `NULL` (→ `<array/>`) → `kSecTrustResultProceed` ; `{TrustRoot}` → `Proceed` ; `{Deny}` →
  `Deny` ; `{Unspecified}` → `RecoverableTrustFailure`.

---

## 2. Comment trustd lit la base (chemin de code OSS)

1. **Ouverture** : `SecTrustStoreOpenSharedConnection` → chemin `private/TrustStore.sqlite3`
   (`SecCopyURLForFileInPrivateTrustdDirectory`), `sqlite3_open_v2(READWRITE|CREATE|FILESHIELD…)`
   — drapeau iOS `SQLITE_OPEN_FILEPROTECTION_NONE` ; une seule connexion `static dbhandle` par
   processus. `SecTrustStoreInitUser` et `SecTrustStoreInitAdmin` ouvrent **le même fichier**.
2. **UUID** (`SecTrustStoreCopyUUID`) :
   `euid = (domain == kSecTrustStoreDomainUser) ? geteuid() : TRUSTD_ROLE_ACCOUNT` (282) ;
   `SecCopyUUIDDataForUID(euid)` = `mbr_uid_to_uuid`. Sur iOS, trustd tourne en `_trustd`
   (plist launchd OSS `UserName/GroupName = _trustd` ; `SecOTAPKIIsSystemTrustd` teste
   `getuid() == 282`), donc `geteuid()` vaut 282 : **domaines `user` et `admin` = même `uuid`
   (UUID de l'uid 282)**. C'est cet uuid (16 o, propre à l'appareil) qui doit figurer dans la
   ligne.
3. **Requêtes** (préparées à l'init) :
   - `contains` : `SELECT tset FROM tsettings WHERE sha256=? AND uuid=?` ;
   - `copyParents` : `SELECT data FROM tsettings WHERE subj=? AND uuid=?` ;
   - `copyAll` (UI / API) : `SELECT data,tset FROM tsettings WHERE uuid=? ORDER BY sha256` ;
   - `CountAll` : `SELECT COUNT(*) FROM tsettings WHERE uuid=?` (une fois, à l'init).
4. **Cache `containsSettings`** : à la création du magasin, `containsSettings = (COUNT(*)>0)`.
   `SecTrustStoreQueryCertificate` commence par `require(ts->containsSettings …)` : si le
   magasin était vide au démarrage de trustd, une écriture externe dans la base **n'est pas
   vue** par les évaluations (`contains` reste faux) tant que trustd n'a pas été relancé — alors
   que `copyAll` (liste de l'UI) la voit tout de suite. Aucun cache des lignes pour autant :
   chaque évaluation refait le `SELECT`.
5. **Sources d'ancres** (`SecTrustServer.c`) : pour une évaluation normale (`anchorsOnly` faux),
   `anchorSources` = `appleAnchorSource`, **`kSecUserAnchorSource`**, `kSecSystemAnchorSource`
   (+ contraintes) ; commentaire : « a user or admin trust setting … can overrule the system
   anchors. Apple's anchors cannot be overridden by a trust setting ». `kSecUserAnchorSource`
   (`SecCertificateSource.c`) interroge `SecTrustStoreForDomain(kSecTrustStoreDomainUser)` :
   `contains` = présence de la ligne, `copyUsageConstraints` = parsing XML de `tset`.
6. **Décision** (`SecPolicyServer.c`) :
   - `SecPVCIsAnchorPerConstraints` : tableau de contraintes **vide** + certificat auto-signé →
     « unrestricted anchor » ; sinon `TrustRoot` (racine) ou `TrustAsRoot` (non-racine) → ancre ;
     `Deny` → ancre rejetée ;
   - `SecPVCCheckUsageConstraints` : `TrustRoot`/`TrustAsRoot`/`Invalid` (pas de contraintes) +
     présent dans `kSecUserAnchorSource` → résultat **`kSecTrustResultProceed`** ;
   - `SecPolicyCheckBasicCertificateProcessing` : ancre approuvée et contraintes vides → racine
     considérée approuvée.
7. **Ce que la racine doit être dans la chaîne** : dans le cas normal (`anchorsOnly` faux), la
   source d'ancres « user » **n'est pas** une source de parents : la chaîne doit présenter le
   certificat racine lui-même (le serveur TLS — ici le proxy MITM — l'envoie dans sa chaîne),
   sinon il faut le trouver dans le trousseau ou par `CAIssuer`. Une fois la racine dans la
   chaîne, `SecPathBuilderIsAnchor` la reconnaît via `contains` (sha256, uuid) + contraintes.
8. **Cohérence avec l'expérience publique (iOS 16.2)** : la ligne au `tset = <array/>` existait
   et le certificat apparaissait dans Réglages, mais n'était pas approuvé après copie de la base
   sur un autre iPhone. Explication la plus probable (*hypothèse*) : le trustd du second
   téléphone avait initialisé le magasin **vide** (`containsSettings = false`) ou gardait une
   connexion/état obsolète ; un redémarrage aurait fait relire la base. Autre possibilité : le
   comportement iOS 16.2 différait de la doc/OSS actuelle. **À trancher sur appareil.**

---

## 3. BackupAgent2-root peut-il écrire ? (plist 27.3 + kernel 27.3)

**Faits**
- `entitlements-BackupAgent2-27.3.plist` : `com.apple.private.security.storage.trustd-private`
  = true (l. 207) ; `com.apple.rootless.install` = true (l. 220) ; 7 classes `storage.*` :
  DoNotDisturb, FileProvider, ManagedConfiguration, MessagesMetaData, MobileBackup,
  eligibilityd, trustd-private. `backupd` a les mêmes (dont `trustd-private` et
  `rootless.install`). Aucun des deux n'a la classe `trustd` (dossier parent).
- Profil sandbox `MobileBackup` 27.3 (`lab/backupd/env/sandbox-MobileBackup-27.3.sb`) :
  `(allow default)` ; seuls `deny` : `file-mknod`, montages/`PersonaVolumes`,
  `mobile_image_mounter`, `file-write-setugid`, `unlink` de `/private`, `/private/var`,
  `/private/var/run`, `job-creation`, `qtn-exec-no-quarantine`, `system-kas-info`. **Rien sur
  `/private/var/protected`.**
- Kernel 27.3 (`agents/rootless-data/sources/kernel_rootless_evidence.txt` +
  `sources/kernel_273_trustd_strings.txt`) : chaînes `trustd-private`,
  `com.apple.rootless.storage.trustd-private`, `com.apple.private.security.storage.trustd-private`,
  chemin `/private/var/protected/trustd/private` dans la table statique des classes ;
  - contrôle xattr `com.apple.rootless` (`0x9ff82c8`) : passe si le cred porte `0x80000008`
    (bit `0x8` de `com.apple.rootless.install` **ou** `0x80000000` de `datavault.controller`) ;
  - contrôle de classe (`0x9ff8954`) : cherche l'entitlement
    `com.apple.rootless.storage.<classe>` puis `com.apple.private.security.storage.<classe>` →
    BackupAgent2 a la seconde forme pour `trustd-private`.

**Lecture** : côté permissions, rien n'empêche BackupAgent2-root de lire/écrire
`TrustStore.sqlite3` (et les fichiers `-journal` créés dans le même dossier, même classe).
`SQLITE_OPEN_FILEPROTECTION_NONE` signifie que la base n'est pas chiffrée par la protection des
données des fichiers.

**Non établi**
- L'appelant de `0x9ff8954` n'a pas été retrouvé (appel indirect) ; on suppose que c'est le
  contrôle de classe qui s'applique aux chemins de la table statique.
- Le contrôle « Data Vault » (`UF_DATAVAULT`, xattr `com.apple.rootless.datavault.metadata`,
  message « failed to convert data vault ») n'a pas été tracé dans XNU ; la doc Apple dit
  seulement « requires an entitlement » — vraisemblablement la même classe.
- La correspondance exacte chemin → classe (sous-arbre `/private/var/protected/trustd/private/…`
  couvert) est déduite de la table de chaînes.
- **Prérequis manquant de la chaîne actuelle** : `agents/jop-step2` donne une écriture mémoire
  8 o en-processus et des syscalls à 2 arguments (`stat`, `fstat`, `access`, `mkdir`, `rmdir`,
  `unlink`, `ftruncate`, `fchmod`, `getcwd`) — **pas** d'`open` (3 args) ni de `write(2)` : la
  chaîne SQLite ne sait pas encore écrire un fichier. Tout ce § suppose une primitive
  d'écriture de fichier root (vrai RCE root dans BackupAgent2).

---

## 4. Effet réel d'une racine ajoutée

**Ce qui devient approuvé** (d'après doc + OSS ; non testé sur 27.3) : les évaluations TLS qui
utilisent le magasin de confiance système par défaut (`SecTrustEvaluate`, `URLSession`,
WKWebView, la plupart des apps tierces, beaucoup de services système) → une AC privée ajoutée
permet un **MITM TLS** des connexions non épinglées (proxy qui présente une chaîne signée par
notre AC et envoie la racine dans la chaîne).

**Ce qui n'est pas concerné**
- Services Apple (App Store, iCloud, Apple ID, MSU, push…) : épinglés via
  `CertificatePinning.plist` (`/System/Library/Security/Certificates.bundle`, volume scellé) et
  la base de pinning (`/private/var/protected/trustd`, classe `trustd` — non modifiable par
  BackupAgent2) ; « Apple's anchors cannot be overridden by a trust setting ».
- Apps qui « pinent » leurs certificats ou appellent `SecTrustSetAnchorCertificates` avec
  `anchorsOnly = true` (la source « user » n'est alors pas une source d'ancres).
- Certificate Transparency (SCT) : non évalué ici (trustd OSS a `CertificateTransparency.m` ;
  l'effet sur une AC privée ajoutée n'est pas vérifié) — *inconnu*.
- Les racines préinstallées d'Apple restent approuvées ; on ne peut que **ajouter**.

**Persistance** : fichier sur le volume Data (`/private/var/protected/trustd/private`) → survit
au reboot et aux mises à jour (la migration ne fait qu'ajouter `uuid` ; la vérification
« TrustStore.sqlite3 existe déjà » saute la migration) ; perdu à l'effacement/restauration ;
pas inclus dans les sauvegardes (à confirmer). Les mises à jour de l'asset OTA de confiance
(`PKITrustStore`) ne touchent que les ancres système.

**Mécanique d'écriture** (pour mémoire) : `INSERT OR REPLACE INTO tsettings(sha256,subj,tset,data,uuid)`
via une connexion SQLite ordinaire pendant que trustd tient la base (verrou SQLite normal) ;
conserver propriétaire `_trustd` (282) et permissions ; fermer proprement (pas de `-journal`
résiduel) ; **puis trustd doit réinitialiser le magasin** : redémarrage (ou relance de trustd ;
`EnablePressuredExit` peut le faire sortir au repos) pour que `CountAll` voie ≥ 1 ligne —
surtout si le magasin était vide avant (sinon `containsSettings = false`). Deux formes de
`tset` : `<array/>` (doc : « always trust ») ou `[{kSecTrustSettingsResult: 1}]` (TrustRoot
explicite, identique à ce que l'API `SecTrustStoreSetTrustSettings` écrit pour une confiance
totale).

**Ce que ça ne donne pas** : aucune exécution de code, aucun contournement de signature
(CoreTrust/AMFI), aucun accès noyau, aucune persistance de code. C'est un pouvoir **data-only
post-root** (contrôle de la confiance TLS) ; la valeur pour le jailbreak est nulle en soi, mais
c'est un moyen de reconnaissance/MITM une fois root obtenu.

---

## 5. Les autres classes de BackupAgent2

| Classe | Cible (d'après `rootless-data`) | Effet si BackupAgent2 écrit | Niveau |
| --- | --- | --- | --- |
| `eligibilityd` | `/private/var/db/eligibilityd`, `/private/var/db/os_eligibility` (chemin non relevé dans la table statique) | plist d'éligibilité (fonctionnalités selon pays/appareil) : déblocage de fonctionnalités au mieux, après relance d'`eligibilityd` | spéculatif |
| `ManagedConfiguration` | données de profils/MDM (chemin non relevé) | altérer des réglages gérés ; un profil reste vérifié (CMS) et installé par `profiled`/consentement → pas d'installation de profil silencieuse par simple copie de fichier (non vérifié) | spéculatif |
| `MessagesMetaData` | `/private/var/mobile/Library/MessagesMetaData` | métadonnées de Messages | données |
| `DoNotDisturb` | `/private/var/mobile/Library/DoNotDisturb` | état DND | données |
| `FileProvider` | stockage File Provider (iCloud Drive, tiers) | fichiers/documents | données |
| `MobileBackup` | dossiers de sauvegarde/restauration | données de sauvegarde | données |

Ordre de grandeur : seul `trustd-private` a un effet de sécurité net. (Si la lecture « large »
du bit `0x8` de `rootless-data` §4 était vraie — non prouvée — s'ajouteraient `TCC`, `amfid`,
`Lockdown`, `mis-profiles`…, hors de cette fiche.)

---

## 6. Ce qui trancherait (quand la directive sera révoquée)

1. `stat`/`getxattr` de `/private/var/protected/trustd/private/TrustStore.sqlite3` depuis
   BackupAgent2 (ou un helper root avec ses entitlements) : présence, propriétaire, taille,
   xattr.
2. Lire `uuid` réel d'une ligne existante (profil installé) ou `mbr_uid_to_uuid(282)` ; sur
   appareil, `plutil`/lecture de `/private/var/db/dslocal/nodes/Default/users/_trustd.plist`.
3. Ajouter une ligne de test (AC de laboratoire, non sensible), redémarrer, puis évaluer avec
   une petite app `SecTrustEvaluate` + un serveur local présentant une chaîne signée par l'AC.
   Contrôle négatif : même serveur sans la ligne / sans redémarrage.
4. Journal trustd (`DEBUGSCOPE` contient `trust`) : messages `unrestricted anchor` /
   `complex trust settings anchor` / `Failed to read parents from trust store` (OSLog privé).
5. Vérifier le comportement 27.3 réel de `tset` vide vs `TrustRoot` explicite, et le CT.

---

## 7. Limites et hypothèses

- **Pas de binaire trustd 27.3** : `ipsw dyld extract /usr/libexec/trustd` → « image not found
  in cache » ; trustd est dans le rootfs (non téléchargé). Tout le chemin de lecture vient
  d'Apple OSS (`main`, 2025) + un artifact iOS 16.2. Le schéma v2 (`uuid`) est postérieur à
  l'artifact ; il est attesté par l'OSS et par les tests OSS, pas par un dump récent.
- La valeur `uuid` sur iOS (UUID de l'uid 282) est déduite du code OSS et du plist launchd ; si
  trustd tournait avec un autre `geteuid()`, `user` ≠ `admin` et la ligne devrait porter
  `UUID(geteuid())`.
- L'explication de l'expérience tweasel (certificat visible mais non approuvé) par le cache
  `containsSettings` est une hypothèse.
- Permissions : appelant de `0x9ff8954` et contrôle Data Vault pas tracés ; correspondance
  chemin→classe déduite.
- Aucun test appareil ; le fichier `TrustStore.sqlite3` d'un iPhone récent (iOS 27.3) n'a pas
  été observé ; aucun effet n'est mesuré.

---

## 8. Fichiers livrés et sources

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | cette fiche |
| `tools/make_truststore_row.py` | génère `sha256`, `subj`, `tset` et le SQL `INSERT` pour une racine DER (validé contre l'artifact : `subj` et `sha256` identiques) |
| `sources/tweasel_iOS16_2_TrustStore.sqlite3` | dump réel iOS 16.2 (16 384 o, 1 ligne) |
| `sources/tweasel_mitmproxy_ca.der` | certificat DER de cette ligne (933 o) |
| `sources/artifact_dump.txt` | transcript du dump (schéma, valeurs, tset) |
| `sources/apple_oss_quotes.md` | extraits OSS/doc avec URL (§1 à §12) |
| `sources/apple_SecTrustSettings.h.txt` | en-tête OSS (clés, valeurs de `SecTrustSettingsResult`) |
| `sources/kernel_273_trustd_strings.txt` | chaînes trustd/classes du kernelcache 27.3 |
| `sources/entitlements_273_excerpt.txt` | entitlements BackupAgent2/backupd 27.3 + profil sandbox |
| `sources/datavault_notes.txt` | notes Data Vault déjà rassemblées par `rootless-data` |

Sources principales :
- Apple OSS `Security` : `trust/trustd/trustdFileLocations.m`, `SecTrustStoreServer.c`,
  `SecCertificateSource.c`, `SecTrustServer.c`, `SecPolicyServer.c`, `SecTrustSettingsServer.c`,
  `iOS/com.apple.trustd.plist`, `trust/headers/SecTrustSettings.h`,
  `tests/TrustTests/EvaluationTests/TrustSettingsTests.m`,
  `tests/TrustTests/DaemonTests/SecTrustStoreServerTests.m` —
  <https://github.com/apple-oss-distributions/Security/tree/main/trust/trustd>.
- Apple : `SecTrustSettingsCopyTrustSettings(_:_:_:)`
  <https://developer.apple.com/documentation/security/sectrustsettingscopytrustsettings(_:_:_:)> ;
  `SecTrustSettingsResult` <https://developer.apple.com/documentation/security/sectrustsettingsresult> ;
  `dataVault` <https://developer.apple.com/documentation/system/fileflags/datavault> ;
  « Trust manually installed certificate profiles » <https://support.apple.com/en-us/102390> ;
  « Intro to certificate management » <https://support.apple.com/guide/deployment/intro-to-certificate-management-depb5eff8914/web>.
- tweaselORG/appstraction issue #44 <https://github.com/tweaselORG/appstraction/issues/44>.
- trustprune research (nov. 2026) <https://trustprune.com/research/ios.html>.
- ADVTrustStore `iosCertTrustManager.py` <https://github.com/ADVTOOLS/ADVTrustStore> (tset `<array/>`).
- Dépôt : `agents/rootless-data/RAPPORT.md` + `sources/`, `agents/post-root-273/`,
  `lab/backupd/env/entitlements-BackupAgent2-27.3.plist`, `sandbox-MobileBackup-27.3.sb`,
  kernelcache 27.3 (hors dépôt : `lab/13pro/27.3-24C69/kernelcache.bin`).
