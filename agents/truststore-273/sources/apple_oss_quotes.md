# Extraits des sources Apple OSS (`apple-oss-distributions/Security`, branche `main`, consultée le 2025-12-25)

> Copie textuelle de passages utilisés dans `RAPPORT.md`. Les fichiers complets ne sont pas
> recopiés (sauf `apple_SecTrustSettings.h.txt`) ; les URL sont données pour chaque fichier.
> Limite : la branche `main` du dépôt OSS n'est pas datée iOS 27.3 ; le code de trustd 27.3
> n'a pas pu être extrait (trustd n'est pas dans le dsc ; il est dans le rootfs).

## 1. `trust/trustd/trustdFileLocations.m`
<https://github.com/apple-oss-distributions/Security/blob/main/trust/trustd/trustdFileLocations.m>

```
/*
 * trustd's data vault hierarchy:
 *     * /var/protected/trustd - requires an entitlement to write but is available to read by all processes
 *                               used for non-privacy sensitive system data (e.g. Valid DB, pinning DB, MobileAsset files)
 *     * /var/protected/trustd/private - requires an entitlement to read and write, trustds running as every user can rwx directory
 *                                       used for sensitive system data (e.g. administrative configuration and admin trust store)
 *     * /var/protected/trustd/private/<UUID> - inherits the entitlement requirement, but uses unix permissions to restrict rwx to
 *                                              the trustd running as the user corresponding to the uuid. Used for sensitive user
 *                                              data (e.g. OCSP and CA issuer caches, user trust store)
 */
```

- Sur iOS, `SecCopyURLForFileInPrivateUserTrustdDirectory` retombe sur le dossier `private`
  (`#else return SecCopyURLForFileInPrivateTrustdDirectory(fileName);`) : le code macOS avec
  `<UUID>` (et les fichiers `Admin.plist` / `TrustSettings.plist`) est dans `#if TARGET_OS_OSX`.
- `needToFixFilePermissions` (iOS) vérifie l'existence de `private/TrustStore.sqlite3`
  (« Did trust store already migrate »).

## 2. `trust/trustd/SecTrustStoreServer.c`
<https://github.com/apple-oss-distributions/Security/blob/main/trust/trustd/SecTrustStoreServer.c>

```
#define TRUSTD_ROLE_ACCOUNT 282
...
static const char copyParentsSQL[] = "SELECT data FROM tsettings WHERE subj=? AND uuid=?";
static const char containsSQL[] = "SELECT tset FROM tsettings WHERE sha256=? AND uuid=?";
static const char insertSQL[] = "INSERT OR REPLACE INTO tsettings(sha256,subj,tset,data,uuid)VALUES(?,?,?,?,?)";
static const char deleteSQL[] = "DELETE FROM tsettings WHERE sha256=? AND uuid=?";
static const char countAllSQL[] = "SELECT COUNT(*) FROM tsettings WHERE uuid=?";
#if TARGET_OS_IPHONE
static const char copyAllSQL[] = "SELECT data,tset FROM tsettings WHERE uuid=? ORDER BY sha256";
#endif
```

Schéma (création v2) :

```
CREATE TABLE tsettings(
  sha256 BLOB NOT NULL DEFAULT '',
  subj BLOB NOT NULL DEFAULT '',
  tset BLOB,
  data BLOB,
  uuid BLOB NOT NULL DEFAULT '',
  UNIQUE(sha256,uuid));
CREATE INDEX isubj ON tsettings(subj);
```

- Ouverture : `SecTrustStoreOpenSharedConnection` → `SecExtractFilesystemPathForPrivateTrustdFile(kTrustStoreFileName)`
  (`TrustStore.sqlite3`) ; un seul `static sqlite3 *dbhandle` par processus ; drapeau iOS
  `SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FILEPROTECTION_NONE`.
- `SecTrustStoreInitUser` et `SecTrustStoreInitAdmin` ouvrent **le même fichier** (même
  fonction d'extraction de chemin).
- UUID :

```
/* If this is not the user domain, effective uid for this entry is TRUSTD_ROLE_ACCOUNT */
uid_t euid = (ts->domain == kSecTrustStoreDomainUser) ? geteuid() : TRUSTD_ROLE_ACCOUNT;
return SecCopyUUIDDataForUID(euid);
```

- Cache `containsSettings` (calculé à la création, une fois) :

```
if (SecTrustStoreCountAll(ts) == 0) { ts->containsSettings = false; } else { ts->containsSettings = true; }
...
require_action_quiet(ts->containsSettings, errOut, ok = true);   /* dans SecTrustStoreQueryCertificate */
```

- `tset` : `CFPropertyListCreateXMLData` d'un `CFArray` de dictionnaires (NULL → tableau vide
  `<array/>`).
- Migration v1 → v2 : colonne `uuid` ajoutée ; `UPDATE tsettings SET uuid=? WHERE uuid=''`
  avec `SecCopyUUIDDataForUID(TRUSTD_ROLE_ACCOUNT)` (« previous entries ... are placed in
  admin domain owned by _trustd »).
- `_SecTrustStoreCopyAll` (utilisé par l'UI / l'API `SecTrustStoreCopyAll`) : `SELECT data,tset
  FROM tsettings WHERE uuid=? ORDER BY sha256` — ne consulte pas `containsSettings`.

## 3. `trust/trustd/SecCertificateSource.c`
<https://github.com/apple-oss-distributions/Security/blob/main/trust/trustd/SecCertificateSource.c>

```
static bool SecUserAnchorSourceCopyParents(...) {
    CFArrayRef parents = SecTrustStoreCopyParents(SecTrustStoreForDomain(kSecTrustStoreDomainUser), certificate, NULL);
    ...
}
static CFArrayRef SecUserAnchorSourceCopyUsageConstraints(...) {
    CFArrayRef usageConstraints = NULL;
    bool ok = _SecTrustStoreCopyUsageConstraints(SecTrustStoreForDomain(kSecTrustStoreDomainUser), certificate, &usageConstraints, NULL);
    ...
}
static bool SecUserAnchorSourceContains(...) {
    return SecTrustStoreContains(SecTrustStoreForDomain(kSecTrustStoreDomainUser), certificate);
}
```

## 4. `trust/trustd/SecTrustServer.c` (ordre des sources)
<https://github.com/apple-oss-distributions/Security/blob/main/trust/trustd/SecTrustServer.c>

```
/** Anchor Sources
 ** The order here allows a client-provided anchor to overrule
 ** a user or admin trust setting which can overrule the system anchors.
 ** Apple's anchors cannot be overridden by a trust setting.
 **/
...
    CFArrayAppendValue(builder->anchorSources, builder->appleAnchorSource);
    ...
    CFArrayAppendValue(builder->anchorSources, kSecUserAnchorSource);
    if (TrustdVariantHasCertificatesBundle()) {
        CFArrayAppendValue(builder->anchorSources, kSecSystemAnchorSource);
        if (_SecTrustStoreRootConstraintsEnabled()) {
            CFArrayAppendValue(builder->anchorSources, kSecSystemConstrainedAnchorSource);
        }
    }
```

Parent sources (si `anchorsOnly` faux, cas par défaut) : `certificateSource` (certs envoyés
par le serveur), `itemCertificateSource` (trousseau), `kSecCAIssuerSource` (réseau). Si
`anchorsOnly` vrai : ajout de `appleAnchorSource`, `kSecSystemAnchorSource`,
`kSecUserAnchorSource` comme sources de **parents** (mais `kSecUserAnchorSource` n'est pas
ajouté aux sources d'**ancres** dans ce cas).

## 5. `trust/trustd/SecPolicyServer.c`
<https://github.com/apple-oss-distributions/Security/blob/main/trust/trustd/SecPolicyServer.c>

```
/* This function assumes that the input source is an anchor source */
bool SecPVCIsAnchorPerConstraints(SecPVCRef pvc, SecCertificateSourceRef source, SecCertificateRef certificate) {
    ...
    /* Unrestricted certificates:
     *      -those that come from anchor sources with no constraints
     *      -self-signed certificates with empty contraints arrays
     */
    Boolean selfSigned = false;
    require(errSecSuccess == SecCertificateIsSelfSigned(certificate, &selfSigned), out);
    if ((NULL == source->copyUsageConstraints) ||
        (constraints && (CFArrayGetCount(constraints) == 0) && selfSigned)) {
        secinfo("trust", "unrestricted anchor%s", ...);
        result = true;
        goto out;
    }
    ...
    settingsResult = SecPVCGetTrustSettingsResult(pvc, certificate, constraints);
    if ((selfSigned && settingsResult == kSecTrustSettingsResultTrustRoot) ||
        (!selfSigned && settingsResult == kSecTrustSettingsResultTrustAsRoot)) { ... result = true; }
    if (settingsResult == kSecTrustSettingsResultDeny) { ... result = true; }
```

```
static SecTrustSettingsResult SecPVCGetTrustSettingsResultFromConstraint(CFDictionaryRef constraint) {
    ...
    /* no SecTrustSettingsResult entry defaults to TrustRoot*/
```

```
static void SecPVCCheckUsageConstraints(SecPVCRef pvc) {
    ...
    if (result == kSecTrustSettingsResultDeny) { SecPVCSetResultForced(..., kCFBooleanFalse, true); }
    else if ((result == kSecTrustSettingsResultTrustRoot || result == kSecTrustSettingsResultTrustAsRoot ||
              result == kSecTrustSettingsResultInvalid) && SecPVCIsOkResult(pvc)) {
        if (SecPathBuilderIsAnchorSource(pvc->builder, kSecUserAnchorSource) &&
            SecCertificateSourceContains(kSecUserAnchorSource, cert, pvc)) {
            pvc->result = kSecTrustResultProceed;
        }
```

## 6. `trust/trustd/iOS/com.apple.trustd.plist`
<https://github.com/apple-oss-distributions/Security/blob/main/trust/trustd/iOS/com.apple.trustd.plist>

```
<key>GroupName</key><string>_trustd</string>
<key>Label</key><string>com.apple.trustd</string>
<key>ProgramArguments</key><array><string>/usr/libexec/trustd</string></array>
<key>UserName</key><string>_trustd</string>
```

## 7. `trust/headers/SecTrustSettings.h` (copie : `apple_SecTrustSettings.h.txt`)
<https://github.com/apple-oss-distributions/Security/blob/main/trust/headers/SecTrustSettings.h>

```
#define kSecTrustSettingsPolicy         CFSTR("kSecTrustSettingsPolicy")
...
#define kSecTrustSettingsResult         CFSTR("kSecTrustSettingsResult")
...
kSecTrustSettingsResultInvalid = 0,
kSecTrustSettingsResultTrustRoot,     /* 1 : Root cert is explicitly trusted */
kSecTrustSettingsResultTrustAsRoot,   /* 2 : Non-root cert is explicitly trusted */
kSecTrustSettingsResultDeny,          /* 3 : Cert is explicitly distrusted */
kSecTrustSettingsResultUnspecified    /* 4 : Neither trusted nor distrusted */
```

## 8. Tests OSS `tests/TrustTests/EvaluationTests/TrustSettingsTests.m`
<https://github.com/apple-oss-distributions/Security/blob/main/tests/TrustTests/EvaluationTests/TrustSettingsTests.m>

- Sur iOS, `defaultStore = SecTrustStoreForDomain(kSecTrustStoreDomainUser)`.
- `setTS(cert0, NULL)` (racine auto-signée, tset = tableau vide) → `kSecTrustResultProceed`.
- `@{kSecTrustSettingsResult: TrustRoot}` → `Proceed` ; `TrustAsRoot` sur racine → refusé
  par l'API ; `TrustAsRoot` sur intermédiaire → `Proceed` ; `Deny` → `Deny` ;
  `Unspecified` → `RecoverableTrustFailure`.

## 9. Documentation Apple — `SecTrustSettingsCopyTrustSettings(_:_:_:)`
<https://developer.apple.com/documentation/security/sectrustsettingscopytrustsettings(_:_:_:)>

> The `trustSettings` parameter can return a valid but empty CFArray. This empty trust-settings
> array means “always trust this certificate” with an overall trust setting for the certificate
> of `SecTrustSettingsResult.trustRoot`. However, an empty trust settings array isn’t the same
> as no trust settings, where the `trustSettings` parameter returns NULL. No trust-settings
> array means “this certificate must be verifiable using a known trusted certificate”.

## 10. `tweaselORG/appstraction` issue #44 (artifact iOS 16.2)
<https://github.com/tweaselORG/appstraction/issues/44>

- Dump réel de `/private/var/protected/trustd/private/TrustStore.sqlite3` (16 384 o ; copie :
  `tweasel_iOS16_2_TrustStore.sqlite3`) après installation manuelle d'un profil contenant
  l'AC mitmproxy : schéma v1 (sans `uuid`), **1 ligne** :
  `sha256` = SHA-256 du DER ; `subj` = contenu DER du Subject (40 o) ; `tset` = plist XML
  `<array/>` ; `data` = DER 933 o.
- Copie de cette base sur un autre iPhone : le certificat « shows up » dans Réglages >
  Général > Informations > Réglages de confiance des certificats, mais **n'est pas
  approuvé**.
- Le commutateur de l'UI appelle `-[PSGCertTrustSettings setFullTrustEnabled:forSpecifier:]`.
- Installation silencieuse d'un profil via lockdown (`Escalate` + `InstallProfileSilent`,
  pymobiledevice3) : certificat automatiquement approuvé (comme Configurator/MDM, doc Apple).

## 11. `trustprune.com/research/ios.html` (nov. 2026) — synthèse doc Apple
<https://trustprune.com/research/ios.html>

- Racines préinstallées : Root Store Apple (version 2025082000 pour iOS 26+) ; pas de
  configuration qui les retire.
- Racines ajoutées par profil : non approuvées pour SSL après installation manuelle tant que
  l'utilisateur n'active pas « Activer la confiance totale pour les certificats racine » ;
  Configurator/MDM/enrôlement = approuvées automatiquement.

## 12. `devilAPI/ios3ds` doc (ancien iOS, pour mémoire)
<https://github.com/devilAPI/ios3ds/blob/main/docs/certificates.md>

- Décrit l'ancien fichier `/Library/Keychains/TrustStore.sqlite3` (schéma `sha1,subj,tset,data`)
  et l'ajout de ligne = racine de confiance pour toutes les apps (iOS 4).
