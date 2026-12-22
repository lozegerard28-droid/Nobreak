# 03 — Plan de travail : iPhone 13 Pro (A15) en iOS 27.3

## 0. Décision et priorités

- **Décision du 21/12/2026 : rester en iOS 27.3 (24C69).** Pas de downgrade.
- Cible unique : **iPhone 13 Pro**. L'iPhone 11 (A13, 27.0) reste un banc
  secondaire, rarement disponible.
- Objectif : trouver nous-mêmes les deux briques manquantes :
  1. une faille noyau (lecture/écriture de la mémoire du noyau) sur 27.3 ;
  2. un contournement SPTM sur A15.
- L'iPhone 7 est déjà couvert (Dopamine 3 / palera1n), rien à développer.
- **Pas de Mac** : travail depuis Windows/Linux + sideload (détails dans
  `04-sans-mac.md`). Linux = compilation et installation avec **xtool 2.0**
  (déjà installé et connecté, compte Apple gratuit secondaire). Windows =
  sauvegarde et secours sideload (iLoader/SideStore).

## 1. Protéger l'état actuel

1. iPhone 13 Pro : rester en **27.3 (24C69)**. Refuser 27.3.1 (24C101,
   sorti le 21/12) et ne pas installer 27.4 bêta 1. Couper les mises à jour
   auto. 27.2.1 n'est plus signé : le downgrade n'est plus possible.
2. iPhone 11 : rester en 27.0.
3. Noter les builds (`iPhone14,2`, `iPhone12,1`). Sauvegarder.

## 2. Ce qui manque sur 27.3

| Brique | État sur iPhone 13 Pro / 27.3 |
| --- | --- |
| Entrée (bac à sable) | **hotd0g confirmé sur 24C69** (test du 22/12) : conteneurs d'apps + `Media` en lecture-écriture, `Library/Mobile Documents` en lecture seule ; `Library` pas encore atteint ; `fid=` refusé sur `/private/var/mobile/Media`. Erosion (`worse_query`) est corrigé dès 27.3 bêta 2 : hors jeu. |
| Faille noyau (KRW) | rien de public ; à trouver |
| Contournement SPTM (A15) | rien de public depuis Titan (≤ 17.3.1) ; à trouver |
| PAC | CVE-2026-113926 corrigée en 27.3 ; à contourner autrement |
| Userland | Dopamine 3 : code SPTM prêt ; offsets et symboles 27.3 à faire |
| Permanence (sans 7 jours, apps illimitées) | TrollStore : rien de public sur 27.3. Remplaçants : LiveContainer + SideStore (apps illimitées, refresh auto tous les 7 jours) ou compte Apple Developer payant (365 jours). Voir `04-sans-mac.md` § 1.1. |
| Traitement SQLite de `backupd` | CVE-2026-145459 : corrigée dans 27.3.1 (restriction de dossiers) ; `libsqlite3` identique (SQLite 3.54.0). Chemin SQLite ouvert sur 27.3 ; au labo (Linux), SQL smuggling par `VACUUM` confirmé et crash ASan FTS5 (CVE-2026-154739) reproduit via `VACUUM INTO` ; pas encore d'exploit iPhone (voir § 12 et `05-cve-2026-145459.md`). |

## 3. Piste 1 (prioritaire) — N-day par comparaison avec les versions suivantes

Principe : un correctif de sécurité ajouté **après** 27.3 est un bug encore
ouvert sur notre 13 Pro. Chaque nouvelle version est donc une mine.

- Versions à suivre : **27.4 bêta 2** (pas encore sortie au 22/12), puis la
  version finale 27.4, etc.
- **27.3.1 (24C101, 21/12) : rien à en tirer côté noyau.** Vérifié le 22/12
  dans le labo : SPTM et TXM sont identiques octet pour octet à ceux de 27.3. Le
  kernelcache a la même taille (67 633 152 o) et ne diffère qu'en 27 zones
  de métadonnées (UUID Mach-O, build interne `24C63` → `24C70`, chemin
  `BuildRoots` de Xcode, hachages de signature, `KCID`). Aucun octet de
  code ne change. Les notes Apple 27.3.1 ne listent que 3 CVE hors noyau :
  boringssl (CVE-2026-114015), MobileBackup (CVE-2026-145459, « peut avoir
  été exploité dans une attaque très sophistiquée contre des personnes
  ciblées sur des versions antérieures à iOS 27.3 ») et WebKit
  (CVE-2026-145443, fuite d'IP avec Private Relay). hotd0g n'y figure pas.
  Côté userland en revanche, 27.3.1 corrige **CVE-2026-145459**
  (MobileBackup : base SQLite piégée pendant une sauvegarde → exécution de
  code arbitraire, « peut avoir été exploité » contre des cibles précises).
  Ce bug est donc **ouvert sur 27.3** : voir § 12.
- Déjà dans le labo (`lab/13pro`) : 27.2.1, 27.3, **27.3.1** et
  **27.4 bêta 1 (24D5036h)**.
  - SPTM 27.4 bêta 1 = `SPTM-820.80.2` (2026-12-02). 86 278 octets changent
    par rapport à 27.3 (`SPTM-820.60.12`), mais seules les chaînes de
    version, date et chemins changent : rien qui ressemble à un nouveau
    contrôle.
  - TXM 27.4 bêta 1 : seules les chaînes de version et de date changent.
  - Noyau 27.4 bêta 1 = `xnu-13432.80.42~40` (2026-12-04), 68,4 Mo
    (+0,8 Mo par rapport à 27.3), 4 505 chaînes nouvelles (surtout des
    journaux de pilotes). À trier par diff de fonctions.
- Prochaine étape : diff **fonction par fonction** du noyau 27.3 ↔ 27.4 bêta 1
  (outil `ipsw` de blacktop, objdump, Ghidra), puis même chose pour 27.4
  bêta 2 dès sa sortie.
- Outil de récupération : `lab/fetch_13pro_parts.py` (ajouter l'URL de
  l'IPSW), décompression : `lab/im4p_extract.py`.

## 4. Piste 2 — Chercher une faille noyau nous-mêmes (0-day dans 27.3)

- Auditer les zones qui bougent dans 27.4 bêta 1 (nouveaux pilotes, nouveaux
  journaux) : un gros changement cache souvent d'autres corrections.
- Reprendre les analyses tierces du diff 27.2 → 27.3 (`Ping-2o/duper-cves`,
  `[non vérifié]`) pour repérer surfaces et correctifs incomplets.
- Pas de VM iOS 27.3 sans Mac (vphone-cli exige macOS) : le banc d'essai
  est le 13 Pro physique. Privilégier l'analyse statique et des PoC limités.

## 5. Piste 3 — Contournement SPTM sur A15 dans 27.3

- Dernier contournement public sur A15 : **Titan** (iOS 16.1–17.3.1,
  A14–A17) : code sur le co-processeur GPU AGX, hibernation, réécriture de
  TTBR1, table de pages auto-référente. Corrigé en 17.4 bêta 4, puis
  18.1 bêta 4 (PAC de l'état de thread AGX).
- SPTM 27.3 (`SPTM-820.60.12`) : par rapport à 27.2.1 (`820.40.24`), ajout
  de `REMAP_REGION_RNX` / `sptm_prepare_region_for_remapping`. D'après une
  analyse tierce `[non vérifié]`, ce code ne tourne qu'au démarrage (pas
  une nouvelle surface à l'exécution).
- Les durcissements SPTM de 27.2 bêta 3 (verrous Dekker UAT, vérification
  TLBI GMMU, exclusion `relaxed_rw_protections` / `allow_pte_remap`, borne
  `handoffPageCount`) sont présents dans 27.2.1 et 27.3.
- TXM 27.3 : nouveau code « QA automation » (propriété dans
  `/chosen/manifest-properties`, mode développeur). Ajouté en 27.3 par
  rapport à 27.2.1 : à regarder de près.
- Pistes : failles dans SPTM 27.3, TXM, GXF / `sptm_retype`, DART / IOMMU,
  GPU AGX, DMA, pages de tags MTE, hibernation.
- Textes tiers à relire (tous `[non vérifié]`) : `abit-foggy/stpm-ios27-0-beta4`,
  `IvanIVGrozny/iOS27.0.1-SPTM-Research`, `lqvp/cider27_fixed`,
  `AzozzALFiras/iOS-Research`.
- Nos atouts : diapos POC 2026 (`docs/ppl-to-sptm.txt`) et code Dopamine 3
  (`upstream/Dopamine/BaseBin/libjailbreak/src/`).

## 6. Piste 4 — Entrée : hotd0g testé sur 24C69 (22/12)

- `upstream/hotd0g/README.md` : iOS 15.0 → 27.3 RC (24C65). L'auteur
  (`@lost_fnm`) écrit le 14/12 que hotd0g « semble non corrigé » sur 27.3
  stable (24C69). Apple ne l'a listé ni dans 27.3 ni dans 27.3.1.
- Compilation : `xtool-beta` 2.0.0-beta.5 sur le Linux de l'utilisateur
  (compte gratuit, bundle `XTL-<TEAM_ID>.com.example.hotd0g`), puis
  `xtool-beta dev run --scheme hotd0g` (installe, ne lance pas). Ouvrir
  `hotdog` depuis l'écran d'accueil.
- **Test du 22/12 sur le 13 Pro (iOS 27.3.0, build 24C69) : réussi**
  (journal utilisateur) :
  - `identity: bundle=XTL-<TEAM_ID>.com.example.hotd0g os=27.3.0
    build=24C69 uid=501` ;
  - `connect: ok=true control=0 shortcuts` (XPC `VoiceShortcuts.xpc` ;
    `dlopen` VoiceShortcuts, LinkServices, LinkMetadata, WorkflowKit,
    FileProvider OK ; interface XPC construite depuis la vraie
    `VCVoiceShortcutManagerXPCInterface`) ;
  - `[containers] ok=true` : chemin résolu `…/Data/Application`, token
    `read-write`, `W_OK=true`, 447 entrées listées (rien écrit) ;
  - `Library/Mobile Documents` : refusé avant le grant ; bookmark construit,
    `resolveBookmarkData` → wrapper `FPSandboxingURLWrapper`, token `read`
    (216 o), `sandbox_extension_consume -> 1` ; 75 entrées, « NEW ACCESS » ;
  - `Media` (via Photos) : token `read-write`, `W_OK=true`, 24 entrées
    (`AirFair`, `Books`, `CloudAssets`, `DCIM`, `Deferred`, `Downloads`…) ;
  - `[fid=]` sur le chemin par défaut `/private/var/mobile/Media` :
    `ok=false`, `NSPOSIXErrorDomain 1` « Operation not permitted »
    (5 essais) ;
  - balayage d'inodes : 1 200 000 essayés, 36 614 résolus, 3 261 cachés,
    4,61 s ; carte : 73 200 chemins. Répartition (total / cachés) :
    Media 26 795 / 0 ; extensions d'apps 3 946 / 677 ; `Library`
    utilisateur 3 851 / 2 518 ; conteneurs d'autres apps 1 635 / 2 ;
    groupes d'apps 276 / 43 ; autres 111 / 21.
- Conclusion : **entrée confirmée** sur 24C69 : conteneurs d'apps et `Media`
  en lecture-écriture ; `Library/Mobile Documents` en lecture seulement ;
  `Library` pas encore atteint. Apple ne l'a pas corrigé dans 27.3.1.
  Un rapport d'échec existe (WQFiles #104, iPhone 17, 24C69) ; sur notre
  13 Pro, le chemin passe.
- **Prochain mini-test (à faire par l'utilisateur)** : dans hotd0g, mettre
  `Target Path` = `/private/var/mobile/Library`, puis appuyer sur `Reach via
  fid= (Library inode)`. Si `Library` s'ouvre, tester une lecture (et une
  écriture anodine) dans `/private/var/mobile/Library/SMS/Attachments` sans
  rien casser.

## 7. Userland 27.3

- Dopamine 3 gère déjà SPTM/TXM côté userland (testé A15 jusqu'à 17.3.1).
- À faire : module noyau 27.3, symboles et offsets 27.3, hookd, forkfix,
  setuid, trust cache.

## 8. Banc de test

- **iPhone 13 Pro physique** (27.3, 24C69) : seul banc d'essai.
- Pas de VM iOS 27.3 sans Mac : vphone-cli exige macOS Apple Silicon.
  Corellium est payant : écarté.
- iPhone 11 (27.0) : banc secondaire, quand il est disponible.

## 9. Ordre de travail

| Étape | Contenu | État / dépend de |
| --- | --- | --- |
| P0 | Rester en 27.3, MAJ auto coupées, sauvegarde. | décidé |
| P1 | Compiler hotd0g avec xtool et le tester sur le 13 Pro. | **fait le 22/12 sur 24C69** : conteneurs + Media en lecture-écriture, Library/Mobile Documents en lecture ; reste le test `Library` via `fid=` |
| P2 | Diff fonction par fonction noyau 27.3 ↔ 27.4 bêta 1 ; trier les correctifs. | labo prêt ; à lancer |
| P3 | Suivre 27.4 bêta 2 : récupérer les fichiers, diffuser, analyser. | 27.3.1 : noyau identique ; seule nouveauté = correctif userland MobileBackup (CVE-2026-145459) |
| P4 | SPTM A15 / TXM : analyse SPTM 27.3 et TXM 27.3. | P2, P3 |
| P5 | Faille noyau 27.3 → lecture/écriture noyau (KRW). | P2, P3 |
| P6 | PAC, userland et offsets → jailbreak rootless sur le 13 Pro. | P4, P5 |
| P1b | Permanence sans jailbreak : LiveContainer + SideStore (ou compte payant) ; surveiller un TrollStore pour 27.3. | demandé par l'utilisateur le 22/12 |
| P7 | **Prioritaire (22/12)** : faille de signature CoreTrust/AMFI sur 27.3, puis construire « TrollStore 27 » à partir de l'officiel. | labo CoreTrust/AMFI extrait et analysé (22/12) : vieux bug des signataires multiples neutralisé, fork `TrollStore27` écarté, aucune faille publique ; piste CVE-2026-145459 (§ 12, `05-cve-2026-145459.md`) |
| P8 | CVE-2026-145459 : comprendre le mécanisme (SQLite `VACUUM` dans `backupd`), tester le SQL smuggling et le profil d'exécution de `backupd`. | labo (22/12) : SQL smuggling confirmé sur SQLite 3.54.0, crash ASan FTS5 reproduit via `VACUUM INTO` ; `backupd` et `BackupAgent2` tournent en root (entitlements nombreux, sandbox permissive) ; reste : exploit arm64e, test sur iPhone, suite vers la permanence |

## 10. Questions ouvertes

- Répondu (21/12/2026) : PC Windows + Linux ; Linux avec xtool déjà installé
  et connecté ; place disque pour Xcode ; identifiant Apple gratuit
  secondaire disponible.
- Répondu (22/12/2026) : xtool = `xtool-beta` 2.0.0-beta.5 ; hotd0g compile
  sur Linux ; Xcode et SDK fonctionnent ; IPSW 27.3, 27.3.1 extraits ;
  img4tool compilé.
- Répondu (22/12/2026) : test hotd0g sur le 13 Pro (24C69) réussi —
  conteneurs d'apps + `Media` en lecture-écriture, `Library/Mobile
  Documents` en lecture ; `Library` pas encore atteint ; `fid=` refusé sur
  `/private/var/mobile/Media`. Reste : test de `Library` via `fid=`.
- Répondu (22/12/2026) : l'utilisateur préfère commencer par la permanence
  (« TrollStore » sans 7 jours ni limite d'apps) avant le jailbreak complet.
- Expérience en C/C++, assembleur ARM64, Ghidra/IDA ? (utile pour P2/P4)

## 11. Piste 5 — TrollStore / permanence (demande de l'utilisateur, 22/12)

- Demande : commencer par un « TrollStore » sans limite de 7 jours ni de
  3 apps, avant le jailbreak complet.
- TrollStore exige une faille CoreTrust/AMFI (signature), pas un accès
  fichiers : hotd0g ne peut pas y mener.
- Officiel : 14.0 bêta 2 → 17.0, rien depuis (CVE-2023-41991 corrigée en
  17.0.1). Fork `embabyty/TrollStore27` : examiné le 22/12, sans binaire,
  sans test, sans nouvel exploit (détail dans `04-sans-mac.md` § 1.1) → écarté.
- Sans jailbreak, au 22/12 : LiveContainer + SideStore (apps illimitées,
  refresh auto tous les 7 jours) ou compte Apple Developer payant (365 jours).
  SideStore 0.7 = pannes en cours sur iOS 27 `[à tester]`.
- Piste de recherche : comparer CoreTrust (kernelcache/TXM) 27.3 avec 17.0
  pour voir si le bug des signataires multiples existe encore ; surveiller
  27.4 bêta 2, la PR #967 (TrollStore Lite) et une éventuelle publication
  du fork.
- **22/12 — début du travail « TrollStore 27 »** : TrollStore officiel cloné
  (`upstream/TrollStore`, 2.1.1 + ChOma). Outil `lab/fileset_extract.py`
  (extrait un kext d'un kernelcache fileset). CoreTrust et AMFI extraits des
  noyaux 17.0, 17.0.1, 26.6.1, 27.0, 27.2.1, 27.3, 27.3.1, 27.4 bêta 1
  (`lab/13pro/kexts/`).
  - CoreTrust : identique 27.3 ↔ 27.3.1 ; change 27.2.1 → 27.3 (1 569 o de
    code différents, même taille) et 27.3 → 27.4 bêta 1 (`__text` 44 756 →
    44 912 o, +16 o de stubs). AMFI change aussi 27.3 → 27.4 bêta 1 (+128 o
    de code).
  - Référence : le correctif 17.0 → 17.0.1 (CVE-2023-41991) ajoute 112 o de
    code à CoreTrust (16 fonctions sur 88 changent de forme ; la plus grosse
    passe de 310 à 323 instructions). Signification du changement 27.4 bêta 1
    à déterminer (correctif de sécurité ou entretien) : c'est la piste.
  - Défaut logique du fork `TrollStore27` : son installeur n'a la faille que
    s'il est déjà signé avec ; or SideStore/AltStore le re-signe avec le
    certificat Apple de l'utilisateur, ce qui efface cette signature.
- **22/12 — session 9, vérifications :**
  - Le correctif de 17.0.1 tient toujours : d'après alfiecg24 (diapos POC
    2025) « CoreTrust is pretty strong now », « Essentially ignores any
    other signers completely ». Le bug des deux signataires
    (CVE-2023-41991) est donc neutralisé sur 26/27.
  - Fork `TrollStore27` : mêmes conclusions que la session 7, renforcées.
    `youssryeldmasy59-ops/TrollStore27` (copie du fork, 21/12) n'ajoute que
    deux rustines (boutons empilés, `ldid` des dylib avant `fastPathSign`) ;
    son run Actions réussi a produit `TrollStore27-ios27` (16 Mo, non
    téléchargé), mais rien ne prouve un test sur appareil (l'erreur
    `0xe8008001` est un échec d'installation). Défauts cumulés : (1) bug
    CoreTrust corrigé ; (2) SideStore/AltStore re-signe tout le bundle, donc
    le helper « root » perd sa signature falsifiée et ses droits ; (3)
    depuis iOS 26, AMFI exige `CS_EXECSEG_MAIN_BINARY` sur tout exécutable à
    privilèges (zsign #396) et ChOma/fastPathSign ne l'écrit jamais
    (0 occurrence dans ChOma) ; (4) erreur 181 de registration iOS 27 non
    gérée (PR #967 non fusionnée).
  - AMFI/CoreTrust 27.4 bêta 1 : voir `lab/README.md`. Côté AMFI, la
    nouvelle chaîne est « hook..execve() killing %s (pid %u): '%s' is not
    signed as a main binary. » ; côté CoreTrust, 15 fonctions sur 109
    changent (thunks +8/12 o avec un nouveau champ initialisé à 2, code
    déplacé entre fonctions 23 et 38). Pas de correctif de signataires
    évident ; à revoir avec 27.4 bêta 2/final.

## 12. Piste 6 — CVE-2026-145459 (MobileBackup), ouverte sur 27.3

Détail complet dans `05-cve-2026-145459.md`.

- Faits (notes Apple 27.3.1 du 21/12, CVE-2026-145459) : MobileBackup ;
  « Processing a maliciously crafted SQLite database may lead to arbitrary
  code execution » ; corrigé « by restricting folders where SQLite
  databases are processed during backup » ; Apple dit que le bug « may have
  been exploited in an extremely sophisticated attack against specific
  targeted individuals on versions of iOS before 27.3 ». La fiche CVE
  liste iOS 27.3.1 comme version corrigée → **27.3 est vulnérable**.
- Découvreurs : Maddie Stone (OpenAI) et Bill Marczak (Citizen Lab).
  CVSS (CISA-ADP) 7.0, AV:L/AC:H/PR:N/UI:R ; CWE-89 (SQL injection) est une
  classification de CISA, pas d'Apple. Aucun PoC ni détail public au 22/12.
  Maddie Stone a confirmé sur X (21/12) un 0-day exploité dans la nature et
  l'aide de GPT-6.2 Cyber, sans donner de détail technique.
- **Correctif 27.3.1 analysé (22/12)**, binaires extraits avec `ipsw`
  3.1.763 (`lab/backupd/`) :
  - `MobileBackup.framework` : `__text` identique entre 27.3 et 27.3.1
    (45 octets de métadonnées changent seulement) ;
  - `backupd` : `__text` +1 128 o. Nouveau helper
    `_MBShouldCompactFileAtRelativePath(domain, relativePath)` (27.3.1,
    `0x1001677f4`). Dictionnaire décodé dans le binaire :
    `HomeDomain → @[@"Library/MessagesMetaData"]` ;
    `MediaDomain → @[@"Library/SMS/Attachments", @"Library/SMS/Parts",
    @"Library/SMS/StickerCache", @"Library/SMS/Recents"]`. Si le domaine
    est dans le dictionnaire et que le chemin relatif est égal ou commence
    par un préfixe, le helper renvoie 0 (ne pas traiter la base SQLite,
    sauvegarde directe) — sauf si le feature flag `MobileBackup` /
    `CompactMediaAttachments` est actif. Domaine inconnu → 1 (traité).
    Vérifié dans `Domains.plist` (IPSW 27.3) : ces chemins sont bien ceux de
    `HomeDomain` et `MediaDomain` (racine `/var/mobile`).
  - Exactement 4 sites d'appel du filtre (scan exhaustif des `BL`) :
    `0x100091128` (`-[MBCKFile isSQLiteFile]`), `0x1000fed4c`
    (`MBUploadAssets.m`), `0x100152d8c` (`-[MBFileScanner _foundFile:…]`),
    `0x1001ce660` (`-[MBDriveBackupEngine fileHandleWithPath:…]`). Le bloc
    `0x1000f1444` cité en session 10 n'appelle pas le filtre (faux positif).
  - **`backupd` et `BackupAgent2` sont tous deux root** : `com.apple.backupd`
    (sans `UserName`) pour iCloud ; `com.apple.mobilebackup2`
    (`/usr/libexec/BackupAgent2 --lockdown --oneshot -v`) pour la sauvegarde
    locale via lockdownd. `BackupAgent2` embarque sa propre copie de
    `MBDriveBackupEngine` / `MBFileScanner` / `MBSQLiteFileHandle` et importe
    `_sqlite3_db_copy_compact` ; sa version 27.3.1 (24C101, 1 144 352 o)
    contient aussi les 5 chemins et `CompactMediaAttachments` → le correctif
    couvre les deux binaires. Entitlements : sandbox `MobileBackup`
    (`(allow default)`, rares refus), `rootless.install`,
    `mobileinstall.allowedSPI` (`Install`, `Uninstall`, `Archive`…),
    `InstallCoordination.allowed` (backupd), exception `/var/` en
    lecture-écriture (backupd), `MobileContainerManager.allowed`,
    `canmaplsdatabase`, accès aux données Messages, sauvegarde du trousseau…
    Détail : `lab/backupd/env/RAPPORT.md` et `lab/backupd/prof/RAPPORT.md`.
- **Le code SQLite n'est pas corrigé** : `libsqlite3.dylib` est identique
  octet pour octet en 27.3 et 27.3.1 (SHA-256 `9e269802…`, SQLite 3.54.0).
  27.3.1 ne fait que retirer 5 chemins (2 domaines) au traitement ; les
  autres dossiers restent traités par le même code. `[notre lecture]`
- **SQL smuggling par `VACUUM` confirmé au labo** (Linux x86_64, SQLite
  3.54.0, 22/12) : `+[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:…]`
  (27.3 : `0x1001679d0`) ouvre la source en `sqlite3_open_v2(READONLY)` puis
  `_sqlite3_db_copy_compact(zTo, db, 0)` exécute `VACUUM "main" INTO
  '<chemin>'`. Dans `vacuum.c`, `VACUUM` exécute les textes `sql` lus dans
  `main.sqlite_schema` (type `table` puis `index`) s'ils commencent par
  `CRE` ou `INS`. Une DB piégée **s'ouvre sans `writable_schema`** si l'on
  combine une **vue** `pwn` existante et une ligne falsifiée `type='table'`,
  `name=tbl_name='pwn'`, `rootpage` valide, `sql='CREATE TABLE IF NOT EXISTS
  pwn AS <SELECT>'` : au chargement du schéma, `IF NOT EXISTS` + la vue
  existante empêchent de compiler le `SELECT` ; pendant `VACUUM INTO`, la
  base de destination n'a pas la vue, donc la table est créée et le `SELECT`
  est exécuté (preuve : table `pwn(v)` avec la ligne 42 dans la DB de
  sortie). Détails, essais négatifs et scripts : `lab/sqlite/README.md`.
- **Chaîne jusqu'au bug FTS5 reproduite sous ASan** : avec une table FTS5
  `pgsz=65536` (2 lignes du reproducteur public de CVE-2026-154739) et un
  `SELECT` smuggled `… FROM ft('NEAR(aa aa, 2147483600)')`, `VACUUM main
  INTO` sur connexion READONLY fraîche déclenche un `heap-buffer-overflow
  READ of size 1` dans `sqlite3Fts5GetVarint32` ← `fts5ExprNearIsMatch` ←
  `execSql` ← `sqlite3RunVacuum`. Sans ASan : `VACUUM` renvoie 0 (corruption
  silencieuse). **Pas d'exploit arm64e, pas de test sur iPhone.**
- **libsqlite3 Apple 3.54.0** : 69 options compilées (`ENABLE_FTS5`,
  `ENABLE_FTS3/4`, `ENABLE_FTS3_TOKENIZER`, `ENABLE_RTREE`,
  `ENABLE_DBSTAT_VTAB`, `ENABLE_BYTECODE_VTAB`, `OMIT_LOAD_EXTENSION`,
  `SYSTEM_MALLOC`, `DQS=3`, `MAX_PAGE_SIZE=65536`…). `fts3_tokenizer` à 1 et
  2 arguments actif par défaut (flag `SQLITE_Fts3Tokenizer` `0x00400000` dans
  le masque initial `0x70e44484f0` ; `backupd` n'appelle ni
  `sqlite3_db_config` ni `sqlite3_config`) : la forme 1 argument fuit un
  pointeur de `libsqlite3`, la forme 2 arguments enregistre un pointeur
  arbitraire (test local : SIGSEGV avec `0x4141…`). C'est un leak + un crash,
  pas une exécution de code autonome sur arm64e/PAC. Pas de `load_extension`,
  `eval`, `writefile`, `readfile`, `sqlite_dbpage`. Détail :
  `lab/sqlite-prim/RAPPORT.md`.
- **Référence historique** (analogie, pas preuve) : Check Point 2019,
  « SELECT code_execution FROM * USING SQLite » (Omer Gull) — Query
  Hijacking (remplacer une TABLE par une VIEW dans `sqlite_schema`) +
  Query-Oriented Programming (`fts3_tokenizer` pour fuiter des adresses,
  faux objets, heap spray) ; crash à `0x4141414141414149` via
  `AddressBook.sqlitedb`. Apple n'a jamais dit que CVE-2026-145459 utilisait
  cette technique.
- **Pourquoi c'est une piste pour nous** : c'est le seul bug Apple-confirmé
  donnant de l'exécution de code encore ouvert sur 27.3. Avec hotd0g
  (écriture dans les conteneurs d'apps et `Media`), on peut placer une base
  piégée dans un dossier sauvegardé ; sur 27.3, même les dossiers Messages
  sont traités. SQLite 3.54.0 précède 3.55.0 (07/12) et le correctif FTS5 du
  16/12 (CVE-2026-154739 : `pgsz=65536` + `NEAR`, heap buffer overflow,
  « potential RCE », toujours affecté en 3.55.0).
- **Ce qui manque** : (1) un exploit fiable sur arm64e (ASLR, PAC, heap
  grooming, contrôle de l'écriture hors bornes — le reproducteur public ne
  fait qu'un crash ASan) ; (2) la confirmation que la chaîne se comporte
  pareil dans la `libsqlite3` Apple sur l'iPhone (version et code source
  identiques, mais non testé sur appareil) ; (3) déclencher une sauvegarde
  locale ou iCloud ; (4) transformer un accès root dans `backupd` en
  permanence/apps non signées : `backupd`/`BackupAgent2` ont de nombreux
  entitlements (`mobileinstall.allowedSPI`, `rootless.install`,
  `InstallCoordination.allowed`…) mais **aucun contournement AMFI/CoreTrust
  ni accès noyau/TXM/SSV** n'en découle directement. Ce n'est pas encore
  TrollStore. Le lien exact entre notre chaîne et le bug exploité dans la
  nature (CVE-2026-145459) reste une hypothèse : le bug FTS5 est public
  depuis le 16/12 avec d'autres crédits (Qi Qin, depthfirst).
- Côté utilisateur : test `Library` via `fid=` toujours à faire ; prochain
  test utile : base bénigne avec `SELECT` smuggled dans un dossier traité
  (conteneur d'app via hotd0g), sauvegarde locale, inspection de la copie
  compactée.
- Autres correctifs 27.3.1 : boringssl (CVE-2026-114015, interception
  réseau) et WebKit (CVE-2026-145443, fuite d'IP) ; rien pour 27.3 côté
  noyau.
- Terminus / Slopamine (rappel) : noyau 27.0–27.2.1 seulement (corrigé en
  27.3), jailbreak complet A12/A13 uniquement, pas de release publique au
  22/12. Inutilisable sur le 13 Pro en 27.3.
