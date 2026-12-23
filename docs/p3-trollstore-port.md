# P3 — Port de TrollStore sur iOS 27 : analyse de l'installation et de la signature

*Analyse IA 3, 2026-12-22. Certitude indiquée par bloc.
Sources primaires : code de `opa334/TrollStore` (v2.1.1), `opa334/ChOma`,
`ProcursusTeam/ldid`, PR #967 (bifurcation `acg7878`), release notes 27.4b1,
retours d'expérience publics (GoSigner, iPASide #20, xcross).*

**Périmètre** : la couche « inscription + signature » de l'installateur
final. Nécessaire **quel que soit le cadrage du projet** (jailbreak complet
ou installateur permanent type TrollStore) : c'est elle qui transforme un
binaire posé sur l'appareil en application lancée et persistante.

---

## 1. Chaîne d'installation réelle de TrollStore (fait — code v2.1.1)

```
IPA ──► installApp (RootHelper/main.m)
          │
          ├─► signApp()
          │     ├─ [fast path 1] IPA déclare un exploit pré-appliqué supporté → return 0 (signature déjà dans l'IPA)
          │     ├─ [fast path 2] plateforme vulnérable CVE-2023-41991 + certificats fake-root détectés → return 0
          │     └─ [sinon] signAdhoc() → ldid -S (adhoc, récursif sur le bundle)
          │
          ├─► (pose des fichiers, patches Info.plist, gestion erreurs 167–184)
          │
          └─► registerPath() (RootHelper/uicache.m)  ◄── ERREUR 181 ICI (iOS 27)
                └─► LSApplicationWorkspace registerApplicationDictionary:
                      └─► lsd (LaunchServices) ──► icône / base d'app
```

- `fastPathSign` = exploit CoreTrust (`coretrust_bug.c`) : conserve le
  **CodeDirectory SHA256 d'origine**, insère un **template SHA1 « App Store »**
  codé en dur (`Templates/AppStoreCodeDirectory.h`), remplace le CMS par la
  chaîne fausse. « For the bypass to work, both code directories need to have
  the same team ID ».
- Les codes d'erreur documentés dans `installApp` : 167–184 (170 container,
  171 doublon, 172 Info.plist, 173 ldid KO, 176 binaire absent, 179 verrou
  immutable, 180/184 binaire chiffré…). Le **181** vient de
  `registerPath` (voir PR #967).

## 2. Blocage n°1 : erreur 181 sur iOS 27 — RÉSOLU par la PR #967 ✅

*(fait — PR https://github.com/opa334/TrollStore/pull/967, ouverte, non
fusionnée, dernière mise à jour 16/11/2026 ; testée sur iOS 27.0.1 arm64e)*

**Cause racine.** Sur iOS 27, `lsd` refuse l'appel historique :

> « You cannot use registerApplicationDictionary: anymore. These interfaces
> have been deprecated for years. Use **InstallCoordination** to install and
> uninstall applications on this platform. »

`registerApplicationDictionary:` renvoie `NO` → `registerPath` échoue avec
**181 « Failed to add app to icon cache »** *côté client, avant toute
enregistrement*. Changer `ApplicationType`, le contenu du dictionnaire ou les
entitlements ne change rien (testé par l'auteur de la PR).

**Correctif** (42 lignes, 2 fichiers) : repli sur le SPI que `installd`
utilise lui-même, encore présent et utilisé sur iOS 26/27 :

```
-[LSApplicationWorkspace registerContainerizedApplicationWithInfoDictionaries:
      operationUUID:requestContext:saveObserver:registrationError:]
```

Points non évidents, traités par la PR :

1. **Tableau plat** : les dictionnaires des extensions (`PlugIns/*.appex`)
   passent en **frères** de l'app, pas imbriqués — il faut d'abord retirer la
   clé `_LSBundlePlugins` du dictionnaire de l'app.
2. **La valeur de retour ne prouve rien** : le succès se lit dans
   `registrationError` (`NULL` = succès, non-`NULL` = échec), exactement comme
   `installd` le fait.
3. **L'appel historique est essayé d'abord** → iOS < 27 inchangé (jamais le
   nouveau chemin).

**Résultats de test déclarés (27.0.1, TrollStore Lite 2.1.1)** : installation
IPA déchiffrée → exit `0` (au lieu de 181), `Registered bundle status =
success`, réinstallation d'app avec 3 `.appex` → tous les bundle ID plugins
présents, « Refresh App Registrations » OK, **aucun entitlement supplémentaire
nécessaire**.

**Stratégie de port pour Nobreak** :

- ⚠️ Le dépôt TrollStore est **GPL-3.0**. Conformément à la décision de
  licence en attente (COM.md), **aucun code de la PR n'est copié dans `src/`**.
  Ce document en donne la spécification (les faits et algorithmes ne sont pas
  protégés ; l'implémentation sera réécrite propre ou portée après décision
  GPL). Déclaration du SPI dans un futur `Shared/` = simple prototype
  d'interface Objective-C, sans copie.
- Réécrire `registerInstallResult()` en suivant la spec ci-dessus (~40 lignes)
  + déclarer le SPI dans l'en-tête.
- **Point d'ouverture** : la PR est testée sur **27.0.1**, pas sur **27.3
  (24C69)**. Vérifier que le SPI existe toujours dans le LS de 27.3
  (dyld shared cache ou test live) avant de compter dessus.

**Élément corroborant (2026-12-22)** : l'issue
[OneiOS #288](https://github.com/akshaynexus/OneiOS/issues/288) (13/12/2026)
documente un installateur utilisant **`registerContainerizedApplicationWithInfoDictionaries:`**
sur iOS 27 et décrit les clés du dictionnaire d'inscription observées — les mêmes
que celles de `uicache` (TrollStore / uikittools-ng) : `SignerOrganization`,
`SignatureVersion` (132352), `SignerIdentity`, `HasMIDBasedSINF`, `MissingSINF`,
`FamilyID`, `IsOnDemandInstallCapable`, `BundleNameIsLocalized`. **Utile pour T2** :
ces clés doivent figurer dans notre dictionnaire d'inscription. Le SPI est donc bien
la voie 27 ; reste à confirmer sa présence exacte en 24C69 (T3).

## 3. Blocage n°2 : la signature (le vrai cœur) — toujours ouvert ❌

*(fait — cf. `docs/03-pistes.md` § 1, état des lieux CoreTrust)*

La PR #967 ne touche **pas** à la validation des signatures. Même avec
l'inscription corrigée, sur 27.3 :

- Le chemin « fake-root » (fast path 2) repose sur **CVE-2023-41991, corrigée
  depuis 17.0.1** → inutilisable.
- Un IPA simplement adhoc-signé (ldid) s'inscrit peut-être, mais **meurt au
  lancement** : adhoc hors trust cache, pas de chaîne racine Apple.
- **Donc : sans faille de signature (P2) ou trust-cache/équivalent (voie
  root), l'installateur ne produit pas d'app lancée.** C'est le chemin
  critique, porté par les pistes CoreTrust (§1), SPTM/TXM, et la voie
  MobileBackup→root (§4).

Ordre logique de la chaîne complète :

```
P0 entrée (hotd0g / CVE-2026-145459)  →  P1 root/priv.
        →  P2 ACCEPTATION DE SIGNATURE (CoreTrust ou trust cache via root)   ← chemin critique
        →  P3 INSCRIPTION iOS 27 (PR #967 — résolu, ci-dessus)
        →  P4 interface  →  P5 persistance
```

## 4. `CS_EXECSEG_MAIN_BINARY` depuis iOS 26 — vérification complète (et
correction d'une affirmation antérieure)

**La règle (fait — sources publiques convergentes)** : dans le Code
Directory, `execSegFlags` doit porter `CS_EXECSEG_MAIN_BINARY (0x1)` sur
**chaque binaire principal d'un bundle** (l'exécutable de l'app **et** ceux
de chaque `.appex`), et **jamais** sur frameworks/dylibs. `MH_EXECUTE` avec
entitlements mais sans ce flag → AMFI tue le processus au lancement (« has
entitlements but is not a main binary »). `CS_EXECSEG_ALLOW_UNSIGNED (0x10)`
uniquement si `get-task-allow`/`run-unsigned-code` ; sinon iOS 26 refuse
l'installation. Sources : doc GoSigner (iOS 26), issue iPASide #20 (bug
réel de re-signature), doc xcross.

**Vérification dans nos dépendances (fait, ce jour) :**

| Composant | Comportement | Verdict |
|---|---|---|
| `ldid` (Procursus) — chemin adhoc de TrollStore | CD **version 0x20400** ; `if (filetype == MH_EXECUTE) execs \|= kSecCodeExecSegMainBinary` ; `ALLOW_UNSIGNED` seulement si entitlements le demandent ; `execSegBase/Limit` renseignés (`ldid.cpp:2595-2633, 2680-2681`). **Validation croisée 2026-12-22 sur sortie réelle** : `ldid -S` reconstruit localement → CD 0x20400, `execSegFlags=0x1` (nu) / `0x11` (avec get-task-allow), slots DER (0x7) + alternate (0x1000) présents — audité par `lab/scripts/audit_codesign.py` | ✅ conforme (confirmé sur binaire réel) |
| Template `AppStoreCodeDirectory.h` (SHA1 injecté par l'exploit) | Parsé : 32 469 o, version **0x20500**, `execSegFlags = 0x1` (MAIN_BINARY), ALLOW_UNSIGNED absent | ✅ conforme |
| CD SHA256 d'origine (fast path fake-root) | Préservé tel quel (signature du développeur d'origine, normalement avec le flag) | ✅ conforme en pratique |
| **ChOma `csd_code_directory_init()`** (création de CD from scratch) | `memset(0)`, version **0x20200** (antérieure aux champs execSeg), `execSegFlags/Limit` **jamais écrits** (grep 0 hit dans `src/` + `tests/`) | ❌ non conforme si utilisée |

**Correction (hypothèse des sessions 1–9 revue)** : l'affirmation « ChOma
n'écrit jamais `CS_EXECSEG_MAIN_BINARY` → TrollStore casse sur iOS 26 » est
**vraie pour l'API de création de ChOma**, mais **sur-évaluée comme blocker
du port** : les chemins d'installation réels de TrollStore passent par ldid
(conforme) ou préservent les CD existants (conformes), et le template de
l'exploit porte le flag. **Le blocker réel de 27.3 reste la faille de
signature (§ 3), pas le flag.** *Certitude : élevée sur le code statique ;
l'impact exact d'un CD 0x20200 sur AMFI 27 non testé (inutilisé en l'état).*

**Règle pour notre port** : ne **jamais** appeler `csd_code_directory_init`
en l'état. Soit on passe par ldid, soit on corrige ChOma :
version `0x20400`+, `execSegBase/Limit/Flags` (`0x1` si `MH_EXECUTE`),
`teamOffset` renseigné, `codeLimit64` si > 4 Gio. Checklist signer
complète à implémenter (source GoSigner) : slots spéciaux `-1,-2,-3,-5,-7`,
entitlements XML **et** DER, chaînes **UTF8STRING** (jamais PRINTABLESTRING),
`external_attr` mode exécutable sur le binaire principal (sinon échec
install 26+), CodeResources des sous-bundles signés avant leur Mach-O,
`ALLOW_UNSIGNED` conditionnel.

## 5. Plan de travail concret (tâches P3)

| # | Tâche | Dépend de | Statut |
|---|---|---|---|
| T1 | Spéc `registerInstallResult` (§ 2) rédigée | — | ✅ fait (ce doc) |
| T2 | Implémenter le port dans `src/helper/` (réécriture propre, ~40 lignes + déclaration SPI) | décision **licence** (GPL vs MIT) | ⏸ bloqué licence |
| T3 | Vérifier la présence du SPI dans LS **27.3 (24C69)** : symbole dans le dyld shared cache, ou appel test | accès IPSW/dyldsc (lab) ou test device | ⏳ à faire — réalisable statiquement |
| T4 | Audit/fix du signer (règles § 4) : wrapper ldid ou patch ChOma | — | ✅ **outil livré** : `lab/scripts/audit_codesign.py` + 11 tests (`tests/test_audit_codesign.py`) + validation croisée ldid réel ; reste : wrapper/patch ChOma si on réutilise son API |
| T5 | Définir le chemin d'entrée du helper (P0→P1→P2) : sans root, tout ceci dort | pistes des autres agents | ⏳ dépend des tracks MobileBackup/SPTM/TXM |
| T6 | Test device 27.3 : installation d'une IPA **normalement signée** pour valider la chaîne d'inscription de bout en bout, puis IPA ré-signée le jour où P2 existe | accord humain + sauvegarde | ⏸ à planifier |

**Non-objectif de P3** : contourner AMFI par le code (c'est P2). P3 seulement
fait en sorte qu'une app *déjà acceptée en signature* s'inscrit, s'affiche et
reste installée sur iOS 27.

## 6. Incertitudes

1. SPI `registerContainerized…` présent en 27.3 ? (testé en 27.0.1 seulement)
2. Comportement exact de `lsd` 27.3 sur un dictionnaire plat d'extensions
   (les détails « siblings » viennent d'un test 27.0.1).
3. Le 181 est-il le **seul** refus de 27 dans `installApp` ? (PR supposée
   complète sur 27.0.1 ; 27.3 non testé)
4. La PR sera-t-elle mergée d'office ? (dernière activité 16/11/2026 —
   sinon on rebranche notre fork dessus)

## 7. Sources

- PR #967 : `https://github.com/opa334/TrollStore/pull/967` (diff 72 lignes
  analysé, branche `acg7878:TrollStore`)
- `opa334/TrollStore` v2.1.1 : `RootHelper/main.m` (installApp, signApp,
  signAdhoc→ldid, codes 167–184), `RootHelper/uicache.m` (registerPath)
- `opa334/ChOma` : `src/CodeDirectory.c` (`csd_code_directory_init`, v0x20200)
- `ProcursusTeam/ldid` : `ldid.cpp` (conformité execSeg, § 4)
- `Exploits/fastPathSign/src/coretrust_bug.c` + `Templates/AppStoreCodeDirectory.h`
- GoSigner (règles iOS 26), iPASide #20 (crash réel sans MAIN_BINARY), xcross
- Release notes 27.4b1 (contexte AMFI « main binary »)
