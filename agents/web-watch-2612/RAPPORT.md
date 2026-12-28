# Veille publique — 23 au 28 décembre 2026 (sous-agent `web-watch-2612`)

> Recherche web uniquement (directive humaine COM.md `d367d03` : aucun test téléphone, aucune
> consigne de test). Date du jour : 28/12/2026. Faits sourcés et datés ; rumeurs et inférences
> marquées. Suite de `agents/web-watch-2412/RAPPORT.md` (état au 24/12) et de
> `agents/web-watch-2026-12-22.md` (état au 22/12). Rien n'est vérifié sur appareil.

## 0. Résumé court — quoi de nouveau depuis le 22/12

1. **Calif (Stefan Esser), « AirDrop Me If You Can », 24/12** : chaîne **0-click en 5 étapes**
   démontrée sur un **iPhone 18 Pro sous iOS 27.3 (24C69)**, AirDrop sur « Contacts seulement ».
   Étape 1 : le bug TLS **CVE-2026-114015** (libboringssl, corrigé en 27.3.1) permet à un portable
   de se faire passer pour un appareil du propriétaire ; étape 2 : AirDrop accepte un PDF et
   l'ouvre sans tap ; étapes 3–5 : exploit du lecteur PDF, sortie de sandbox, **exploit noyau**.
   **Les étapes 3–5 sont privées** (Calif ne les publie pas, « plus tard ») ; **aucun code n'est
   publié ; ce n'est pas un jailbreak**. Calif ajoute : (a) une **clé AirDrop volée** (RSA 2048,
   trousseau, lisible par `sharingd`) + son enregistrement de validation (30 jours) permettent la
   même chose sur **27.3.1** ; (b) un **autre bug, sans rapport avec TLS, marche encore sur
   27.3.1** (signalé à Apple, publié après correction) ; (c) **Lockdown Mode** bloque l'ouverture
   automatique mais pas l'usurpation d'identité. → Un exploit noyau **iOS 27.3** existe, mais
   **privé** (Calif).
2. **Terminus (Revealer Project) : code source publié le 25/12**
   (github.com/Revealer-team/Terminus). Lecture/écriture noyau via le Neural Engine (ANE) pour
   **iOS 27.0 à 27.2.1 seulement** (corrigé dans 27.3, sorti le 14/12), sur **paires
   appareil/build exactes** (7 paires validées sur appareil). Pas d'app installable, pas de
   release, pas de bootstrap ni de gestionnaire de paquets ; **pas de contournement SPTM pour
   A14+** (dixit les auteurs). Une **PR ouverte #18 (26/12)** ajoute l'**iPhone 13 Pro Max
   (`iPhone14,3`, A15) sous 27.0.1 (`24A446`) seulement** (KRW validé sur appareil par l'auteur
   de la PR) ; PR #12 (iPhone 15 Pro Max / A16, 27.2.1) fermée le 28/12. → **Inutilisable sur
   notre iPhone 13 Pro sous 27.3.**
3. **CVE-2026-145459 : premières reproductions publiques (23–24/12), sur VM seulement.**
   `acheong08/CVE-2026-145459` (23/12) et `tc4dy/CVE-2026-145459-MobileBackup-Toolkit` (23/12)
   décrivent une chaîne complète sur une **VM « vphone »** (iPhone14,6, **iOS 27.2.1** 24B156) :
   base piégée dans `Library/SMS/Attachments/…` → BackupAgent2 → `VACUUM` → déclencheurs
   plantés dans `sqlite_schema` (lignes `type='index'`, `rootpage=0`, SQL `CREATE TRIGGER`) →
   débordement FTS5 `fts5MergePrefixLists` (57 o après un tampon de 512 o) → écrasement d'un
   tableau `aColName` de `Mem` (640 o) → **`Mem.xDel = paci0(dlopen)`** (valeur signée calculée
   par un helper) → `dlopen` d'une dylib ad-hoc → constructeur exécuté dans **BackupAgent2 root
   (uid=0)**. **Non testé sur iPhone réel** ; l'auteur écrit qu'un iPhone 15 réel **n'accepterait
   pas la dylib ad-hoc** (AMFI). Dépend d'une VM (adresse fixe, PAC précalculée). → **Idées
   concrètes pour notre chaîne** (voir § 3 et § 8) ; pas une exploitation « stock ».
4. **TrollStore : rien de nouveau officiel.** Toujours plafonné à iOS 17.0 (README opa334) ;
   PR #967 (16/11, erreur 181) toujours ouverte, pas de release. Une fourche
   `youssryeldmasy59-ops/TrollStore27` (21/12, branche `ios27`) prétend supporter
   « 27.0 RC – 27.x » via CoreTrust : son script de build référence l'**ancien** bug
   CVE-2023-41991, aucune preuve ni couverture indépendante → **non fiable**. Détail utile :
   une fourche **OneInstaller** (TrollStore Lite pour iOS 26+ *jailbreaké*, PR OneiOS #523 du
   23/12) corrige l'erreur 181 (API `registerApplicationDictionary:` retirée par `lsd` en 27)
   via `_LSPrivateRebuildApplicationDatabasesForSystemApps:` — contexte « iOS invité dans une VM
   sur Android », pas applicable à un iPhone réel.
5. **Versions iOS** : **pas de 27.4 bêta 2** ni de **27.3.2** au 28/12 (bêta 2 attendue début
   janvier 2027 ; dernière bêta = 27.4 bêta 1 v2 `24D5036l`, 22/12). **27.3 (24C69) et 27.3.1
   (24C101) signés** ; **27.2.1 (24B156) n'est plus signé depuis le 21/12** (les builds visés
   par Terminus ne sont plus réinstallables). Avis 27.3.1 (21/12) : 3 correctifs seulement —
   boringssl CVE-2026-114015, MobileBackup CVE-2026-145459, WebKit **CVE-2026-145443**
   (= divulgation de l'IP avec **Private Relay**, CVSS 6.5 ; **pas** une corruption mémoire —
   correction d'une formulation de la veille du 22/12). Aucun avis 27.4, aucune mention
   jailbreak / installation / TrollStore.
6. **CVE-2026-145459 (suite)** : toujours **aucun write-up technique ni PoC « stock »** ; les
   articles du 23–26/12 ne font que reprendre l'avis Apple et le KEV (échéance 25/12 passée).
7. **hotd0g / dérivés** : `lostfnm/hotd0g` inchangé (1 commit, 11/12 ; pas de CVE ; absent des
   notes 27.3 et 27.3.1 ; avis MyCERT MA-1523.122026 du 23/12). **GestaltX 1.2.4 (23/12)** :
   jeton MobileGestalt de nouveau obtenu sur **27.3.1** après changement d'UUID du conteneur App
   Group ; pas de nouvelle méthode d'installation permanente d'apps non signées.
8. **SQLite** : **aucun PoC public** pour CVE-2026-154739, CVE-2026-154742, CVE-2026-119372,
   CVE-2026-119378 (pages CVE à jour : 17/12 et 30/10). Le rapport public SQLite du **01/12**
   (« neuf bugs de corruption mémoire » sous `DEFENSIVE=ON`, Dominik Maier) contient 9
   descriptions dont `fts5MergePrefixLists` (nTail négatif) ; le correctif cité par acheong08
   est `17ca6256` (01/12/2026) → **piste à vérifier dans 27.3**. Rien de public sur le bug 49
   (`d829805113`, 18/12) à part le test amont.
9. **Divers** : Liter8 0.4.2 (iPhone 11/A13, tethered ; 27.3/27.3.1 « expérimental » jamais
   booté) refait surface sur Hacker News les 27–28/12 ; palera1n 3.0.0 bêta 5 (18/12) = A8–A11 ;
   **toujours aucun jailbreak public pour A15 / 27.3**.

---

## 1. Calif — « AirDrop Me If You Can » (24/12/2026)

Source primaire : https://calif.io/research/airdrop (Stefan Esser, 24/12/2026).

- **Démonstration** : iPhone 18 Pro, **iOS 27.3 (24C69)**, AirDrop sur « Contacts seulement ».
  Un portable sans aucune clé du propriétaire envoie une carte de Noël (PDF) ; le téléphone
  l'accepte et l'ouvre **sans aucun tap** ; un bonhomme de neige s'affiche (code de Calif).
- **Chaîne en 5 étapes** :
  1. bug TLS **CVE-2026-114015** → le portable se fait passer pour un appareil du propriétaire
     (« Found same account match » dans les journaux de `sharingd`) ;
  2. AirDrop accepte le PDF et l'ouvre ;
  3. exploit du lecteur PDF (**privé**) ;
  4. seconde étape qui sort de la sandbox du lecteur (**privée**) ;
  5. exploit noyau (**privé**) — « nos propres exploits pour iOS 27.3 », détails « plus tard ».
- **Bug TLS (public)** : `boringssl_helper_copy_certificates_from_CRYPTO_BUFFERs` dans
  `libboringssl` (583.62.1 en 27.3 → 583.62.2 en 27.3.1). Un certificat volontairement cassé
  (13 façons de l'abîmer) : BoringSSL trouve la clé dans le 1er certificat, Security abandonne
  au 1er certificat invalide, et AirDrop lit l'identité dans le **certificat suivant** (un vrai,
  appartenant à la victime). Un contact qui vous a dans son carnet peut collecter certificat +
  enregistrement de validation lors d'un simple DISCOVER ; jusqu'à 27.3.1, cela suffisait pour
  revenir « comme vous ».
- **Vérifié aussi** : même acceptation sur un iPhone 15 Pro sous 27.2.1. **Lockdown Mode** :
  pas d'ouverture automatique (prompt), mais l'usurpation marche encore et le code de
  jumelage n'est pas demandé.
- **Deux attaques sans le bug TLS (non corrigées par 27.3.1, selon Calif)** :
  (a) **clé AirDrop volée** : clé RSA 2048 dans le trousseau (pas dans la Secure Enclave),
  utilisable et donc copiable par `sharingd` et les processus du groupe
  `com.apple.sharing.appleidauthentication` ; l'enregistrement de validation (préférences de
  `sharingd`, mobile, 0600) vaut 30 jours. Calif a copié clé + enregistrement depuis `sharingd`
  (avec un de ses exploits) puis fait accepter un PDF à un second téléphone **sous 27.3.1** ;
  (b) **un autre bug « sans rapport avec TLS »**, qui « marche encore sur 27.3.1 », signalé à
  Apple, décrit « une fois corrigé ».
- **Recommandations Calif** : mettre à jour en 27.3.1 (tous les appareils du compte), sinon
  AirDrop sur « Receiving Off » (Contacts Only ne protège pas) ; Lockdown Mode aide.
- **Indicateur** : `Failed to extract certificate #0` dans les journaux (`sharingd`), suivi
  d'un match sur 27.3 et antérieurs, d'une alerte fatale sur 27.3.1.
- **Analyse de presse** (The Hacker News 25/12, nextjailbreak 25–26/12) : « ce n'est pas un
  jailbreak ; aucun code publié ; rien d'installable » ; la partie privée n'est pas vérifiée
  indépendamment ; les logs de la démo s'arrêtent à l'ouverture du PDF.

## 2. Terminus (Revealer Project) — code public le 25/12/2026

Sources : https://github.com/Revealer-team/Terminus ; PR #18, #12, #13, #11, #17 ;
nextjailbreak.com/terminus-ios-27-kernel-exploit-status (maj 28/12) ; threatlandscape.io (27/12) ;
afengblog.com (26/12) ; cybersixt.com (26/12) ; techfeatured.com (26/12).

- **Ce que c'est** : code source Xcode (GPL-3.0, exception pour Dopamine et fourches MIT) d'un
  **lecture/écriture noyau (KRW)** via l'**Apple Neural Engine** (bug ANE de type écriture hors
  bornes + fuite par flux LZFSE tronqué, plus `libgrabkernel2` pour le slide KASLR).
  Pas de release, pas de tag, pas d'app installable, pas de bootstrap / Sileo / tweaks ;
  démo = surcouche animée dans SpringBoard par RemoteCall.
- **Plage** : **iOS 27.0 à 27.2.1 uniquement**, et **paires appareil/build exactes** (le code
  refuse avant l'ANE toute combinaison inconnue). **iOS 26.x et 18.x non concernés** (dixit
  README). **Corrigé dans iOS 27.3** (14/12) ; les auteurs disent **ne pas avoir de
  contournement SPTM** pour A14 et plus.
- **7 paires validées (README)** : iPad mini A17 Pro (`iPad16,1`) 27.2.1 `24B156` ; iPhone 11
  (`iPhone12,1`) 27.2.1 `24B156` ; iPhone 11 Pro (`iPhone12,3`) 27.2.1 `24B156` ; iPhone SE 2
  (`iPhone12,8`) 27.0.1 `24A446` et 27.2.1 `24B156` ; iPhone 18 Pro (`iPhone19,2`) 27.0.1
  `24A446` ; iPhone Duo (`iPhone19,4`) 27.1 `24A94425`.
- **A15 ?** PR **#18** (26/12, ouverte) : `iphone14,3-24A446` = **iPhone 13 Pro Max sous 27.0.1** ;
  son auteur dit avoir validé sur appareil (`KRW PROOF PASS`, capacités `0xbff`). PR #13 :
  iPhone 16e (`iPhone17,5`) 27.0.1. PR #12 (iPhone 15 Pro Max / A16, 27.2.1) fermée le 28/12.
  **Rien pour 27.3 ni 27.3.1, aucun profil pour `iPhone14,2` (13 Pro), et le bug est corrigé
  en 27.3.**
- **Signatures** : 27.2.1 (24B156) n'est **plus signé depuis le 21/12** (ipsw.me, dotipsw,
  signet) → ces builds ne sont plus réinstallables ; 27.3 et 27.3.1 signés.

## 3. CVE-2026-145459 — reproductions publiques (23–24/12), VM « vphone »

- **`acheong08/CVE-2026-145459`** (créé 23/12 15:38 UTC, 13 commits) — « Research dump on
  trying to reproduce CVE-2026-145459 ». README : chaîne sur la **VM `vphone` `myphone2721`**
  (iPhone14,6, **iOS 27.2.1** `24B156`, cloudOS 26.4, vphone 2.21.0), base piégée dans
  `/var/mobile/Library/SMS/Attachments/aa/bb/cc/payload.db`, sauvegarde locale normalement
  exécutée par **BackupAgent2** (`uploads=1082`).
  - **Chaîne annoncée** : `_sqlite3_db_copy_compact` (VACUUM) → lignes `sqlite_schema`
    forgées (`type='index'`, `rootpage=0`, SQL `CREATE TRIGGER`) → déclencheur exécuté pendant
    la copie des lignes → `MATCH` FTS5 sur tables d'ombre forgées → **débordement
    `fts5MergePrefixLists`** (57 o après une allocation de 512 o) → écrase un tableau
    **`aColName`** de 640 o (structures `Mem`) → **`Mem.xDel` remplacé par `paci0(dlopen)`**
    (`0x69600001804602ac`, calculé par un helper ; `dlopen` brut `0x1804602ac`) → `dlopen` de
    `/tmp/findmydeviced-sandbox-violation` (chaîne existante de CoreFoundation, `0x180A6CFDA`)
    → constructeur d'une dylib ad-hoc : `DLOPEN_CTOR_RAN pid=5022 uid=0 euid=0 gid=0`
    (BackupAgent2 root).
  - **Aveux des auteurs** : **non testé sur iPhone réel** ; « un stock iPhone 15 n'a pas été
    testé et n'accepterait pas la dylib ad-hoc » ; pas de test d'un `backupd` iCloud ; le
    chemin SMS n'a pas été testé (fichier déposé par un helper) ; **la VM accepte le `paci0`
    et la dylib ad-hoc**.
  - **Correctif FTS5 cité** : commit SQLite **`17ca6256`** (01/12/2026) — distinct du correctif
    `89c3edfb3a`/`2e21a28` (16/12, CVE-2026-154740) que nous connaissons (vague 25).
- **`tc4dy/CVE-2026-145459-MobileBackup-Toolkit`** (23/12 20:15 UTC, 30 commits) : boîte à
  outils d'analyse/« preuve » (mêmes faits VM, `paci0(dlopen)`, PID 5022, `uid=0`) ; dit
  explicitement : « rien ici ne prétend une exploitation vérifiée sur un iPhone stock ».
- **Mallory (analyse tierce)** : classe le dépôt comme « opérationnel, exploitable en
  laboratoire, pas un faux » ; note que le callback authentifié et l'acceptation d'une dylib
  ad-hoc **dépendent de la VM** et que le dépôt **n'établit ni contournement PAC ni
  contournement AMFI** ; « pas une jailbreak ni une persistance ».
- **Presse spécialisée** : cve.tools (25/12) « pas d'exploit public fonctionnel » (3 dépôts
  GitHub le 23/12 : un backport du correctif, une tentative de reproduction, une boîte à
  outils) ; searchandshield (24/12) : « deux projets publics disent exploiter la CVE sur un
  iPhone virtuel sous 27.2.1 ; non testé sur iPhone réel ».
- **Côté Apple / KEV** : rien de nouveau depuis le 22/12 (KEV ajouté le 22/12, échéance 25/12 ;
  pas de PoC ni d'IoC publiés par Apple ; pas de changement du texte de l'avis).

## 4. TrollStore / CoreTrust / AMFI

- **Officiel (opa334/TrollStore)** : README inchangé — support 14.0 bêta 2 → 16.6.1,
  16.7 RC (20H18), 17.0 ; « 17.0.1 et après : jamais, sauf troisième bug CoreTrust » ;
  dernière release 2.1.1. **PR #967** (16/11, « Fix app registration on iOS 27 (error 181) ») :
  toujours ouverte, aucun commentaire nouveau ; elle remplace `registerApplicationDictionary:`
  (refusé par `lsd` en iOS 27) par
  `registerContainerizedApplicationWithInfoDictionary:operationUUID:requestContext:saveObserver:registrationError:`.
  Aucune release 27. Pas de nouveau bug CoreTrust/AMFI public (pbxscience 11/11 : rumeur
  démentie ; rien depuis).
- **Fourche `youssryeldmasy59-ops/TrollStore27`** (21/12 07:32 UTC, branche `ios27`,
  399 commits) : README recopié de TrollStore + « Supported versions: … 26.6.1 (23G82),
  27.0 RC - 27.x (24A-24Z) » ; `TrollInstallerX27.ipa` « CoreTrust install method … no
  computer, kernel exploit or victim app required ». **Non fiable** : le `build.sh` fourni
  applique `fastPathSign --entitlements` en citant **CVE-2023-41991** (l'ancien bug CoreTrust,
  corrigé depuis iOS 17.0.1) ; le dépôt reprend (ou fourche) `embabyty/TrollStore27` (commit de
  sept. 2026, même affirmation « iOS 26.6.1/27 RC ») ; aucune couverture indépendante, aucune
  vérification ; les pages de suivi (nextjailbreak 28/12, cert.fish 24/12) disent toujours
  « TrollStore ne marche pas sur iOS 17.0.1+ / 27.x ». À traiter comme faux tant qu'il n'y a
  pas de preuve.
- **OneInstaller / OneiOS (23/12)** : PR akshaynexus/OneiOS #523 — `OneInstaller`
  (denis0001-dev/OneInstaller, fourche de TrollStore Lite 2.1.x pour iOS 26+ *jailbreaké*,
  « construit pour OneiOS ») est empaqueté comme app invitée de l'**iOS-sur-Android** OneiOS
  (XNU/iKernel exécuté comme processus Linux sur un Samsung rooté). Correction de l'erreur
  181 : conteneur + `_LSPrivateRebuildApplicationDatabasesForSystemApps:` + vérification de
  chemin (à la place de `registerApplicationDictionary:`), testé sur un invité S25 Ultra
  **iOS 27.2.1**. Rien d'applicable à un iPhone réel (le « jailbreak » est celui de la VM).
- **Rumeur (avant le 22/12, non confirmée)** : un développeur (Huy Nguyen, 34306, lié à Calif)
  aurait montré TrollStore Lite sur un iPhone 16 Pro Max **iOS 26.2** (videos 7/12, article
  iphoneplay.cn ; post Reddit 16/12 : tweet supprimé) — la communauté pense à un **appareil
  interne** ; aucune explication technique, aucune sortie publique. Rien de nouveau depuis.

## 5. Versions iOS et avis

| Date | Événement | Source |
| --- | --- | --- |
| 22/12 | iOS 27.4 bêta 1 **v2** `24D5036l` (remplace `24D5036h` du 15/12) + iPadOS/macOS/watchOS/tvOS/visionOS ; pas de changelog ; correctifs 27.3.1 probablement inclus (non confirmé) | developer.apple.com/news/releases/release-20261222f ; macrumors, appleinsider, 9to5mac |
| 23–28/12 | **Pas de bêta 2** (liste Apple au 27/12 ; attendue début janvier 2027) ; **pas de 27.3.2** | onetech.pl (27/12), thewincentral (27/12), betaprofiles.com |
| 21/12 | 27.2.1 (`24B156`) **n'est plus signé** (iPadOS 26.7.3 aussi) | dotipsw.com (relevé 26/12), ipsw.me |
| 27/12 | 27.3.1 et 27.3 **signés** pour l'iPhone 13 Pro (`iPhone14,2`) | signet (relevé 27/12 15:46 UTC), onejailbreak (25/12) |

**Avis Apple 27.3.1 (21/12, https://support.apple.com/en-us/150281)** — texte exact des 3 entrées :
- **boringssl** : « An attacker in a privileged network position may be able to intercept
  network traffic » — CVE-2026-114015 (crédits : Substrate, puis OpenAI Codex Security —
  Jeffrey Crowell, Tyler Nighswander avec Anthropic Research, Katherine Joan Leaver).
- **MobileBackup** : « Processing a maliciously crafted SQLite database may lead to arbitrary
  code execution » ; corrigé « by restricting folders where SQLite databases are processed
  during backup » ; exploitation rapportée « against specific targeted individuals on versions
  of iOS before iOS 27.3 » — CVE-2026-145459 (Maddie Stone / OpenAI, Bill Marczak / Citizen Lab).
- **WebKit** : « A website may be able to determine a user's IP address with Private Relay
  turned on » — CVE-2026-145443 (Talal Haj Bakry et Tommy Mysk) ; **divulgation d'information,
  pas de corruption mémoire** ; CVSS 6.5 (CISA-ADP via CCB Belgique 23/12).
- Aucune mention de jailbreak, d'installation, de TrollStore, de hotd0g, de CoreTrust/AMFI.
- **Avis 27.4** : aucun (les notes développeur ne listent toujours que l'arrêt du
  téléchargement AIA `caIssuers` en TLS).
- **Détails techniques des 2 CVE non-SQLite** (publics, 24–27/12) :
  - CVE-2026-114015 : Calif (24/12, § 1), Ostorlab (25/12 : l'ancien `coreTLS` échouait au 1er
    certificat, la réécriture `libboringssl` laisse passer ; `sharingd` lit l'identité dans le
    certificat suivant), jankesec (26–27/12 : diff 27.3→27.3.1 de `libboringssl` sur iPhone 14
    Pro ; garde index-zéro ajoutée ; numéro de série > 37 o refusé, 37 accepté ; CVSS 8.1).
  - CVE-2026-145443 : cf. ci-dessus (Private Relay).
- **Aucun nouvel avis** 23–28/12 ; page « Apple security releases » (100100) : dernier lot = 21/12.

## 6. hotd0g et dérivés (23–28/12)

- **`lostfnm/hotd0g`** : inchangé (1 commit, 11/12 ; README « iOS 15.0 to 27.3 (RC) ») ;
  pas de CVE ; absent des notes 27.3 et 27.3.1 ; **MyCERT MA-1523.122026 (23/12)** : état
  « non corrigé publiquement, pas de CVE connu, pas d'attaque connue », rappelle que 27.3 et
  27.3.1 ne le mentionnent pas et que le CVE-2026-112689 souvent cité est un autre bug (noyau,
  corrigé en 27.2).
- **Splork** (huami1314, fourche de hotd0g) : pas de changement depuis le 22/12 ; chemin
  jeton + lecture/écriture du cache MobileGestalt (iOS 27.0.1 et 27.3+) via course de
  conteneur App Group.
- **GestaltX** : **1.2.4 (23/12)** — corrige l'acquisition du jeton MobileGestalt sur
  **27.3.1** après changement d'UUID du conteneur App Group ; 1.2.3 (23/12) et 1.2.1 (22/12 :
  support iOS 26.0 → 27.4 bêta, jeton « blobswap ») ; PR #262 (23/12, cooldown par chemin)
  toujours ouverte. Fourche `andy0989/GestaltX` : release v1.2.0 le 25/12.
- **Rien de nouveau pour l'installation permanente d'apps non signées** ; aucun CVE attribué.

## 7. SQLite — CVE, correctifs, PoC publics (23–28/12)

- **Aucun PoC public** trouvé pour : CVE-2026-154739 (FTS5 NEAR, `fts5ExprNearIsMatch`,
  pgsz=65536 ; Mallory 25/12 : 0 exploit public ; crédit Qi Qin / depthfirst ; forum 16/12
  public avec PoC SQL), CVE-2026-154742 (`fts5FlushOneHash`/secure-delete, Qi Qin), CVE-2026-119372
  (UAF `fts3BestSnippet`, patch `a87bd247`), CVE-2026-119378 (UAF R-Tree `nodeWrite`, patch
  `d21bd37c`), CVE-2026-154740 (débordement `fts5MergePrefixLists`, patch `2e21a28`/`89c3edfb3a`,
  16/12). Un lot Red Hat du 21/12 liste aussi **CVE-2026-154741** (UAF FTS5, divulgation
  d'information ; pas vu de PoC public).
- **Rapport SQLite public du 01/12** (`sqlite.org/bugs/info/2026-12-01T10:50:37Z`, Dominik
  Maier) : « huit/neuf problèmes de corruption mémoire sur bases malformées avec
  `DEFENSIVE=ON` » — 7 débordements FTS5/FTS3-4, 1 UAF R-Tree, 1 lecture hors bornes
  `sqlite3NestedParse`/`dropColumnFunc`, + note d'entier signé 64 bits dans
  `fts3PoslistPhraseMerge`. **Issue 1** = `fts5MergePrefixLists` via `nTail` négatif (rowids de
  préfixe en collision). C'est ce correctif (**`17ca6256`**, 01/12) qu'acheong08 cite pour sa
  chaîne (§ 3). → **Piste : vérifier dans `libsqlite3` 27.3 le lot du 01/12** (nous avons
  vérifié le lot de juin et les correctifs du 18–27/12, pas celui du 01/12 en entier).
- **Bug 49 (`d829805113`, 18/12, FTS3/FTS4 NEAR)** : le forum SQLite du 18/12 (« Anthropic-20261216 »)
  est la source du test amont `fts3corrupt5.test` ; **aucun write-up ni PoC public tiers**
  trouvé. (Nos résultats vague 26 restent propria.)
- CVE-2026-156329 (récursion VACUUM), -156330/156332/156333/156334/156335, -159504 : déjà
  couvertes le 22–24/12 ; pas de nouveau PoC public.

## 8. Ce que ça change pour Nobreak (pistes, non vérifiées ici)

1. **Toujours aucun jailbreak ni TrollStore publics pour iOS 27.3 sur A15** ; aucun outil
   installable pour 27.3/27.3.1. Terminus ne vise que 27.0–27.2.1 (et pas l'iPhone 13 Pro) ;
   Calif garde ses exploits noyau 27.3 **privés** ; les builds 27.2.1 ne sont plus signés.
2. **Pistes de laboratoire issues des dépôts publics du 23/12** (à vérifier, code non testé
   ici) :
   - **lot SQLite du 01/12** : correctif `17ca6256` (`fts5MergePrefixLists`, `nTail` négatif)
     et les autres items du rapport Dominik Maier → vérifier présence/absence dans 27.3
     (même méthode que `agents/bug49-273`/`agents/schema-harden-2612`). Un autre débordement
     FTS5 ouvrirait une seconde primitive, sans le garde du 12/06.
   - **« trigger smuggling »** par lignes `sqlite_schema` `type='index'`, `rootpage=0`, SQL
     `CREATE TRIGGER` (acheong08) : à comparer avec notre ligne `type='table'` (`CREATE TABLE
     IF NOT EXISTS pwn AS SELECT …`) ; peut-être plus robuste dans le VACUUM de BackupAgent2.
   - **cible `aColName` (`Mem` de noms de colonnes, 640 o)** avec `Mem.xDel` → appel d'un
     pointeur signé `paci0(fn)` : chez eux `paci0(dlopen)`, valeur « non authentifiée » (clé
     asia, diversité 0) calculée hors ligne — sur iPhone réel, l'adresse de `dlopen` dépend du
     slide (fuite nécessaire) et AMFI refuserait une dylib ad-hoc (dixit l'auteur) ; mais
     d'autres cibles signées existantes (`S(open)`, `S(write)`, …) pourraient être copiées.
     Notre chaîne utilise `aOp` ; comparer coût/bénéfice.
   - Lire `REPRODUCTION.md`/`WEAPONIZATION.md` du dépôt acheong08 (lecture seule) pour les
     détails de « heap grooming » 640 (ils donnent : `target_slot = (8 + nwarm + nftc +
     content_before) mod 25`).
3. **Calif indique qu'un exploit noyau 27.3 existe en privé** (et un exploit PDF 27.3.1) ;
   rien d'utilisable publiquement. Le suivi « 27.4 bêta 2 » est attendu début janvier 2027.
4. **Rien à faire côté appareil** (directive `d367d03` maintenue) ; hotd0g/Splork/GestaltX
   restent actifs sur 27.3+ mais n'installent pas d'app non signée.

## 9. Sources (URLs, datées)

- Calif, « AirDrop Me If You Can » (24/12/2026) : https://calif.io/research/airdrop
- Presse Calif : https://thehackernews.com/2026/12/researchers-exploit-ios-certificate.html (25/12) ·
  https://nextjailbreak.com/calif-airdrop-ios-27-3-exploit-chain-jailbreak-impact (25–26/12) ·
  https://thenextweb.com/news/iphone-airdrop-flaw-calif-ios-27-3-1-update (24/12) ·
  https://www.pk-sharma.com/briefing/calif-says-five-link-airdrop-attack-needs-no-tap-on-ios-27-3-even-on-contacts-only
  (25/12) · https://blog.ostorlab.co/airdrop-0-click-file-open-cve-2026-114015.html (25/12) ·
  https://jankesec.com/research/cve-2026-114015-apple-boringssl-certificate-leaf (26–27/12) ·
  https://ccb.belgium.be/advisories/warning-actively-exploited-vulnerability-apple-ios-and-ipados-and-certificate-validation (23/12)
- Terminus : https://github.com/Revealer-team/Terminus (25/12) ·
  https://github.com/Revealer-team/Terminus/pull/18 (26/12) ·
  https://github.com/Revealer-team/Terminus/pull/12 (26–28/12) ·
  https://nextjailbreak.com/terminus-ios-27-kernel-exploit-status (maj 28/12) ·
  https://threatlandscape.io/blog/terminus-ios-27-kernel-exploit-apple-neural-engine (27/12) ·
  https://techfeatured.com/21409/terminus-kernel-exploit-code-public-ios-27-2-1 (26/12) ·
  https://cybersixt.com/originals/terminus-ios-27-exploit (26/12) ·
  https://afengblog.com/blog/terminus-ios27-kernel-exploit (26/12)
- CVE-2026-145459 dépôts : https://github.com/acheong08/CVE-2026-145459 (23/12) ·
  https://github.com/tc4dy/CVE-2026-145459-MobileBackup-Toolkit (23/12) ·
  https://mallory.ai/vulnerabilities/CVE-2026-145459 ·
  https://cve.tools/blog/iphone-backup-zero-day-cve-2026-145459-a-crafted-sqlite-file-targeted-attacks (25/12) ·
  https://searchandshield.com/cve/cve-2026-145459-ios-27-3-1 (24/12) ·
  https://calebgarber.com/posts/apple-mobilebackup-sqli-ios-27-3-1 (23/12) ·
  https://www.sherlockforensics.com/blog/cve-2026-145459-ios-mobilebackup-sqlite-forensics.html (24/12) ·
  https://www.cve.org/CVERecord?id=CVE-2026-145459 · https://support.apple.com/en-us/150281 ·
  https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-145459
- TrollStore : https://github.com/opa334/TrollStore · https://github.com/opa334/TrollStore/pull/967 ·
  https://github.com/youssryeldmasy59-ops/TrollStore27 (21/12) ·
  https://github.com/embabyty/TrollStore27/commit/34bb5e765de6557cc067e7a4e758a98ba66a442e (10/09) ·
  https://github.com/akshaynexus/OneiOS/pull/523 (23/12) · https://github.com/denis0001-dev/OneInstaller ·
  https://github.com/akshaynexus/OneiOS · https://nextjailbreak.com/spot-fake-ios-jailbreak-scam-guide (28/12) ·
  https://cert.fish/guide/current-state (24/12) · https://www.iphoneplay.cn/course/jailbreak/ios-262-trollstore-demo-huy-internal-device (7/12) ·
  https://www.reddit.com/r/jailbreak_/comments/1ym3s5p/trollstore_for_ios_27_is_possible (16/12) ·
  https://pbxscience.com/ios-modding-community-buzzes-over-a-possible-coretrust-bypass (11/11)
- Versions / signatures : https://developer.apple.com/news/releases/release-20261222f ·
  https://developer.apple.com/news/releases · https://www.macrumors.com/2026/12/22/apple-revised-ios-27-4-beta ·
  https://onetech.pl/ios-27-4-beta-2-data-premiery-nowosci (27/12) ·
  https://thewincentral.com/ios-27-4-beta-2-release-date-january-2027 (27/12) ·
  https://betaprofiles.com/ · https://ipsw.me/iOS · https://dotipsw.com/signing/history (26/12) ·
  https://cpeoples.github.io/signet/iphone/iphone14-2 (27/12) · https://support.apple.com/en-us/100100 ·
  https://www.cve.org/CVERecord?id=CVE-2026-145443 (21/12) · https://www.cve.org/CVERecord?id=CVE-2026-114015 ·
  https://www.cve.org/CVERecord?id=CVE-2026-119372 · https://www.cve.org/CVERecord?id=CVE-2026-119378 ·
  https://www.cve.org/CVERecord?id=CVE-2026-154739 · https://www.cve.org/CVERecord?id=CVE-2026-154740 ·
  https://www.cve.org/CVERecord?id=CVE-2026-154742
- hotd0g : https://github.com/lostfnm/hotd0g · https://github.com/huami1314/splork ·
  https://github.com/huami1314/GestaltX/blob/main/CHANGELOG.md (23/12) · https://github.com/huami1314/GestaltX/pull/262 (23/12) ·
  https://github.com/andy0989/GestaltX/releases/tag/v1.2.0 (25/12) ·
  https://mycert.org.my/portal/advisory?id=MA-1523.122026 (23/12) ·
  https://thebenchmarque.com/articles/2026-12-16-hotd0g-ios-zero-day-sandbox-escape-iphone-app-data-audit (maj 24/12) ·
  https://onchainbeat.com/news/2026/12/unpatched-hotd0g-iphone-exploit-opens-other-apps-files (maj 23/12)
- SQLite : https://sqlite.org/bugs/info/2026-12-01T10:50:37Z (01/12) ·
  https://sqlite.org/bugs/forumpost/3004005afe (16/12) · https://sqlite.org/bugs/forumpost/9c774e7435 (16/12) ·
  https://github.com/sqlite/sqlite/commit/2e21a28e8d6f579abceae3e995797a866e83356e (16/12) ·
  https://github.com/sqlite/sqlite/commit/2f98790dd224128726c92a5771334d50fbab5f3a (16/12) ·
  https://www.sqlite.org/cves.html · https://mallory.ai/vulnerabilities/CVE-2026-154739 (maj 25/12) ·
  https://access.redhat.com/errata/RHSA-2026:120656 (21/12) · https://insights.sbomify.com/CVE-2026-154739 (17/12)
- Autres : https://jqjo.com/2026-12-27/us/technology/en/Tethered-iOS-TwentySeven-Jailbreak-Released/1350244 (27/12) ·
  https://nextjailbreak.com/ios-27-jailbreak-status-security-fixes-usbliter8 (maj 23/12)

*Limites* : recherche web (moteurs + lecture directe des pages clés Calif, Apple 150281, README
Terminus, README acheong08, changelog GestaltX) ; aucun téléchargement d'IPSW, aucune
vérification sur appareil ; les affirmations des dépôts tiers (acheong08, Terminus, trollstore27)
ne sont pas reproduites ici.
