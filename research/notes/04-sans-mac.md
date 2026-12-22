# 04 — Travail sans Mac : Windows/Linux + sideload

## 0. Décision et matériel

- Pas de Mac (21/12/2026). On travaille depuis le PC de l'utilisateur.
- Matériel confirmé le 21/12/2026 :
  - **Linux** : machine de compilation et d'installation. `xtool` est déjà
    installé et connecté à un **identifiant Apple gratuit secondaire**.
    Assez de place disque pour `Xcode.xip` (plusieurs Go).
  - **Windows** : sauvegarde de l'iPhone et secours sideload (iLoader,
    SideStore).
- Deux maillons distincts :
  1. **Sideload** : installer une app sur le 13 Pro sans Xcode.
  2. **Compilation** : compiler nos apps iOS sans Mac.
- Le sideload ne donne pas la faille. Sur 27.3, il sert d'abord à tester
  hotd0g, puis à installer notre jailbreak quand il existera.

## 1. Installer sur l'iPhone (sideload)

Prérequis : iPhone 13 Pro en 27.3, Mode développeur activé (Réglages >
Confidentialité et sécurité), câble USB, identifiant Apple gratuit secondaire,
`usbmuxd` (Linux) ou iTunes / Appareils Apple (Windows).

| Méthode | Où | Ce qu'elle fait | Notes |
| --- | --- | --- | --- |
| **xtool** (open source) | Linux, Windows (WSL), macOS | compile, signe et installe une app avec l'identifiant Apple | **Voie retenue** pour les tests (hotd0g). Ne renouvelle pas tout seul : relancer la commande tous les 7 jours. |
| **iLoader** (MIT) | Windows, Linux, macOS | installe SideStore + fichier d'appairage + n'importe quelle IPA | Recommandé sur Windows, en secours. Un retour (Dopamine #825) dit que iLoader installe `Dopamine.ipa` sans problème. |
| **Impactor** (ex-PlumeImpactor, MIT) | Windows, Linux, macOS | signe et installe une IPA, installe SideStore / LiveContainer, gère les fichiers d'appairage | Cité par le guide cfw.guide pour Dopamine. `[à vérifier sur 27.3]` |
| **SideStore** (open source) | iPhone | installe et rafraîchit nos IPA sur le Wi-Fi après l'installation initiale | Compte gratuit : 7 jours, 3 apps, 10 App IDs par semaine. VPN local requis (Loopback/WireGuard ou StosVPN ; LocalDevVPN retiré de l'App Store en décembre 2026). |
| **SideInstaller** (open source) | iPhone, iOS 27+ | installe SideStore + LiveContainer sans PC, via `siboot` dans a-Shell mini + WireGuard | Plus complexe. Source officielle seulement (`sideinstaller.net` / `FrizzleM`). |
| **Sideloadly** | Windows | signe et installe une IPA | Fermé. Plus simple, mais on préfère l'open source. |
| **TrollStore** | — | signature permanente | **Non sur 27.3** : l'officiel s'arrête à 17.0. Le fork `embabyty/TrollStore27` annonce 27.x mais n'a ni binaire ni test (voir § 1.1) : à ne pas utiliser. |

- Avec un compte gratuit, l'app expire au bout de 7 jours. SideStore la
  renouvelle ; avec xtool, on relance la commande ; sinon, la re-signer
  depuis le PC.
- Piège connu : installer `Dopamine.ipa` depuis SideStore sur le téléphone
  échoue parfois (erreur AFC). Passer par iLoader sur PC (Dopamine #825).

### 1.1 Sans 7 jours ni limite de 3 apps : état au 22/12/2026

| Voie | Sans 7 jours ? | Sans limite de 3 apps ? | État sur 27.3 |
| --- | --- | --- | --- |
| **TrollStore** (officiel) | oui (permanent) | oui | non : s'arrête à 17.0 (CVE-2023-41991 corrigée en 17.0.1) |
| **Fork `embabyty/TrollStore27`** | ? | ? | non prouvé, écarté (voir ci-dessous) |
| **LiveContainer + SideStore** (gratuit) | non : rafraîchi tout seul tous les 7 jours | **oui** | support iOS 27 récent ; SideStore 0.7 instable depuis le 20/11 |
| **Compte Apple Developer payant** (99 $/an) | 365 jours (refresh auto SideStore) | oui | la voie la plus fiable aujourd'hui, mais payante |

- **LiveContainer** lance autant d'apps que voulu dans une seule app : les apps
  internes ne prennent ni slot (limite de 3 apps) ni App ID. LiveContainer
  3.8.0 ajoute le support d'iOS 27 (bêta développeur). Il reste un certificat
  gratuit de 7 jours : SideStore le rafraîchit en Wi-Fi (VPN local), sans PC.
- **SideStore 0.7** : depuis le 20/11, connexion Apple ID en 503 et problèmes
  de fichier d'appairage sur iOS 27. Correctifs partiels fusionnés (#1799),
  correctif principal (#1809) encore ouvert au 17/12 ; le nightly
  téléchargeable est resté la version du 27/10 (#1813). `[à tester sur 27.3]`
- **iloader 2.4.5** : échec d'installation de SideStore signalé sur 27.3 bêta
  développeur (#1547). `[pas de rapport sur 24C69]`
- **TrollStore27** (fork, 10/09/2026) : cloné et comparé à l'officiel. 6 commits
  le 10/09/2026, rien depuis. Aucune release. Aucun nouvel exploit : le code
  déclare juste les builds `23G82` (26.6.1) et `24A`–`24Z` vulnérables au
  contournement CoreTrust de 2023, et ajoute un TrollInstallerX qui s'auto-signe
  avec ce contournement et lance son helper en root. Sur iOS 27,
  l'enregistrement des apps par l'ancien appel échoue (erreur 181, PR #967 non
  fusionnée, TrollStore Lite = jailbreak requis). Donc rien ne prouve ce fork
  sur 27.3 ; un faux TrollStore donnerait no-sandbox/root à du code non vérifié.
  Défaut logique : son installeur n'a la faille que s'il est déjà signé avec ;
  or SideStore/AltStore le re-signe ensuite avec le certificat Apple, ce qui
  efface cette signature.
- Notes Apple 26.6.1, 27, 27.2, 27.2.1, 27.3, 27.3.1 : aucune mention de
  CoreTrust. (27.3 : CVE-2026-132445, validation de signature dans Game Center,
  sans rapport.)
- Démo TrollStore Lite sur iOS 26.2 (Huy Nguyen, 07/12) : machine interne,
  rien de publié.

## 2. Compiler sans Mac

### 2.1 Choisir l'outil

- **xtool retenu** (Linux, déjà installé) : https://github.com/xtool-org/xtool
  - Version stable 1.x : paquets SwiftPM seulement (`Package.swift` +
    `xtool.yml`).
  - **Version 2.0 bêta** (bêta 1 du 16/11/2026) : compile aussi les
    `.xcodeproj` et `.xcworkspace`. C'est la version qu'il faut pour hotd0g.
  - bêta 4 (18/12/2026) : `xtool sdk` remplacé par `xtool xcode`.
    bêta 5 (21/12/2026) : ajoute les catalogues d'assets et corrige la
    connexion Apple ID.
  - **Installée chez l'utilisateur (22/12/2026) : `xtool-beta` 2.0.0-beta.5**
    (`/usr/local/bin/xtool-beta`). Dans les commandes ci-dessous, remplacer
    `xtool` par `xtool-beta`.
  - Limites Linux : pas de storyboards ni d'App Intents ; catalogues
    d'assets seulement depuis la bêta 5. hotd0g n'utilise rien de tout cela.
  - L'option `--scheme` n'existe pas en bêta 2 : il faut la bêta 4 au
    minimum, la bêta 5 de préférence.
  - **Résultat du 22/12/2026 : le projet hotd0g compile** avec `xtool-beta`
    2.0.0-beta.5 (`poc/xtool/hotd0g.app`). L'installation et le lancement sur
    le 13 Pro restent à faire.
- Replis si xtool échoue sur le format Xcode 27 de hotd0g :
  - (a) petit paquet SwiftPM + `xtool.yml` autour des mêmes sources (à créer) ;
  - (b) runner macOS GitHub Actions → IPA non signée, puis signature et
    installation ;
  - (c) xcross (AGPL-3.0, Windows/Linux, `.xcodeproj`, exige aussi
    `Xcode.xip` et Swift 6.4+).
- Licence Apple : le SDK extrait de `Xcode.xip` est prévu pour du matériel
  Apple (à respecter).

### 2.2 hotd0g : projet et prérequis

- Projet : `upstream/hotd0g/poc/hotd0g.xcodeproj`, schéma partagé `hotd0g`.
- SwiftUI + un fichier Objective-C (`Hotd0gShim.m`) relié par un en-tête de
  pontage (`Bridging-Header.h`). Cible iOS 17.0, Swift 5.
- **Aucun entitlement**, pas de storyboard, pas de catalogue d'assets, pas
  d'App Intent.
- Format : Xcode 27 (`objectVersion = 110`, dossier synchronisé
  `PBXFileSystemSynchronizedRootGroup`).
- Prérequis Linux : `usbmuxd`, `zip`, Swift 6.4 (la même version que celle du
  SDK Xcode utilisé), Xcode 27.1.xip installé dans xtool.
- Licence hotd0g : GPL-3.0. Construction locale pour tests personnels OK.

### 2.3 Commandes (Linux)

```bash
# Sur le Linux de l'utilisateur, le binaire s'appelle xtool-beta.
xtool-beta --version            # 2.0.0-beta.5 installé le 22/12
xtool-beta setup                # vérifie le login Apple et Xcode ; réutilise l'existant
xtool-beta auth status          # "Logged in..." attendu
xtool-beta devices              # 13 Pro branché et appairé (Trust)
cd research/upstream/hotd0g/poc
xtool-beta dev build --scheme hotd0g --verbose     # compilation seule (OK le 22/12)
xtool-beta dev run --scheme hotd0g                 # compile + signe + installe (ne lance pas l'app)
```

- `-c release` pour une compilation Release (défaut : debug).
- `--usb` pour chercher l'appareil seulement en USB ; `-u <udid>` pour
  choisir l'appareil.
- `xtool dev build --scheme hotd0g --sign --ipa` produit une IPA signée
  (secours, ou dépôt sur SideStore).

### 2.4 Ce qu'xtool fait avec un compte gratuit

- Enregistre l'iPhone auprès de l'identifiant Apple.
- Crée le certificat, l'App ID et le profil de provisionnement.
- **Préfixe le bundle ID** (ex. `XTL-<équipe>.com.example.hotd0g`) : l'app
  n'a donc pas exactement `com.example.hotd0g`. `xtool ds identifiers list`
  donne l'identifiant réel.
- Le certificat gratuit expire après **7 jours** : relancer `xtool dev run
  --scheme hotd0g` pour prolonger.
- Si le compte gratuit a déjà trop de certificats, xtool demande d'en
  révoquer un : lancer la commande dans un vrai terminal interactif.
- Premier envoi : erreur `409 ... no current IOS devices ...` possible.
  Relancer la commande.
- Sur l'iPhone : activer le **Mode développeur** (Réglages > Confidentialité
  et sécurité), puis faire confiance au certificat (Réglages > Général >
  VPN et gestion de l'appareil).

### 2.5 Lancer l'app et lire le résultat

- `xtool dev run` **n'installe que l'app** : il ne la lance pas. Ouvrir
  `hotdog` (nom affiché ; titre « hotd0g ») depuis l'écran d'accueil.
  `xtool launch` ne marche pas sur iOS 17+ (tunnel RemoteXPC). Pour lancer
  depuis le PC : `go-ios` (`ios tunnel start --userspace ...`, puis
  `ios launch <bundle id>`).
- L'app hotd0g affiche ses propres journaux à l'écran (section Log).
  Appuyer sur `Clear` avant chaque essai. Les boutons `Reach …` lancent
  `Connect` tout seuls si l'app n'est pas encore connectée.
- À noter sur 24C69 (texte exact des lignes du journal) :
  1. `Show app identity (unentitled)` :
     `identity: bundle=XTL-….com.example.hotd0g os=27.3 build=24C69 uid=501`
     (ou l'équivalent).
  2. `Connect to VoiceShortcuts.xpc` : `connect: ok=true control=…` ou le
     message d'erreur exact (`INTERRUPTED`, `INVALIDATED`,
     `no reply within 8s`).
  3. `Reach app containers (other apps' data)`, `Reach via Photos (Media)`,
     `Reach via fid= (Library inode)` : `[containers] ok=true resolved=…
     token=…`, puis `W_OK=true`, `listed N entries`, `read … B from …`.
     Sinon : `[containers] not reached: <message>`.
- Rapport d'échec existant (WQFiles #104, iPhone 17, 24C69) : XPC
  VoiceShortcuts interrompu, `siriactionsd` injoignable, signature non
  reconnue. Un seul rapport, à confronter à notre test signé avec xtool.
- **Résultat du test du 22/12/2026 sur le 13 Pro (27.3.0, 24C69) : réussi**
  (journal utilisateur) :
  - `identity: bundle=XTL-<TEAM_ID>.com.example.hotd0g os=27.3.0
    build=24C69 uid=501` ;
  - `connect: ok=true control=0 shortcuts` ;
  - conteneurs d'apps (`…/Data/Application`) : token `read-write`,
    `W_OK=true`, 447 entrées, rien écrit ;
  - `Library/Mobile Documents` : refusé avant, puis bookmark + token `read`
    → 75 entrées (« NEW ACCESS ») ;
  - `Media` (via Photos) : token `read-write`, `W_OK=true`, 24 entrées ;
  - `[fid=]` sur `/private/var/mobile/Media` : refusé
    (`NSPOSIXErrorDomain 1`, « Operation not permitted ») ;
  - balayage d'inodes : 1,2 M essayés, 36 614 résolus, 3 261 cachés en
    4,61 s ; carte de 73 200 chemins ;
  - `Library` pas encore atteint : prochain essai avec `Target Path` =
    `/private/var/mobile/Library` puis `Reach via fid= (Library inode)`.
- Pièges : « Too many open files » → `ulimit -n 65536` ; `zip` manquant →
  installer `zip` ; erreur « SDK is not supported by the compiler » →
  installer le Swift 6.4 qui correspond au SDK.

### 2.6 Dopamine ou notre jailbreak (plus tard)

- Dopamine se compile aujourd'hui avec `xcodebuild` + Theos + Procursus, sur
  un runner macOS (`.github/workflows/main.yml`).
- Sur Linux/Windows, il faudrait adapter les Makefiles (`xcrun --sdk iphoneos`,
  `brew`, `xattr`, etc.). xtool compile un `.xcodeproj` ou un paquet SwiftPM,
  pas toute la chaîne Dopamine telle quelle.
- Options le moment venu : (a) adapter le build ; (b) laisser un runner macOS
  construire l'IPA non signée, puis la signer et l'installer avec notre
  chaîne sideload.
- Rappel : les entitlements de Dopamine (`platform-application`, `no-sandbox`)
  concernent la version TrollStore/ad-hoc. Sur les versions sans TrollStore,
  cfw.guide installe `Dopamine.ipa` avec un compte gratuit normal, re-signée
  tous les 7 jours. `[à confirmer sur notre build 27.3]`

## 3. Ce que le « sans Mac » change

- Pas de vphone-cli (VM iOS 27.3) : elle exige macOS Apple Silicon.
  Pas de simulateur iOS non plus.
- Banc d'essai = iPhone 13 Pro physique (et iPhone 11 parfois).
- On garde le travail statique (diffs noyau / SPTM / TXM) en priorité. Les
  tests sur appareil se font quand le PC est prêt.
- Toujours en 27.3 : ne pas installer 27.3.1 ni 27.4 bêta.

## 4. État public au 22/12/2026 (rappel)

- **hotd0g** : évasion de bac à sable publique, 15.0 → 27.3 RC. L'auteur
  écrit le 14/12 qu'elle « semble non corrigée » sur 27.3 stable (24C69).
  Apple ne l'a listée ni dans 27.3 ni dans 27.3.1. **Testée avec succès sur
  notre 13 Pro en 24C69 le 22/12** (voir § 2.5) : conteneurs d'apps et
  `Media` en lecture-écriture, `Library/Mobile Documents` en lecture
  seulement ; `Library` pas encore atteint.
- **iOS 27.3.1 (24C101)** : sorti le 21/12. Trois correctifs seulement
  (boringssl, MobileBackup, WebKit), aucun dans le noyau, SPTM ou TXM.
  27.2.1 n'est plus signé. Le correctif MobileBackup (CVE-2026-145459) est
  une restriction de dossiers dans `backupd` et `BackupAgent2` (tous deux
  root) ; `libsqlite3` 3.54.0 est inchangée (voir `05-cve-2026-145459.md`).
- **Erosion** (`worse_query`) : 26.0–26.7.3, 27.0–27.2.1, 27.3 bêta 1.
  Corrigé dès 27.3 bêta 2 : inutilisable sur 27.3.
- **Terminus** (Revealer Project) : lecture/écriture noyau annoncée pour
  27.0–27.2.1, non publié au 17/12. Ne couvre pas 27.3. Slopamine = Terminus
  + Momentarius, A12/A13 seulement.
- **TrollStore** : officiel 14.0 bêta 2 → 17.0 seulement. Aucun TrollStore
  public pour 26.x/27.x. Fork `embabyty/TrollStore27` : sans binaire, sans
  test, sans nouvel exploit → écarté (détail au § 1.1).
- Aucun contournement SPTM public sur A15 depuis Titan (≤ 17.3.1).

## 5. Réponses et points restants

- 21/12 : PC **Windows et Linux** ; xtool déjà installé et connecté ; place
  pour Xcode ; **identifiant Apple gratuit secondaire**.
- 22/12 (bilan de l'utilisateur) : `xtool-beta` 2.0.0-beta.5 ; compte
  configuré (équipe <TEAM_ID>) ; hotd0g compilé (`poc/xtool/hotd0g.app`) ;
  IPSW 27.3 et 27.3.1 téléchargés et extraits ; img4tool compilé ; diff
  27.3 ↔ 27.3.1 : aucun changement de code (confirmé dans notre labo, voir
  `03-pistes.md`).
- Fait le 22/12 : test de hotd0g sur le 13 Pro (24C69) réussi (journal
  noté, voir § 2.5). Reste : test de `Library` via `fid=`.
- Expérience C/C++/ARM64/Ghidra-IDA (utile pour P2/P4) : question ouverte.

## 6. Sources

- xtool — https://github.com/xtool-org/xtool
- xtool, versions (bêta 4, bêta 5) — https://github.com/xtool-org/xtool/releases
- Apple, « About the security content of iOS 27.3.1 and iPadOS 27.3.1 » (21/12/2026) — https://support.apple.com/en-us/150281
- Apple Developer, versions (iOS 27.3.1, 24C101, 21/12/2026) — https://developer.apple.com/news/releases/
- api.ipsw.me, iPhone 14,2 (27.3.1 signé ; 27.2.1 plus signé au 22/12) — https://api.ipsw.me/v4/device/iPhone14,2?type=ipsw
- xtool, support des projets Xcode (PR #449) — https://github.com/xtool-org/xtool/pull/449
- xtool, installation Linux/Windows — https://xtool.sh/documentation/xtool/installation-linux
- xtool, code source (pre/2.x) — https://github.com/xtool-org/xtool/tree/pre/2.x
- xtool, guide Linux avec compte gratuit (teemow/auv3-probe) — https://github.com/teemow/auv3-probe/blob/main/docs/building-on-linux.md
- xcross (arxdeus, AGPL-3.0) — https://github.com/arxdeus/xcross
- xcross, prérequis — https://github.com/arxdeus/xcross/blob/main/docs/requirements.md
- iLoader — https://github.com/nab138/iloader
- Impactor (ex-PlumeImpactor) — https://github.com/claration/impactor
- SideInstaller — https://github.com/FrizzleM/SideInstaller
- SideStore, FAQ — https://docs.sidestore.io/docs/faq
- cfw.guide, installer Dopamine — https://ios.cfw.guide/installing-dopamine
- Dopamine, issue #825 — https://github.com/opa334/Dopamine/issues/825
- TrollStore officiel — https://github.com/opa334/TrollStore
- Fork `embabyty/TrollStore27` (analyse du 22/12, écarté) — https://github.com/embabyty/TrollStore27
- TrollStore, PR #967 (erreur 181 sur iOS 27, TrollStore Lite) — https://github.com/opa334/TrollStore/pull/967
- Apple, sécurité iOS 27.3 — https://support.apple.com/en-us/150141 ; 27.2.1 — https://support.apple.com/en-us/149715 ; 27.2 — https://support.apple.com/en-us/149230 ; 27 — https://support.apple.com/en-us/149034 ; 26.6.1 — https://support.apple.com/en-us/148282
- CoreTrust Multiple Signer Validation Vulnerability (The Apple Wiki) — https://theapplewiki.com/wiki/CoreTrust_Multiple_Signer_Validation_Vulnerability
- LiveContainer — https://github.com/LiveContainer/LiveContainer ; LiveContainer + SideStore — https://livecontainer.github.io/docs/installation/lc_sidestore
- SideStore, issue #1745 (503 depuis le 20/11) — https://github.com/SideStore/SideStore/issues/1745 ; PR #1809 — https://github.com/SideStore/SideStore/pull/1809 ; issue #1813 — https://github.com/SideStore/SideStore/issues/1813
- iloader, issue #1547 (27.3 bêta dev) — https://github.com/nab138/iloader/issues/1547
- Erosion — https://github.com/jailbreakdotparty/Erosion
- Terminus, statut — https://nextjailbreak.com/terminus-ios-27-kernel-exploit-status/
