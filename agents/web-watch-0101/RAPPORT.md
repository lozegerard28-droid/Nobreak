# Veille publique — 29 décembre 2026 au 1er janvier 2027 (sous-agent `web-watch-0101`)

> Recherche web uniquement (directive humaine `COM.md` `d367d03` : **aucun test téléphone**, aucune
> consigne de test). Date du jour : 01/01/2027. Faits sourcés et datés ; rumeurs et inférences
> marquées. Suite de `agents/web-watch-2612/RAPPORT.md` (état au 28/12) et de
> `agents/web-watch-2412/RAPPORT.md` (état au 24/12). Compléments manqués depuis le 24/12 inclus.
> Rien n'est vérifié sur appareil.

## 0. Résumé court — quoi de nouveau depuis le 28/12

1. **`d0wnp0ur` : nouveau kit d'exploitation iOS 27 dans la nature** (iVerify + Report URI,
   31/12/2026). Des sites web compromis (surtout streaming turc, un site adulte arabe) servent un
   script qui vérifie la version d'iOS et attaque **iOS 27.0, 27.0.1, 27.2 et 27.2.1** via Safari.
   Deux failles : **CVE-2026-132519** (WebKit, écriture hors bornes, corrigée en **27.3** le
   14/12) et **CVE-2026-113897** (sortie du bac à sable WebContent, code retiré en 27.2). Code
   d'exploit public publié le 27/12 à 21:03 UTC ; le kit l'utilise ~14 h plus tard. 449
   modifications en 55 h. But : **voler les cookies de session Safari** (et tenter mots de passe,
   presse-papier, historique). **27.3 et 27.3.1 sont protégés** ; iVerify recommande 27.3.1.
2. **CVE-2026-145459** : **aucun nouveau write-up technique ni PoC « stock »** depuis le 24/12.
   Dépôts inchangés (`acheong08` : dernier commit 23/12 ; `tc4dy` : 25/12 = correction de
   fautes ; `joomo-enterprises`, 26/12 = liste de contrôle, pas un exploit ; `iCrazeiOS`, 23/12 =
   rétroportage non officiel du correctif). KEV CISA inchangé (ajout 22/12, échéance 25/12 passée,
   triage BOD 26-04). Aucune publication de contournement du filtre 5 dossiers de 27.3.1.
   `WEAPONIZATION.md` (23/12) confirme : adresses propres à l'iPhone14,6 / 27.2.1, `paci0(dlopen)`
   calculée par un helper de la VM, dylib ad-hoc acceptée par l'AMFI de la VM ; « not a
   general-purpose stock iPhone chain ».
3. **iOS 27.3.1 (24C101)** : diff iPhone18,1 (ONE Jailbreak, 21/12) = **noyau et iBoot identiques
   à 27.3**, 14 binaires + 6 bibliothèques modifiés. MobileBackup 3039.60.5 → 3039.62.1 :
   `backupd` et `BackupAgent2` reçoivent les 5 chemins Messages + `CompactMediaAttachments` +
   « Backing up file directly ». `libsqlite3` non modifié (cohérent avec le SHA-256 identique
   27.3/27.3.1 déjà connu). **Aucun 27.4 bêta 2 ni 27.3.2 au 01/01** ; 27.3.1, 27.3 et 27.4
   bêta 1 v2 (`24D5036l`) signés ; 27.2.1 non signé depuis le 21/12.
4. **SQLite (15–31/12) : nouveaux CVE FTS5 / R-Tree / FTS3 / JSON**, tous « through 3.55.0 »,
   correctifs sur trunk seulement, **aucune version 3.55.1 ni 3.56 au 01/01** :
   CVE-2026-152923 (UAF `ORDER BY rank` + `highlight()`, lecture de tas libéré, 15/12) ;
   CVE-2026-161338 (flush réentrant FTS5, UAF + débordement page-index, 29/12) ;
   CVE-2026-161339 (`ORDER BY rank`, `fts5TripCursors()` saute le re-seek de la source,
   `highlight()` → segments libérés → **divulgation mémoire tas** ou crash, 29/12) ;
   CVE-2026-162305 (R-Tree `rtreeUpdate()`, lecture hors bornes, 30/12) ;
   CVE-2026-162306 (`fts5vocab`, UAF via vue + rollback, 30/12) ;
   CVE-2026-162307 (FTS3/4 `fts3TruncateNode()`, débordement tas en fusion incrémentale, 30/12) ;
   CVE-2026-162312 (`json_each/json_tree`, sur-lecture tas via `hard_heap_limit`, **fuite de
   pointeurs de connexion**, 30/12). Plus un commit DoS (boucle infinie FTS5 `tokendata=1`,
   30/12, pas de CVE). Distributions (Ubuntu, Red Hat, SUSE) ont patché 154739/154740/152923
   les 29–30/12 ; aucun de ces CVE n'est au KEV.
5. **Terminus** : PR #66 fusionnée le 30/12 (KRW PoC + RemoteCall, 45 profils exacts ; IPAs non
   signés `main-latest` construits depuis le 28/12). Toujours **iOS 27.0 à 27.2.1 seulement**
   (ANE + fuite KASLR LZFSE corrigés en 27.3). PR #65 (iPad M1) et #67 (iPad17,4) ouvertes le
   29–30/12 : toujours pas de 27.3 / 27.3.1.
6. **Contournement SPTM revendiqué (30/12)** : Johnny (Revealer) + vidéo @S14T3R (iPhone 16 Pro
   et 16 Pro Max sous **27.0.1**), testé A16/A18, gamme A13–A18 non testée, A20 improbable ;
   **aucune release publique**, attend l'intégration Dopamine. Bug SPTM probablement corrigé en
   27.2 bêta 3. **Ne concerne pas 27.3.1.**
7. **Cyanide** bêta 9, 10, 11 (30–31/12) et **Penumbra** (28/12) : surcouches de tweaks sur
   Terminus, **27.0–27.2.1 seulement**, pas un jailbreak, pas de bypass SPTM/PPL officiel.
   Fourches Dopamine 4.0.0 : A13 seulement (iPhone 11/SE2), pas A15.
8. **TrollStore** : Alfie (co-développeur) a montré le **30/12** une démo TrollStore sur
   **iOS 26** (opa334 relaie ; la communauté parle de « TrollStore 3.0 »). Support attendu
   **iOS 26.x et moins ; iOS 27.x explicitement non supporté** ; aucun paquet ni méthode publié.
   Rien pour notre 27.3.1.
9. **hotd0g** : toujours non corrigé (les notes Apple 27.3 et 27.3.1 ne le nomment pas ; articles
   du 30/12 : « reportedly still works »). Splork / GestaltX s'appuient dessus pour MobileGestalt
   sur 27.3+. Évasion de bac à sable, pas vers un jailbreak.
10. **Revendication de contournement iCloud pour 27.3.1** (30/12) : un service commercial
    l'annonce sur X + Telegram, sans démo ni détail technique ; **non vérifié**. Toujours
    **aucun jailbreak public pour 27.3.1 / A15**.
11. **Aucune nouvelle version iOS** ni avis Apple après le 21/12 ; pas de 27.3.2, pas de 27.4 bêta 2.
12. **Ce que ça change pour nous** : 27.3.1 est la bonne mise à jour pour un téléphone du
    quotidien (d0wnp0ur prouve le risque sur ≤ 27.2.1) ; le noyau et `libsqlite3` sont identiques
    à 27.3, donc toute l'analyse 27.3 reste valable. Aucun nouvel élément public ne résout les
    verrous de notre chaîne (ni jailbreak 27.3.1, ni PoC stock 145459, ni adresse lisible/PAC/AMFI).

## 1. CVE-2026-145459 (MobileBackup / SQLite) — état au 1er janvier

| Date | Fait | Source |
| --- | --- | --- |
| 21/12 | Avis Apple 27.3.1 : 3 CVE (boringssl CVE-2026-114015, MobileBackup CVE-2026-145459, WebKit CVE-2026-145443). Correctif MobileBackup : « restricting folders where SQLite databases are processed during backup ». Crédits Maddie Stone (OpenAI) + Bill Marczak (Citizen Lab). Exploitée « against specific targeted individuals on versions of iOS before iOS 27.3 ». | support.apple.com/en-us/150281 ; cve.org |
| 22/12 | CISA ajoute CVE-2026-145459 au KEV (échéance 25/12, triage BOD 26-04, ransomware « Unknown »). | cisa.gov KEV ; cisa.gov/news-events/alerts/2026/12/22 |
| 23/12 | `acheong08/CVE-2026-145459` (13 commits, tous le 23/12) : chaîne complète seulement sur VM « vphone » (iPhone14,6, 27.2.1). `tc4dy/CVE-2026-145459-MobileBackup-Toolkit` (outil d'analyse, pas d'exploit stock). `iCrazeiOS/MobileBackupFix` (rétroportage non officiel du correctif pour anciens iOS). | github.com |
| 23/12 | 9to5Mac / SecurityWeek / CyberScoop : reprises de l'avis et du post X de Maddie Stone (« in-the-wild 0-day », aide de GPT‑6.2 Cyber). Aucun détail technique. | 9to5mac.com ; cyberscoop.com |
| 24/12 | Mise au point presse : l'IA a aidé l'enquête, pas de découverte autonome confirmée. | opensecurity.es |
| 25/12 | `tc4dy` : dernier commit = correction de fautes dans le README. `cve.tools` : « There is no working public exploit » ; 3 dépôts le 23/12. | github.com/tc4dy ; cve.tools |
| 26/12 | `joomo-enterprises/ios-cve-2026-145459` (26/12 02:00 UTC, 0 étoile) : inventaire + liste de contrôle pour opérateurs, **pas un exploit**. | github.com/joomo-enterprises |
| 28/12 | CERT-In (2e alerte en une semaine) : « exploited in the wild », recommande 27.3.1. | cyberexperts/cypherlab (relais) |
| 29–31/12 | Aucune mise à jour d'`acheong08` depuis le 23/12 (API GitHub : 13 commits, dernier 15:59 UTC). Articles 25–31/12 : reprises de l'avis, du KEV et du CVSS 7.0 (CWE-89) ; toujours pas de write-up. | api.github.com ; xt.pt (31/12) ; threatfrontier.com (31/12) |
| 01/01 | CVE toujours au KEV (échéance 25/12 passée, pas de nouvelle consigne). EPSS ~1,8 % (score 25–28/12). Aucune publication d'un contournement du filtre 5 dossiers. | cisa.gov ; threatroundup.com |

**`WEAPONIZATION.md` d'`acheong08` (23/12) — ce qu'il précise** (déjà résumé par
`pub145459-read` ; ce sont les limites, pas une nouvelle technique) :
- la chaîne combine **deux bugs** : CVE-2026-145459 (accès à `Library/SMS/Attachments`) + le
  débordement FTS5 `fts5MergePrefixLists` (`17ca6256`, 01/12) — ce dernier **reste présent**
  dans 27.3.1 (le correctif 27.3.1 ne bloque que le chemin de sauvegarde) ;
- le « heap groom » est étroit et dépend du build : constantes mesurées sur 27.2.1
  (`M=27, f=30, L=19`, `n480=63, nwarm=29, nftc=32`, `content-before=31`, `content-after=1`,
  `t2-rows=1`, `raise-mode=abort`) ; formule
  `target_slot = (8 + nwarm + nftc + content_before) mod 25` ; une sauvegarde bénigne préalable
  est nécessaire (un instantané Finder périmé déplace les slots 512) ;
- adresses et ABI propres à l'iPhone14,6 27.2.1 : base `libsqlite3` `0x19E404000`, `Mem`,
  `aColName`, chaîne `/tmp/findmydeviced-sandbox-violation` `0x180A6CFDA`, `dlopen` brut
  `0x1804602ac`, **`paci0(dlopen) = 0x69600001804602ac`** (calculée par `ptrauth_sign_unauthenticated`,
  clé asia, dans un helper de la VM), slot GOT `_dlopen` `0x1E1F6AAA8` (refusé par ce `blraaz`) ;
- **pas de fuite d'adresse générale** : « the database embeds absolute addresses » ; un autre
  modèle (iPhone15,4) ou un autre build exige un nouveau « retarget » ;
- **PAC et signature** : le `Mem.xDel` corrompu est un appel mod0 `blraaz` ; la dylib ad-hoc est
  acceptée par l'AMFI de la vphone, **rejetée sur un appareil stock** ; « No stock-compatible PAC
  signing oracle or signed loader target was established » ;
- **livraison** : base déposée à la main dans `Library/SMS/Attachments/aa/bb/cc/payload.db` puis
  sauvegarde locale `BackupAgent2` ; le chemin iMessage réel et la sauvegarde iCloud n'ont pas été
  testés ; sur 27.3.1, `MBShouldCompactFileAtRelativePath` saute ces dossiers ;
- « Root in BackupAgent2 is not a jailbreak » ; « It is not a general-purpose stock iPhone chain ».

**Non trouvé au 01/01** : write-up technique, PoC « stock », attribution, victimes, IOCs, mode de
livraison réel, contournement du filtre 5 dossiers, mise à jour Citizen Lab / OpenAI liant
formellement la CVE au communiqué GPT‑6.2 Cyber. (La veille `mobilebackup-fix` du 24/12 reste la
lecture de référence du correctif : 5 chemins Messages seulement ; conteneurs d'app et
`Media/Downloads` encore traités statiquement sur 27.3.1.)

## 2. iOS 27.3.1, 27.4 bêta et signatures

- **Diff 27.3 → 27.3.1** (ONE Jailbreak, 21/12, `ipsw diff` iPhone18,1) :
  - **noyau** `xnu-13432.62.1~10` (14/11) et **iBoot** `mBoot-20457.62.1` **identiques**
    (« functionally unchanged ») ; aucune nouvelle fonctionnalité, aucun drapeau changé ;
  - 14 binaires + 6 bibliothèques ; MobileBackup : 10 binaires passent de 3039.60.5 à 3039.62.1 ;
    seuls `backupd` et `BackupAgent2` changent vraiment (5 chaînes de chemins Messages,
    `CompactMediaAttachments`, « Backing up file directly ») ;
  - `Anvil.framework` 112.0.0 → 112.0.1 : classe `SystemTrustedRootsSessionDelegate`, vérifie que
    la chaîne TLS aboutit à une racine **système** (une racine installée par profil ne compte
    plus) ;
  - WebKit 626.1.17.10.8 (NetworkProcess : `setNWParametersTrackerOptions` reçoit `IsRTC`,
    WebTransport +700 o) ; `libboringssl` 583.62.2 (+1 fonction, ~380 o) ;
  - **`libsqlite3` non listé** (aucun changement ; cohérent avec SHA-256 identique
    27.3/27.3.1 `9e269802…`).
  - « Any kernel-level research done on 27.3 should therefore apply to 27.3.1 unchanged. »
- **Versions au 01/01/2027** : dernière version publique **27.3.1 (24C101, 21/12)** ; dernière
  bêta **27.4 bêta 1 v2 (24D5036l, 22/12)** ; **pas de 27.4 bêta 2**, **pas de 27.3.2**.
  Apple n'a publié aucun avis de sécurité après le 21/12.
- **Signatures** : 27.3.1, 27.3 et 27.4 bêta 1 v2 signés ; 27.2.1 (24B156), 27.3 RC (24C65),
  27.3 bêta (24C5037i) et 27.2.1 (24B91034) **non signés depuis le 21/12**.
- **CVE-2026-145443** (27.3.1) : retour de la fuite d'IP avec iCloud Private Relay sur 27.3
  (WebTransport), corrigé de nouveau en 27.3.1 (Mysk ; WebKit Bugzilla 336615 ; CVSS 6.5).

## 3. `d0wnp0ur` — nouveau kit d'exploitation iOS 27 dans la nature (31/12)

Sources primaires : blog.iverify.com (« We Watched Attackers Build d0wnp0ur, an iOS 27 Exploit
Kit », 31/12/2026) et blog.report-uri.com (« Discovering d0wnp0ur: A New iOS 27 Exploit Kit in the
Wild », 31/12/2026) ; presse : BleepingComputer, CyberScoop, CBS News (31/12).

- **Découverte** : le crawler de Report URI (se faisant passer pour un iPhone sous iOS 27) tombe
  le **28/12 à 11:17** sur un site compromis qui charge un script inconnu. Le kit est suivi 55 h
  avec iVerify : **au moins 449 versions** enregistrées (40 en une heure le 30/12 vers 06:00–07:00).
- **Cible** : **iOS 27.0, 27.0.1, 27.2 et 27.2.1** uniquement (pas 27.3+, pas 27.3.1).
  Environ **350 millions d'iPhone** (estimation iVerify, parts de novembre 2026) étaient sur ces
  versions. Sites : surtout streaming turc et un site adulte arabe ; « quelques sites ».
- **Deux failles** :
  - **CVE-2026-132519** (WebKit, écriture hors bornes, « processing maliciously crafted web
    content may lead to memory corruption ») — **corrigée dans Safari 27.3 / iOS 27.3 /
    iPadOS 26.7.4 le 14/12** ; code source WebKit public le 17/12 ;
  - **CVE-2026-113897** (WebKit Process Model : sortie du bac à sable WebContent) — code retiré
    en iOS 27.2 / Safari 27.2 (Apple), donc ne marche que sur 27.0 et 27.0.1.
- **Chaîne** : exploit Safari → `fakeobj`/`addrof` → lecture/écriture mémoire → appels natifs
  (« IA/0/0 » ou équivalent) pour lire des fichiers hors de Safari ; le kit ajoute le vol de
  cookies/historique, tente le trousseau, le presse-papier, l'enregistrement d'écran. Loader
  ~95 % identique à celui d'un site DarkSword vu le 21/12.
- **Chronologie** : 25/12 projet public `sl0pra1n` (iOS 27.0) ; **27/12 21:03 UTC** exploit
  fonctionnel publié sur GitHub ; **28/12 11:17** vu dans d0wnp0ur (~14 h) ; 28/12 14:04 ajout
  de l'envoi des cookies (27.0/27.0.1) ; 28/12 19:49 extension du vol de fichiers à 27.2 ;
  29/12 tentatives mots de passe/clés (retirées en 10 min) ; 29/12 16:39 premier essai de code
  natif sur 27.2.1 ; 29–30/12 tests de bugs numérotés sur les visiteurs (11 h, cadre caché).
- **Résultats mesurés par iVerify** (30/12) : iPhone virtuel 27.0.1 = lecture + envoi d'un
  fichier système anodin **3 fois sur 21** ; iPhone virtuels 27.2 et 27.2.1 = accès mémoire
  dans Safari **1 fois sur 6** chacun ; **iPhone 17 Pro physique** = code exécuté dans Safari +
  lecture d'un fichier. Avec une petite modification, iVerify a extrait les **cookies Safari**
  d'un iPhone virtuel. Aucune compromission réelle confirmée hors laboratoire.
- **Version 27.3 et suivantes** : « Receives some pages, but the main bug is fixed » ; iVerify
  et Report URI recommandent **27.3.1 ou plus** (CVE-2026-132519 + CVE-2026-113897).
  Noter une divergence de sources : iVerify écrit que 27.3.1 corrige aussi CVE-2026-113897, mais
  ni l'avis 27.3.1 d'Apple ni celui de Safari 27.3.1 ne listent ce CVE ; Apple dit l'avoir fermé
  en 27.2 (code retiré). Report URI donne 27.3 comme minimum.
- **`sl0pra1n`** (github.com/3j27/sl0pra1n, créé le 25/12, 1 commit) : chaîne PoC « iOS 27.0
  exploit chain » (Safari → fakeobj/addrof → r/w → appels natifs IA/0/0 x0–x5) ; testée surtout
  sur iPhone Air (A19 Pro, 27.0/24A437) et vPhone ; README : **« Userspace only. WebContent
  sandbox. »**, pas de lecture/écriture noyau. Une variante 27.2.1 basée sur CVE-2026-132519
  existe dans le même dépôt.
- **IOC (extrait)** : SHA-256 `00831c857780ab35aa9b0a471d004c769579a843ca7ca41170d71b7a014b1f9b`
  (exploit Safari modifié), `36458464…` / `20ef67d9…` (loaders), `c76e0b50…` (module d'accès
  fichiers), `42b4d2ea…` (module d'appels natifs).
- **Lecture** : c'est **la** nouveauté de la semaine pour la peur du propriétaire — un kit en
  ligne contre iOS 27 existe, mais il ne touche **pas 27.3.1** (les deux bugs sont fermés en
  27.2/27.3). Report URI renvoie vers un contrôle de version (`d0wnp0ur.com`) ; son minimum
  corrigé est 27.3 (ou 26.7.4 pour les iPad plus anciens). Pour nous : attaque par navigateur,
  sans rapport avec BackupAgent2 ; ne donne pas de primitive utilisable dans backupd.

## 4. Jailbreak, TrollStore, Terminus, SPTM (29/12 → 01/01)

### 4.1 Terminus (Revealer-team/Terminus)

- **PR #66 « Focus Terminus on KRW PoC and RemoteCall » fusionnée le 30/12** : l'app est réduite
  à un PoC KRW + démonstration RemoteCall ; 45 profils machine/build exacts, chemins 39 bits et
  42 bits ; validée sur iPhone12,5 / 27.2.1 (24B156) et RemoteCall après redémarrage.
- Depuis le 27–28/12 : plus de chargement de profils au runtime ; la cible est dérivée du
  kernelcache exact et du matériel ANE ; **8 paires validées sur appareil** (dont iPhone 11 Pro
  Max 27.2.1) ; **IPAs non signés** `Terminus.ipa` / `Demo.ipa` attachés au tag `main-latest`
  depuis le 28/12 (workflow).
- PR ouvertes : #65 (iPad13,4 M1 / iPadOS 27.0.1 24A446, 29/12), #67 (iPad17,4 / 27.2.1
  24B156, 30/12), #64 (iPhone12,3 / 27.0.1, WIP), #62 (iPhone 11 24B120).
- **Toujours iOS 27.0 à 27.2.1 seulement** : le parseur ANE HWX (identifiants de plans hors
  bornes) et la fuite KASLR LZFSE sont corrigés en **27.3**. **Rien pour 27.3 / 27.3.1.**
- Détail : le README de la veille `web-watch-2612` mentionnait l'iPhone 13 Pro Max/14,3 sur
  27.0.1 via PR #18 ; la nouvelle approche « sans profils » a fermé les PR de profils une à une
  (non fusionnées). Le tableau large de SectraTEK (30/12) liste des identifiants dont iPhone14,2/
  14,3 sur 24A446 (27.0.1), mais les **paires validées sur appareil** restent les 8 du README.

### 4.2 Contournement SPTM revendiqué (30/12)

- Le 30/12, @S14T3R publie une vidéo d'un iPhone 16 Pro (27.0.1) avec terminal root, gestionnaire
  de fichiers, tweaks (Bolders Reborn, Cylinder Remade), thème d'icônes ; puis **Johnny
  (@0xjohnny, Revealer Project)** dit l'avoir testé avec Terminus sur son **iPhone 16 Pro Max**
  sous **27.0.1** (et avoir obtenu un accès root).
- Support : testé **A16 et A18** ; Johnny évoque **A13 à A18** sur 27.0.1 ou moins sans test
  complet ; **A19 possible non testé**, **A20 improbable** (changements SPTM). Ce serait le bug
  SPTM qu'opa334 et d'autres disaient corrigé en **27.2 bêta 3**.
- **Aucune release publique** ; le trouveur attendrait l'intégration par l'équipe Dopamine
  (Terminus a une licence GPL-3.0 avec exception pour Dopamine). « ETA whenever it's ready. »
- Rappel : sur A12/A13, le contournement SPTM matériel **Momentarius** est public et déjà utilisé
  avec Terminus (démo Slopamine).
- **Pour nous** : démonstration crédible d'un jailbreak-like sur **27.0.1** (pas 27.3.1), et
  aucun code publié. Confirme que 27.3.1 est hors de portée des chaînes Terminus.

### 4.3 Cyanide, Penumbra, fourches Dopamine

- **Cyanide** (kolbicz/Cyanide-terminus), surcouche de tweaks sur Terminus : bêta 9 (2.0.11) le
  30/12 (Hide Home Bar, Font Overwrite, +30 combinaisons matérielles expérimentales dont 27
  iPad), bêta 10 (2.0.12) et 11 (2.0.13) le 31/12 (suppression de 6 tweaks live, sauvegarde de
  disposition d'icônes, Cylinder pour les 2 écrans du Duo). Rappel du README : **« Don't update
  to iOS 27.3 or newer. Apple patched Terminus in this version. Cyanide only runs on iOS 27.0 to
  27.2.1 »**. Pas un jailbreak, pas de SPTM/PPL bypass.
- **Penumbra** (28/12) : « semi-jailbreak » 27.0–27.2.1 (SwiftUI + Terminus + Cyanide) ; iPhone 12
  désactivés (accès noyau échoue), iPad non supportés, 27.3+ non supportés.
- **Fourches Dopamine 4.0.0** (29/12) : visent A13 (iPhone 11/11 Pro/11 Pro Max/SE2) sous
  27.0–27.2.1 seulement ; IPAs non signés ; **TrollStore ne peut pas les installer sur iOS 27** ;
  « On iOS 27.3 or later, or on an A14 or newer device, none of these forks can jailbreak your
  device ». → **A15 / 27.3.1 : rien.**

### 4.4 TrollStore

- **30/12** : **Alfie (@alfiecg_dev)** publie une vidéo montrant **TrollStore qui tourne sur iOS 26**
  (« if you need a reason to stay on iOS 26 ») ; **opa334 relaie** ; la communauté parle de
  « TrollStore 3.0 ». Yves affirme « tous les chips » (non officiel).
- Selon les fuites/relais (IT之家, 新智派, 113tech, 31/12–01/01) : support **iOS 26.x et moins**,
  **iOS 27.x explicitement non supporté** ; installation/paquet non publiés ; « TrollStore 3.0 »
  ne serait pas un jailbreak complet (self-sign d'IPA sans outils à hauts privilèges type Filza).
- **01/01** : toujours **TrollStore 2.1.1 = iOS 14.0 bêta 2 → 17.0** selon le README officiel ;
  aucune release, aucun installateur pour 27.x. `cert.fish` (24/12) : « TrollStore doesn't work at
  all » sur 27.3.1 ; Sideloadly/certificats payants/LiveContainer 3.8.0 fonctionnent encore.
- Une *issue* #974 (31/12) demande un test de « TrollStore lite » sur 27.2.1 (SE2) ; c'est une
  question d'utilisateur, pas une annonce.

## 5. hotd0g / Splork / GestaltX, et la revendication iCloud 27.3.1

- **hotd0g** (lostfnm, 11/12) : toujours **ni corrigé ni nommé** dans les notes Apple 27.3 et
  27.3.1 ; articles du 30/12 (EpiFive, PrivacyAffairs mis à jour 22/12) : « reportedly still
  works on both ». C'est une **évasion de bac à sable** (accès aux fichiers d'autres apps), pas
  un jailbreak, pas de lecture/écriture noyau.
- **Splork** (huami1314, fork de hotd0g) et **GestaltX** v1.2.0+ : lecture/écriture du cache
  MobileGestalt sur 27.3+ via conteneur App Group ordinaire ; GestaltX reste « iOS 26.0 – 27.4
  bêta » (pas de nouvelle version cette semaine). Aucune méthode d'installation permanente
  d'apps non signées.
- **Revendication de contournement iCloud pour 27.3.1** (ONE Jailbreak, 30/12) : un service
  commercial d'ouverture (compte @ApCycl3r) annonce sur X un contournement « imminent » pour
  iPhone XR → iPhone 18 Pro Max/Duo et iPad 8e gén. → A20 Pro ; vidéo jointe ; méthode seulement
  sur Telegram ; **aucune preuve ni détail public**. À traiter comme **rumeur/non vérifié**.
  Rappel : aucun jailbreak public pour 27.3.1.

## 6. SQLite — nouveaux CVE et correctifs (15–31/12/2026)

Contexte : la dernière version publiée reste **3.55.0 (07/12/2026)** ; **pas de 3.55.1 ni de 3.56
au 01/01/2027** (sqlite.org/chronology.html ; sqlite.org/download.html). Tous les correctifs
ci-dessous sont sur **trunk seulement** (commits), donc **absents de 3.55.0** — et a fortiori à
vérifier dans le fork Apple 27.3/27.3.1 (fork 3.53-ère : voir § 7).

| CVE | Composant | Date (CVE) | Déclenchement / impact | Correctif |
| --- | --- | --- | --- | --- |
| **CVE-2026-152923** | FTS5 | 15/12 (VulnCheck ; crédits Qi Qin/depthfirst, Dan) | UAF via curseurs `ORDER BY rank` épuisés : `highlight()` avec une valeur de colonne égale à l'ID du curseur → parcourt une liste de positions périmée → **lit du tas libéré** (divulgation) ou crash. CVSS 4.0 4.8. | commit + forum `85a5ac063a` |
| **CVE-2026-161338** | FTS5 | 29/12 (VulnCheck ; Qi Qin/depthfirst, Dan Kennedy) | **Flush réentrant** : le garde `bInSync` de `sqlite3Fts5IndexSync()` rate les appelants directs de `fts5IndexFlush()` ; via `xSavepoint`/`xRelease` (clés étrangères vers tables d'ombre) → **UAF** + **débordement du tampon page-index** pendant une fusion (3 exemples : 2 UAF, 1 débordement ; « SQL only », base vide, `defensive=on`, `trusted_schema=off` pour les UAF ; le débordement exige `defensive=off` pour créer un trigger sur `t_idx`). CVSS 4.0 6.9. | `775866a8b0cc` (fossil `fbc3da7601`) ; forum `b948537dab` (28/12) |
| **CVE-2026-161339** | FTS5 | 29/12 (VulnCheck ; Qi Qin/depthfirst, Dan Kennedy) | `ORDER BY rank` : `fts5TripCursors()` ne refait pas le seek du curseur `FTS5_PLAN_SOURCE` ; un flush provoqué par une fonction auxiliaire (`highlight()`) déplace le tableau de segments → le pas suivant **lit l'ancienne allocation** → **divulgation mémoire tas** ou crash. CVSS 4.0 4.8. | `106755d1166e` (fossil `a8ebd42853`) ; forum `bc5716bf14` (28/12) |
| **CVE-2026-162305** | R-Tree | 30/12 (VulnCheck ; Qi Qin/depthfirst, D. Richard Hipp) | **Lecture hors bornes** dans `rtreeUpdate()` : colonnes auxiliaires masquées par commentaires/retours à la ligne dans `CREATE VIRTUAL TABLE rtree` (ou base forgée) → pointeurs influencés passés à `sqlite3_bind_value()` → crash ou lecture de mémoire non liée. CVSS 4.0 6.9. | `ed87e3c0f2c4` (fossil `d85cc64f4e`) ; forum `bc41ea8bd3` |
| **CVE-2026-162306** | FTS5 (`fts5vocab`) | 30/12 (VulnCheck ; Qi Qin/depthfirst, Dan Kennedy) | **UAF** dans `fts5VocabOpenMethod()` : IDs de curseurs d'un `MATCH` résolus vers des curseurs FTS5 sans lien ; via une vue, lier la table `fts5vocab` à une autre table FTS5 puis rollback de schéma → `fts5VocabResetCursor()` lit un objet libéré. CVSS 4.0 4.8. | `932afe8238c0` (fossil `3a2b8b0a09`) ; forum `883b023382` (28/12) |
| **CVE-2026-162307** | FTS3/FTS4 | 30/12 (VulnCheck) | **Débordement tas** dans `fts3TruncateNode()` : annuaire de segments FTS4 forgé renvoyant un nœud racine tronqué → écriture hors bornes pendant une **fusion incrémentale**. CVSS 4.0 6.9. | `2845f9e77b8b` (fossil `36e9fb5730`) ; forum `e8d8384b1d` |
| **CVE-2026-162312** | JSON (`json_each`, `json_tree`, `jsonb_each`, `jsonb_tree`) | 30/12 (VulnCheck ; Qi Qin/depthfirst, D. Richard Hipp) | **Sur-lecture tas** dans `jsonEachFilter()` : échec d'allocation non vérifié lors de la copie d'un long chemin racine ; baisser `PRAGMA hard_heap_limit` pendant la copie, puis lire la colonne `root` → **divulgation de mémoire du processus, dont des pointeurs de connexion**. CVSS 4.0 4.8. | `7d7f091ddeed` (fossil `338ac7843fa075d3d`) ; forum `09469858b6` |
| (pas de CVE) | FTS5 `tokendata=1` | 29–30/12 | Boucle infinie allouant de la mémoire avec une table `tokendata=1` corrompue (DoS). | `50213e0d8dda` (30/12) |

Autres points :
- **Distributions** : Ubuntu USN-9927-1 (29/12) patche 154739 et 154740 ; Red Hat / SUSE
  (SUSE-SU-2026:6309, SUSE-SU-2026:6247, RLSA-2026:120622/120656, 24–30/12) patchent 152923,
  154739, 154740, 154741, 154742 ; Debian n'a pas encore de paquet. Aucun de ces CVE n'est au KEV
  CISA (30/12) et les avis ne mentionnent pas d'exploitation.
- Rappels déjà couverts : 154739 (débordement `fts5ExprNearIsMatch`, pgsz 65536), 154740
  (`fts5MergePrefixLists`, commit `17ca6256` = **le débordement utilisé par `acheong08`**), 154741
  (UAF `fts5ApiCallback`), 154742 (fuite secure-delete), 119372/119374/119375/119378, 159504.
  Le lot 152923 / 154739–154742 est antérieur au 23/12 ; 152923 (15/12) n'avait pas été listé
  dans les veilles précédentes (complément).
- **Aucun PoC public** trouvé pour ces 7 nouveaux CVE ; les forums SQLite (28/12) donnent le
  SQL de reproduction des UAF FTS5 (base vide, SQL pur).

## 7. Ce que ça change pour nous (BackupAgent2, 27.3.1, chaîne)

**Faits établis (rappel + nouveau)**
- **27.3.1 = 27.3 pour le moteur** : `libsqlite3.dylib` identique octet pour octet (SHA-256
  `9e269802…`), noyau et iBoot identiques (diff ONE Jailbreak). Toute l'analyse statique et
  labo 27.3 (vagues 4–31) s'applique à 27.3.1 sans changement.
- **Correctif 27.3.1** : filtre `_MBShouldCompactFileAtRelativePath` dans `backupd` et
  `BackupAgent2` (5 chemins Messages seulement) — inchangé depuis `mobilebackup-fix` (24/12) et
  cohérent avec le diff public du 21/12. Les conteneurs d'app et `Media/Downloads` restent
  traités (statique). Aucune publication ne décrit de contournement du filtre.
- **`d0wnp0ur`** : prouve qu'une attaque réelle par navigateur contre iOS 27 existe sur
  ≤ 27.2.1 (deux bugs WebKit fermés en 27.2/27.3) ; **27.3.1 est protégé**. Sans rapport avec
  BackupAgent2 ; ne fournit aucune primitive pour `backupd`.
- **Aucun jailbreak public pour 27.3 / 27.3.1 / A15** au 01/01 : Terminus (ANE) et ses
  surcouches (Cyanide, Penumbra, fourches Dopamine) s'arrêtent à 27.2.1 ; le contournement SPTM
  revendiqué le 30/12 est sur 27.0.1, non publié ; la démo TrollStore du 30/12 est sur iOS 26 et
  iOS 27.x est exclu ; la revendication iCloud 27.3.1 est non vérifiée.
- **Sécurité du propriétaire** : la mise à jour 27.3.1 était le bon choix pour un téléphone du
  quotidien (145459 exploité de façon ciblée avant 27.3 ; d0wnp0ur actif sur ≤ 27.2.1 ; boringssl
  et Private Relay corrigés). Elle ne gêne pas la recherche : SQLite et le noyau sont inchangés.

**Hypothèses / pistes à vérifier (non testées par cet agent)**
- **Nouveaux CVE FTS5 absents de 27.3 ?** Les correctifs sont sur trunk après 3.55.0 ; 27.3 est un
  fork 3.53-ère sans la plupart des correctifs postérieurs (voir `batch-0112`, `report-1102`).
  Il faut vérifier statiquement dans `libsqlite3.dylib` 27.3 les fonctions : `sqlite3Fts5IndexSync`
  (`bInSync` / appelants de `fts5IndexFlush`), `fts5TripCursors` (re-seek `FTS5_PLAN_SOURCE`),
  `fts5VocabResetCursor`/`fts5VocabOpenMethod`, `fts3TruncateNode`, `rtreeUpdate`, `jsonEachFilter`.
  Si absents, **CVE-2026-161339 et 152923 (divulgation de tas via `highlight()` + `ORDER BY rank`)
  et CVE-2026-162312 (fuite de pointeurs de connexion via JSON + `hard_heap_limit`) sont de
  nouveaux candidats de fuite mémoire** pour notre chaîne (verrou « adresse lisible / fuite de
  `Vdbe*`/`aOp*`/`sqlite3*` »). CVE-2026-162307 (FTS3/4) est un nouveau débordement de tas
  (même famille que bug 49). À noter : 27.3 a déjà le bug `rank`/DIRECTONLY et `fts5vocab` est
  présent. **Aucune vérification faite ici** — simple piste à instruire dans une vague suivante.
- **`highlight()`** exige une table FTS5 avec contenu (colonnes indexées) ; `fts5vocab` est
  disponible dans 27.3 (déjà utilisé par `vac-prims-1102`/`report-1102` pour Issue 5A/5B).
- **Pour `aVar[0].db` / slide** : rien de public n'apporte d'adresse lisible ni de fuite de `db`.
- **AMFI/PAC** : le kit `d0wnp0ur` et `sl0pra1n` restent dans le bac à sable WebContent ; aucune
  recette PAC stock publiée.

**Non concerné / à ignorer pour notre chaîne**
- Avis presse sur 145459 (reprises), revendications commerciales iCloud, fourches Dopamine 4.0.0
  (A13), TrollStore 3.0 (iOS 26, pas 27), Penumbra/Cyanide (27.2.1 max), SPTM 27.0.1.

## 8. Non trouvé / limites

- **CVE-2026-145459** : aucun write-up, PoC stock, attribution, victime, IOC ou détail de
  livraison entre le 25/12 et le 01/01. Aucune information publique sur un contournement du
  filtre 5 dossiers de 27.3.1.
- **iOS 27.3.1** : aucun avis Apple après le 21/12 ; pas de 27.4 bêta 2 ni 27.3.2 au 01/01 ;
  pas de jailbreak public 27.3/27.3.1/A15 ; pas de SPTM publié.
- **SQLite** : pas de version 3.55.1/3.56 ; pas de PoC public des 7 nouveaux CVE (forums SQLite
  seulement, non lus en intégralité) ; pas de vérification binaire 27.3 faite par cet agent.
- **Méthode** : recherche web seulement (web_search + read_url), aucun accès direct à X/Twitter
  (posts relayés par articles), aucune extraction d'IPSW, aucun test sur appareil (directive
  `d367d03`). Articles de presse et pages CVE parfois générés par IA ou contradictoires
  (ex. CVE-2026-113897 dans 27.3.1 : iVerify oui, avis Apple non) — signalés comme tels.
- **Fichiers touchés par cet agent** : `agents/web-watch-0101/RAPPORT.md`,
  `agents/web-watch-0101/run_all.sh`, `agents/web-watch-0101/logs/run_all.txt`. Aucun autre.

## 9. Sources (URL + date)

**Apple / CVE / CISA**
- https://support.apple.com/en-us/150281 (avis 27.3.1, 21/12/2026)
- https://www.cve.org/CVERecord?id=CVE-2026-145459 (21/12/2026)
- https://nvd.nist.gov/vuln/detail/cve-2026-145459 (21/12 ; KEV 22/12)
- https://www.cisa.gov/news-events/alerts/2026/12/22/cisa-adds-two-known-exploited-vulnerabilities-catalog (22/12/2026)
- https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=CVE-2026-24061 (KEV, lu 01/01/2027)
- https://www.dailyciso.com/kev (snapshot KEV 01/01/2027)
- https://www.cve.org/CVERecord?id=CVE-2026-132519 (corrigé 27.3, maj 16/12)

**CVE-2026-145459 (reprises et dépôts)**
- https://github.com/acheong08/CVE-2026-145459 (23/12 ; WEAPONIZATION.md)
- https://api.github.com/repos/acheong08/CVE-2026-145459/commits?per_page=30 (lu 01/01/2027)
- https://github.com/acheong08/CVE-2026-145459/blob/main/WEAPONIZATION.md (23/12)
- https://github.com/tc4dy/CVE-2026-145459-MobileBackup-Toolkit (23/12 ; commits jusqu'au 25/12)
- https://api.github.com/repos/tc4dy/CVE-2026-145459-MobileBackup-Toolkit/commits?per_page=30 (lu 01/01/2027)
- https://github.com/joomo-enterprises/ios-cve-2026-145459 (26/12/2026)
- https://github.com/joomo-enterprises/ios-cve-2026-145459/releases/tag/v1.0.0 (26/12/2026)
- https://github.com/iCrazeiOS/MobileBackupFix (23/12/2026)
- https://cve.tools/blog/iphone-backup-zero-day-cve-2026-145459-a-crafted-sqlite-file-targeted-attacks (25/12/2026)
- https://xt.pt/security/ios-27-3-1-fixes-cve-2026-145459-a-crafted-sqlite-database-in-an-iphone-backup-could-run-code-and-apple-says-it-may-have-been-exploited (31/12/2026)
- https://threatfrontier.com/articles/apple-mobilebackup-zero-day-cve-2026-145459-ios-27-3-1 (31/12/2026)
- https://threatroundup.com/cve/cve-2026-145459 (28/12/2026)
- https://hetmehta.com/radar/cve/CVE-2026-145459 (liste 4 dépôts)
- https://infrastack.ai/live/CVE-2026-145459 (26/12/2026)

**iOS 27.3.1 / 27.4 / signatures**
- https://onejailbreak.com/blog/ios-27-3-1-update (diff 27.3→27.3.1, 21/12/2026)
- https://onejailbreak.com/ios-signing-status (signatures, 01/01/2027)
- https://ipsw.dev/ios/27 (27.4 bêta 1 v2, 22/12/2026)
- https://betaprofiles.dev/ipsw/ios (pas de bêta 2 au 01/01/2027)
- https://digialps.com/ios-27-4-beta-should-you-install (25/12/2026)
- https://www.issoh.co.jp/tech/details/12416 (31/12/2026, 27.3.2 absent)

**d0wnp0ur / sl0pra1n**
- https://iverify.com/blog/attackers-build-d0wnp0ur-ios-27-exploit-kit (31/12/2026)
- https://blog.report-uri.com/discovering-d0wnp0ur-a-new-ios-27-exploit-kit-in-the-wild (31/12/2026)
- https://www.bleepingcomputer.com/news/security/new-ios-exploit-kit-d0wnp0ur-targets-iphones-to-steal-session-cookies (31/12/2026)
- https://cyberscoop.com/d0wnp0ur-ios-27-safari-exploit-kit-active-attacks-iverify (31/12/2026)
- https://www.cbsnews.com/news/iphone-vulnerable-hackers-update-ios-27 (31/12/2026)
- https://nextjailbreak.com/d0wnp0ur-sl0pra1n-ios-27-exploit-kit-jailbreak-risk (31/12/2026)
- https://github.com/3j27/sl0pra1n (créé 25/12/2026)

**Terminus / SPTM / Cyanide / TrollStore**
- https://github.com/Revealer-team/Terminus/pull/66 (30/12/2026, fusionnée)
- https://github.com/Revealer-team/Terminus/pull/65 (29/12/2026)
- https://github.com/Revealer-team/Terminus/pull/67 (30/12/2026)
- https://github.com/Revealer-team/Terminus/pulls (lu 01/01/2027)
- https://nextjailbreak.com/dopamine-4-0-0-terminus-forks-ios-27-unofficial-status (29/12/2026)
- https://onejailbreak.com/blog/sptm-bypass-works-with-terminus-on-iphone-16-pro-max (30/12/2026)
- https://github.com/kolbicz/Cyanide-terminus/releases/tag/beta-9 (30/12/2026)
- https://techfeatured.com/21520/cyanide-beta-9-ios-27-live-tweak-heat-fix (31/12/2026)
- https://techfeatured.com/21532/cyanide-beta-11-ios-27-icon-layout-backup (01/01/2027)
- https://techfeatured.com/21496/stay-ios-27-2-1-jailbreak-or-update-27-3-1 (30/12/2026)
- https://m.ithome.com/html/1050236.htm (TrollStore démo iOS 26, 31/12/2026)
- https://knewsmart.com/archives/351683 (TrollStore 3.0, iOS 26 seulement, 31/12/2026)
- https://113tech.com/archives/10605 (TrollStore 3.0, iOS 27.x exclu, 01/01/2027)
- https://cert.fish/guide/current-state (24/12/2026)
- https://github.com/opa334/TrollStore/issues/974 (31/12/2026)
- https://github.com/ramonburf/Tims-Cooked (recherche 27.0.1, non applicable)

**hotd0g / iCloud bypass**
- https://www.epifive.com/blog/hotd0g-ios-sandbox-escape-what-to-do (30/12/2026)
- https://github.com/huami1314/GestaltX/releases/tag/v1.2.0 (22/12/2026)
- https://onejailbreak.com/blog/splork-adds-mobilegestalt-path-to-hotd0g-sandbox-escape (22/12/2026)
- https://onejailbreak.com/blog/fresh-icloud-bypass-claims-for-ios-27-3-1-devices (30/12/2026)

**SQLite**
- https://www.vulncheck.com/advisories/sqlite-through-3.55.0-use-after-free-via-fts5-auxiliary-function (CVE-2026-152923, 15/12/2026)
- https://www.cve.org/CVERecord?id=CVE-2026-152923 (15/12/2026)
- https://www.vulncheck.com/advisories/sqlite-through-3.55.0-use-after-free-via-fts5-reentrant-flush-in-fts5indexflush (CVE-2026-161338, 29/12/2026)
- https://www.cve.org/CVERecord?id=CVE-2026-161338 (29/12/2026)
- https://sqlite.org/bugs/forumpost/b948537dab (28/12/2026)
- https://www.vulncheck.com/advisories/sqlite-through-3.55.0-use-after-free-via-fts5-fts5tripcursors (CVE-2026-161339, 29/12/2026)
- https://www.cve.org/CVERecord?id=CVE-2026-161339 (29/12/2026)
- https://sqlite.org/bugs/forumpost/bc5716bf14 (28/12/2026)
- https://www.cve.org/CVERecord?id=CVE-2026-162305 (30/12/2026)
- https://www.cve.org/CVERecord?id=CVE-2026-162306 (30/12/2026)
- https://sqlite.org/bugs/forumpost/883b023382 (28/12/2026)
- https://www.cve.org/CVERecord?id=CVE-2026-162307 (30/12/2026)
- https://www.cve.org/CVERecord?id=CVE-2026-162312 (30/12/2026)
- https://www.vulncheck.com/advisories/sqlite-through-3.55.0-heap-buffer-over-read-via-jsoneachcolumn-root-path (CVE-2026-162312, 30/12/2026)
- https://github.com/sqlite/sqlite/commit/50213e0d8dda34b37a3b9597b7b56b5e356756b3 (30/12/2026)
- https://egytag.com/en/articles/sqlite-4-cves-in-optional-extensions-and-no-release (31/12/2026)
- https://linux.how2shout.com/sqlite-fts5-cve-2026-154739-ubuntu-debian (30/12/2026)
- https://www.suse.com/security/cve/CVE-2026-152923.html (16/12/2026)
- https://sqlite.org/chronology.html (pas de 3.55.1/3.56 au 01/01/2027)
- https://github.com/ai-ecoverse/homescoop/pull/3041 (23/12/2026, 5 CVE FTS5)
- https://newsza.co.za/technology/2026/12/31/sqlite-fts5-flaws-ubuntu-red-hat-patches-1297 (31/12/2026)

