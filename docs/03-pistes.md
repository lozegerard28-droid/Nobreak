# Pistes techniques — état des lieux

*Structure : fonctionnement → versions → recherches déjà faites → intérêt →
difficultés → tests → résultats → prochaine étape.*
*Dernière mise à jour : 2026-12-22 (IA 3). Sources : `docs/sources.md`.*

---

## § 1. CoreTrust (validation des signatures) — la pièce manquante de TrollStore

**Fonctionnement.** CoreTrust (kext dans le noyau, présent depuis iOS 13) parse
le CMS SignedData de la chaîne de certificats, vérifie chaque signature jusqu'à
une racine Apple épinglée, classe la feuille (App Store / dev / entreprise) et
renvoie ces flags à AMFI. Depuis iOS 15.5 (correctif CVE-2022-26766) la racine
est obligatoire ; depuis iOS 16.7/17.0.1 (correctif CVE-2023-41991) le bug des
signataires multiples est corrigé. AMFI (amfid) valide ensuite entitlements +
provisioning profile. Voir [sigreturn.com — iOS code signing
pipeline](https://sigreturn.com/blog/ios-code-signing-pipeline/).

**Versions.** Toutes. TrollStore 1 = CVE-2022-26766 (≤15.4.1) ; TrollStore 2 =
CVE-2023-41991 (≤17.0). **Rien de public depuis le 17.0.1.**

**Recherches déjà faites.**
- CoreTrust + AMFI extraits de 8 versions (17.0, 17.0.1, 26.6.1, 27.0, 27.2.1,
  27.3, 27.3.1, 27.4b1) via `lab/fileset_extract.py` → `lab/13pro/kexts/`.
- Mesures : 27.3 ↔ 27.3.1 **identiques octet pour octet** ; 27.2.1 → 27.3
  CoreTrust change (1 569 o de code, même taille) ; 27.3 → 27.4b1 CoreTrust
  44 756 → 44 912 o (+156), AMFI +128 o. Repère : le correctif 2023
  (17.0 → 17.0.1) ajoutait 112 o à CoreTrust.
- 27.4b1 : 15 fonctions sur 109 changent dans CoreTrust, sans correctif de
  signataires évident. AMFI ajoute un contrôle `execve` tuant les binaires
  « not signed as a main binary » (durcissement).
- Fork TrollStore27 analysé et écarté (§ 7).

**Intérêt.** C'est **la** condition nécessaire et presque suffisante pour
Nobreak : une faille de signature = TrollStore moderne = objectifs 3–6.

**Difficultés.** Binaire noyau (fileset) à extraire, arm64e, à décompiler ;
peu de différences entre versions ; aucun oracle public ; SPTM/TXM (A15+)
ajoutent une couche au-delà du noyau.

**Tests.** ① Rejouer le diff 17.0 ↔ 17.0.1 sur CoreTrust 27.3 (vérifier que
le correctif 2023 est bien présent — déjà cohérent avec les analyses, à
confirmer fonctionnellement). ② Diff fin 27.3 ↔ 27.4b1 fonctions changées.
③ Test d'installation d'un helper auto-signé sur le 13 Pro (nécessite accès
appareil).

**Résultats.** Aucune faille trouvée. **Hypothèse (IA 3, 2026-12-22) :** le
delta +156 o de 27.4b1 correspond peut-être au changement **documenté** des
release notes 27.4 (« certificate trust evaluation no longer fetches a missing
intermediate certificate from AIA caIssuers ») et non à un correctif de faille.
À vérifier : si le CoreTrust de 27.4b1 ne contient que le retrait du fetch AIA,
la piste « faille corrigée en 27.4b1 » se réduit.

**Prochaine étape.** Diff fonctionnel 27.3 ↔ 27.4b1 sur les 15 fonctions
changées (Ghidra), en partant des fonctions liées à AIA/chain-building.

---

## § 2. AMFI / amfid / trust caches

**Fonctionnement.** AMFI applique le verdict CoreTrust + profile. Un *trust
cache* = liste de cdhashes acceptés sans validation CMS (les binaires
système). Le kernel XNU consulte aussi SPTM/TXM (voir § 6).

**Versions.** 27.4b1 ajoute la règle « binaire not signed as a main binary →
kill ». Exigence `CS_EXECSEG_MAIN_BINARY` dans le code signature depuis
iOS 26 (constaté par l'analyse du fork TrollStore27 — ChOma ne l'écrivait pas).

**Recherches faites.** Extraits + mesures (cf. § 1). Rien d'autre.

**Intérêt.** Second maillon de la chaîne de signature ; les trust caches sont
historiquement la cible post-root (injection de cdhash).

**Difficultés.** Même binaire noyau ; sur A15, TXM peut valider les signatures
hors du contrôle de XNU (à confirmer pour notre config exacte).

**Tests / résultats.** Pas encore de test dédié.

**Prochaine étape.** Intégrer à l'analyse post-RCE (rapport `post-rce`) :
si root obtenu, quelle primitive de signature reste possible ? (Cf. § 4.)

---

## § 3. hotd0g / VoiceShortcuts.xpc — entrée testée sur notre 13 Pro ✅

**Fonctionnement.** Connexion à `com.apple.siri.VoiceShortcuts.xpc` avec
l'interface réelle `VCVoiceShortcutManagerXPCInterface`, puis obtention de
*sandbox extensions* (tokens) pour des chemins partagés via
`sandbox_extension_consume` et des bookmarks `FPSandboxingURLWrapper`.

**Versions.** Testé et **démontré sur iOS 27.3 (24C69), iPhone 13 Pro**.

**Recherches / résultats (test utilisateur, session précédente — fait
expérimental, logs complets dans la transcription) :**
- `connect: ok=true control=0 shortcuts` ; dlopen VoiceShortcuts,
  LinkServices, LinkMetadata, WorkflowKit, FileProvider : OK.
- Conteneurs d'app : token **read-write** obtenu, 447 entrées listées
  (`/private/var/mobile/Containers/...`). *Écriture prouvée par la classe du
  token, rien n'a été écrit.*
- Photos/Média : token read-write, 24 entrées listées (DCIM, Books, …).
- Mobile Documents : bookmark 1 204 B → wrapper scope 216 B →
  `sandbox_extension_consume` = 1 → **accès read/list obtenu après grant
  (0 avant)** — 75 entrées.
- Balayage inodes : 1 200 000 essayés, **36 614 résolus**, 3 261 hidden,
  4,61 s ; carte de 73 200 chemins (Media 26 795 ; app extensions 3 946 ;
  user Library 3 851 ; autres conteneurs 1 635 ; app groups 276).
- Chemins `fid=` (file identifier) : **EPERM** — non résolus.

**Intérêt.** C'est **la seule entrée connue et vérifiée** sur 27.3. Combine
avec § 4 : si l'une des 73 200 voies permet d'écrire une base SQLite que
backupd traitera, le zero-day devient déclenchable.

**Difficultés.** (i) Ce n'est **pas** une évasion générale : les tokens sont
limités aux chemins concédés, EPERM ailleurs. (ii) Pas d'exécution de code :
accès fichiers seulement. (iii) Aucun effet sur la signature. (iv) Le grant
Mobile Documents est en lecture — l'écriture y est refusée (writable=0).

**Tests restants.** ① Parmi les chemins résolus, chercher ceux qui mènent à
`Library/SMS/…` ou aux sources que backupd scanne (les dossiers SMS sont
listés comme *hidden* dans le sweep : 2 518 hidden dans user Library —
vérifier si hidden = inaccessible). ② Tester l'écriture réelle (un fichier
test bénin) dans un conteneur d'app, puis relecture depuis l'app hôte.
③ Rejouer le test avec les nouveaux appels du garde-fou 27.3.1 connus.

**Prochaine étape.** Protocol de test d'écriture bénin sur le 13 Pro
(documenté dans `agents/` — récupérer le rapport `device-test`), puis
cartographier les cibles SQLite de backupd.

---

## § 4. CVE-2026-145459 — MobileBackup / SQLite — PISTE N°1 🔍

**Fonctionnement.** Injection SQL dans MobileBackup : « Processing a
maliciously crafted SQLite database may lead to arbitrary code execution »,
lors du traitement des bases pendant une sauvegarde. Corrigé en 27.3.1
**uniquement** par « restriction des dossiers où les bases SQLite sont
traitées ». Détails complets : [`research/notes/05-cve-2026-145459.md`](../research/notes/05-cve-2026-145459.md).

**Versions.** **Vulnérable : iOS < 27.3.1 → notre 27.3 (24C69) est concerné.**
Exploité en vrai (Citizen Lab / OpenAI) sur versions antérieures à 27.3.
Concerne iPhone 11 et ultérieurs. Corrigé : 27.3.1 (21/12/2026). Les
anciennes branches (18.7.13, 26.7.5) **ne listent pas** ce CVE.

**Recherches faites.**
- Note `research/notes/05-cve-2026-145459.md` (reconstruite).
- Garde-fou 27.3.1 localisé : appelé à 4 endroits dont `-[MBCKFile isSQLiteFile]`
  et `-[MBFileScanner _foundFile…]`, bloque `Library/SMS/Attachments`,
  `Library/SMS/Parts`, `Library/SMS/StickerCache`, `Library/SMS/Recents`,
  `Library/MessagesMetaData`.
- Sous-agents vague 1 : lab SQL piégé local (`lab/sqlite/`, transcripts ASAN
  VACUUM/FTS5), profil d'exécution backupd (`lab/backupd/`), primitives
  SQLite (`lab/sqlite-prim/`). **Rapports sur la machine Linux, pas encore
  importés.**
- Sous-agents vague 2 : `post-rce`, `device-test`, `notes-v2`, `qop-research`
  terminés (rapports non importés) ; `fts5-exploit`, `sqlite-apple` statut
  inconnu.

**Intérêt.** **Seule faille Apple-confirmée, encore présente sur 27.3,
donnant potentiellement une exécution de code.** Contexte backupd = processus
système privilégié (root probable — à vérifier) → possible chemin
P0 → P1 (rapport post-rce) → P2 (signature).

**Difficultés.** ① Le contenu exact de l'exploit est inconnu (pas de PoC
public ; faille utilisée en espionage « très sophistiqué »). ② Il faut
retrouver le code SQLite vulnérable dans backupd (diff 27.3 ↔ 27.3.1) —
**bloqué jusqu'ici par les DMG `.aea`, débloquable via `ipsw fw aea` (cf.
`docs/04-sans-mac.md`).** ③ Déclencher une sauvegarde traitant notre base
(piégée via hotd0g ou via le processus de sauvegarde lui-même). ④ Après RCE :
contourner SPTM/TXM pour la signature (P2).

**Tests.** ① **Prioritaire :** extraire `backupd` + `MobileBackup.framework`
des IPSW 27.3 et 27.3.1, diff. ② Cartographier quelles bases backupd ouvre
et sous quelles conditions (profil d'exécution déjà commencé). ③ Reproduire
le déclenchement sur le 13 Pro (sauvegarde chiffrée locale — sans
destruction, avec sauvegarde préalable, accord humain requis).

**Résultats.** Aucune exploitation obtenue. Toutes les observations ci-dessus
sont des faits (advisory, logs) sauf mention d'hypothèse.

**Prochaine étape.** Installation de `ipsw` + extraction des deux DMG système
+ extraction de backupd/MobileBackup + diff. (Voir `docs/04-sans-mac.md` § 3.)

---

## § 5. SQLite / FTS5 — primitives locales

**Fonctionnement.** Hypothèse de travail des sessions précédentes : la faille
MobileBackup est une injection SQL ; des primitives SQL (FTS5, VACUUM,
triggers, virtual tables) pourraient fournir lecture/écriture mémoire ou
exécution via des structures de données piégées.

**Recherches faites.** `lab/sqlite/` : tests locaux avec SQLite compilé en
ASAN, transcripts `gen_select_transcript.txt`, `asan_vacuum_fts5.txt`.
`lab/sqlite-prim/` : rapport de primitives. Recherche de la vérification de
SQLite dans les bibliothèques Apple (sous-agent `sqlite-apple` — rapport à
récupérer).

**Intérêt.** Si le bug est *dans* le SQL construit par backupd, les primitives
locales aident à concevoir la base piégée ; si le bug est *dans SQLite lui-même*
(CVE type FTS5), la base piégée peut être minimale.

**Difficultés.** Aucun PoC public ; la version de SQLite embarquée dans
l'OS doit être identifiée (strings dans backupd extrait).

**Résultats.** En attente de l'import des rapports. **Ne pas relancer les
tests locaux avant import** (règle : ne pas recommencer sans raison).

**Prochaine étape.** Importer les rapports, vérifier la version SQLite de
27.3, croiser avec le diff backupd.

---

## § 6. Noyau / SPTM / TXM / kernel CVEs

**Fonctionnement.** Depuis iOS 17 sur A15+ : SPTM protège les page tables,
TXM (enclave) valide signatures et entitlements **hors du contrôle de XNU**.
Un kernel R/W ne suffit plus à forger une signature comme avant iOS 17.
Voir `CoreTrust-History` (Yousef-Dev921) et l'article sigreturn.

**Versions / recherches faites.**
- kernelcache 27.3 et 27.3.1 extraits (`lab/13pro/extracted/*/kernel/`),
  SPTM et TXM extraits également. **Diff : noyau, SPTM, TXM identiques
  27.3 ↔ 27.3.1.**
- CVE-2026-132409 (kernel, donne root) : **corrigée en 27.3** → inutilisable
  sur notre cible (disponible en 27.2.1 et avant — l'humain a décidé de
  rester en 27.3).
- Terminus/Slopamine : noyaux 27.0–27.2.1, jailbreak complet A12/A13, aucune
  release → **écarté**.
- Analyse Ghidra du noyau 27.3 (CVE-2026-132409, zone allocator) : en cours
  ou à reprendre selon rapports.

**Intérêt.** Un kernel R/W reste l'étape P1 classique ; mais pour **la
signature** (P2), SPTM/TXM peuvent rendre l'approche « patch amfid »
insuffisante sur A15 — d'où l'importance du rapport `post-rce`.

**Difficultés.** A15 = le plus dur ; peu de N-days publics en 27.3.

**Prochaine étape.** Récupérer les rapports `post-rce` et l'analyse noyau ;
diff noyau 27.3 ↔ 27.4b1 (xnu-13432.80.42) pour repérer d'éventuels
correctifs de failles encore présentes en 27.3.

---

## § 7. Fork TrollStore27 — écarté ❌

**Ce que c'est.** `embabyty/TrollStore27` : fork ajoutant « builds 23G82 et
24A–24Z = vulnérables » au vieux contournement CoreTrust de 2023 +
installeur auto-signé. Dernier commit 10/09/2026, 0 release, 0 binaire.

**Raisons de l'élimination (fait d'analyse, sessions précédentes) :**
1. Le bug des signataires multiples est **corrigé depuis 17.0.1**
   (alfiecg24, slides POC 2025 : CoreTrust « ignore complètement les autres
   signataires »). Le fork n'apporte aucun nouvel exploit.
2. SideStore/AltStore **re-signe tout le bundle** → la signature falsifiée du
   helper disparaît.
3. ChOma n'écrit jamais `CS_EXECSEG_MAIN_BINARY`, **exigé depuis iOS 26**.
4. L'erreur 181 (registrement d'app sur iOS 27, PR #967 TrollStore Lite) n'est
   pas gérée — et #967 concerne TrollStore **Lite**, qui exige un jailbreak.
5. Jamais testé sur 27.0 final, 27.2, 27.3, 27.3.1.
6. Copie `youssryeldmasy59-ops` : deux rustines seulement, erreur
   0xe8008001 = échec d'installation.

**Leçon pour le port P3 :** même avec une faille, il faudra corriger les
points 3–4 dans notre propre code — ce sont les exigences iOS 26+.

**Prochaine étape.** Aucune sur ce fork. Surveiller une éventuelle release
(au cas où elle cacherait un vrai exploit).

---

## § 8. QOP — en attente du rapport

**État.** Sous-agent `qop-research` marqué terminé en session précédente ;
rapport non importé. Recherche web IA 3 (2026-12-22) : aucun résultat
public net correspondant à « QOP » dans le contexte iOS 27 — le terme semble
interne à nos recherches précédentes (possible référence à une mécanique
de validation/quotas ou à un outil identifié dans les notes perdues).

**Action.** Demander le rapport via `COM.md` (question 3). **Ne pas
recommencer la recherche** avant récupération.

---

## § 9. BootROM — nos appareils secondaires (contexte)

**Faits publics (2026) :**
- `usbliter8` (Paradigm Shift) : faille SecureROM **A12/A13** (+ Watch S4/S5),
  tethered, DFU, microcontrôleur RP2350 (Waveshare/Pico 2). A démontré un
  jailbreak iOS 27.0 bêta 2 sur iPhone 11 Pro (build 24A5370h), patches
  kernel/userland, Sileo, SSH. **→ iPhone 11 (A13) concerné matériellement.**
  A14+ (DART correctement configuré) : difficile. **A15 (notre 13 Pro) : hors
  périmètre.**
- `checkm8` (Axi0mX) : A5–A11 → **iPhone 7** (A10) concerné, mais tethered et
  iOS 15.8.x = semi-tethered classique, rien de nouveau pour l'objectif 27.3.
- Revendications Calif.io : jailbreak untethered 27.0.1 (iPhone 18 Pro) et
  bypass Lockdown Mode — failles « mostly fixed in 27.2 », détails non
  publiés. **Spéculation à surveiller, rien d'utilisable.**

**Intérêt pour Nobreak.** Faible pour la cible 13 Pro ; à garder en tête si
le 11 devient prioritaire (mais usbliter8 = matériel + DFU, contraire à
l'objectif « simple »).

---

## § 10. Solution provisoire sans faille (pour l'humain, en attendant)

**Faits :** LiveContainer + SideStore : apps illimitées dans une app
(conteneur unique), rafraîchissement auto en Wi-Fi **sans PC**, support iOS 27
récent. **Limite : le certificat gratuit reste à 7 jours** (le téléphone doit
se connecter au moins une fois/semaine). Pannes SideStore 0.7 observées depuis
le 20/11 (erreur 503, appairage) — correctifs en cours, **à tester sur 27.3**.
Compte payant 99 $/an : 365 jours, pas de limite 3 apps.

**Statut.** Option réelle, **pas** une solution aux objectifs 3–6. Proposée
à l'humain ; décision en attente (préfère continuer la recherche).

---

## § 11. Pistes documentées mais non prioritaires

- **MobileBackup antérieur :** CVE-2024-44252 (chemin restauration/sauvegarde,
  corrigée 17.7.1/18.1) — précédent montrant que la surface est fertile.
- **SQLite/FTS5 génériques :** voir § 5.
- **VoiceShortcuts → autres XPC :** le même vecteur pourrait d'autres services
  (à cartographier après import du rapport device-test).
- **TCC / EndpointSecurity / launchd :** à explorer seulement après P1.
