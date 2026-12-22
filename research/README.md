# Recherche Nobreak — dossier « 13 Pro »

> Note d'intégration (22/12/2026) : ce dossier rassemble les notes de recherche `00` à `05`, `sources.md` et le journal des sessions 1–11. Le transfert initial du dépôt (`research/findings/`, journaux `research/notes/*.log`, `session_summary.json`) est conservé tel quel ; certaines de ses affirmations sont corrigées dans `agents/verification-legacy-transfer.md` et `docs/state-of-play.md`. Les clones upstream, les IPSW et les binaires extraits ne sont pas versionnés (voir `docs/third-party.md` et `lab/13pro/README.md`).
> Compléments conservés d'une autre session : `notes/00-journal.md` (journal chronologique) et `notes/05-cve-2026-145459.synthese-ia3-reconstruction.md` (synthèse CVE-2026-145459).


Objectif : construire notre propre jailbreak rootless complet pour nos
appareils, en commençant par la recherche. Cible visée à terme : iPhone 7 →
iPhone 13 Pro.
Cible réelle de travail : **iPhone 13 Pro (A15, iOS 27.3)** en priorité.
L'iPhone 11 (A13, iOS 27.0) est un second banc de test, utilisé seulement
quand il est disponible.

## Appareils

| Appareil | Puce | Version | Build | État |
| --- | --- | --- | --- | --- |
| iPhone 7 | A10 | iOS 15.8.6 et 15.8.8 | à relever | Déjà couvert (Dopamine 3 / palera1n). Sert de cobaye rootless. |
| iPhone 11 | A13 | iOS 27.0 (capture du 21/12/2026) | 24A437 à confirmer | Banc secondaire. Rarement disponible. Ne pas mettre à jour. |
| iPhone 13 Pro | A15 | iOS 27.3 | 24C69 | **Cible n°1.** Décision du 21/12 : rester en 27.3. Ne pas mettre à jour vers 27.3.1 (24C101, sorti le 21/12) ni 27.4 bêta. 27.2.1 n'est plus signé. |

Matériel : pas de Mac (décision du 21/12/2026). On travaille depuis le PC de
l'utilisateur : **Linux** (`xtool-beta` 2.0.0-beta.5 installé et connecté,
identifiant Apple gratuit secondaire ; hotd0g compilé le 22/12) et
**Windows** (sauvegarde, secours sideload). Voir `notes/04-sans-mac.md`.

Priorité (demande du 22/12/2026) : la **permanence** avant le jailbreak complet
(pas de limite de 7 jours, pas de limite de 3 apps). L'utilisateur demande de
créer le nouveau **TrollStore** : cette piste passe devant le noyau et SPTM,
mais elle exige d'abord une faille de signature (CoreTrust/AMFI) sur 27.3,
non publique aujourd'hui. TrollStore n'est pas public sur 27.3 ; remplaçants :
LiveContainer + SideStore, ou compte Apple Developer payant. Voir
`notes/04-sans-mac.md` § 1.1 et `notes/03-pistes.md` § 11.

## Règles de travail

- Sources primaires d'abord (notes Apple, dépôts GitHub officiels, code local).
- Toute affirmation non vérifiée est marquée `[non vérifié]`.
- Aucun binaire, profil ou certificat d'une source non officielle.
- On ne touche pas aux appareils sans noter build et sauvegarde avant.
- Le code réutilisé garde sa licence (Dopamine, Momentarius MIT, hotd0g GPL-3.0).

## Arborescence

- `notes/00-matrice.md` — qui est couvert par quoi, et ce qui manque par puce.
- `notes/01-anatomie.md` — pièces d'un jailbreak rootless et ce qu'on réutilise.
- `notes/02-correctifs-27.3.md` — lecture des notes de sécurité Apple 27.3.
- `notes/03-pistes.md` — plan de travail centré sur l'iPhone 13 Pro.
- `notes/04-sans-mac.md` — chaîne sans Mac : xtool 2.0 sur Linux (hotd0g),
sideload (iLoader, Impactor, SideStore, SideInstaller) et replis (xcross,
runner macOS).
- `notes/05-cve-2026-145459.md` — MobileBackup/backupd sur 27.3 : correctif
  27.3.1 (restriction de dossiers, dictionnaire `HomeDomain`/`MediaDomain`),
  compaction SQLite (`VACUUM`), SQL smuggling confirmé au labo, chaîne FTS5
  sous ASan et CVE SQLite voisines.
- `notes/sources.md` — toutes les sources consultées.
- `upstream/Dopamine` — clone du dépôt Dopamine (référence rootless, SPTM).
- `upstream/momentarius` — contournement PPL/SPTM A12/A13 (MIT).
- `upstream/hotd0g` — évasion de bac à sable iOS 15.0–27.3 RC (GPL-3.0).
- `upstream/TrollStore` — clone du TrollStore officiel 2.1.1 + ChOma (base du
  futur « TrollStore 27 »).
- `docs/ppl-to-sptm.pdf` / `.txt` — diapositives POC 2026 de opa334 (texte extrait).
- `../lab/13pro` — parties des IPSW iPhone 13 Pro (SPTM, TXM, kernelcache
  27.2.1, 27.3, 27.3.1, 27.4 bêta 1), scripts `fetch_13pro_parts.py`,
  `im4p_extract.py`, `fileset_extract.py` ; `kexts/` (CoreTrust et AMFI
  extraits pour 17.0, 17.0.1, 26.6.1, 27.0, 27.2.1, 27.3, 27.3.1, 27.4 bêta 1).
- `../lab/backupd` — `backupd`, `MobileBackup` et `BackupAgent2` extraits
  des images 27.3 et 27.3.1 (IPSW Apple, outil `ipsw`), `fdiff.py`, `dis/`,
  `SHA256SUMS` ; `env/` (plists, entitlements, sandbox `MobileBackup`,
  `RAPPORT.md`) et `prof/` (appelants, dictionnaire du filtre 27.3.1,
  `RAPPORT.md`).
- `../lab/plists` — plists LaunchDaemons et MobileBackup extraits des IPSW
  27.3 et 27.3.1 (dont `Domains.plist`).
- `../lab/sqlite` — harnais `sim.c` (SQLite 3.54.0) : SQL smuggling par
  `VACUUM INTO` et chaîne FTS5 CVE-2026-154739 sous ASan ; `results/`.
- `../lab/sqlite-prim` — primitives de la `libsqlite3` Apple 3.54.0
  (`fts3_tokenizer`, modules, options, `RAPPORT.md`).

## Journal

- **2026-12-21 — session 1** : état des lieux, récolte des sources, clones des
  dépôts de référence, analyse des correctifs 27.3, premières pistes.
  Découverte clé : sur iOS 27, SPTM protège aussi A13 et A14. Le build 27.3
  corrige plusieurs failles noyau et deux contournements de protections
  mémoire. Ces failles restent présentes sur 27.2.1 (iPhone 11).
- **2026-12-21 — session 2** : l'utilisateur envoie deux captures. L'iPhone 11
  est en fait en **iOS 27.0** (pas 27.2.1). L'iPhone 13 Pro est en 27.3
  (24C69). Consigne : priorité maximale au 13 Pro. Constat : Apple signe
  encore 27.2.1 (24B156) pour le 13 Pro au 21/12 ; procédure de downgrade
  préparée. Début du labo : SPTM et kernelcache iPhone 14,2 récupérés pour
  27.2.1 et 27.3. SPTM : 820.40.24 (27.2.1) → 820.60.12 (27.3) ; nouveau
  point d'entrée REMAP_REGION_RNX. Les durcissements SPTM de 27.2 bêta 3
  sont présents dans les deux versions.
- **2026-12-21 — session 3** : décision de l'utilisateur : **rester en 27.3**
  et chercher nous-mêmes (downgrade écarté). Labo : ajout de iOS 27.4
  bêta 1 (24D5036h) pour le 13 Pro. SPTM 27.4 bêta 1 = `SPTM-820.80.2`
  (2026-12-02), 86 278 octets différents de 27.3, mais aucune nouvelle
  chaîne de contrôle. TXM : seules version/date changent. Noyau 27.4 bêta 1
  = `xnu-13432.80.42~40` (2026-12-04), 68,4 Mo (+0,8 Mo), 4 505 chaînes
  nouvelles. Objectif : faille noyau 27.3 + contournement SPTM sur A15.
- **2026-12-21 — session 4** : l'utilisateur n'a pas de Mac. Pivot vers un
  travail 100 % Windows/Linux + sideload. Chaîne retenue : iLoader (ou
  Impactor) pour installer SideStore et les IPA avec un compte Apple gratuit ;
  SideInstaller si aucun PC ; xcross pour compiler le projet hotd0g sans
  Xcode. TrollStore reste limité à 17.0 (fork `TrollStore27` non officiel,
  écarté). vphone-cli abandonné (exige macOS) : le 13 Pro physique est le
  seul banc d'essai. Voir `notes/04-sans-mac.md`.
- **2026-12-21 — session 5** : l'utilisateur a un PC Windows et un Linux.
  Sur Linux, **xtool est déjà installé et connecté** avec un identifiant
  Apple gratuit secondaire ; assez de place pour `Xcode.xip`. `xtool` 2.0
  bêta compile les `.xcodeproj` : il remplace xcross comme outil principal.
  Commandes prêtes pour hotd0g : `xtool dev build --scheme hotd0g` puis
  `xtool dev run --scheme hotd0g` (bêta 4 minimum, bêta 5 conseillée ;
  `[non testé]`). Windows sert à la sauvegarde et au sideload de secours
  (iLoader/SideStore). Prochaine action : lancer le test sur le 13 Pro
  (24C69) et noter connexion XPC et accès aux dossiers.
- **2026-12-22 — session 6** : bilan de l'utilisateur sur son Linux :
  `xtool-beta` 2.0.0-beta.5 installé, compte Apple gratuit secondaire
  configuré (équipe <TEAM_ID>), hotd0g compilé (`poc/xtool/hotd0g.app`),
  IPSW 27.3 et 27.3.1 téléchargés et extraits, img4tool compilé. Vérifié
  dans notre labo : SPTM et TXM 27.3.1 (24C101) sont identiques octet pour
  octet à ceux de 27.3 ; le kernelcache ne change que par ses métadonnées
  (UUID, build interne 24C63 → 24C70, chemin Xcode, hachages). Notes Apple
  27.3.1 (21/12) : 3 correctifs seulement (boringssl, MobileBackup, WebKit),
  rien dans le noyau, SPTM ou TXM ; hotd0g n'y figure pas. 27.2.1 n'est
  plus signé. 27.4 bêta 2 pas encore sortie. Prochaine action : tester
  hotd0g sur le 13 Pro (24C69).
- **2026-12-22 — session 7** : question de l'utilisateur sur les risques de
  perte de données (réponse : risque très faible pour le test ; sauvegarde
  conseillée avant). Puis demande de l'utilisateur : commencer par un
  « TrollStore » sans limite de 7 jours ni de 3 apps, avant le jailbreak
  complet. Vérifié : TrollStore officiel s'arrête à 17.0 ; le fork
  `embabyty/TrollStore27` (dernier commit 10/09/2026) n'a ni release ni test,
  et n'ajoute qu'un contrôle de version sur le vieux bug CoreTrust ; erreur
  181 non corrigée sur iOS 27. Remplaçants sans jailbreak : LiveContainer +
  SideStore (apps illimitées, refresh auto tous les 7 jours ; SideStore 0.7
  instable depuis le 20/11) ou compte Apple Developer payant (365 jours).
  hotd0g ne mène pas à TrollStore (accès fichiers ≠ faille de signature).
- **2026-12-22 — session 8** : l'utilisateur demande de **créer le nouveau
  TrollStore**. Constat : le code est prêt (officiel 2.1.1 cloné dans
  `upstream/TrollStore`), mais il manque une faille de signature sur 27.3.
  Début de l'analyse : outil `lab/fileset_extract.py` ; CoreTrust et AMFI
  extraits des noyaux 17.0, 17.0.1, 26.6.1, 27.0, 27.2.1, 27.3, 27.3.1 et
  27.4 bêta 1. CoreTrust : identique 27.3 ↔ 27.3.1 ; change 27.2.1 → 27.3 et
  27.3 → 27.4 bêta 1 (`__text` 44 756 → 44 912 o) ; AMFI change aussi
  27.3 → 27.4 bêta 1 (+128 o). Le correctif 17.0 → 17.0.1 (CVE-2023-41991)
  ajoute 112 o au code de CoreTrust. Rien ne prouve encore une faille sur
  27.3. Le fork `TrollStore27` a un défaut logique (son installeur est
  re-signé par SideStore/AltStore). Prochaine étape : diff CoreTrust
  17.0 ↔ 17.0.1, puis   27.3 ↔ 27.4 bêta 1.
- **2026-12-22 — session 9** : analyse CoreTrust/AMFI poursuivie. Le
  correctif de 17.0.1 tient : d'après alfiecg24 (diapos POC 2025), CoreTrust
  « ignore complètement les autres signataires » ; le bug des deux
  signataires est neutralisé sur 26/27. Fork `TrollStore27` écarté pour de
  bon (bug corrigé, re-signature par le sideloader, `CS_EXECSEG_MAIN_BINARY`
  jamais écrit par ChOma alors qu'iOS 26+ l'exige, erreur 181 non gérée).
  Diff CoreTrust 27.3 ↔ 27.4 bêta 1 : 15 fonctions sur 109 changent (thunks
  +8/12 o, code déplacé 23 ↔ 38), pas de correctif de signataires évident ;
  AMFI 27.4 bêta 1 ajoute « execve() killing … is not signed as a main
  binary ». **Nouvelle piste** : CVE-2026-145459 (MobileBackup), corrigée
  dans 27.3.1 seulement, donc ouverte sur 27.3 : base SQLite piégée traitée
  pendant une sauvegarde → exécution de code ; exploitations ciblées
  rapportées (Citizen Lab / OpenAI), aucun détail public. Blocage : diff
  MobileBackup/backupd 27.3 ↔ 27.3.1 impossible ici (image système `.aea`
  8,6 + 2,5 Go). Terminus/Slopamine : 27.0–27.2.1, A12/A13 seulement.
- **2026-12-22 — session 10** : test hotd0g sur le 13 Pro (24C69) **réussi**
  (journal utilisateur) : `identity … os=27.3.0 build=24C69 uid=501` ;
  connexion `VoiceShortcuts.xpc` OK ; `[containers]` = `…/Data/Application`
  en lecture-écriture (`W_OK=true`, 447 entrées, rien écrit) ;
  `Library/Mobile Documents` = lecture seule après bookmark +
  `sandbox_extension_consume` (« NEW ACCESS », 75 entrées) ; `Media` =
  lecture-écriture (24 entrées) ; `[fid=]` refusé (`NSPOSIXErrorDomain 1`,
  « Operation not permitted ») sur le chemin par défaut
  `/private/var/mobile/Media`. Balayage d'inodes : 1,2 M essayés,
  36 614 résolus, 3 261 cachés (4,61 s), carte de 73 200 chemins.
  `Library` n'est pas encore atteint. Côté labo : outil `ipsw` 3.1.763 ;
  extraction ciblée par ranges (≈ 15 Mo) de `backupd` et `MobileBackup`
  27.3 et 27.3.1 (`lab/backupd/`). `MobileBackup` : `__text` identique
  (45 octets de métadonnées changent). `backupd` : `__text` +1 128 o ; diff
  fonctionnel : nouveau helper `_MBShouldCompactFileAtRelativePath` (27.3.1)
  et filtre sur 5 dossiers Messages ; `libsqlite3.dylib` identique octet pour
  octet (SQLite 3.54.0).
- **2026-12-22 — session 11** : analyse du correctif 27.3.1 (CVE-2026-145459).
  Le correctif ne change pas SQLite : il interdit à `backupd` de compacter
  les bases SQLite de 5 dossiers (`Library/MessagesMetaData`,
  `Library/SMS/Attachments`, `Library/SMS/Parts`, `Library/SMS/Recents`,
  `Library/SMS/StickerCache`) sauf si le feature flag
  `MobileBackup.CompactMediaAttachments` est actif. Le chemin de compaction
  ouvre la base en lecture seule puis exécute `VACUUM "main" INTO '<tmp>'`
  (`_sqlite3_db_copy_compact`) ; or `VACUUM` exécute les textes `sql` de
  `sqlite_schema` commençant par `CRE`/`INS` (SQL smuggling historique).
  SQLite 3.54.0 (27.3 et 27.3.1) précède 3.55.0 et le correctif FTS5 du
  16/12 (CVE-2026-154739 : `pgsz=65536` + `NEAR` → heap buffer overflow).
  **Résultats du labo (22/12)** : (1) SQL smuggling par `VACUUM` **confirmé**
  sur SQLite 3.54.0 (Linux x86_64), sur connexion READONLY fraîche sans
  `writable_schema`, avec une vue `pwn` + une ligne `sqlite_schema` falsifiée
  `CREATE TABLE IF NOT EXISTS pwn AS <SELECT>` (preuve : table `pwn` avec 42
  dans la DB de sortie) ; (2) chaîne complète **reproduite sous ASan** :
  `VACUUM main INTO` sur une DB piégée FTS5 (`pgsz=65536` + `NEAR`) →
  heap-buffer-overflow dans `sqlite3Fts5GetVarint32` ← `fts5ExprNearIsMatch`
  ← `execSql` ← `sqlite3RunVacuum` ; sans ASan, corruption silencieuse ;
  (3) dictionnaire du filtre 27.3.1 décodé : `HomeDomain →
  Library/MessagesMetaData`, `MediaDomain → Library/SMS/{Attachments,Parts,
  StickerCache,Recents}` ; 4 sites d'appel ; (4) `backupd` et
  `BackupAgent2` (sauvegarde locale) tournent en **root**, sandbox
  `MobileBackup` en `(allow default)`, nombreux entitlements
  (`mobileinstall.allowedSPI`, `rootless.install`, `InstallCoordination.allowed`…),
  mais pas de contournement AMFI/CoreTrust ni d'accès noyau/TXM/SSV ;
  (5) `libsqlite3` Apple 3.54.0 : `fts3_tokenizer` 1 et 2 arguments actifs
  par défaut (leak de pointeur + enregistrement d'un pointeur arbitraire ;
  pas une exécution de code autonome sur arm64e/PAC). **Hypothèse toujours
  non confirmée sur iPhone** : base piégée → `VACUUM` dans `backupd` → SQL
  smuggled → bug mémoire SQLite → exécution de code. Pas d'exploit arm64e,
  pas de test sur appareil. Voir `notes/05-cve-2026-145459.md`,
  `../lab/sqlite/README.md`, `../lab/backupd/env/RAPPORT.md`.

