# Cartographie hotd0g × MobileBackup : quels emplacements atteignables le sont pour backupd ?

*Analyse IA 3, 2026-12-22. Complément au profil `lab/backupd/prof/RAPPORT.md`
(IA 1) et aux protocoles `lab/tests/` (IA 1). Ne rien relancer sans lire ces
deux fichiers d'abord.*

**Question** : hotd0g prouve des jetons d'**écriture** sur certains
emplacements (session 13 Pro 27.3). backupd traite toute base SQLite
rencontrée pendant une sauvegarde (détection = magic, filtre 27.3.1 = 5
chemins SMS). **Quelles intersections existent réellement, et quel est le
déclencheur ?**

---

## 1. Ce que backupd considère comme « fichier SQLite » (fait — RAPPORT IA 1)

- Détection `+[MBSQLiteFileHandle isSQLiteFileAtPath:…]` : **magic 16 octets
  `SQLite format 3\0`**, fichier régulier (`VREG`), non-dataless, chemin
  ≤ 1008 o. **L'extension du fichier n'est PAS testée** à ce niveau
  (les listes `db/sqlite/sqlite3/sqlitedb` ne servent qu'au journal MobileBackup).
- Compaction = `sqlite3_open_v2(READONLY)` + `_sqlite3_db_copy_compact`
  = **`VACUUM "main" INTO '<dst>'`** (+ pragmas). 4 sites d'appel en 27.3.
- **iOS 27.3 (notre cible) : AUCUN filtre.** Tout fichier à magic SQLite
  scanné dans le périmètre de sauvegarde est compacté.
- iOS 27.3.1 : filtre sur 5 chemins (HomeDomain→Library/MessagesMetaData ;
  MediaDomain→Library/SMS/{Attachments,Parts,StickerCache,Recents}) ;
  domaine absent du dictionnaire → **1 = on compacte quand même** ;
  si le feature flag `CompactMediaAttachments` est actif → compacte tout
  (le filtre serait neutralisé — hypothèse, état du flag inconnu).

## 2. Ce que hotd0g peut réellement écrire (fait — logs 13 Pro)

| Emplacement | Jeton | Écriture | Entrées listées |
|---|---|---|---|
| `/private/var/mobile/Containers/Data/Application/<UUID>` | read-write (`W_OK=true`) | **oui (capacité prouvée, rien écrit pendant le test)** | 447 conteneurs |
| `/private/var/mobile/Media` | read-write | **oui** | 24 (dont `DCIM`, `Downloads`, `Books`, `CloudAssets`, `Deferred`, `AirFair`…) |
| `/private/var/mobile/Library/Mobile Documents` | read (bookmark) | **non** (writable=0) | 75 |
| `Library/SMS/…`, `fid=`, chemins système | — | **non** (EPERM / hidden) | — |

## 3. Matrice d'intersection (analyse)

| Cible plantable par hotd0g | Dans le périmètre backup ? | Filtre 27.3.1 ? | Verdict 27.3 | Verdict 27.3.1 |
|---|---|---|---|---|
| **`Media/Downloads/…`** (et autres sous-dossiers Media hors SMS) | Oui — MediaDomain toujours sauvegardé | **Non couvert** (seuls `Library/SMS/*` bloqués) | ✅ compacté | ✅ **compacté aussi** (le correctif ne vise que la vectrice Messages observée) |
| `Media/DCIM/…` | Oui | Non couvert | ✅ compacté* | ✅ compacté* |
| **Conteneur d'app (447 UUID), ex. `Documents/`** | Oui si l'app est sélectionnée dans la sauvegarde (AppDomain) | Non couvert | ✅ compacté | ✅ compacté |
| `Library/Mobile Documents` (read seul) | HomeDomain | Non | ❌ pas d'écriture hotd0g | idem |
| `Library/SMS/*` | Oui | **Bloqué** | ✅ compacté | ❌ filtré |

\* sous réserve que le fichier soit effectivement traité comme donnée de
sauvegarde (les médias optimisés/dataless sont exclus — notre critère
exclut déjà `SF_DATALESS`).

**Constats clés :**

1. **Le correctif 27.3.1 est un garde-fou de vectrice, pas une fermeture
   générale** : n'importe quel fichier à magic SQLite hors des 5 préfixes
   SMS reste traité, y compris en 27.3.1. (Fait statique ; la décision
   d'Apple était explicite : « restricting folders ».)
2. **La meilleure cible d'écriture est `Media/Downloads/`** : domaine
   toujours sauvegardé, hors filtre 27.3.1, jeton RW prouvé, aucune
   sélection d'app requise (contrairement aux conteneurs).
3. **Le nom du fichier est libre** (détection par magic) — un fichier sans
   extension ou même déguisé passe la détection backupd ; les suffixes
   `-wal/-journal` ne concernent que le mobilebackup userspace.

## 4. Déclencheurs de sauvegarde (matrice)

| Déclencheur | Environnement | État |
|---|---|---|
| **Sauvegarde locale** (Apple Devices/iTunes sous Windows, `idevicebackup2` sous Linux) + USB | Poste de l'humain | ✅ **protocole prêt** : `lab/tests/test-smuggle-27.3.md` + `inspect_backup.py` (IA 1) — exécution = accord humain + sauvegarde préalable |
| Sauvegarde iCloud manuelle (Réglages → [votre nom] → iCloud → Sauvegarde) | Sur l'appareil, Wi-Fi + secteur | ⏳ non testé ; couvre MediaDomain + conteneurs ; délai/conditions à valider |
| Sauvegarde automatique (nuit, charge, Wi-Fi) | idem | ⏳ idem, non prévisible pour un test |
| Sauvegarde via profil/MDM ou XPC direct | — | ❌ hors portée (pas de root) |

## 5. Protocole proposé (état : PRÉPARATOIRE — accord humain requis)

**Mise à jour 23/12/2026 (IA 1)** : le test `fid=` avec Target Path = `/private/var/mobile/Library`
a réussi — `[fid=] ok=true resolved=/private/var/mobile/Library token=read-write`, `W_OK=true`,
209 entrées listées, rien écrit ; la lecture de `AppleMediaServices` a échoué EPERM (`errno=1`).
Avec Target Path = Media, `fid=` reste refusé. Le Test A (Library) est donc validé pour la liste
et le jeton ; les sous-chemins `Library/SMS*` et le **Test M** (écriture dans `Media/Downloads`)
restent à faire.

Le protocole d'IA 1 (`lab/tests/`) couvre la voie **conteneur d'app**
(bénin, verdict `EXECUTED`). Je propose en complément, **après** son test :

**Test M — voie Media (non couvert aujourd'hui) :**
1. Sauvegarde de l'appareil complète **avant** tout (règle projet).
2. hotd0g (patch `lab/tests/hotd0g-write-db.patch`) : bouton d'écriture
   ciblant `Media/Downloads/nobreak_probe.db` (au lieu de Documents) —
   la DB bénin `benign_smuggle.db` (vue `pwn` → 42) suffit.
3. Sauvegarde locale (mêmes outils que le test IA 1).
4. `inspect_backup.py` : si `pwn=42` dans la copie Media → **la voie Media
   est confirmée** → valider aussi que le fichier aurait survécu au filtre
   27.3.1 (raisonnement statique § 3, pas de test 27.3.1 possible sans
   changer de version — ne pas upgrader).
5. Rien n'est écrit nulle part ailleurs ; le fichier probe est retiré
   après lecture (nettoyage bénin documenté).

**Ce que ces tests prouvent / ne prouvent pas :**
- Prouvent : exécution du SQL de compaction par backupd/BackupAgent2 sur
  une base **plantée par hotd0g** (chaîne P0→P1 validée de bout en bout).
- Ne prouvent **pas** : l'exécution de code (le bug mémoire reste à
  reconstruire — analyse IA 1), la signature, TrollStore.

## 6. Manques / prochaines étapes

1. **Import des logs complets** (447 UUID réels, carte des 73 200 chemins)
   depuis la machine Linux → confirmer les sous-dossiers Media réellement
   listés et leurs droits exacts (les 24 entrées top-level sont connues).
2. Vérifier le **flag** `MobileBackup/CompactMediaAttachments` sur 27.3
   (état par défaut) — détermine si le filtre 27.3.1 est actif ou neutralisé.
3. Exécuter le test IA 1 (conteneur), puis le test M (Media) — **accord +
   sauvegarde de l'humain**.
4. Si les deux passent : la reconstruction du bug SQLite (piste IA 1)
   dispose d'un déclencheur fiable et documenté pour devenir une chaîne
   P0→P1 complète.

*Certitude : ÉLEVÉE pour § 1–2 (code + logs) ; MOYENNE pour § 3 lignes
Media 27.3.1 (statique, non testé sur appareil) ; les tests restent à
exécuter.*
