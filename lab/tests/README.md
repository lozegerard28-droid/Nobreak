# lab/tests — protocoles de validation sur appareil (sans corruption mémoire)

Date : 22/12/2026. Périmètre : `lab/tests/` uniquement.

Ces fichiers préparent deux essais **sûrs** à faire par l'utilisateur sur son
iPhone 13 Pro (iOS 27.3, 24C69). État au 23/12/2026 : **Test B réussi** — IPA patchée
sur l'iPhone, DB écrite dans `Documents`, sauvegarde locale chiffrée faite sur
Nettoyage fait
(bouton Delete pressé) ; la sauvegarde du PC peut être supprimée quand on veut
(preuve archivée : hachages + schéma dans le dépôt).
**Test `Library` via `fid=` (23/12/2026)** : avec **Target Path = `/private/var/mobile/Library`**,
`[fid=] ok=true resolved=/private/var/mobile/Library token=read-write`, `W_OK=true`,
**209 entrées listées** ; lecture de `AppleMediaServices` refusée (`errno=1`) ; rien écrit.
Le 1er essai (Target Path resté à la valeur par défaut `/private/var/mobile/media`,
confirmée par l'humain) avait été refusé (`NSPOSIXErrorDomain 1`) — refus sur **Media**,
pas sur Library.

## 1. Test principal — backupd exécute-t-il le SQL caché dans une DB SQLite ?

→ **`test-smuggle-27.3.md`**

- DB de test : `benign_smuggle.db` (28 672 o, sha256
  `d6b00a42790af5ebd65910669d36f43e343b44e22793db575043a99a3f7e16ce`),
  reconstruisible avec `make_benign_db.sh`.
  Contenu : vue `pwn`, vue + ligne falsifiée `sqlite_schema`
  (`CREATE TABLE IF NOT EXISTS pwn AS SELECT 42 AS v`), table `junk` vidée
  (4 pages libres / 7, ratio 0,571 > seuil iCloud 0,30). **Aucune FTS5, aucun
  contenu mémoire-corruptif.**
- Outil : `patch_hotd0g.py` (+ `hotd0g-write-db.patch`, `benign_smuggle.b64`,
  `patch-hotd0g.md`) ajoute à hotd0g un bouton qui écrit la DB dans le
  `Documents` de l'app ; puis sauvegarde locale (Apple Devices/iTunes sur
  Windows, ou `idevicebackup2` sur Linux) ; puis
  `inspect_backup.py <dossier_backup>`.
- Succès attendu : la copie du fichier dans la sauvegarde contient la table
  `pwn` avec la valeur `42` → backupd/BackupAgent2 a lancé `VACUUM` et exécuté
  le SQL caché. Sortie du script : `VERDICT: EXECUTED` / `OVERALL: SUCCESS`,
  code 0.
- Ce que ça ne prouve pas : l'exécution de code (pas de bug mémoire ici), le
  lien avec CVE-2026-145459, ni TrollStore.
- **Résultat du 23/12/2026 : TEST B RÉUSSI.** IPA patchée signée et installée
  avec `xtool-beta` (bundle `com.example.hotd0g.KDYTF6D24S`) ; DB réécrite dans
  `Documents` (`write ok=true errno=0 bytes=28672`) ; sauvegarde locale
  **chiffrée** faite sur Windows (Apple Devices) ; `inspect_backup.py` lancé avec
  le mot de passe : `Manifest rows matching 'benign_smuggle.db': 1`,
  `SELECT v FROM pwn -> [42, 1]`, `VERDICT: EXECUTED`,
  `OVERALL: SUCCESS - SQL smuggling via VACUUM is confirmed on this device.`
  Détails et sortie : `test-smuggle-27.3.md` § 7.1. Reste le nettoyage (§ 8).

## 2. Mini-test hotd0g — `Library` via `fid=`

→ **`test-hotdog-library.md`**

Champ **Target Path** = `/private/var/mobile/Library`, bouton
**Reach via fid= (Library inode)**, puis `SMS` et `SMS/Attachments` si ça passe.
À tester avec l'app hotd0g déjà installée (pas besoin du patch).
**État au 23/12/2026** : **succès** avec Target Path = `/private/var/mobile/Library`
(`ok=true`, jeton `read-write`, `W_OK=true`, 209 entrées listées, rien écrit ;
lecture de `AppleMediaServices` refusée EPERM). Le 1er essai (Target Path = Media)
était le refus `NSPOSIXErrorDomain 1`. À suivre si accord : `Library/SMS`,
`Library/SMS/Attachments`, `Library/MessagesMetaData` (lecture seule).

## 3. Test C — fuite de pointeur (C1) et crash du service de sauvegarde (C2)

→ **`../../agents/test-c/protocole.md`**

- **C1 (bénin)** : `testc_leak.db` (28 672 o, sha256 `37e45fb9…`) fait écrire
  `hex(fts3_tokenizer('simple'))` dans la copie compactée par la sauvegarde ;
  but : obtenir l'adresse de base de `libsqlite3` (slide du cache partagé).
- **C2 (oracle de crash)** : `testc_crash_rtree.db` (20 480 o, sha256
  `76b72496…`) fait échouer la sauvegarde et peut crasher BackupAgent2 (pas de
  risque noyau connu) ; à faire après C1 seulement.
- **Accord du propriétaire (23/12/2026)** : C1 et C2 acceptés (« d'accord tant
  qu'il n'y a pas de risque pour mon téléphone ») ; Delete de `benign_smuggle.db`
  fait le 23/12 ; sauvegarde PC du Test B conservée volontairement.
- **Résultat (24/12/2026)** : C1 exécuté sur l'appareil — le SQL caché s'exécute
  (table `pwn` créée, base compactée 16 384 o) mais la valeur est vide :
  `fts3_tokenizer` a rendu NULL dans BackupAgent2, pas de fuite. C2 non exécuté.
  Détail : `agents/test-c/protocole.md` §9.1.
- Build : patchs prêts `agents/test-c/hotd0g-testc1.patch` (C1) et
  `hotd0g-testc2.patch` (C2) à appliquer sur hotd0g `7419636` (`patch -p1`), puis
  `cd poc && xtool-beta dev run --scheme hotd0g`.
- **État : non exécuté sur l'appareil.**

## Fichiers

| Fichier | Rôle |
|---|---|
| `benign_smuggle.db` | DB SQLite de test (bénigne), sha256 `d6b00a42…` |
| `benign_smuggle.b64` | même DB en base64 (largeur 96), embarquée par le patch |
| `make_benign_db.sh` | reconstruit `benign_smuggle.db` à l'identique (SQLite 3.54.0) |
| `patch_hotd0g.py` | applique le patch hotd0g (3 fichiers, idempotent) à un checkout |
| `hotd0g-write-db.patch` | diff unifié `a/poc/hotd0g/...` → `b/poc/hotd0g/...` |
| `patch-hotd0g.md` | détail du patch, application, retour arrière |
| `inspect_backup.py` | inspecte une sauvegarde locale (non chiffrée ou chiffrée, mot de passe demandé) et rend le verdict |
| `test-smuggle-27.3.md` | protocole complet du test principal |
| `test-hotdog-library.md` | protocole du mini-test Library |

## Vérifications faites sur Linux (résumé)

- `make_benign_db.sh` → sha256 identique à `benign_smuggle.db` ; `page_count=7`,
  `freelist_count=4`.
- `/tmp/sqlite/sim run benign_smuggle.db out.db` (SQLite 3.54.0, connexion
  READONLY fraîche, sans `writable_schema`) : `rc=0` ; la sortie contient
  `table pwn(v)` avec les lignes `42` et `1`, et la vue `pwn` (lecture avec
  `PRAGMA writable_schema=ON` ; une ouverture normale échoue sur
  « malformed database schema (pwn) - table pwn already exists »).
- `patch_hotd0g.py` sur une copie de `research/upstream/hotd0g` : 3 fichiers
  patchés, 2e passage sans effet ; `hotd0g-write-db.patch` régénéré avec
  en-têtes `a/`/`b/`.
- `inspect_backup.py` sur fausses sauvegardes non chiffrées : sortie compactée →
  `EXECUTED` (code 0) ; fichier original → `ORIGINAL` (code 1) ; fichier absent →
  `NO ROW FOUND` (code 1).
- `inspect_backup.py` sur 4 fausses sauvegardes **chiffrées** (fixture synthétique
  AES + keybag, paquet `iphone-backup-decrypt` installé dans un venv) :
  `EXECUTED` (code 0) et `ORIGINAL` (code 1) avec le bon mot de passe (variable
  `NB_BACKUP_PASSWORD` ou invite) ; mauvais mot de passe → `ERROR: wrong backup
  password` (code 2) ; paquet absent → message d'installation (code 2).
- **Validé sur une vraie sauvegarde iOS 27.3 chiffrée le 23/12/2026** (Windows,
  Apple Devices, venv `iphone-backup-decrypt`) : `EXECUTED`, code 0
  (`test-smuggle-27.3.md` § 7.1).
- **Non fait ici** : compilation du hotd0g patché (pas de macOS/xtool dans la
  VM) et exécution sur l'iPhone (nécessite l'appareil et le PC de l'utilisateur).

## Contraintes

- Rester en iOS 27.3 (24C69) ; ne pas installer 27.3.1 ni 27.4 bêta.
- Ne pas restaurer la sauvegarde de test sur l'iPhone.
