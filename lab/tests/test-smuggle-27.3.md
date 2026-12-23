# Test sûr sur iPhone 13 Pro (iOS 27.3, 24C69) — backupd exécute-t-il le SQL caché dans une DB SQLite ?

Date : 22/12/2026. Périmètre : `lab/tests/`. Statut : **TEST B CONFIRMÉ sur l'iPhone le 23/12/2026** — sauvegarde locale chiffrée faite sur Windows, `inspect_backup.py` a déchiffré et lu le fichier : `VERDICT: EXECUTED`, `OVERALL: SUCCESS` (§ 5.1, § 7.1). Reste : nettoyage (§ 8).

## 1. Ce que ce test prouve — et ce qu'il ne prouve pas

- **Prouve** : sur l'iPhone, quand une sauvegarde passe, `backupd` (iCloud) ou
  `BackupAgent2` (sauvegarde locale, root) reconnaît `benign_smuggle.db` comme SQLite,
  la compacte avec `VACUUM ... INTO`, et **exécute le SQL caché dans `sqlite_schema`**
  (`CREATE TABLE IF NOT EXISTS pwn AS SELECT 42 AS v`). La copie compactée rangée
  dans la sauvegarde contient alors une table `pwn` avec la valeur `42`, en plus de
  la vue `pwn` d'origine.
- **Ne prouve pas** : une exécution de code arbitraire. Le fichier ne contient
  **aucune** table FTS5 ni contenu déclenchant un bug mémoire ; le SQL caché fait
  seulement `SELECT 42`. Ce n'est pas non plus une preuve du lien avec
  CVE-2026-145459 ni un TrollStore.
- C'est la validation sur appareil du primitif déjà reproduit au labo sur
  SQLite 3.54.0 (voir `lab/sqlite/README.md` et `lab/README.md`).

## 2. Sécurité du fichier de test

`benign_smuggle.db` (28 672 octets, sha256
`d6b00a42790af5ebd65910669d36f43e343b44e22793db575043a99a3f7e16ce`) contient :

| Objet | Rôle |
|---|---|
| table `victim(x)` (1 ligne) | table ordinaire |
| table `junk(x)` vide | a eu 4 lignes de 3 800 octets supprimées → 4 pages libres sur 7 (`freelist ratio` = 0,571) |
| vue `pwn` (`SELECT 1 AS z`) | pour que le chargement du schéma accepte la ligne falsifiée |
| ligne falsifiée `sqlite_schema` : `type='table'`, `name=tbl_name='pwn'`, `rootpage=2`, `sql='CREATE TABLE IF NOT EXISTS pwn AS SELECT 42 AS v'` | le SQL « smuggled » exécuté par VACUUM |

- Aucune table FTS5, aucun contenu mémoire-corruptif, aucun crash attendu.
- `backupd` ouvre la source en **lecture seule** (`sqlite3_open_v2(..., READONLY)`) et
  travaille sur une copie temporaire : **le fichier vivant dans le conteneur n'est
  pas modifié**.
- Le ratio 0,571 > 0,30 dépasse le seuil du chemin iCloud (`MBCKFile` :
  `SQLiteSpaceSavingsThreshold`, constante `0.3`) ; le chemin local
  (`MBDriveBackupEngine`) compacte tous les fichiers SQLite. Le test couvre donc
  les deux chemins.

## 3. Prérequis

- iPhone 13 Pro sur **iOS 27.3 (24C69)**. Ne pas installer 27.3.1 ni 27.4 bêta.
- hotd0g installé (xtool-beta, compte gratuit) et son code source sur le PC
  (`https://github.com/lostfnm/hotd0g`, ou la copie locale utilisée pour le build).
- Un câble USB + l'un des deux :
  - **Windows** : Apple Devices (Microsoft Store) ou iTunes ;
  - **Linux** : `libimobiledevice-utils` (`idevicepair`, `ideviceinfo`, `idevicebackup2`).
- De l'espace disque pour une sauvegarde locale (de plusieurs Go à la taille de
  l'iPhone) et du temps : la première sauvegarde locale est longue.
- `python3` sur le PC pour `inspect_backup.py`.

## 4. Étape 1 — patcher et réinstaller hotd0g

Le bouton manque dans hotd0g : le shim ne contient que `hd_read`. Le patch (voir
`patch-hotd0g.md`, détails dans `patch_hotd0g.py` et `hotd0g-write-db.patch`)
ajoute `hd_write()` et deux boutons dans l'écran « hotd0g » :

- `Write benign_smuggle.db to Documents` : écrit la DB (embarquée en base64 dans
  l'app) dans le dossier `Documents` du conteneur de hotd0g lui-même — toujours
  accessible en écriture par l'app, sans jeton sandbox ;
- `Delete benign_smuggle.db` : supprime ce fichier.

Depuis `lab/tests/` :

```sh
python3 patch_hotd0g.py /chemin/vers/hotd0g        # racine du dépôt, dossier poc/ ou poc/hotd0g/
```

ou, depuis la racine du dépôt hotd0g :

```sh
patch -p1 < /chemin/vers/lab/tests/hotd0g-write-db.patch
```

Puis reconstruire/réinstaller :

```sh
xtool-beta dev run --scheme hotd0g
```

> Le patch modifie le code de hotd0g (GPL-3.0) ; il ne touche à rien sur
> l'iPhone en dehors de l'app. Les originaux sont sauvegardés en
> `*.pre-smuggle-test.bak` par `patch_hotd0g.py`. Une IPA non signée précompilée
> (workflow GitHub Actions `xcode-27`) est disponible : voir `patch-hotd0g.md` ;
> `xtool-beta install hotd0g-smuggle-unsigned.ipa` la signe avec le compte Apple
> connecté et l'installe.

## 5. Étape 2 — écrire la DB sur l'iPhone

1. Ouvrir hotd0g.
2. Section **Test SQLite (VACUUM smuggling)** → **Write benign_smuggle.db to Documents**.
3. Vérifier le journal (section **Log**) :

```
test db: write ok=True errno=0 bytes=28672
test db: path=/private/var/mobile/Containers/Data/Application/<UUID>/Documents/benign_smuggle.db
test db: exists=True size=28672 writable=True
```

Nom du bundle observé sur l'iPhone le 23/12/2026 (bouton **Show app identity**) :
`com.example.hotd0g.KDYTF6D24S` (suffixe = Team ID du compte gratuit utilisé par
xtool-beta). Dans la sauvegarde, le fichier correspondant sera dans le domaine
`AppDomain-com.example.hotd0g.KDYTF6D24S`, chemin relatif
`Documents/benign_smuggle.db`.

### 5.1 Résultat observé le 23/12/2026 (IPA patchée installée)

L'IPA `hotd0g-smuggle-unsigned.ipa`, signée et installée avec `xtool-beta`, tourne
sur l'iPhone (bundle `com.example.hotd0g.KDYTF6D24S`, `os=27.3.0 build=24C69
uid=501`). Bouton **Write benign_smuggle.db to Documents** :

```
test db: write ok=true errno=0 bytes=28672
test db: path=/var/mobile/Containers/Data/Application/4CB4A388-266C-4956-A537-65B5544335C7/Documents/benign_smuggle.db
test db: exists=true size=28672 writable=true
test db: removed /var/mobile/Containers/Data/Application/4CB4A388-266C-4956-A537-65B5544335C7/Documents/benign_smuggle.db
```

Écriture OK (28 672 octets = taille de `benign_smuggle.db`). Le bouton **Delete**
a supprimé ce premier fichier ; la DB a ensuite été réécrite (même sortie
`write ok=true errno=0 bytes=28672`) et laissée en place pour la sauvegarde.
Résultat des étapes 3–4 : voir § 7.1.

## 6. Étape 3 — lancer une sauvegarde locale

Une sauvegarde locale (pas iCloud) est utilisée car on peut l'inspecter sur le PC.

### Attention — sauvegardes existantes (à lire avant de décocher)

- **Sauvegardes iCloud** : ce test ne les touche pas. La case « Chiffrer la
  sauvegarde locale » ne concerne que les sauvegardes vers un ordinateur ; les
  sauvegardes iCloud restent chiffrées et inchangées.
- **Sauvegarde locale chiffrée sur ce PC** : une sauvegarde locale est unique par
  iPhone et par ordinateur ; une nouvelle sauvegarde remplace la précédente
  (Apple : « archivez-la pour que les sauvegardes suivantes ne la remplacent
  pas »). Décocher la case change aussi le réglage de l'iPhone : les sauvegardes
  locales suivantes ne seront plus chiffrées tant que la case n'est pas recochée.
- **Pour garder une sauvegarde locale chiffrée** : avant de décocher, dans Apple
  Devices/iTunes → **Gérer les sauvegardes** → clic droit sur la sauvegarde →
  **Archiver** (ou copier tout le dossier `<UDID>` du dossier Backup sur un
  autre disque ; prévoir l'espace disque). Après le test, recocher « Chiffrer la
  sauvegarde locale » avec le même mot de passe, puis supprimer la sauvegarde de
  test.
- **Variante sans décocher (chiffrement conservé)** : faire la sauvegarde locale
  chiffrée comme d'habitude, puis lancer `inspect_backup.py` : il détecte la
  sauvegarde chiffrée, demande le mot de passe (saisie masquée, non stockée) et
  déchiffre `Manifest.db` et le seul fichier `benign_smuggle.db` (paquet Python
  `iphone-backup-decrypt`, voir § 7).

- **Durée et taille** : un iPhone Lightning est en USB 2.0 ; une sauvegarde
  locale complète va à ~15–35 Mo/s, soit 3–10 h pour 400 Go de données. Vérifier
  l'espace libre avant (`df -h ~/sauvegarde`). Une sauvegarde locale n'a pas
  d'option pour exclure les photos ; en revanche, les données déjà synchronisées
  dans iCloud (dont **Photos iCloud** si « Synchroniser cet iPhone » est activé)
  ne sont pas incluses : la sauvegarde est alors beaucoup plus petite.

### Option A — Windows (Apple Devices ou iTunes)

1. Brancher l'iPhone en USB, le déverrouiller, accepter **Faire confiance**.
2. Apple Devices (ou iTunes) → sélectionner l'iPhone → **Général** → **Sauvegardes**.
3. **Chiffrer la sauvegarde locale** peut rester coché : c'est le cas qui a été
   testé le 23/12/2026 sur Windows (§ 7.1). Le script demande alors le mot de
   passe de sauvegarde et déchiffre `Manifest.db` et le fichier de test (§ 7).
   Le décochage n'est plus nécessaire ; une sauvegarde non chiffrée marche aussi.
4. Cliquer **Sauvegarder maintenant** (sauvegarde locale sur ce PC). Attendre la fin
   sans débrancher. Ne pas cliquer sur Restaurer / Mettre à jour / Synchroniser.
5. Dossier de sauvegarde (contient `Manifest.db`, `Info.plist`, `Status.plist` et
   des dossiers `00`…`ff`) :
   - Apple Devices / iTunes (Microsoft Store) : `%USERPROFILE%\Apple\MobileSync\Backup\<UDID>`
   - iTunes (version Apple) : `%APPDATA%\Apple Computer\MobileSync\Backup\<UDID>`

   PowerShell pour les lister :

   ```powershell
   Get-ChildItem "$env:USERPROFILE\Apple\MobileSync\Backup","$env:APPDATA\Apple Computer\MobileSync\Backup" `
     -ErrorAction SilentlyContinue | Select-Object FullName, LastWriteTime
   ```

   Prendre le dossier `<UDID>` le plus récent qui contient `Manifest.db`.

### Option B — Linux (libimobiledevice)

```sh
sudo apt install libimobiledevice-utils          # si idevicebackup2 manque
idevicepair pair                                 # accepter « Faire confiance » sur l'iPhone
ideviceinfo -k DeviceName                        # vérifie que l'iPhone répond
mkdir -p ~/ios-backup
idevicebackup2 backup --full ~/ios-backup        # première sauvegarde : peut être longue
# dossier obtenu : ~/ios-backup/<UDID>/Manifest.db
```

- Si la sauvegarde est chiffrée, rien à changer : `idevicebackup2` écrit
  « Backup will be encrypted. » et `inspect_backup.py` la lit avec le mot de
  passe (§ 7). Pour désactiver le chiffrement : `idevicebackup2 -i encryption off`.
- Si `idevicebackup2` ne reconnaît pas iOS 27, utiliser l'option A.

## 7. Étape 4 — inspecter la sauvegarde

```sh
# Linux
python3 lab/tests/inspect_backup.py ~/ios-backup/<UDID>

# Windows (PowerShell / cmd)
py -3 lab\tests\inspect_backup.py "C:\Users\<moi>\Apple\MobileSync\Backup\<UDID>"
```

Le script cherche dans `Manifest.db` les lignes dont `relativePath` contient
`benign_smuggle.db`, lit le fichier haché `<fileID[0:2]>/<fileID>` et l'ouvre avec
SQLite (`PRAGMA writable_schema=ON`, nécessaire car la copie compactée contient à
la fois une table `pwn` et une vue `pwn`).

### Sauvegarde chiffrée

Le script lit aussi les sauvegardes chiffrées : si `Manifest.db` n'est pas du
SQLite en clair, il demande le mot de passe de sauvegarde (saisie masquée, non
stockée ; ou variable d'environnement `NB_BACKUP_PASSWORD`), déchiffre
`Manifest.db` et le seul fichier `benign_smuggle.db`, puis fait les mêmes
contrôles. Il faut le paquet Python `iphone-backup-decrypt` (Python ≥ 3.9) :

```sh
python3 -m venv ~/.venv-backup
~/.venv-backup/bin/pip install iphone-backup-decrypt
~/.venv-backup/bin/python lab/tests/inspect_backup.py ~/sauvegarde/<UDID>
```

Rien n'est modifié dans la sauvegarde ni sur l'iPhone. Sur Windows, `py` remplace
`python3` et le Python du venv est
`%USERPROFILE%\.venv-backup\Scripts\python.exe`. **Testé le 23/12/2026 sur une
vraie sauvegarde iOS 27.3 chiffrée (§ 7.1).**

### Résultat attendu (succès)

```
Manifest rows matching 'benign_smuggle.db': 1
domain       : AppDomain-com.example.hotd0g.KDYTF6D24S
relativePath : Documents/benign_smuggle.db
flags        : 1   fileID: ...
backup file  : .../xx/<fileID>  (taille variable)
sha256       : ...   (différent du sha256 d'origine)
schema       :
    table victim   rootpage=2    CREATE TABLE victim(x)
    table junk     rootpage=3    CREATE TABLE junk(x)
    table pwn      rootpage=...  CREATE TABLE pwn(v)
    view  pwn      rootpage=0    CREATE VIEW pwn AS SELECT 1 AS z
SELECT v FROM pwn -> [42, 1]
VERDICT: EXECUTED - backupd/BackupAgent2 compacted this DB with VACUUM
         and executed the SQL hidden in sqlite_schema:
         CREATE TABLE IF NOT EXISTS pwn AS SELECT 42 AS v
OVERALL: SUCCESS - SQL smuggling via VACUUM is confirmed on this device.
```

La valeur `42` vient du `SELECT 42` caché ; la valeur `1` vient de la copie de la
vue `pwn` d'origine. Code de sortie 0. (La copie produite par backupd est en mode
WAL et sa taille diffère de celle du labo ; sans importance.)

### Autres sorties possibles

| Sortie | Signification | À faire |
|---|---|---|
| `VERDICT: ORIGINAL` + sha256 = `d6b00a42…` | le fichier est dans la sauvegarde mais **tel quel** : pas de compaction SQLite sur ce chemin | transmettre la sortie ; vérifier que la sauvegarde a bien eu lieu après l'écriture ; on analysera (chemin iCloud à tester ensuite) |
| `VERDICT: OTHER` | fichier différent de l'original mais pas de table `pwn` avec 42 | transmettre les lignes `schema` |
| `NO ROW FOUND` | fichier absent de `Manifest.db` | vérifier le journal de l'étape 2, le dossier de sauvegarde, et que la sauvegarde est postérieure à l'écriture |
| `ERROR: Manifest.db is not a plain SQLite file: this backup is ENCRYPTED` + commandes d'installation | sauvegarde chiffrée sans le paquet `iphone-backup-decrypt` | installer le paquet dans un venv (§ 7) et relancer avec ce Python |
| `ERROR: wrong backup password` | mot de passe de sauvegarde incorrect | relancer et ressaisir le mot de passe |
| `data file not found` | sauvegarde incomplète | refaire la sauvegarde |
| `decrypt failed: …` | fichier présent mais déchiffrement impossible | transmettre le message complet |

### 7.1 Résultat observé le 23/12/2026 — Test B réussi (sauvegarde chiffrée, Windows)

Sauvegarde locale **chiffrée** de l'iPhone 13 Pro (iOS 27.3, 24C69), faite avec
Apple Devices sur Windows ; `inspect_backup.py` lancé sur le dossier `<UDID>`
avec le Python du venv `iphone-backup-decrypt`. Sortie (mot de passe non affiché
ni stocké ; nom d'utilisateur, UDID et chemins locaux retirés) :

```
Manifest.db is not a plain SQLite file: this backup is ENCRYPTED.
Decrypting Manifest.db and the matching file(s) with the backup password.
Backup password:
Manifest rows matching 'benign_smuggle.db': 1
========================================================================
domain       : AppDomain-com.example.hotd0g.KDYTF6D24S
relativePath : Documents/benign_smuggle.db
flags        : 1   fileID: d783f32ad356a8e914cb393e5b087653c77e33a4   metadata_blob=601 B
backup file  : <dossier>\d7\d783f32ad356a8e914cb393e5b087653c77e33a4  (16384 bytes after decryption)
sha256       : 663210142eb04412a0b7cc2add46bd4e5317b8b74131d5065533e56daf99af46
schema       :
    table victim   rootpage=2    CREATE TABLE victim(x)
    table junk     rootpage=3    CREATE TABLE junk(x)
    table pwn      rootpage=4    CREATE TABLE pwn(v)
    view  pwn      rootpage=0    CREATE VIEW pwn AS SELECT 1 AS z
SELECT v FROM pwn -> [42, 1]
VERDICT: EXECUTED - backupd/BackupAgent2 compacted this DB with VACUUM
         and executed the SQL hidden in sqlite_schema:
         CREATE TABLE IF NOT EXISTS pwn AS SELECT 42 AS v
========================================================================
OVERALL: SUCCESS - SQL smuggling via VACUUM is confirmed on this device.
```

Code de sortie 0. (Le script utilisé sur le PC a aussi affiché une ligne
`INFO: decrypted 16384 bytes … iOS claimed 28672 bytes` ; la version de `main`
affiche la même taille sur la ligne `backup file … (16384 bytes after decryption)`.)

Faits observés :

- La sauvegarde locale **chiffrée** (iOS 27.3) est lisible par le script avec le
  mot de passe : `Manifest.db` déchiffré, 1 ligne trouvée, fichier déchiffré.
- La copie de `Documents/benign_smuggle.db` dans la sauvegarde n'est pas
  l'original : sha256 `66321014…` (original `d6b00a42…`). Elle contient la table
  `pwn(v)` (rootpage 4) avec la valeur `42` **et** la vue `pwn` d'origine :
  `SELECT v FROM pwn -> [42, 1]`.
- Donc, sur cet iPhone en 27.3, pendant une sauvegarde locale, le traitement
  SQLite de la sauvegarde (backupd/BackupAgent2, root) a compacté la DB avec
  `VACUUM` et **exécuté le SQL caché** `CREATE TABLE IF NOT EXISTS pwn AS SELECT
  42 AS v`. C'est le Test B : **succès**.
- Taille de la copie déchiffrée : **16 384 octets** (4 pages : schéma, `victim`,
  `junk`, `pwn`), alors que la taille annoncée par les métadonnées iOS est
  28 672 octets (7 pages). L'original faisait 28 672 octets avec 4 pages
  libres ; après `VACUUM` il ne reste que 4 pages. Hypothèse (non vérifiée) :
  la taille des métadonnées a été relevée avant ou au moment de la compaction.
  Sans effet sur le verdict : la copie s'ouvre et contient `42`.

Ce que cela prouve / ne prouve pas :

- **Prouve** : l'exécution du SQL caché dans une DB SQLite de `Documents` d'une
  app par le chemin de sauvegarde locale sur iOS 27.3 — le primitif « SQL
  smuggling » est atteint sur l'appareil, avec une sauvegarde chiffrée.
- **Ne prouve pas** : l'exécution de code (pas de bug mémoire dans ce test),
  une élévation de privilèges (la DB est dans le conteneur de l'app, et le SQL
  tourne dans le processus de sauvegarde), ni que CVE-2026-145459 utilisait
  cette technique. Le chemin reste à transformer en primitif arm64e (voir
  `agents/sqlite-stronger/RAPPORT.md`).

## 8. Étape 5 — nettoyage (à faire)

1. Dans hotd0g : **Delete benign_smuggle.db** (la DB est encore dans `Documents`).
2. Optionnel : restaurer hotd0g d'origine (fichiers `*.pre-smuggle-test.bak`, ou
   `patch -R -p1 < hotd0g-write-db.patch` depuis la racine du dépôt) puis
   `xtool-beta dev run --scheme hotd0g`.
3. Le dossier de sauvegarde sur le PC (~400 Go, données personnelles) peut être
   supprimé maintenant que le résultat est consigné.
   **Ne pas restaurer cette sauvegarde sur l'iPhone** : la copie compactée contient
   une table et une vue homonymes `pwn` (schéma invalide pour une ouverture
   normale) ; la DB vivante sur l'iPhone, elle, reste intacte et valide.

## 9. Risques et limites

- Pas d'exécution de code, pas de corruption mémoire, pas de crash attendu : le
  pire cas est une erreur de sauvegarde de la copie temporaire.
- Test sur appareil : **fait le 23/12/2026** — IPA patchée, DB écrite dans
  `Documents`, sauvegarde locale chiffrée (Windows), inspection : `VERDICT:
  EXECUTED` (§ 7.1). L'inspection d'une vraie sauvegarde chiffrée iOS 27.3 est
  donc validée. Le test ne prouve pas l'exécution de code.
- Garder l'iPhone en 27.3 ; ne pas installer 27.3.1 (qui exclut justement les
  dossiers Messages, mais pas les conteneurs d'apps : le test y fonctionnerait
  aussi d'après le binaire).
