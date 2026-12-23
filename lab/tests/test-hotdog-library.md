# Mini-test hotd0g — atteindre `/private/var/mobile/Library` via `fid=`

Date : 22/12/2026. Périmètre : `lab/tests/`. Aucune modification d'app ni de
fichier n'est nécessaire ; on utilise l'app hotd0g déjà installée.

## Contexte déjà acquis (journal du 22/12, 24C69)

- `Connect to VoiceShortcuts.xpc` : `connect: ok=true control=0 shortcuts`.
- `Reach app containers` et `Reach via Photos (Media)` : `ok=true`,
  `token=read-write`, `W_OK=true`, listing OK (rien n'est écrit par l'app).
- `Reach via fid= (Library inode)` testé avec le champ **Target Path** resté à sa
  valeur par défaut `/private/var/mobile/Media` : `[fid=] ok=false`, erreur
  `NSPOSIXErrorDomain 1 … Operation not permitted` (5 essais).
- `grant /private/var/mobile/Library/Mobile Documents` : lecture seule
  (`token=read`, 75 entrées, `NEW ACCESS`).
- `inode sweep` : 3 851 chemins résolus sous `user Library`, dont 2 518 cachés
  (inaccessibles à `lstat`). Le chemin `/private/var/mobile/Library` est donc
  probablement déjà dans la carte d'inodes construite par le sweep.

## Résultat du 23/12/2026 — 1er essai (Target Path = Media, refus)

```
[fid=] ok=false resolved=? token=none
[fid=] not reached: NSPOSIXErrorDomain 1 The operation couldn’t be completed. Operation not permitted
```

- C'est le même refus que pour Media : `resolveBookmarkData` sur l'item
  `fid=<inode>` du fournisseur LocalStorage ne renvoie aucun jeton
  (`NSPOSIXErrorDomain 1`, EPERM). L'inode a bien été trouvé (sinon le journal
  afficherait `the sweep never named this path…`).
- Le journal n'affiche pas le champ Target Path. Le 2e essai du 23/12 (ci-dessous)
  montre que le champ était resté à la valeur par défaut `/private/var/mobile/Media`.

## Résultat du 23/12/2026 — 2e essai (Target Path = /private/var/mobile/Library) : SUCCÈS

Lignes relevées (hotd0g patchée, 13 Pro, 27.3 / 24C69, uid=501) :

```
connect: ok=true control=0 shortcuts
[containers] ok=true resolved=…/AppGroup/…/File Provider Storage/../../../../Data/Application token=read-write
[containers] W_OK=true (token class 'read-write') — write capability proven, nothing written
[containers] listed 447 entries
grant /private/var/mobile/Library/Mobile Documents
  AFTER  readable=1 writable=0 listable=1 entries=75
[photos] not reached: path must be under /private/var/mobile/Media or /private/var/mobile/Containers
[fid=] ok=true resolved=/private/var/mobile/Library token=read-write
[fid=] W_OK=true (token class 'read-write') — write capability proven, nothing written
[fid=] listed 209 entries
    d Accessibility
    d Accounts
    d AddressBook
    ...
inode sweep: 1200000 tried, 9819 resolved, 3261 hidden, 3.32s
   app extensions                   total 3946  hidden 677
   user Library                     total 3851  hidden 2518
   other apps' data containers      total 1635  hidden 2
   app groups                       total 276  hidden 43
   other                            total 111  hidden 21
inode map: 19610 paths
[fid=] read AppleMediaServices failed: errno=1
test db: write ok=true errno=0 bytes=28672
… Documents/benign_smuggle.db … removed
```

- **`/private/var/mobile/Library` est atteint** : `ok=true`, `resolved=/private/var/mobile/Library`,
  jeton **`read-write`**, `W_OK=true`, **209 entrées listées**. Rien n'a été écrit.
- La ligne `[photos] not reached: path must be under /private/var/mobile/Media or
  /private/var/mobile/Containers` confirme que le champ Target Path contenait bien
  `/private/var/mobile/Library` dans cet essai (et `Media` dans l'essai précédent).
- **Limite** : la lecture du premier fichier testé, `Library/AppleMediaServices`, a échoué
  avec `errno=1` (EPERM). Le jeton ne garantit donc pas la lecture de tous les enfants de
  `Library` ; seuls la liste (209 entrées) et `W_OK` sont prouvés. Les sous-chemins `SMS`,
  `SMS/Attachments` et `MessagesMetaData` n'ont pas encore été testés.
- Le sweep dans cet essai donne 9 819 chemins résolus (dont 3 851 sous user Library, 2 518
  cachés) et 19 610 chemins dans la carte (la catégorie Media n'apparaît pas, le Target Path
  étant Library).
- Le `test db` (28 672 o) a été écrit puis supprimé dans `Documents/` de hotd0g, comme les
  autres essais.

## Ce que fait le bouton `fid=`

`hd_fid_grant(path)` (dans `Hotd0gShim.m`) :
1. cherche l'inode de `path` dans la carte du sweep (`BuildInoMap`) ;
2. sinon tente `lstat(path)`, puis une marche d'ancêtre en ancêtre via
   `GrantFid()` ;
3. appelle `resolveBookmarkData` sur un item `fid=<inode>` du fournisseur
   `com.apple.FileProvider.LocalStorage` ;
4. consomme le jeton de sandbox et renvoie `ok`, `resolved`, `tokenClass`,
   `writable`, `entries`.

## Mode opératoire

1. Ouvrir hotd0g. Ne pas changer encore le champ **Target Path**.
2. Appuyer sur **Connect to VoiceShortcuts.xpc** ; attendre
   `connect: ok=true …` (sinon réessayer une fois).
3. Dans **Target Path**, remplacer la valeur par :

   ```
   /private/var/mobile/Library
   ```

4. Appuyer sur **Reach via fid= (Library inode)**. Attendre la fin du traitement
   (quelques secondes ; le sweep/marche d'inodes peut prendre du temps). Ne pas
   appuyer plusieurs fois de suite.
5. Relever dans **Log** toutes les lignes qui commencent par `[fid=]` (et
   `grant`/`BEFORE`/`AFTER` s'il y en a).
6. Si `ok=true`, refaire l'essai avec, dans l'ordre :
   - `/private/var/mobile/Library/SMS`
   - `/private/var/mobile/Library/SMS/Attachments`
   - `/private/var/mobile/Library/MessagesMetaData`

   (modifier **Target Path** puis appuyer de nouveau sur **Reach via fid=**).
7. Vérifier que l'app fonctionne toujours : appuyer sur
   **Reach app containers (other apps' data)** ; attendre `[containers] ok=true …`.

## Ce qu'il faut noter et transmettre

Pour chaque chemin testé, copier les lignes exactes, par exemple :

```
grant /private/var/mobile/Library
  BEFORE exists=… readable=… writable=… listable=… entries=… errno=…
  bookmark built: … B
  resolveBookmarkData -> wrapper=… url=… scope=…B error=…
  token class=… (… B), sandbox_extension_consume -> …
  AFTER  readable=… writable=… listable=… entries=…
  >>> NEW ACCESS …   (ou « already accessible before the grant… »)
[fid=] ok=true resolved=… token=…
[fid=] W_OK=… (token class '…') — write capability proven, nothing written
[fid=] listed N entries
    d …
    - …
```

ou, en cas d'échec :

```
[fid=] ok=false resolved=? token=none
[fid=] not reached: NSPOSIXErrorDomain 1 …   (ou autre message, ou « no-inode »)
```

Préciser aussi :
- le nombre d'entrées listées et les 8 premières lignes (l'app les affiche) ;
- si `SMS` et `SMS/Attachments` sont accessibles, les noms des premiers
  sous-dossiers (sans ouvrir de pièces jointes) ;
- le résultat de `Reach app containers` après le test (OK ou non).

## Interprétation

| Observation | Lecture |
|---|---|
| `[fid=] ok=true resolved=/private/var/mobile/Library token=read` (ou `read-write`) + `listed N entries` | Library atteint ; si `SMS/Attachments` suit, on a une voie vers les dossiers Messages sur 27.3 (utile pour d'autres tests) |
| `ok=false` avec `NSPOSIXErrorDomain 1` | refus du fournisseur LocalStorage pour cet inode (comme pour Media par défaut) |
| `no-inode` / « the sweep never named this path » | inode introuvable : le chemin n'a pas été vu par le sweep et la marche d'ancêtres a échoué |
| autre erreur | la recopier telle quelle |

## Sécurité

- Le bouton ne fait qu'une demande de jeton et des lectures (`access`, `opendir`,
  `hd_read` du premier fichier régulier du dossier listé). **Rien n'est écrit.**
- Ne pas utiliser ce test pour modifier des fichiers de `Library` ; ne pas
  redémarrer l'iPhone pendant l'essai.
- Rester en iOS 27.3 (24C69).
