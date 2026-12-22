# Patch hotd0g — bouton « Write benign_smuggle.db to Documents »

Date : 22/12/2026. Périmètre : `lab/tests/` uniquement ; le dépôt amont
`research/upstream/hotd0g` n'est **pas** modifié.

## Pourquoi

Le test sur appareil (`test-smuggle-27.3.md`) a besoin de déposer
`benign_smuggle.db` dans un dossier sauvegardé. Le shim de hotd0g ne fait que
lire (`hd_read`) ; il n'y a aucune fonction d'écriture. Le patch en ajoute une,
minimale, et un bouton qui écrit la DB dans le dossier `Documents` du conteneur
de l'app elle-même (chemin toujours accessible en écriture par l'app, sans jeton
sandbox ; il n'utilise donc pas la faille hotd0g).

## Fichiers du patch

| Fichier | Contenu |
|---|---|
| `patch_hotd0g.py` | applique le patch à un checkout hotd0g (3 fichiers), idempotent, sauvegarde les originaux en `*.pre-smuggle-test.bak` |
| `hotd0g-write-db.patch` | diff unifié `a/poc/hotd0g/...` → `b/poc/hotd0g/...` (44 Ko, dont ~38 Ko de base64) |
| `benign_smuggle.b64` | base64 (largeur 96) de `benign_smuggle.db`, embarqué dans `ContentView.swift` |

## Modifications apportées (3 fichiers)

1. **`poc/hotd0g/Hotd0gShim.h`** — ajoute la déclaration :

   ```objc
   NSDictionary *hd_write(NSString *path, NSData *data);  // benign-smuggle test helper
   ```

2. **`poc/hotd0g/Hotd0gShim.m`** — ajoute en fin de fichier `hd_write()` :
   `open(path, O_WRONLY|O_CREAT|O_TRUNC, 0644)`, boucle `write()`, `fsync()`,
   `close()` ; renvoie `@{@"ok": @YES, @"size": @(data.length)}` ou
   `@{@"ok": @NO, @"errnoValue": @(errno)}`. En cas d'échec d'écriture, le
   fichier partiel est supprimé (`unlink`). Les en-têtes nécessaires
   (`fcntl.h`, `unistd.h`, `errno.h`) sont déjà importés par le shim.

3. **`poc/hotd0g/ContentView.swift`** — ajoute :
   - une section `Section("Test SQLite (VACUUM smuggling)")` avant `Section("Log")`
     avec deux boutons : `Write benign_smuggle.db to Documents` et
     `Delete benign_smuggle.db` ;
   - `writeBenignSmuggleDB()` / `deleteBenignSmuggleDB()` (même style que
     `reachPhotos()`/`showIdentity()` : `asDict(hd_write(...))`, journal dans
     `console.append(...)`) ;
   - en fin de fichier la constante `private let BENIGN_SMUGGLE_B64 = """..."""`.

   Le journal affiché après écriture :

   ```
   test db: write ok=True errno=0 bytes=28672
   test db: path=/private/var/mobile/Containers/Data/Application/<UUID>/Documents/benign_smuggle.db
   test db: exists=True size=28672 writable=True
   ```

## Application

### Méthode automatique (recommandée)

```sh
# depuis lab/tests/
python3 patch_hotd0g.py /chemin/vers/hotd0g
```

Le chemin peut être la racine du dépôt hotd0g, son dossier `poc/`, ou
`poc/hotd0g/` (celui qui contient `ContentView.swift`, `Hotd0gShim.h`,
`Hotd0gShim.m`). Sans argument, le script cherche
`research/upstream/hotd0g/poc/hotd0g` à côté de lui (arborescence du workspace).

Puis compiler/réinstaller :

```sh
xtool-beta dev run --scheme hotd0g
```

### Méthode manuelle (patch unifié)

Depuis la racine du dépôt hotd0g :

```sh
patch -p1 < /chemin/vers/lab/tests/hotd0g-write-db.patch
# ou : git apply /chemin/vers/lab/tests/hotd0g-write-db.patch
```

### Revenir en arrière

- Avec le script : restaurer les fichiers `*.pre-smuggle-test.bak` créés à côté
  des originaux (`cp ContentView.swift.pre-smuggle-test.bak ContentView.swift`,
  idem `Hotd0gShim.h` et `Hotd0gShim.m`), puis reconstruire.
- Avec le patch : `patch -R -p1 < lab/tests/hotd0g-write-db.patch`.

## Vérifications faites ici

- `patch_hotd0g.py` appliqué sur une copie de `research/upstream/hotd0g` dans
  `/tmp` : 3 fichiers patchés, 2e exécution = « already patched » (idempotent).
- `benign_smuggle.b64` décodé → sha256
  `d6b00a42790af5ebd65910669d36f43e343b44e22793db575043a99a3f7e16ce` = celui de
  `benign_smuggle.db`.
- `hotd0g-write-db.patch` : en-têtes `a/poc/hotd0g/...` `b/poc/hotd0g/...`,
  s'applique proprement sur la copie amont (vérifié avec `patch -p1 --dry-run`).
- **Non compilé** : pas de macOS/Xcode/xtool dans la VM. Si Swift ou clang
  signale une erreur lors du build, transmettre le message.

## Licence

hotd0g est publié sous GPL-3.0 (Simon Münch / lostfnm). Ce patch est un travail
dérivé de hotd0g, fourni sous la même licence GPL-3.0. `benign_smuggle.db` et
les scripts de `lab/tests/` sont fournis pour le test décrit dans
`test-smuggle-27.3.md`.
