# Patch hotd0g — boutons de test SQLite (Write, Target Path, Run VACUUM test)

Date : 22/12/2026 (mises à jour 24/12/2026 : lanceur VACUUM corrigé + bouton **Copy log** ; correctif mode « defensive » d'Apple — `sqlite3_db_config` + lecture brute des pages — voir « Lanceur VACUUM » et « Copy log »).
Périmètre : `lab/tests/` uniquement ; le dépôt amont `research/upstream/hotd0g` n'est **pas** modifié.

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
| `hotd0g-write-db.patch` | diff unifié `a/poc/hotd0g/...` → `b/poc/hotd0g/...` (69 621 o, dont ~38 Ko de base64) |
| `benign_smuggle.b64` | base64 (largeur 96) de `benign_smuggle.db`, embarqué dans `ContentView.swift` |

## Modifications apportées (3 fichiers)

1. **`poc/hotd0g/Hotd0gShim.h`** — ajoute les déclarations :

   ```objc
   NSDictionary *hd_write(NSString *path, NSData *data);  // benign-smuggle test helper
   NSDictionary *hd_vacuum_test(NSString *path);  // benign-smuggle VACUUM runner (dlopen sqlite3)
   ```

2. **`poc/hotd0g/Hotd0gShim.m`** — ajoute en fin de fichier `hd_write()` :
   `open(path, O_WRONLY|O_CREAT|O_TRUNC, 0644)`, boucle `write()`, `fsync()`,
   `close()` ; renvoie `@{@"ok": @YES, @"size": @(data.length)}` ou
   `@{@"ok": @NO, @"errnoValue": @(errno)}`. En cas d'échec d'écriture, le
   fichier partiel est supprimé (`unlink`). Les en-têtes nécessaires
   (`fcntl.h`, `unistd.h`, `errno.h`) sont déjà importés par le shim.

3. **`poc/hotd0g/ContentView.swift`** — ajoute :
   - une section `Section("Test SQLite (VACUUM smuggling)")` avant `Section("Log")`
     avec **cinq** boutons : `Write benign_smuggle.db to Documents` et
     `Delete benign_smuggle.db` (conteneur propre de l'app), plus
     `Write test DB to Target Path` et `Delete test DB at Target Path`
     (chemin pris dans le champ **Target Path** — ex.
     `/private/var/mobile/Media/Downloads` après Reach `photos`, ou
     `/private/var/mobile/Library` après Reach `fid=`), et
     `Run VACUUM test (Documents)` (lanceur VACUUM, voir ci-dessous) ;
   - un bouton **Copy log** à côté de **Clear** dans la section Log (voir « Copy log ») ;
   - `writeBenignSmuggleDB()` / `deleteBenignSmuggleDB()` (même style que
     `reachPhotos()`/`showIdentity()` : `asDict(hd_write(...))`, journal dans
     `console.append(...)`) ;
   - `targetSmugglePath()` / `writeSmuggleDBToTargetPath()` /
     `deleteSmuggleDBAtTargetPath()` — même DB, chemin = champ Target Path +
     `/benign_smuggle.db` (préfixe journal `test db@target:`) ; exécute le
     Reach correspondant AVANT (jeton consommé) ; écriture réelle hors
     conteneur = test avec accord humain (accord global donné le 23/12) ;
   - en fin de fichier la constante `private let BENIGN_SMUGGLE_B64 = """..."""`.

   Le journal affiché après écriture :

   ```
   test db: write ok=True errno=0 bytes=28672
   test db: path=/private/var/mobile/Containers/Data/Application/<UUID>/Documents/benign_smuggle.db
   test db: exists=True size=28672 writable=True
   ```

### Lanceur VACUUM (v3, 24/12/2026)

- **Bouton** `Run VACUUM test (Documents)` → `runVacuumTest()` : itère sur une base piégée
  **sans sauvegarde Windows** (oracle côté app, uid 501 ; **pas** une preuve de ce que fait
  backupd/root). Il ne vise que la base embarquée dans `Documents` (nom remplacé par
  `patch_hotd0g_testc.py` : `benign_smuggle.db`, `testc_leak.db`, …) et **refuse**
  `testc_crash_rtree.db` (`crash_rtree` → « skipped in-app » : C2 reste une sauvegarde).
- **Shim** `hd_vacuum_test(NSString *path)` : symboles sqlite3 par `dlopen/dlsym` de
  `/usr/lib/libsqlite3.dylib` (aucun lien à ajouter au projet Xcode) ; ouverture **READONLY** de
  la base, `VACUUM main INTO '<base>.vacuum'`, réouverture de la copie, **`sqlite3_db_config`
  DEFENSIVE=0 + WRITABLE_SCHEMA=1** puis `PRAGMA writable_schema=ON`, lecture `SELECT v FROM pwn
  ORDER BY rowid` et `SELECT v FROM leak ORDER BY rowid` (`sqlite3_get_table`) ; si SQLite refuse
  encore, **lecture directe des pages** de la copie (lecteur b-tree minimal en C,
  `hd_vac_raw_table`, libc seul) ; puis suppression de la copie `.vacuum` ; la base source n'est
  pas modifiée. Renvoie `ok`, `openRc`, `vacuumRc`, `vacuumErr`, `wsRc`, `wsErr`, `cfg`, `read`
  (`sqlite` | `raw-pages`), `pwn`, `pwnRaw` (lecteur brut de la page 4 d'IA 3, `2af0f95`), `leak`
  (+ `error` en cas d'échec d'ouverture). Journal : préfixe `test vac:`, dont `test vac: ws
  rc=… err=…`, `test vac: cfg=def <a>-><b> ws=<n> read=<…>` et `test vac: pwnRaw=…`.
- **Pourquoi pas `VACUUM;` en place** : la version `7140606` ouvrait la base en READWRITE,
  faisait `VACUUM;` en place et relisait `SELECT v FROM pwn` sur la même connexion. Vérifié au
  labo (SQLite 3.54.0) : le VACUUM rend rc=0 mais la relecture échoue en **rc=11 `malformed
  database schema (pwn) - table pwn already exists`** (table et vue `pwn` homonymes, sans
  `writable_schema=ON`) et la base source est écrasée. Corrigé le 24/12 comme ci-dessus.
- **Mode « defensive » d'Apple (24/12 soir)** : le 2ᵉ log iPhone (lanceur READONLY + `VACUUM INTO`)
  échouait encore sur `SELECT v FROM pwn` (`malformed database schema (pwn) - table pwn already
  exists`). Cause : `libsqlite3.dylib` 27.3 (3.54.0 `aapl`) active `SQLITE_Defensive` par défaut
  pour les connexions des apps (politique Darwin pour SDK récents) ; depuis SQLite 3.44,
  `PRAGMA writable_schema=ON` est alors ignoré sans erreur. Reproduit au labo (témoin C
  `h5.c`, 3.54.0, `SQLITE_DBCONFIG_DEFENSIVE=1`) : mêmes deux lignes d'erreur ; avec
  `sqlite3_db_config(db, 1010, 0)` + PRAGMA ou `sqlite3_db_config(db, 1011, 1)` seul → `pwn=hex |
  1`, `leak=error: no such table: leak` (`db_config(1010, 0)` seul ne suffit pas). Dans le dylib
  27.3, `_sqlite3_db_config` est exporté et les ops 1010/1011 (masques `0x10000000`, `0x8000001`)
  passent par le chemin générique des drapeaux. `sqlite3_db_config` est appelé via un pointeur
  **variadique** (ABI arm64). Le secours `hd_vac_raw_table` (extrait du module et compilé à part,
  `h6.c`) rend `C032F9D08F620000 | 1` (C1), `42 | 1` (benign), ` | 1` (texte vide), `NULL` si la
  table manque.
- **Merge avec IA 3 (`2af0f95`, 24/12 14:41 UTC)** : IA 3 a ajouté en parallèle son propre
  lecteur brut `hd_vac_raw_pwn` (page 4 codée en dur, `pwnRaw=` dans le journal) et le champ
  `pwnRaw`. Les deux sont conservés : `pwnRaw` = contrôle croisé indépendant de `pwn` (sans
  SQLite) ; `hd_vac_raw_table` reste le secours générique qui remplit `pwn`/`leak` si SQLite
  refuse. Commentaire d'IA 3 adapté (defensive + `sqlite3_db_config`).
- **Mise à niveau** : `python3 patch_hotd0g.py <hotd0g>` sur une source déjà patchée sans le
  lanceur (ancien Test B v2 / C1) ajoute seulement les morceaux manquants (`ensure_runner`,
  idempotent) ; sur une source avec un **ancien lanceur** (v3 `7140606` : `VACUUM;` en place +
  relecture cassée ; ou le lanceur READONLY + `VACUUM INTO` + PRAGMA du 24/12, sans
  `sqlite3_db_config` ni lecture brute), `ensure_runner` **remplace** `runVacuumTest()` et
  `hd_vacuum_test()` par les versions corrigées (détection : marqueurs `test vac: cfg=` dans le
  Swift / `hd_vac_raw_table` dans le `.m` absents). `agents/test-c/patch_hotd0g_testc.py` importe
  ce script et l'appelle après le renommage de la base.

### Copy log (24/12/2026)

- **Bouton** `Copy log` à côté de `Clear` : `copyLog()` fait
  `UIPasteboard.general.string = console.output` (tout le journal, un seul appui, plus besoin de
  tout sélectionner à la main). `import UIKit` est ajouté à `ContentView.swift`.
- **Mise à niveau** : `ensure_copy_button(src)` (idempotent) ajoute le bouton, `import UIKit` et
  `copyLog()` à une source déjà patchée ; `patch_hotd0g_testc.py` l'appelle aussi.
- **Vérifié** : arbres après `patch -p1` identiques aux arbres de référence ; ancienne source v3
  (avec ou sans base C1 ré-embarquée) mise à niveau par le script → arbre identique à une source
  neuve C1.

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

Puis, au choix :

- **IPA précompilée (non signée)** : artefact `hotd0g-ipas-unsigned` du workflow
  `.github/workflows/build-hotd0g-ipas.yml` (onglet Actions → « Build hotd0g IPAs
  (unsigned) » → run → Artifacts ; `workflow_dispatch` possible). Contient
  `hotd0g-smuggle-unsigned.ipa` (patché) et `hotd0g-original-unsigned.ipa`.
  Installation (xtool signe avec le compte Apple connecté) :
  `xtool-beta install hotd0g-smuggle-unsigned.ipa`
- **Recompiler sur le Linux** :
  `xtool-beta dev run --scheme hotd0g`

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
- `hotd0g-write-db.patch` (69 621 o) : en-têtes `a/poc/hotd0g/...` `b/poc/hotd0g/...`,
  s'applique proprement sur la copie amont (`patch -p1`), arbre obtenu identique à celui du
  script (24/12, version fusionnée avec IA 3). Patchs Test C : `hotd0g-testc1.patch` 69 368 o,
  `hotd0g-testc2.patch` 58 265 o (même vérification, arbres identiques).
- **24/12 soir (correctif defensive)** : mises à niveau testées et identiques aux sources neuves :
  v2, v3 `7140606`, Test B READONLY + Copy log (sans fix) → Test B neuve ; C1 READONLY + Copy
  log, v3 + nouveau script, « propriétaire » (v3 + ancien script C1 + nouveau script) → C1 neuve ;
  C1 → C2 ; idempotence. Témoins C 3.54.0 : `h5.c` (defensive ON → erreur identique à l'iPhone ;
  `db_config` → `pwn=hex | 1`) et lecteur brut extrait du module (`h6.c`). Arbres identiques aux
  sources neuves et patchs applicables sur clone vierge ; `hd_vac_raw_pwn` d'IA 3 présent dans
  les 3 patchs.
- **Compilé le 22/12/2026** sur runner GitHub Actions `xcode-27` (Xcode 27, SDK iOS 27)
  via `.github/workflows/build-hotd0g-ipas.yml` : `hotd0g-smuggle-unsigned.ipa`
  (sha256 `7c518e2b2cb71c1071c5a55fc4833873c715c818f5faacf17080c82087c5f78f`, 79 840 o) et
  `hotd0g-original-unsigned.ipa` (sha256 `8edd369a91cace77392280bae1e5d93dc98fed52451d0a46274833a3cb4d052f`,
  75 156 o). Binaires Mach-O arm64, bundle `com.example.hotd0g`, minimum iOS 17.0 ;
  le binaire patché contient les libellés des boutons et `benign_smuggle.db`.
  **Non signées** (aucun certificat ici) et **pas encore installées ni testées sur l'iPhone**.

## Licence

hotd0g est publié sous GPL-3.0 (Simon Münch / lostfnm). Ce patch est un travail
dérivé de hotd0g, fourni sous la même licence GPL-3.0. `benign_smuggle.db` et
les scripts de `lab/tests/` sont fournis pour le test décrit dans
`test-smuggle-27.3.md`.
