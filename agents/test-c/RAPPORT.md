# test-c — préparation du Test C (fuite `fts3_tokenizer` + oracle de crash R-Tree)

Sous-agent « test-c », 2026-12-23. Périmètre : `Nobreak/agents/test-c/` et `/tmp/test-c/` uniquement.
Aucun commit, aucun push, **aucun test sur iPhone** ; `lab/tests/…` et les autres dossiers ne
sont pas modifiés.

**Statut : protocole et fichiers prêts ; validation labo Linux x86_64 seulement (SQLite 3.53.0
et 3.54.0 + ASan).**

---

## 0. Résumé

| Élément | État |
| --- | --- |
| `testc_leak.db` (C1, bénigne) | Construite (28 672 o, sha256 `37e45fb9…`) ; `VACUUM main INTO` sur connexion READONLY : **rc=0** en 3.53.0 et 3.54.0, sans erreur ASan ; la table `pwn` de sortie contient `hex(fts3_tokenizer('simple'))` (16 car.) |
| `testc_crash_rtree.db` (C2, oracle) | Copie du PoC `agents/rtree-trigger/poc/o1.db` (20 480 o, sha256 `76b72496…`) ; 3.53.0 non-ASan : rc=1 (`no such table: main.r_rowid`), **ASan : heap-use-after-free** dans `sqlite3BtreeEnter` ; 3.54.0 : `SELECT` du schéma rejeté (`malformed database schema (tr)`), `VACUUM` rc=1 |
| `inspect_testc_backup.py` | Testé sur une fausse sauvegarde locale (Manifest.db + fichier) et sur les sorties labo : `LEAK OK` pour une copie compactée, `ORIGINAL` (rc=1) pour la base non compactée ; branche chiffrée reprise d'`inspect_backup.py` (non testée sans vraie sauvegarde chiffrée) |
| `patch_hotd0g_testc.py` | Testé sur une source hotd0g synthétique déjà patchée : base64 remplacée (sha vérifié), 3 occurrences de `benign_smuggle.db` → `testc_leak.db`, sauvegarde `.pre-testc.bak` |
| `protocole.md` | Rédigé (étapes PC/Windows, critères C1/C2, nettoyage, précautions) |

---

## 1. Fichiers livrés

| Fichier | Taille | sha256 / rôle |
| --- | --- | --- |
| `testc_leak.db` | 28 672 o | `37e45fb98d3677b689d4dc6cc4c332013cf293a6eff99a6218961c057209800d` — 7 pages, 4 libres (ratio 0,571), comme `lab/tests/benign_smuggle.db` ; vue `pwn`, `victim`, `junk`, ligne falsifiée `sqlite_schema` (`CREATE TABLE IF NOT EXISTS pwn AS SELECT hex(fts3_tokenizer('simple')) AS v`, rootpage 2) |
| `testc_crash_rtree.db` | 20 480 o | `76b724966d6e93e7a35df3707cc72a0828657898ffc8d2fb7f0869c77e6b7735` — identique à `agents/rtree-trigger/poc/o1.db` (trigger `tr` en `type='index'`, R-Tree `r` sans tables d'ombre) |
| `testc_leak_output_lab_x86_64.db` | 16 384 o | Exemple de base de sortie après `VACUUM main INTO` local 3.53.0 (pointeur x86_64, non valable sur iOS) |
| `build_testc_dbs.sh` | — | Reconstruit les deux bases avec SQLite 3.53.0 (`SQLITE353=/tmp/apple-353/sqlite3_353 sh build_testc_dbs.sh`) |
| `inspect_testc_backup.py` | — | Inspection d'une sauvegarde locale (claire ou chiffrée via `iphone-backup-decrypt`), ou `--db <fichier>` ; décode le pointeur et calcule `base libsqlite3`, `slide`, `dsc base` |
| `patch_hotd0g_testc.py` | — | Ré-embarque `testc_leak.db` (ou `--db testc_crash_rtree.db`) dans une source hotd0g déjà patchée Test B |
| `protocole.md` | — | Protocole complet C1/C2 |
| `logs/build.log`, `logs/validate_leak.log`, `logs/validate_crash.log`, `logs/asan_crash_rtree.log`, `logs/validate_inspect_backup.log` | — | Traces des validations |

Aucun fichier hors de `agents/test-c/` et `/tmp/test-c/` n'a été créé ou modifié.

---

## 2. Construction des bases

`build_testc_dbs.sh` reprend la structure de `lab/tests/make_benign_db.sh` (vue `pwn` =
`SELECT 1 AS z`, `victim`, `junk` rempli de 4 lignes de 3800 o puis vidé → 4 pages libres) et
remplace le SQL caché par `SELECT hex(fts3_tokenizer('simple')) AS v`. La base C2 est la copie
du PoC `o1.db` de `agents/rtree-trigger/poc/` (sha vérifié).

Empreintes après reconstruction :

```text
37e45fb98d3677b689d4dc6cc4c332013cf293a6eff99a6218961c057209800d  testc_leak.db      (28672 o)
76b724966d6e93e7a35df3707cc72a0828657898ffc8d2fb7f0869c77e6b7735  testc_crash_rtree.db (20480 o)
```

---

## 3. Validation labo (Linux x86_64)

Conditions : binaires `/tmp/apple-353/sqlite3_353`, `sqlite3_354`, `sqlite3_353_asan`
(construits par `agents/apple-353/build.sh`), CLI `-readonly` + `VACUUM main INTO '<sortie>'`
(équivalent du chemin BackupAgent2 : source READONLY, destination séparée).
`-readonly` a été vérifié (un `CREATE TABLE` sur une copie échoue avec
`attempt to write a readonly database`).

### 3.1 C1 — `testc_leak.db`

| Build | Commande | Résultat |
| --- | --- | --- |
| 3.53.0 (fork Apple) | `sqlite3_353 -readonly testc_leak.db "VACUUM main INTO 'out353.db';"` | **rc=0**, sortie 16 384 o ; schéma : `victim`, `junk`, **table `pwn` rootpage=4**, vue `pwn` ; `SELECT v FROM pwn` → `['60EC63F2C1610000', 1]` (exemple, varie à chaque processus) |
| 3.54.0 | idem avec `sqlite3_354` | rc=0, même structure, `SELECT v FROM pwn` → `['E0AB18E234590000', 1]` |
| 3.53.0 ASan | idem avec `sqlite3_353_asan` | rc=0, **aucune erreur ASan**, sortie 16 384 o |

- `inspect_testc_backup.py --db out353.db` → `VERDICT: LEAK SEEN but NOT arm64e-like`, rc=0.
  C'est **attendu en x86_64** : l'adresse n'est pas alignée 16 Kio, la formule d'offset iOS ne
  s'applique pas. Sur l'iPhone, le script attend `VERDICT: LEAK OK` (base 16 Kio alignée).
- Sur l'appareil, la fuite attendue est
  `&simpleTokenizerModule` = base `libsqlite3` + `0x459c46b8` (offset vérifié dans le
  `libsqlite3.dylib` 27.3, `agents/sqlite-leak/RAPPORT.md` §2.3) ; `inspect_testc_backup.py`
  imprime `base`, `slide` et `dsc base` (formules : base = addr − `0x459c46b8`,
  dsc = addr − `0x641546b8`, base sans slide = `0x19e790000`).
- La base de sortie contient bien la table `pwn(v)` **et** la vue `pwn` : lecture avec
  `PRAGMA writable_schema=ON` (comme `inspect_backup.py`).

### 3.2 C2 — `testc_crash_rtree.db`

| Build | Commande | Résultat |
| --- | --- | --- |
| 3.53.0 non-ASan | `-readonly` + `VACUUM main INTO` | **rc=1**, `Error … no such table: main.r_rowid`, fichier de sortie 0 o, pas de crash (glibc ; la mémoire libérée reste lisible) |
| 3.53.0 non-ASan | `SELECT … FROM sqlite_schema` | rc=1, `malformed database schema (tr)` (le trigger en `type='index'` n'est exécuté que par `execSql` du VACUUM) |
| 3.53.0 ASan | `-readonly` + `VACUUM main INTO` | **rc=1 avec `ERROR: AddressSanitizer: heap-use-after-free`** (`READ of size 8` dans `sqlite3BtreeEnter`, pile `rtreeRollback → sqlite3_blob_close → sqlite3_finalize → sqlite3VdbeFreeCursorNN`) ; log `logs/asan_crash_rtree.log` |
| 3.54.0 | `SELECT … FROM sqlite_schema` | **rc=1, `malformed database schema (tr)`** (schéma rejeté) |
| 3.54.0 | `-readonly` + `VACUUM main INTO` | rc=1, `no such table: main.r_rowid`, sortie 0 o (pas de crash observé ici ; le rejet du schéma à l'ouverture normale est le comportement retenu) |

- La base n'est pas modifiée par le VACUUM (source READONLY) : sha256 vérifié identique après
  les tests.
- Sur iOS 27.3, l'attendu est un **crash de BackupAgent2** (duper-cves sur iOS 27.0 RC :
  `EXC_BAD_ACCESS` à `0x28` dans `rtreeRollback → sqlite3_finalize → sqlite3VdbeFreeCursorNN`),
  car XZone écrit cookie + lien PAC dans le bloc `Btree` libéré. Ce n'est pas reproductible sur
  glibc (pas de crash) ; l'ASan prouve l'UAF sous 3.53.0. **Ce n'est qu'un oracle de crash
  (DoS), pas un exploit** : voir `agents/rtree-trigger/RAPPORT.md`.

### 3.3 `inspect_testc_backup.py`

- Fausse sauvegarde locale (`Manifest.db` avec table `Files` + fichier haché) contenant la
  sortie compactée → `Manifest rows matching 'testc_leak.db': 1`, schéma, `SELECT v FROM pwn`,
  `VERDICT: LEAK SEEN…`, `OVERALL: TEST C1 LEAK CONFIRMED`, rc=0.
- Même sauvegarde avec la base non compactée (`testc_leak.db`) → `VERDICT: ORIGINAL`,
  `OVERALL: leak not confirmed`, rc=1.
- Mode `--db <fichier>` testé sur les sorties 3.53.0 et 3.54.0.
- Branche sauvegarde **chiffrée** : copiée du principe d'`inspect_backup.py`
  (`EncryptedBackup`, `NB_BACKUP_PASSWORD` ou `getpass`, `extract_file`) ; **non testée** ici
  faute de vraie sauvegarde chiffrée sous la main (le mode chiffré d'`inspect_backup.py` l'a
  été au Test B). En cas de souci, `lab/tests/inspect_backup.py --name testc_leak.db` affiche
  aussi `SELECT v FROM pwn`.

### 3.4 `patch_hotd0g_testc.py`

Testé sur une source hotd0g synthétique déjà marquée `// BEGIN benign-smuggle test` :
- `embedded DB : testc_leak.db (28672 bytes, sha256 37e45fb9…)` ;
- 3 occurrences de `benign_smuggle.db` → `testc_leak.db` (boutons + `appendingPathComponent`) ;
- base64 relue et décodée = `testc_leak.db` (sha256 identique) ;
- `ContentView.swift.pre-testc.bak` créé.
Non testé sur la vraie source hotd0g (absente du dépôt) ni avec une recompilation Xcode/xtool.

---

## 4. Limites et points à vérifier

- **Aucun test sur iPhone** : C1 et C2 restent à exécuter par l'humain (protocole fourni).
- Le mode chiffré de `inspect_testc_backup.py` n'a pas été exercé sur une vraie sauvegarde
  chiffrée ; le script réutilise l'API d'`inspect_backup.py` validée au Test B.
- `patch_hotd0g_testc.py` exige une source hotd0g **déjà patchée Test B** ; il faut ensuite
  recompiler/réinstaller avec `xtool-beta` (ou la méthode utilisée au Test B).
- L'alignement 16 Kio du pointeur fuité est l'hypothèse attendue sur iOS ; si l'appareil rend
  une base non alignée, garder la valeur hex brute (l'offset `0x459c46b8` peut varier si le
  binaire diffère ou si le cache est privé).
- L'entrée de crash éventuelle de C2 n'est pas collectée par le protocole (pas de commande
  `idevicecrashreport` détaillée) ; noter seulement l'échec/redémarrage et les rapports
  d'analyse Apple.
- C2 est un déni de service de la sauvegarde : à ne lancer qu'avec l'accord du propriétaire,
  après C1.

---

## 5. Suite

1. Humain : exécuter **C1** (protocole §3–5) : reconstruire hotd0g avec `testc_leak.db`,
   écrire, sauvegarde locale chiffrée, `inspect_testc_backup.py`, renvoyer `leak hex`, `base`,
   `slide` et le verdict ; nettoyer (bouton Delete + supprimer la sauvegarde PC).
2. Si C1 est confirmé : le slide du `dyld_shared_cache` est connu pour le boot courant
   (réutilisable jusqu'au redémarrage) ; il alimente les primitives de lecture/écriture du
   labo (`agents/xzone-exploit/`).
3. Optionnel, avec accord : **C2** (oracle de crash) pour confirmer l'atteignabilité du bug 28
   dans BackupAgent2 27.3.
