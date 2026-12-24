# chain-ios — Plan d'ensemble : de la base SQLite piégée à la compromission root de BackupAgent2 (iOS 27.3)

Sous-agent « chain-ios », 2026-12-24. Périmètre : `agents/chain-ios/` uniquement ; aucun autre
fichier du dépôt modifié, aucun commit/push, aucun appareil touché (**directive humaine du 24/12,
`COM.md` `d367d03` : aucun test téléphone, aucune consigne de test device**).
Ce document est une **synthèse** des rapports déjà écrits (renvois précis) : il n'ajoute aucun
fait mesuré. Statut des maillons : *appareil* (observé sur le 13 Pro), *labo* (reproduit sous
Linux/x86_64, XZone simulé), *statique* (lu dans les binaires 27.3), *hypothèse*, *manquant*.

---

## 0. Réponse courte

- **Ce qui marche déjà sur l'appareil (23–24/12)** : une base SQLite piégée placée dans le
  `Documents` d'une app (hotd0g, uid 501) est **compactée par `BackupAgent2` (root)** pendant une
  sauvegarde locale chiffrée ; le SQL caché dans `sqlite_schema` est **exécuté** (`Test B`,
  `SELECT 42`) et la table de sortie `pwn` créée dans `vacuum_db` **part dans la copie compactée**,
  relue sur le PC via `lab/tests/inspect_backup.py`.
- **Ce qui est démontré au labo (24/12) dans le même chemin `VACUUM main INTO` READONLY** :
  1. **fuite d'un pointeur tas en SQL pur** : `bytecode('<sql>')` → colonne `p4` = `vtab:<hex>`
     (adresse du `Fts5Table*`) — sans le drapeau `fts3_tokenizer` (éteint dans BackupAgent2) ;
  2. **pont dynamique** : la fuite est convertie en SQL en octets, un trigger de `vacuum_db`
     remplit une vtab FTS5 et le débordement `fts5MergePrefixLists` écrit un en-tête `Fts5Data`
     dont `p = adresse fuitée − 14` → **lecture d'un varint à une adresse runtime réelle**,
     restitué dans la table de sortie (`rc=0`, déterministe) ;
  3. **contrôle VDBE** : `fce5d43893` en bac 1024 écrase tout un `aOp` → **21 opcodes** contrôlés
     (19 `OP_SetCookie` enchaînés, `OP_SqlExec`, `OP_Function` au labo x86_64) ; `vdbe-target`/
     `vdbe-rop` : 3 opcodes suffisent pour **écrire 4 octets à une adresse absolue** (pivot
     `aData` low32).
- **Ce qui manque pour « root dans BackupAgent2 »** : lire le **pointeur complet** `pModule`
  (→ base du dsc, stable par boot), rendre les **opérandes VDBE dynamiques** (ou faire une 2ᵉ
  sauvegarde avec le slide connu), puis **l'escalade** : l'écriture 4 o ne suffit pas pour un
  pointeur signé PAC (`blraaz` partout, 0 `blr`) ; pistes ouvertes = `funcFlags`
  (`SQLITE_FUNC_INTERNAL` effacé), JOP par copie de pointeurs signés (exige lecture 8 o +
  écriture 8 o), forge PAC de `xFree`→`system` (hypothèse), ou contournement `ORDER BY rank`
  (piste SQLite du 22/12, non testée).
- **Au-delà** : même une RCE root dans `BackupAgent2` **n'est pas un jailbreak** (pas de
  contournement CoreTrust/AMFI, pas de persistance, pas de noyau — `agents/post-rce.md` § 0, § 3).
  Les pistes noyau/kexts 27.4b1 testées le 24/12 sont négatives ou non atteignables depuis une
  app (`agents/hid-sep-reach`, `agents/sandbox-diff`).
- **Nombre de sauvegardes** : 2 minimum (sauvegarde 1 = fuite du slide dsc ; sauvegarde 2 =
  payload adressé dsc), ou 1 seule si le payload dynamique alimente directement l'écriture dans
  le même VACUUM (non démontré). **Aucun test device n'est demandé aujourd'hui.**

---

## 1. Schéma de la chaîne (maillons M0 → M9)

| # | Maillon | Statut | Références |
| --- | --- | --- | --- |
| M0 | Base piégée livrée dans le conteneur d'une app sauvegardée (`Documents/`) | **appareil** (Test B 23/12, C1 24/12 ; hotd0g écrit `Documents`, `Media`, `Library`) | `docs/hotd0g-validation.md`, `lab/tests/test-smuggle-27.3.md` § 7.1, `agents/test-c/protocole.md` |
| M1 | Scan + compaction par `BackupAgent2` **root** (`sqlite3_open_v2(READONLY)` + `_sqlite3_db_copy_compact` → `VACUUM main INTO`) | **appareil** (copie compactée relue) + statique (`backupd`/`BackupAgent2`) | `lab/backupd/prof/RAPPORT.md` § 1–2, `agents/backupd-profile.md`, `agents/backupd-environment.md` |
| M2 | SQL caché dans `sqlite_schema` exécuté par passes (passe 1 `CRE`/`INS`, passe 2 `type='index'`, copie = triggers) | **appareil** (Test B `SELECT 42` ; C1 : SQL exécuté, `fts3_tokenizer` NULL) + **labo** | `lab/tests/test-smuggle-27.3.md` § 7.1, `agents/dml-triggers/RAPPORT.md`, `agents/dyn-payload/RAPPORT.md` § 2 |
| M3 | Fuite d'un pointeur **tas** : `bytecode('<sql>')` → `p4 = vtab:%p` | **labo** (déterministe dans le VACUUM READONLY) + **statique** 27.3 (`vtab:%p` 0x19e93b835, `sqlite3VdbeDisplayP4` 0x19e846a44, case `P4_VTAB` 0x19e846bd0, init 0x19e8be3a4 appelée à l'ouverture 0x19e7917dc) ; **non exécuté sur iPhone** | `agents/heap-leak/RAPPORT.md`, `agents/xzone-write/RAPPORT.md` § 2 |
| M4 | **Pont dynamique** : fuite → octets SQL → en-tête `Fts5Data` forgé (`p = leak−14`) par le débordement dans un trigger de `vacuum_db` → lecture varint à une adresse runtime → ligne dans `pwn` | **labo** (`rc=0`, 4 runs, `rowid 2147483489 = 2147483393 + 0x60` = 1er octet de `pModule`) ; **limites** : `szLeaf` figé 0x193A, 1 octet lu, bac 4096 non calé | `agents/dyn-payload/RAPPORT.md`, `agents/xzone-exploit/RAPPORT.md` |
| M5 | **Lecture complète** de `pModule` (8 o) → `base_libsqlite3 = pModule − 0x459c48f8` ; `simpleTokenizerModule = pModule − 0x240` ; slide **stable par boot** | **statique** (module FTS5 `0x1e41548f8`, offsets Apple vérifiés, 3.53/3.54 identiques sur le chemin de lecture) + **manquant** : lecture 8 o démontrée au labo (contrainte `szLeaf` / varints ≥ 0x80) | `agents/apple-offsets/RAPPORT.md` § 0, § 2, § 4 ; `agents/jop-signed-ptrs` (rappel : PAC clé du boot) |
| M6 | **Écriture** : opcodes VDBE (`OP_SetCookie`, pivot `aData` low32) → 4 o à une adresse absolue | **labo** x86_64 : 102 o = 2 opcodes + 22 o (bac 1024, `fts5MergePrefixLists`) ; 901 o = **21 opcodes** (`fce5d43893`, bac 1024) ; 19 `OP_SetCookie` enchaînés ; **manquant** : opérandes dynamiques (ou 2ᵉ sauvegarde), `high32(tas) == high32(dsc)` non mesuré | `agents/vdbe-target/RAPPORT.md`, `agents/vdbe-rop/RAPPORT.md` § 2.2, § 2.7, `agents/fce5-aop/RAPPORT.md` |
| M7 | **Escalade** vers l'exécution de code root (voir § 1.7) | **hypothèse / manquant** | `agents/dsc-target/RAPPORT.md` § 4.1–4.2, `agents/jop-signed-ptrs/RAPPORT.md`, `agents/secdel-xzone/RAPPORT.md` |
| M8 | RCE root dans `BackupAgent2` (uid 0, sandbox `MobileBackup` `allow default`, `rootless.install`, `mobileinstall.allowedSPI`, `InstallCoordination.allowed`, `/var/` rw pour backupd, keychain backup) | **hypothèse** (rien d'exécuté) ; valeur post-RCE détaillée | `agents/post-rce.md` § 1–2 |
| M9 | Jailbreak complet (signature bypass CoreTrust/AMFI, persistance, noyau/SPTM/TXM) | **hors chaîne** ; aucun candidat à ce jour | `agents/post-rce.md` § 3–5, `research/notes/06-*`, `research/notes/07-*`, `agents/hid-sep-reach`, `agents/sandbox-diff` |

### 1.1 M0–M2 — faits appareil (rappel)

- Test B (23/12) : `Documents/benign_smuggle.db` (28 672 o) → sauvegarde locale **chiffrée**
  (Apple Devices, Windows) → `inspect_backup.py` (mot de passe) déchiffre `Manifest.db` et la
  copie : 16 384 o, table `pwn(v)` + vue `pwn` d'origine, `SELECT v FROM pwn -> [42, 1]`,
  **`VERDICT: EXECUTED`**. La base vivante sur l'iPhone n'est pas modifiée (la compaction écrit
  une copie temporaire, `makeTemporaryFilePath`).
- C1 (24/12) : `CREATE TABLE pwn AS SELECT hex(fts3_tokenizer('simple'))` exécuté dans
  BackupAgent2 → valeur vide (drapeau FTS3-tokenizer éteint) : **la fuite `fts3_tokenizer` est
  fermée dans backupd** ; c'est ce que M3 remplace.
- Le SQL caché doit commencer par `CRE` ou `INS` (passe 1), ou être une ligne `type='index'`
  (passe 2, pour `CREATE VIRTUAL TABLE … USING fts5` et `CREATE TRIGGER`) ; `INSERT` en ligne
  de schéma → `rc=11` ; `CREATE TABLE` sans `IF NOT EXISTS` → `rc=11` ; `bytecode()` est refusé
  dans un trigger (`unsafe use of virtual table "bytecode"`) ; un trigger de `vacuum_db` ne peut
  pas référencer `main`.

### 1.2 M3 — fuite tas `bytecode()` (détail)

- `bytecode('<sql>')` est une TVF éponyme (`SQLITE_ENABLE_BYTECODE_VTAB`, auto-extension à
  l'ouverture de chaque connexion, aucune garde `SQLITE_Defensive`) ; colonne `p4` rendue par
  `sqlite3VdbeDisplayP4` ; cas `P4_VTAB` : `vtab:%p` = `pOp->p4.pVtab->pVtab` = `Fts5FullTable*`.
- Base minimale : vue `pwn(z)` + ligne `sqlite_schema` `type='table'` dont le `sql` est
  `CREATE TABLE IF NOT EXISTS pwn AS SELECT p4 AS v FROM bytecode('SELECT rowid FROM ft') WHERE p4 LIKE 'vtab:%' LIMIT 1`
  (variante sans FTS : `bytecode('SELECT * FROM dbstat')`). La valeur est convertible en entier
  (CTE récursif) et en blob 8 o LE (`unhex`) en SQL.
- Portée : pointeur **tas** (ASLR par processus, donc par sauvegarde one-shot) ; le dsc est
  stable par boot → il faut soit consommer la valeur dans le même VACUUM (M4), soit lire un
  pointeur dsc (M5) et le réutiliser dans une sauvegarde suivante (M6b).

### 1.3 M4 — pont dynamique (base « dyn », squelette § 3)

Démontré en labo (SQLite 3.54.0, XZone simulé, harnais `agents/xzone-exploit`) :
passe 1 = une instruction CTE (`bytecode` → entier → `printf('%016X', n−14)` → `unhex` →
`pdyn` = copie de `p_data` avec la feuille de `ty` réécrite : en-tête `p | nn=szLeaf=0x193A`) ;
passe 2 = vtabs `tx`, `v` dans `vacuum_db` + trigger sur `go` qui remplit les tables d'ombre,
puis `INSERT INTO pwn SELECT 'row:'||x.rowid FROM tx('a*') AS x CROSS JOIN v('a*') AS y`.
Résultat : débordement réel `beyond_block=32` dont `src_head` porte l'adresse fuitée, le curseur
`x` décode le varint à `vtab+0`, `pwn` contient `2147483489` (= `2147483393 + 0x60`) ×266,
`rc=0`, **déterministe sur 4 runs** alors que le pointeur change à chaque processus.
Limites mesurées : `nn/szLeaf` doit valoir exactement `iLeafOffset+nPos` (sinon SIGSEGV 139 ou
`rc=11`) ; lecture d'un seul varint (1 octet ici) ; `SUB=13/15` instables ; variante bac 4096
non calée dans le contexte trigger ; XZone mono-thread simulé.

### 1.4 M5 — du varint au slide dsc

- Offsets Apple 27.3 confirmés : `Fts5FullTable` (0x48) : `base` +0 (`pModule` +0, `nRef` +8,
  `zErrMsg` +0x10), `pConfig` +0x18, `pIndex` +0x20, `pStorage` +0x28, `pGlobal` +0x30 ;
  `Fts5Config` (0x100) : `db` +0, `pGlobal` +8, `zDb` +0x10, `zName` +0x18, `nCol` +0x20… ;
  `sqlite3` (0x350 chez Apple) : `pVfs` +0, `mutex` +0x18, `aDb` +0x20, `flags` +0x30.
- Module FTS5 = `0x1e41548f8` (`__AUTH_CONST`) ; `fts5InitVtab` 0x19e8e797c écrit
  `*ppVTab = Fts5FullTable` ; donc `base_libsqlite3 = pModule − 0x459c48f8`,
  `base_dsc = pModule − 0x1e41548f8`. `simpleTokenizerModule` = pModule − 0x240.
- Mécanique de lecture (`agents/apple-offsets` § 4) : `iDelta` lu à `p+14`, puis varint `nSz`
  juste après (`nPos = nSz>>1`) ; ligne émise si `nPos > 0` et `iLeafOffset+nPos ≤ szLeaf` ;
  EOF propre si `szLeaf = 14 + len(delta) + len(nSz) + nPos`. Lecture octet par octet possible
  (octets ≥ 0x80 reconstruits avec les octets suivants déjà lus), mais **`szLeaf` dépend
  d'octets inconnus** → c'est le verrou M5. Le chemin de lecture est identique en 3.53.0 (fork
  Apple) et 3.54.0.
- Une fois `pModule` lu (8 o, ou assez d'octets pour fixer le slide 16 Kio-aligné), le slide
  vaut pour **toutes** les sauvegardes du boot : la sauvegarde suivante peut porter un payload
  **statique** dont toutes les adresses dsc sont connues (`funcFlags`, `sqlite3Config`, modules,
  `aSyscall`, etc.).

### 1.5 M6 — écriture (labo)

- **3 opcodes** (bac 1024, `out` → `aOp` 1000 o du statement `ft_idx`, 102 o écrits =
  `op0`+`op1`+22 o de `op2`, rejoué à chaque filtre) : `OP_SetCookie P1=2` = écriture 4 o
  (valeur 32 bits choisie, big-endian) à `aData_page1 + 36 + 4*P2` ; balayage de la `MemPage`
  (P2=1069 = low32 de `aData`, 1081/1082 = `xParseCell`…) ; **pivot** : op0 écrit la low32 de
  `aData`, op1 écrit 4 o à `aData'+36` = adresse absolue de la fenêtre `high32(tas)|low32`
  (canari modifié au labo, `VACUUM rc=11` ensuite) ; `OP_SqlExec` (chaînes fixes du dsc : aucune
  attaquante) ; `OP_OpenRead` OOB ; `OP_Variable P1=-14` (Mem forgé, entiers 64 bits).
- **21 opcodes** (`fce5d43893` en bac 1024, `nSpace=1024`, `pBuf`→`aOp` voisin, 901 o) : 18
  slots natifs + 3 via `OP_Goto` ; contraintes : `apCsr[0..2]` (octets 864–887) doivent rester
  0 ; `aVar` (888+) réécrit par les binds ; framing du callback (`0x01 0x00` = transparent) ;
  mesuré : `Halt` → rc=0 ; `Integer`+`ResultRow` → pilote le `iPg` FTS5 ; `OP_SqlExec` (DDL/DML
  imbriqués refusés) ; **19 `OP_SetCookie` enchaînés → 8 offsets de la page 1 persistants** ;
  `OP_Function` avec `sqlite3_context`/`FuncDef` forgés → appel natif **labo x86_64 seulement**
  (sur arm64e `xSFunc` est signé PAC et le dsc est RO).
- Contraintes d'adressage : le pivot ne remplace que la **low32** de `aData` et conserve
  `high32(tas)` → il faut `high32(tas) == high32(dsc)` (dsc `0x1_9e790000 + S`, S ≤ ~0x30000000
  → high32 = 1 attendu ; tas `0x1_6f…` : hypothèse non mesurée) ; une injection = **une** écriture
  4 o libre (deux écritures indépendantes = deux injections, non démontré) ; l'écriture
  **relative** `aData + 36 + 4*P2` ne donne pas d'adresse dsc (slide + ASLR tas).
- Il manque aussi le **pont dynamique vers les opcodes** (payload `aOp` construit en SQL depuis
  la fuite) pour écrire à une adresse runtime sans 2ᵉ sauvegarde ; non démontré à ce jour.

### 1.6 M6b — variante « 2 sauvegardes » (statique)

Sauvegarde 1 = base « dyn » (M4/M5) qui écrit le slide dsc dans la copie compactée (relue sur
le PC). Sauvegarde 2 (même boot) = base piégée dont le payload statique porte
`adresse = 0x1e41548f8 + S` / `0x1edec46a4 + S` / etc. ; il faut alors une base « écriture »
écrasant l'`aOp` (section 3, non consolidée). Le slide est stable jusqu'au reboot ; les clés
PAC IA sont aussi par boot (`agents/jop-signed-ptrs` § 1.3).

### 1.7 M7 — escalade : état des pistes

| Piste | Ce que donne l'écriture | Verrou | Réf. |
| --- | --- | --- | --- |
| **A. `funcFlags`** (data-only, 1 écriture 4 o sans PAC) : mot `0x1edec46a4` (`sqlite_rename_column`) etc. → effacer `SQLITE_FUNC_INTERNAL` (0x40000) → 9 fonctions ALTER TABLE appelables depuis SQL | effet **non démontré** (lecture de code : réécriture de SQL de schéma via `Parse` local ; DoS possible ; pas d'exécution SQL ni d'écriture hors `Parse` vus) | validation labo à faire (`agents/funcflags`, tâche annulée/à reprendre) | `agents/dsc-target` § 4.2 |
| **B. JOP par copie de pointeurs signés** : 863 slots IA/mod 0 interchangeables (`blraaz`) ; swap `m.xFree` (0x1edec2218, appelé avec `x0` = tampon attaquant) vers un gadget (29 cibles à appel indirect depuis `x0`, 43 à store) | pas de code arbitraire direct (univers = 521 fonctions internes, pas `system`) | exige **lecture 8 o + écriture 8 o** (PAC clé du boot absent du fichier ; une écriture 4 o casse l'auth) + chaîne JOP à construire ; scan `x1/x2` restant | `agents/jop-signed-ptrs` § 0, § 3–4 |
| **C. Forge PAC `xFree` → `system`** | `system("<contenu du tampon libéré>")` en root | slide + calcul PAC (QARMA3, clé IA du boot) + **8 o** (2 écritures) + offset de `system` dans le dsc (non extrait) | `agents/dsc-target` § 4.1 |
| **D. CVE-2026-119374** (`fts5FlushSecureDelete` 0x19e8fd434 : code vulnérable **présent** en 27.3, boucle `iKeyIn` 32 bits sans borne) | labo XZone : 180 o hors bloc de 640, mais le voisin est le tampon `aIdx` de la fonction elle-même → aucun primitif | pas d'objet utile placé après ; varints contraints (ratio ≤ 1,8) | `agents/secdel-xzone`, `agents/dsc-target` § 6 |
| **E. `ORDER BY rank` / `DIRECTONLY`** (correctif SQLite 22/12 absent du fork Apple) | à tester : fonction `rank` stockée en `%_config` interpolée dans un prepare → exécute des fonctions `SQLITE_DIRECTONLY` (ex. `fts3_tokenizer`) dans un schéma | non testé au labo ; effet utile inconnu (le refus « flag éteint » est à l'exécution) | `agents/web-watch-2412` § 5–6 |
| F. `fce5d43893` + `OP_Function` (labo) | appel natif avec 3 registres en args au labo x86_64 | sur arm64e `xSFunc` signé PAC + buffer forgé inscriptible à adresse connue inexistant | `agents/fce5-aop` § 0 |

Hors chaîne (autres équipes) : CoreTrust 27.x (notes 06/07 d'IA 3 : durcissements 27.2,
sous-système composite ML-DSA neuf en 27.0, aucune faille démontrée) ; noyau 27.4b1 : C1
IOHIDFamily = lecture OOB noyau ~512 Mio après le tampon mais **entitlement HID virtuel requis**
(sources : HID physique externe ou dext), C2 AppleSEPManager = copie OOL jusqu'à 32 768 o sans
comparaison mais **entitlement `com.apple.private.applesepmanager.allow`** requis ; C3 réseau et
sandbox C10 : **aucune piste exploitable depuis une app tierce** (`agents/hid-sep-reach`,
`agents/sandbox-diff` ; C4 PF_KEY, C7 VFS = surface post-RCE root).

---

## 2. Contraintes du monde réel (vérifiées dans les artefacts)

| Question | Réponse (source) |
| --- | --- |
| Qui exécute le VACUUM ? | `BackupAgent2` : `/usr/libexec/BackupAgent2 --lockdown --oneshot -v`, uid **root**, sandbox `MobileBackup` `(allow default)`, sans `platform-application`/`get-task-allow`/`dynamic-codesigning` (`agents/backupd-environment.md` § 55, 149 ; `agents/post-rce.md` § 1) |
| One-shot ? | **Oui** (`--oneshot`) : un processus par sauvegarde → ASLR **tas** (et clés PAC) par sauvegarde ; le **slide dsc** est par boot (constant) → la fuite d'une sauvegarde vaut pour les suivantes du même boot (`agents/backupd-environment.md`, `agents/jop-signed-ptrs` § 1.3, `agents/dsc-target` § 3) |
| Quelles bases sont compactées ? | Fichiers des domaines sauvegardés ; critère **magic 16 o `SQLite format 3\0`** (pread), fichier **régulier** (VREG), non **dataless** (`SF_DATALESS`), chemin ≤ **1008** o ; **extension non testée** (`lab/backupd/prof/RAPPORT.md` § 1–2). En 27.3.1, filtre `MBShouldCompactFileAtRelativePath` : seuls `HomeDomain/Library/MessagesMetaData` et `MediaDomain/Library/SMS/{Attachments,Parts,StickerCache,Recents}` sont exclus (appareil figé en 27.3 ; les conteneurs d'apps ne sont pas filtrés) |
| Comment ? | `+[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]` (27.3 : 0x1001679d0) : `sqlite3_open_v2(src, READONLY)` + `_sqlite3_db_copy_compact` → `VACUUM main INTO` vers `makeTemporaryFilePath` ; en échec : log « Failed to compact SQLite database at %@, attempting to copy and checkpoint instead » ; la base source n'est pas modifiée (`lab/backupd/prof/RAPPORT.md` § 1 ; Test B) |
| Combien de sauvegardes ? | **2** (fuite dsc puis payload adressé) ; **1** si le payload dynamique alimente aussi l'écriture (non démontré). Une sauvegarde = un fichier compacté par base (plusieurs bases piégées possibles dans la même sauvegarde, une connexion par base) |
| Lecture du résultat | `inspect_backup.py` sur le dossier de sauvegarde (`<UDID>`), sauvegarde **chiffrée** OK : déchiffre `Manifest.db` + le fichier, mot de passe demandé (ou `NB_BACKUP_PASSWORD`), venv `iphone-backup-decrypt` ; Windows : `py -3 lab\tests\inspect_backup.py "C:\Users\…\Apple\MobileSync\Backup\<UDID>"` (`lab/tests/test-smuggle-27.3.md` § 6–7.1) |
| Piège de nom | La table créée en `vacuum_db` qui porte le même nom que la vue `pwn` de `main` rend la copie **illisible en ouverture normale** (`malformed database schema (pwn) - table pwn already exists`, constaté in-app 24/12 ; `inspect_backup.py` sait lire le Test B). Pour un nouveau canal de sortie : **préférer un nom sans homonyme** (ex. `out_leak`, `sink`) ou adapter l'inspecteur (PRAGMA `writable_schema=ON` / lecteur brut) |
| Taille / génération | Bases construites sur le PC par les générateurs Python (amalgame 3.54.0 `sqlite3_354`, options Apple-like — `agents/dyn-payload/RAPPORT.md` § 1) ; Test B : 28 672 o source → 16 384 o compactée ; bases labo « join » : dizaines–centaines de Ko |
| Risques | Un payload incorrect peut faire échouer la compaction (« attempting to copy and checkpoint instead ») ou tuer `BackupAgent2` (sauvegarde en échec, à éviter pendant les sauvegardes utiles) ; ne pas restaurer une sauvegarde contenant une base piégée ; un test device ne se fait qu'après révocation de la directive, accord explicite et sauvegarde |

---

## 3. Squelette des bases (étapes 1 et 2)

### 3.1 Base « dyn » (lecture, étape 1) — squelette éprouvé au labo

Source de vérité : `agents/dyn-payload/gen_dyn.py` (105 lignes) + `demo.sh` (rejoue tout) ;
construite à partir de la base join `agents/xzone-exploit/gen_join_payload.py` (`tx` R=77,
`ty` R=88/K=50). Schéma logique de `main` :

- `ft` FTS5(a) (pour `bytecode`) ; `go`(1 ligne) ; tables d'ombre copiées `p_data`, `p_idx`,
  `p_docsize`, `p_config`, `p_tx_data`, `p_tx_idx`, `p_tx_docsize`, `p_tx_config` ;
- vues-décoy à 0 ligne (obligatoires pour la boucle de copie) : `lp`, `pdyn`, `pwn`, `tx_*`,
  `v_*` ;
- lignes forgées `sqlite_schema` **type='table'** (passe 1) : `lp` (fuite brute), `pdyn`
  (CTE : `bytecode` → entier → `LE64(n−14)` → feuille `ty` réécrite), `pwn(z)` ;
- lignes forgées **type='index'** (passe 2) : `CREATE VIRTUAL TABLE tx USING fts5(c0, content='')`,
  `CREATE VIRTUAL TABLE v USING fts5(c0, content='')`, et le trigger :
  `CREATE TRIGGER tr AFTER INSERT ON go BEGIN DELETE FROM v_data; INSERT INTO v_data SELECT * FROM pdyn; …; INSERT INTO pwn SELECT 'row:'||x.rowid FROM tx('a*') AS x CROSS JOIN v('a*') AS y; END`.

Règles mesurées (à respecter dans tout générateur) : vtabs **dans `vacuum_db`** (pas `temp`) ;
trigger de `vacuum_db` ne référence pas `main` ; dans les passes 1/2 un nom non qualifié se
résout d'abord dans `main` (d'où l'instruction CTE unique pour `pdyn`) ; `INSERT` de schéma →
`rc=11` ; `CREATE TABLE` sans `IF NOT EXISTS` → `rc=11` ; concaténer des blobs par
`unhex(hex(a)||hex(b))` (`||` rend du TEXTE) ; `bytecode()` interdit dans un trigger (le lire
en passe 1 et stocker dans une table).

Pour l'étape 1 « réelle », il reste à : lire les 8 o de `pModule` (M5), écrire le résultat dans
une table au nom sans homonyme, et relire sur le PC.

### 3.2 Base « écriture » (étape 2, adressée dsc) — non consolidée

Briques existantes à assembler (pas encore un générateur unique) :
- `agents/fce5-aop/gen_pw.py` + `mkprog.py` : base à `tx`/`ty` + `n`(3 lignes) + ligne forgée
  `CREATE TABLE IF NOT EXISTS pwn AS SELECT count(*) FROM n CROSS JOIN ty('a*') AS y CROSS JOIN tx('c0 : a') AS x` ;
  901 o de payload `aOp` (21 opcodes) ; contraintes `apCsr`=0, framing `0x01 0x00` ;
- ou `agents/vdbe-target` (3 opcodes, 102 o, plus simple) ; `agents/vdbe-rop` § 2.7 pour la
  séquence pivot (`op0` low32 de `aData`, `op1` écriture 4 o à `aData'+36`) ;
- adresses dsc cibles : `agents/apple-offsets` (module FTS5 0x1e41548f8, `base_libsqlite3`
  0x19e790000) et `agents/dsc-target` § 4.2 (`funcFlags` 0x1edec46a4) ; à décaler par le slide
  `S` lu en étape 1.
- **Manquant** : validation labo de l'écriture vers une cible dsc avec slide connu et
  `high32(tas)==high32(dsc)`, et/ou variante dynamique ; à faire par les sous-agents en cours
  (`arb-write`, `dyn-read`).

---

## 4. Verrous restants (par ordre d'importance)

| Rang | Verrou | Ce qu'il faut pour le lever |
| --- | --- | --- |
| 1 | **Lire le pointeur complet** `pModule` (8 o) au runtime : `szLeaf` dépend d'octets inconnus, un varint ne donne qu'un octet | méthode de lecture indépendante de `szLeaf` (autre état d'itérateur, lectures répétées/balayage, exploitation de l'alignement 16 Kio du slide) — sous-agent `dyn-read` en cours |
| 2 | **Opérandes dynamiques** pour l'écriture (sinon 2ᵉ sauvegarde avec slide) | construire en SQL le payload `aOp` (comme `pdyn` pour `Fts5Data`) ou démontrer l'écriture statique adressée dsc — `arb-write` |
| 3 | **Fenêtre d'adressage** : pivot = low32 seulement, `high32(tas)==high32(dsc)` non mesuré ; une seule écriture 4 o libre par injection | mesure/argument sur high32 ; 2 injections dans un même VACUUM ; 8 o par 2 écritures (contrainte de réordonnancement de `aData` à résoudre) |
| 4 | **Escalade root** : aucune piste ne donne encore l'exécution de code | `funcFlags` (labo, effet réel inconnu) ; JOP/`xFree` (exige lecture 8 o + écriture 8 o + chaîne) ; piste `ORDER BY rank` (labo) |
| 5 | **Géométrie iOS réelle** : adjacence XZone `out→pData`/`pBuf→aOp` sous BackupAgent2 (multi-thread, allocations réelles) ; `bytecode()` dans BackupAgent2 non observé sur appareil | validation bénigne quand la directive sera révoquée (base M3 seule, sans corruption) puis paliers |
| 6 | **Après root** : jailbreak complet = signature bypass (CoreTrust/AMFI) ou faille noyau/SPTM/TXM ; persistance (SSV, `deny job-creation`) | pistes séparées, aucun candidat à ce jour |

---

## 5. Prérequis pour une validation ultérieure (aucune demande de test maintenant)

1. **Quand et seulement quand la directive est révoquée** : commencer par la base M3 seule
   (`leak_vtab_build.sql` adaptée : `pwn` → table au nom dédié), comme le Test B (aucune
   corruption, aucune donnée modifiée) ; objectif = confirmer sur l'appareil que `pwn` contient
   `vtab:…` (le mécanisme `bytecode()` est déjà vérifié statiquement dans le dylib 27.3).
2. Construire sur le PC les bases définitives (étape 1 lecture ; étape 2 écriture) avec les
   générateurs consolidés, les stocker dans `Documents/` via l'outil déjà patché (Write) ou un
   moyen équivalent, faire la sauvegarde locale chiffrée, lire avec `inspect_backup.py`.
3. Ne jamais restaurer une sauvegarde contenant une base piégée ; garder l'iPhone en 27.3.

---

## 6. Références (dans le dépôt)

| Sujet | Fichiers |
| --- | --- |
| Fuite `bytecode()` (labo + statique) | `agents/heap-leak/RAPPORT.md`, `agents/xzone-write/RAPPORT.md` |
| Pont dynamique + lecture runtime | `agents/dyn-payload/RAPPORT.md`, `gen_dyn.py`, `demo.sh` |
| Offsets Apple + lecture 8 o | `agents/apple-offsets/RAPPORT.md` |
| Opcodes VDBE (3 et 21), pivot, PAC | `agents/vdbe-target/RAPPORT.md`, `agents/vdbe-rop/RAPPORT.md`, `agents/fce5-aop/RAPPORT.md` |
| Cibles dsc, `funcFlags`, `sqlite3Config` | `agents/dsc-target/RAPPORT.md` |
| JOP par copie de pointeurs signés | `agents/jop-signed-ptrs/RAPPORT.md` |
| CVE-2026-119374 (présence 27.3, XZone) | `agents/secdel-xzone/RAPPORT.md`, `agents/dml-triggers/RAPPORT.md` |
| Backupd/BackupAgent2 : critères, entitles, sandbox | `lab/backupd/prof/RAPPORT.md`, `agents/backupd-profile.md`, `agents/backupd-environment.md`, `agents/post-rce.md` |
| Appareil : Test B, C1, oracle, logs | `docs/hotd0g-validation.md`, `lab/tests/test-smuggle-27.3.md` § 7.1, `agents/test-c/protocole.md` |
| Veille 22–24/12 (KEV, 27.4b1 v2, SQLite `rank`) | `agents/web-watch-2412/RAPPORT.md` |
| Noyau/kexts 27.4b1 (hors chaîne) | `agents/hid-sep-reach/RAPPORT.md`, `agents/sandbox-diff/RAPPORT.md`, `agents/kernel-274-diff/RAPPORT.md` |
| État d'ensemble | `docs/state-of-play.md` |

*Limites de ce plan* : synthèse sans nouvelle mesure ; les maillons marqués labo/statique ne sont
pas validés sur iPhone ; le modèle XZone est mono-thread simulé ; les offsets Apple hors
`Fts5FullTable`/`Fts5Config`/`sqlite3` (début) et `Op.p4`/`VTable.pVtab` sont upstream 3.54.0.
