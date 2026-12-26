# sqlite-ndays-2612 — correctifs SQLite publics postérieurs à avril 2026 : lesquels sont encore ouverts dans iOS 27.3, et ce qu'ils donnent dans le chemin `VACUUM main INTO`

Sous-agent « sqlite-ndays-2612 », 2026-12-25. Périmètre : `Nobreak/agents/sqlite-ndays-2612/`
et scratch `/tmp/sqlite-ndays-2612/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : labo Linux + statique seulement).

**Statut** : recherche web (sqlite.org, CVE, avis distros) + laboratoire Linux x86_64 (SQLite
3.53.0 et 3.55.0, amalgames officiels, options proches d'Apple ; `VACUUM main INTO` sur
connexion READONLY, comme BackupAgent2) + désassemblage ciblé du vrai `libsqlite3.dylib`
arm64e d'iOS 27.3 (`/tmp/nb-ios-sqlite/out/libsqlite3.dylib`, sha256 `9e269802…`).

---

## 0. Réponse courte

1. **Correction importante (fait nouveau, désassemblage)** : le binaire 27.3 se présente comme
   « 3.54.0 » avec un `sqlite3_sourceid()` du **2026-04-09 12:25:13 8fa8248e…aapl** (44 min après
   la sortie d'upstream 3.53.0) — mais il **contient déjà des correctifs postérieurs à avril** :
   `fts5LeafRead` (0x19e8f4630) applique `4 ≤ szLeaf ≤ nn` et `fts5LeafSeek` (inlinée dans
   `fts5SegIterSeekInit` 0x19e8fb594) applique `(iOff+nNew) > n → corruption`. Ce sont les
   correctifs FTS5 du **11/05/2026** (CVE-2026-11822 / CVE-2026-11824, livrés en 3.53.2).
   Apple a donc **rétro-porté au moins le lot de 3.53.2**. La règle « source-id avril ⇒ tout
   correctif postérieur est absent » est fausse : il faut vérifier correctif par correctif.
   En revanche, les correctifs d'août–décembre (déjà vérifiés absents par les autres rapports :
   `fts5DoSecureDelete` 11/08, `fts5MergePrefixLists` 16/12, `ORDER BY rank` 22/12) et la garde
   `nChunk<0` de `fts5ChunkIterate` (05/11) **ne sont pas dans le binaire**.
2. **Nouveau bug FTS5 confirmé vulnérable en 27.3** : l'avis forum SQLite du **29/10/2026**
   (« FTS5 Leaf Offset Underflow Causes Heap Buffer Overflow », corrigé par le check-in
   `02e598c973` du 05/11/2026, dans 3.53.6/3.55.0) — `fts5ChunkIterate` (0x19e90181c) n'a
   pas la garde `nChunk<0`. PoC labo 3.53.0 via le SELECT smuggled de `VACUUM main INTO` :
   **WRITE de 69 o** (69 écrits dans un `Fts5Buffer` de 64 o utiles ⇒ **débordement 5 o**),
   rejeté par 3.55.0. **Primitif faible** (borné à 5 o par construction) : ne remplace pas les
   primitives existantes (débordement contrôlé de 901 o / 2 056 o, écriture 4/8 o).
3. **Nouveau chemin de fuite, le plus simple vu à ce jour (CVE-2026-119375, WAL page-size
   mismatch)** : une base 4096 o en mode WAL + un fichier `-wal` voisin dont l'en-tête déclare
   512 o ⇒ `sqlite3WalReadFrame` ne lit que 512 o dans une page de 4096 o et laisse 3584 o de
   **tampon de cache de pages recyclé** ; un BLOB de 2000 o dont le corps dépasse les 512 o
   restitue ces 3584 o (dont 1504 o utiles ici) via un simple `SELECT`. Reproduit au labo
   **dans le chemin exact de BackupAgent2** (ouverture `SQLITE_OPEN_READONLY` + `VACUUM main
   INTO`) : le BLOB recopié dans la **base compactée de sortie** contient 496 o d'origine +
   **1504 o recyclés** (témoin `WITNESS_WAL_LEAK!` venu des pages de la table `prime`).
   3.55.0 : la queue est remise à zéro. **Statut 27.3 non désassemblé** (correctif du 16/08,
   postérieur au lot de mai ; probablement absent si Apple n'a rétro-porté que 3.53.2, comme le
   suggère l'absence des correctifs d'août vérifiés ailleurs). **Ni écriture, ni contrôle de
   flot** : divulgation de pages recyclées, pas une escalade.
4. **CVE-2026-11824 (et CVE-2026-11822) : FERMÉ en 27.3.** Le bug existe bien en 3.53.0 et
   donne un débordement **de taille arbitraire contrôlée** (labo : 403 o écrits après une région
   de 72 o, soit 339 o hors tampon avec k=100 feuilles `szLeaf=0` ; formule 4k−61, jusqu'à
   ~64 Ko), déclenché par un simple `MATCH 'a'` dans le SELECT smuggled. Mais `fts5LeafRead`
   et `fts5LeafSeek` d'Apple 27.3 rejettent le PoC (garde du 11/05 désassemblée).
5. **Les autres correctifs post-avril** sont soit des DoS (récursions, piles), des contournements
   d'authorizer (inutiles : backupd n'utilise pas d'authorizer), des extensions non compilées ou
   non atteignables par SQL (zipfile, sha1, session), soit des UAF/lectures déjà testés par
   `agents/sqlite-leak` (154741, 152923, 154742) ou des débordements déjà connus (154739,
   154740, 119373, 119374). Aucun ne donne un primitif **plus fort ou plus simple** que la
   chaîne actuelle ; le seul « plus simple » est la **fuite WAL** du point 3.

---

## 1. Méthode

### 1.1 Sources web (état au 25/12/2026)

- `sqlite.org/changes.html` (3.53.0 → 3.55.0), `releaselog` 3.53.2 / 3.54.0 / 3.55.0,
  `sqlite.org/cves.html`, `sqlite.org/chronology.html`.
- Avis distros (SUSE-SU-2026:6247-1, MGASA-2026-0728, Debian tracker, VulnCheck, NVD) pour la
  liste des CVE.
- Avis / rapports forum SQLite : `bugs/info/2026-10-29T14:47:00Z` (leaf offset underflow),
  `bugs/info/2026-08-17T15:54:41Z` (WAL page-size mismatch), `bugs/info/2026-08-04T08:49:27Z`
  (fts5MergeRowidLists), `bugs/forumpost/ea229da1bf` (secure-delete), forums 01/12 et 22/12
  (déjà connus), analyse Abraxas Labs de la fuite WAL.
- Check-ins : `4a5ad516ea` / `061febcf41ca` / `87b6537311` (11/05), `9cd4f9e920` (11/08),
  `f9b4ee3695` (16/08), `02e598c973` (05/11).

### 1.2 Laboratoire

- Amalgames officiels 3.53.0 (base du fork Apple, 2026-04-09, sha256 `bf3733d7…`) et 3.55.0
  (2026-12-07), options proches d'Apple (FTS3/4/5, FTS3_PARENTHESIS, FTS3_TOKENIZER, RTREE,
  DBSTAT, MATH, BYTECODE_VTAB, CARRAY, DQS=0…), `-O1 -DNDEBUG`.
- Harnais : `src/probe/vacuum_probe.c` du dépôt (modes `run` = `sqlite3_open_v2(READONLY)` +
  `VACUUM main INTO`, `query`), plus `tools/wal_probe.c` (modes `leak` et `vac`).
- PoC : `tools/build_pocs.py` (deux DB piégées FTS5 + ligne `sqlite_schema` smuggled
  `CREATE TABLE IF NOT EXISTS pwn AS SELECT rowid FROM t WHERE t MATCH 'a'`),
  `tools/build_wal_poc.py` (base WAL + `-wal` forgé).

### 1.3 Statique (Apple 27.3)

`agents/ios-sqlite/tools/disasm_libsqlite.py` + `tools/apple_check_fts5.py` (venv
`/tmp/nb-ios-venv`, capstone 5.0.7 + LIEF). Les fonctions FTS5 sont localisées sans symboles
par leur usage des trois chaînes d'erreur FTS5 (`fts5: corruption in table/page/found reading
blob`), puis leur code est lu :

| Fonction | Adresse 27.3 | Identification |
| --- | --- | --- |
| `fts5DataRead` | 0x19e8f3e64 | ouvre `sqlite3_blob_open/reopen`, `memset(&p[nByte],0,FTS5_DATA_PADDING)` (forme 3.54/3.55), `szLeaf=0` |
| `fts5LeafRead` | 0x19e8f4630 | appelle 0x19e8f3e64, puis `nn≥4 → szLeaf = U16BE(p+2)`, `szLeaf<4 || szLeaf>nn → corruption` |
| `fts5ChunkIterate` | 0x19e90181c | `nRem=[x1+0x78]`, `nChunk=MIN(nRem, [pLeaf+0xc]−iLeafOffset)` (csel x23), appel `xChunk` par `blraaz x20` |
| `fts5SegIterSeekInit` (+ `fts5LeafSeek` inlinée) | 0x19e8fb594 | 5 renvois à la chaîne « corruption on page » ; prépare le SQL `%_idx` (`term<=?`) |

---

## 2. Tableau complet des correctifs publics postérieurs au 09/04/2026

Légende : **Vérifié** = lu dans le binaire 27.3 par cette passe ; **Connu** = vérifié par un
rapport antérieur du dépôt ; **Probable absent** = correctif daté après le lot de mai et aucune
indication de rétro-portage ; « primitif » = ce que donne le bug dans le chemin
`VACUUM` (SELECT smuggled ou simple copie).

| Correctif (date) | CVE / source | Version | 27.3 | Atteignable depuis la DB piégée ? | Primitif / verdict |
| --- | --- | --- | --- | --- | --- |
| `4a5ad516ea`/`061febcf41ca`/`87b6537311` FTS5 `fts5LeafRead` `szLeaf<4`, `fts5LeafSeek` | CVE-2026-11824 + CVE-2026-11822 (09/06) | 3.53.2 | **corrigé (Vérifié)** : gardes présentes 0x19e8f4630 et 0x19e8fb594 | oui (MATCH) | débordement contrôlé arbitraire en 3.53.0 (labo : 4k−61 o, max ~64 Ko, `WRITE 403`) mais **fermé en 27.3** |
| `e1c9934f9f` FTS5 `fts5MergeRowidLists` (`detail=none`, rowids négatifs) | CVE-2026-119373 | 3.54.0 | Probable absent (04/08) | oui (MATCH préfixe) | WRITE 1 o (+9 maxi par fusion) — faible ; déjà testé par `agents/apple-353` (3.53.0) |
| `9cd4f9e920` FTS5 `fts5DoSecureDelete` | CVE-2026-119374 | 3.54.0 | **non corrigé (Connu)** `secdel-xzone` | oui (VACUUM + trigger) | 180 o dans `aIdx` puis libéré — sans levier (`agents/secdel-xzone`) |
| `d21bd37c` R-Tree `nodeWrite` UAF (`%_node` sans rowid / trigger RAISE(IGNORE)) | CVE-2026-119378 | 3.54.0 | Probable absent (été) | non testé ; **DML requis** (fission de nœuds) — pourrait passer par le chemin trigger découvert par `agents/apple-353` | UAF lecture (crash) ; non évalué |
| `a87bd24` FTS3 `fts3BestSnippet` UAF (`OR`+`NEAR`+`snippet()`) | CVE-2026-119372 | 3.54.0 | Probable absent (17/08) | oui (SELECT seul, FTS3 compilé) | UAF lecture tas / crash ; non testé (même classe que les UAF de `agents/sqlite-leak`) |
| `f9b4ee3695`/`e5bf119821` WAL : contrôle de taille + `memset` de la queue dans `sqlite3WalReadFrame` | CVE-2026-119375 | 3.54.0 | **non vérifié** (probable absent, 16/08) | oui : base WAL + `-wal` voisin (READONLY + VACUUM OK au labo) | **fuite de pages recyclées dans la sortie compactée** — reproduit labo (3.53.0), corrigé 3.55.0 ; le plus simple des leaks |
| `64459c87cc` session `sessionUpdateFind` | CVE-2026-119379 (09/10) | 3.54.0 | non pertinent | **non** (API C `sqlite3changeset_apply`, pas SQL) | — |
| `d1cdb817` `xferOptimization` authorizer | CVE-2026-145577 | 3.54.0 | non pertinent | non (pas d'authorizer dans backupd) | — |
| RIGHT/FULL JOIN USING authorizer | CVE-2026-119377 | 3.54.0 | non pertinent | non | — |
| CTE/COLLATE/VALUES-count/INSERT-RETURNING/récursions R-Tree | CVE-2026-119371, -119376, -119591, -156328, -156329 | 3.54/3.55 | — | oui | DoS (pile) seulement |
| Leaks, div0 FTS3, `sqlite3Insert` colonnes cachées | CVE-2026-156330, -156331, -156333, -156334, -156335 | 3.55.0 | -156335 : `HIDDEN_COLUMNS` non compilé | — | DoS/leaks ; sans intérêt |
| SHA1, CLI `.recover`, CLI qrfEscape, zipfile | CVE-2026-156327, -119586, -156332, -145576 | — | non compilés / CLI | non | — |
| FTS5 FTS5 `ORDER BY rank` DIRECTONLY, `fts5vocab`, divers (22/12) | `7e4e637d` (sans CVE) | après 3.55.0 | **non corrigé (Connu)** `rank-directonly` | oui | inerte (`fts3_tokenizer` bloqué) |
| FTS5 `fts5MergePrefixLists` | CVE-2026-154740 (17/12) | après 3.55.0 | **non corrigé (Connu)** `ios-sqlite` | oui (MATCH préfixe) | memcpy non borné 272 o — brique de la chaîne actuelle |
| FTS5 `fts5PoslistFilterCallback` (`MATCH 'c0 : a'`) | CVE-2026-154739 (17/12), check-in `fce5d43893` | après 3.55.0 | probable non corrigé (`apple-353` ; non désassemblé ici) | oui | WRITE 2056 o (7 o nets, extensible) — brique de la chaîne (`agents/fts5-filter`) |
| FTS5 `highlight()` curseur forgé / curseur épuisé | CVE-2026-154741, -152923 (15–17/12) | après 3.55.0 | probable non corrigé | oui | UAF lecture testés par `agents/sqlite-leak` : pas d'octets de pointeur restitués en SQL |
| FTS5 `fts5FlushOneHash` secure-delete | CVE-2026-154742 (17/12) | après 3.55.0 | probable non corrigé | DML (delete+reinsert, fts5vocab) ; via trigger de VACUUM non testé | sur-lecture tas → %_data lisible en SQL : fuite de pointeurs potentielle |
| FTS5 `fts5PoslistBlob` | CVE-2026-159504 (24/12) | 3.55.0 | probable non corrigé | exige `PRAGMA hard_heap_limit` (non exécutable dans le SELECT smuggled) + rank | lecture OOB cond. ; non retenu |
| 6 autres bugs du forum 01/12 (Issues 1–6) + divers 3.55.0 | sans CVE | 3.55.0 | — | — | déjà testés par `agents/sqlite-stronger` (écritures 1–6 o, cumuls 2–15 o) |
| **Avis forum 29/10 : `fts5ChunkIterate` `nChunk<0` (débordement par iLeafOffset>szLeaf)** | **aucun CVE** ; check-in `02e598c973` (05/11) | 3.53.6/3.55.0 | **non corrigé (Vérifié)** 0x19e90181c | oui (MATCH, SELECT smuggled) | **débordement borné 5 o** — reproduit labo (WRITE 69 pour un tampon 64, 3.55.0 rejette) — faible |

---

## 3. Détail des trois travaux de laboratoire

### 3.1 CVE-2026-11824 — `fts5ChunkIterate`, pages de continuation `szLeaf < 4` (3.53.0 seulement)

- Mécanique (3.53.0) : `fts5LeafRead` n'exige que `nn≥4` et `szLeaf≤nn` ; dans la boucle de
  `fts5ChunkIterate`, `nChunk = MIN(nRem, pData->szLeaf − 4)` devient **négatif** (jusqu'à −4)
  sur chaque page de continuation forgée avec `szLeaf=0`. `xChunk(négatif)` ne copie rien mais
  `nRem -= nChunk` **augmente nRem de 4 par page**. Après k pages, la dernière feuille
  (szLeaf = 4+nRem) fournit `nRem = nPos + 4k + …` octets à `fts5PoslistCallback` →
  `memcpy` dans `pIter->poslist` (capacité = nPos+8, minimum 64).
- PoC (`tools/build_pocs.py cve11824`) : base FTS5 `t(c0, detail=full)` d'une ligne ; `t_data`
  remplacé par : page 1 valide (nn=9, **szLeaf=8**, pgidx `0x04` à l'offset 8 qui sert aussi de
  varint `nSz=4 → nPos=2`), k=100 pages de 4 o `szLeaf=0`, dernière feuille `szLeaf=403`
  (p[4..] = motif « ABC… »). Ligne smuggled : `MATCH 'a'`.
- Mesure 3.53.0 ASan via `VACUUM main INTO` : `WRITE of size 403 … 0 bytes after 72-byte
  region` (64 o utiles) → **339 o hors tampon** ; pile `fts5PoslistCallback ← fts5ChunkIterate
  ← fts5SegiterPoslist ← fts5IterSetOutputs_Nocolset ← … ← execSql ← sqlite3RunVacuum`
  (`logs/asan_cve11824_353.log`). Taille réglable : 4k−61 o (k≤~16 000 ⇒ ≤ ~64 Ko).
- Contrôles : 3.55.0 → `rc=11 fts5: corruption in table "t"`
  (`logs/control_cve11824_355.log`). **Apple 27.3 : garde présente** → le PoC doit être rejeté
  de la même façon ; pas de test appareil (directive).

### 3.2 Avis 29/10 — `fts5ChunkIterate` avec `iLeafOffset > szLeaf` (OPEN en 27.3)

- Mécanique : feuille 1 avec `szLeaf=8` valide, terme `0a` à l'offset 4 ; varint rowid de
  9 octets aux offsets 7–15 ; varint `nPos` (5 octets non canoniques `80 80 80 80 70`) aux
  offsets 16–20 ⇒ `iLeafOffset=21 > szLeaf=8`. `fts5LeafSeek` lit son entrée pgidx à
  `p[szLeaf]=p[8]` : les octets 8..15 du varint rowid forment un varint de 8 octets dont les
  31 bits bas valent **4** (iTermOff=4, contrôle `(iOff+nNew)>n` OK : 7 ≤ 256). Puis
  `iLeafOffset+nPos=77>8` → chemin multi-pages ; premier `nChunk = 8−21 = −13` → `nRem` = 69 ;
  feuille 2 (`szLeaf=73`) → copie de 69 o dans 64 o.
- Mesure 3.53.0 ASan via `VACUUM` : `WRITE of size 69 … 0 bytes after 72-byte region`
  (**débordement 5 o**), même pile (`logs/asan_leafoffset_353.log`). 3.55.0 → corruption
  (`logs/control_leafoffset_355.log`).
- **Apple 27.3** : `fts5ChunkIterate` 0x19e90181c calculé en x23 (0x19e901854–0x19e901874) puis
  passe directement à l'appel `blraaz x20` (0x19e9018b8) **sans `cmp x23,#0` / branche vers
  `fts5IndexCorruptIdx`** ; la garde `nChunk<0` (02e598c973) est donc absente
  (`logs/apple_check_fts5.txt`). Les contrôles Apple connus (`fts5LeafRead` 4≤szLeaf≤nn ;
  `(iOff+nNew)>n`) laissent passer ce PoC (szLeaf 8 et 73 valides, 5+2=7≤256).
- Limite : c'est un débordement **borné à 5 o** (`iLeafOffset−szLeaf−8 ≤ 5`). Utile seulement
  comme confirmation que la classe « position-list » reste ouverte sur 27.3 ; pas un meilleur
  primitif que `fce5d43893`/CVE-2026-154740.

### 3.3 CVE-2026-119375 — fuite de cache de pages par désaccord WAL/base (labo, 27.3 non vérifié)

- Construction (`tools/build_wal_poc.py`) : base 4096 o en WAL (`page_size=4096`,
  `journal_mode=WAL`, `auto_vacuum=NONE`), tables `prime` (N lignes BLOB de 3996 o remplies du
  témoin `WITNESS_WAL_LEAK!` ×222) et `t(b BLOB)` (rootpage = root_t). Après
  `wal_checkpoint(TRUNCATE)` : `-wal` forgé de 568 o = en-tête (magic `0x377f0682`, version
  3007000, **page size 512**, sels `ABRA`/`XAS!`, checksums `walChecksumBytes` natifs) + 1
  frame de commit pour la page `root_t` : corps de 512 o = page feuille `0x0D` avec 1 cellule
  à l'offset 10 déclarant un **BLOB local de 2000 o** (en-tête d'enregistrement `03 9F 2C` +
  2000 × `Q` ; la cellule finit à l'offset 2016 < 4096, donc valide pour la btree 4096).
  Seuls 496 o du BLOB tiennent dans le frame ; les 1504 o restants sont lus dans la queue
  (3584 o) non initialisée de la page 4096.
- Fuite directe (`wal_probe leak`, READONLY, `PRAGMA cache_size=16` puis scan de `prime`) :
  3.53.0 → `length(b)=2000`, `b[0..495]=Q`, `b[496..] = "NESS_WAL_LEAK!WITNESS_WAL_LEAK!…"`
  (page recyclée de `prime`) ; 3.55.0 → queue à zéro (`logs/wal_leak_353.log` / `_355.log`).
- **Chemin BackupAgent2** (`wal_probe vac` = READONLY + `VACUUM main INTO`, base à 605 pages,
  `prime` créée avant `t` pour que la copie de `prime` (600 pages) fasse déborder le cache LRU
  avant la lecture de la page de `t`) : 3.53.0 → `VACUUM rc=0` et la table `t` de la **base
  compactée de sortie** contient le BLOB de 2000 o avec la **queue recyclée** (1504 o de
  `WITNESS_WAL_LEAK!`) ; 3.55.0 → queue à zéro (`logs/wal_vacuum_353.log` / `_355.log`).
  Aucun schema falsifié, aucune fonction spéciale (`bytecode()`, FTS5) : il suffit d'un fichier
  `-wal` voisin et d'une ligne qui lit `t`.
- Conditions / inconnues iOS :
  - l'ouverture READONLY d'une base WAL a créé un `-shm` dans le dossier au labo
    (`walpoc2.db-shm`) ; BackupAgent2 (root, sandbox `MobileBackup` allow default) doit pouvoir
    le faire dans le conteneur d'une app — non vérifié ;
  - il faut que le fichier `-wal` soit bien présent dans le dossier sauvegardé au moment de la
    sauvegarde (hotd0g peut écrire plusieurs fichiers) et que le compacteur ouvre la base sans
    `immutable=1` (à confirmer sur appareil, ou par statique sur `MBSQLiteFileHandle`) ;
  - le contenu divulgué est une **page de cache recyclée** de la même connexion (ici `prime`).
    Une fuite **inter-bases** (pages d'une autre base traitée avant dans le même processus
    BackupAgent2 → rangées d'une autre app, ou structures internes) est plausible mais non
    démontrée ;
  - statut du correctif en 27.3 : non désassemblé (fonctions WAL internes sans symboles).
    `f9b4ee3695` date du 16/08 ; les correctifs d'août vérifiés ailleurs sont absents
    (`fts5DoSecureDelete` 11/08) et le lot de mai est présent → **probablement encore ouvert**,
    à confirmer.
- Portée : **lecture seule**, pas d'écriture, pas d'escalade. Comme le dit l'analyse Abraxas,
  ce n'est pas une RCE. Pour la chaîne Nobreak, c'est un **canal de fuite plus simple** que
  `bytecode()` → `dyn-payload` → `dyn-read` (pas de FTS5, pas de schema forgé) : utile si l'on
  veut lire la mémoire de pages (données d'autres tables/base) sans décorer la base, mais cela
  ne remplace aucune étape vers l'exécution de code.

---

## 4. Faits / hypothèses / limites

**Faits mesurés (labo, 3.53.0 vs 3.55.0, via `VACUUM main INTO` READONLY)**
- CVE-2026-11824 : WRITE 403 (339 o hors tampon de 64), réglable 4k−61 ; 3.55.0 rejette.
- Avis 29/10 : WRITE 69 (5 o hors tampon) ; 3.55.0 rejette.
- CVE-2026-119375 : fuite de 1504 o recyclés dans le BLOB de la sortie compactée (direct et
  VACUUM) ; 3.55.0 : zéros.

**Faits statiques (Apple 27.3, désassemblage)**
- `fts5LeafRead` 0x19e8f4630 : `nn≥4 → szLeaf=U16BE(p+2)` puis rejet si `szLeaf<4 || szLeaf>nn`
  → correctif du 11/05 présent.
- `fts5SegIterSeekInit` 0x19e8fb594 : contrôle `szLeaf≥4 && szLeaf≤nn` (0x19e8fbc80–88) et
  contrôle `(iOff+nNew)>n` (0x19e8fbcec–fc) → correctifs du 11/05 présents.
- `fts5ChunkIterate` 0x19e90181c : calcul de `nChunk` puis appel direct de `xChunk` ; aucune
  garde `nChunk<0` → correctif du 05/11 absent.

**Hypothèses (non vérifiées)**
- La garde `nChunk<0` absente suffit à ce que le PoC 29/10 fonctionne sur 27.3 (aucune garde
  Apple spécifique sur `iLeafOffset` vue dans les fonctions lisibles ; non testé).
- Le correctif WAL du 16/08 n'est pas dans 27.3 (non désassemblé).
- `fts5MergeRowidLists` (119373), `fts3BestSnippet` (119372), `nodeWrite` (119378) : absents
  a priori (dates d'août) ; non vérifiés ici.
- La fuite WAL est exploitable dans BackupAgent2 (création du `-shm`, présence du `-wal`).

**Limites**
- Aucun test sur iPhone, aucun émulateur arm64e ; le binaire Apple n'est pas exécuté.
- Le désassemblage ne couvre que 4 fonctions FTS5 ; les statuts « probable » sont datés, pas
  prouvés.
- La liste des correctifs 3.53.1–3.53.7/3.55.0 sans CVE (nombreux, « AI-discovered ») n'est
  pas énumérée exhaustivement ; seuls les points déjà signalés par les autres sous-agents et
  les avis forum publics sont repris.
- Le modèle de cache de pages du labo (glibc, mono-thread) ne reproduit pas exactement la
  XZone iOS : la taille du tampon recyclé dans la fuite WAL (4096 o) et la classe XZone
  correspondante ne sont pas mesurées sur l'appareil.

---

## 5. Fichiers livrés

```
agents/sqlite-ndays-2612/
├── RAPPORT.md
├── tools/build_pocs.py          # DB piégées FTS5 : variantes cve11824 et leafoffset (SQL smuggled)
├── tools/build_wal_poc.py       # base WAL + -wal forgé (CVE-2026-119375), option --prime-first --rows=N
├── tools/wal_probe.c            # pilote leak/vac (READONLY + VACUUM INTO + lecture de la sortie)
├── tools/apple_check_fts5.py    # désassemblage ciblé 27.3 (fts5LeafRead / fts5ChunkIterate / SeekInit)
├── pocs/poc_cve11824.db, poc_leafoffset.db          # 3.53.0 (fermés en 27.3)
├── pocs/walpoc.db, walpoc.db-wal                    # 51 pages, fuite directe
├── pocs/walpoc2.db-wal                              # -wal du montage VACUUM (walpoc2.db regénérable)
└── logs/  asan_cve11824_353.log, asan_leafoffset_353.log, control_*_355.log,
           wal_leak_353.log, wal_leak_355.log, wal_vacuum_353.log, wal_vacuum_355.log,
           apple_check_fts5.txt
```

Reproduction (scratch `/tmp/sqlite-ndays-2612`, amalgames 3.53.0/3.55.0 dans `amal/`) :

```sh
python3 tools/build_pocs.py  build/cli353 work all        # DB piégées FTS5
ASAN_OPTIONS=detect_leaks=0 build/sim353_asan run work/poc_leafoffset.db work/out.db
ASAN_OPTIONS=detect_leaks=0 build/sim355_asan run work/poc_leafoffset.db work/out.db  # corrigé
python3 tools/build_wal_poc.py build/cli353 work/walpoc.db
build/wal_probe_353 leak work/walpoc.db
python3 tools/build_wal_poc.py build/cli353 work/walpoc2.db --prime-first --rows=600
build/wal_probe_353 vac work/walpoc2.db work/walout2.db
LIBSQLITE=/tmp/nb-ios-sqlite/out/libsqlite3.dylib /tmp/nb-ios-venv/bin/python tools/apple_check_fts5.py
```

## 6. Recommandations pour la suite

1. Ne plus utiliser la règle « source-id avril ⇒ absent » : vérifier chaque correctif dans le
   binaire (le lot 3.53.2 est rétro-porté).
2. La **fuite WAL (CVE-2026-119375)** mérite une vérification statique de `sqlite3WalReadFrame`
   dans 27.3 et une confirmation, quand la directive sera levée, que `MBSQLiteFileHandle`
   compacte une base WAL avec son `-wal` voisin ; si oui, c'est un canal de lecture plus simple,
   mais **pas** une escalade.
3. L'escalade reste entière : aucun de ces correctifs ne donne d'écriture ou de contrôle de flot
   nouveau ; le débordement `nChunk<0` (5 o) est trop faible pour remplacer les primitives
   existantes.

---

## Correction (IA 1, 2026-12-26)

La ligne du tableau qui étiquette `fts5PoslistFilterCallback` (`MATCH 'c0 : a'`, check-in
`fce5d43893`) **CVE-2026-154739** porte une erreur d'étiquette : d'après l'avis VulnCheck du
17/12/2026 et le correctif `2f98790`/`bbbd431a20`, **CVE-2026-154739** est la faille FTS5 `NEAR`
avec `pgsz=65536` dans `fts5ExprNearIsMatch()` (`agents/cve154739-static`, `agents/cve154739-lab`).
`fce5d43893` = `fts5MergePrefixLists`, étiqueté CVE-2026-154740 dans la ligne voisine. Le reste du
rapport n'est pas modifié.
