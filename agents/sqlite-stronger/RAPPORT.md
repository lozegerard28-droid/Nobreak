# sqlite-stronger — primitives SQLite plus fortes utilisables dans la chaîne CVE-2026-145459

Sous-agent « sqlite-stronger », 2026-12-22. Périmètre : `Nobreak/agents/sqlite-stronger/` uniquement
(scratch de travail : `/tmp/sqlite-stronger`). Aucun commit, aucun push, aucun appareil touché.

**Statut : laboratoire Linux x86_64, SQLite 3.54.0. Rien n'a été testé sur iPhone ; aucun exploit
arm64e n'est écrit.** Les faits mesurés, les hypothèses et les échecs sont séparés (§7).

---

## 0. Résumé

- **Sept primitives d'écriture mémoire hors bornes** sont reproduites sous AddressSanitizer avec le
  mécanisme exact de la chaîne CVE-2026-145459 : base piégée ouverte en `SQLITE_OPEN_READONLY`,
  `VACUUM main INTO`, `SELECT` déclencheur exécuté via une ligne falsifiée de `sqlite_schema`
  (aucun DML au moment du déclenchement ; la base malformée est construite hors ligne).
- La plus forte est **CVE-2026-154740** (`fts5MergePrefixLists`, FTS5) : un **`memcpy` de 272 octets
  hors d'un tampon de 16 384 octets** (région ASan de 16 392 octets), écrit à partir des données de
  position-list issues de la base. Déclencheur : `SELECT count(*) FROM ft('a*')`. Toujours
  vulnérable en SQLite 3.55.0 ; corrigé après (16/12/2026). C'est une écriture contiguë de
  plusieurs centaines d'octets, très supérieure aux 1–10 octets de CVE-2026-154739.
- **Six autres bugs** du rapport forum SQLite du 01/12/2026 (« Eight heap corruption issues on
  malformed databases under DEFENSIVE=ON », Issues 1–6 : 4 FTS5, 2 FTS3/4) sont aussi atteignables
  par un `SELECT` seul dans `VACUUM`. Premiers accès hors bornes mesurés : écritures de 2 à 6 octets
  (cumul minimal 2–15 octets en mode ASan `recover` pour les PoC publics). Quatre d'entre eux font
  aouter le tas glibc (abort), un autre corrompt le tas silencieusement. Ils sont corrigés dans
  3.55.0 (vérifié) donc présents dans 3.54.0.
- Les deux autres bugs du même rapport (R-Tree UAF Issue 7, `dropColumnFunc` OOB read Issue 8)
  reproduisent sous ASan en connexion normale mais exigent `UPDATE`/`DROP` : **hors du chemin
  SELECT-only** (`CREATE TABLE … AS SELECT`) imposé par `VACUUM`.
- **Ce qui manque** pour un exploit : test sur `libsqlite3` Apple arm64e, choix/façonnage de
  l'objet voisin dans `libmalloc`, transformation de la corruption en contrôle de flux ou en
  lecture/écriture arbitraire (PAC, ASLR), déclenchement d'une vraie sauvegarde. Aucun exploit
  public de CVE-2026-154740 n'a été trouvé.

---

## 1. Méthode et conditions

### 1.1 Cible et compilation

- **SQLite 3.54.0** (2026-10-09), amalgame SHA-256
  `2da161e310ef0aba3465f22a4d12b8a43723236f0942fa76e8aac523c3317243`, identique à la version de
  `libsqlite3.dylib` d'iOS 27.3 et 27.3.1 (cf. `docs/mobilebackup.md`). Options Apple connues
  (`lab/sqlite-prim/RAPPORT.md`) : FTS3/4/5, FTS3_TOKENIZER, RTREE, DBSTAT, BYTECODE, SESSION,
  SNAPSHOT, PREUPDATE_HOOK, CARRAY, PERCENTILE, JSON, DQS=3, MAX_PAGE_SIZE=65536,
  OMIT_LOAD_EXTENSION, SYSTEM_MALLOC, THREADSAFE=2.
- Build de test (gcc 13.3.0, Ubuntu x86_64) :
  `-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS
  -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE
  -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA
  -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS
  -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY
  -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0` (mêmes flags que `lab/sqlite/run_tests.sh`).
  Différences avec Apple : `DQS=0` au lieu de 3, `THREADSAFE`/`SYSTEM_MALLOC` non forcés — sans
  effet sur les bugs testés (SQL sans littéraux entre guillemets doubles).
- Binaires utilisés (non fournis) : `sqlite3_354` (CLI, sans ASan), `sqlite3_asan` (CLI
  `-fsanitize=address`), `sim_asan` (`src/probe/vacuum_probe.c` + 3.54.0, mode `run`), et leurs
  variantes `-fsanitize-recover=address` (`sqlite3_rec`, `sim_rec`) ; `sqlite3_355_asan` (SQLite
  3.55.0, même flags).

### 1.2 Base piégée et déclenchement par `VACUUM`

1. Construire la base malformée avec l'étape 1 du PoC d'origine (connexion « attaquante »,
   `defensive off` ; le fichier est fabriqué hors ligne — modèle de menace « fichier `.db` non
   fiable »). Aucune injection SQL n'est nécessaire chez la victime.
2. Y ajouter `CREATE VIEW pwn AS SELECT 1;` puis, avec `PRAGMA writable_schema=ON`, une ligne
   `sqlite_schema` : `type='table'`, `name=tbl_name='pwn'`, `rootpage=2`,
   `sql='CREATE TABLE IF NOT EXISTS pwn AS <SELECT>'`.
3. Ouvrir en **lecture seule** (connexion neuve) et exécuter `VACUUM main INTO '<sortie>'` :
   - au chargement du schéma, la vue existante + `IF NOT EXISTS` empêchent de compiler le `SELECT` ;
   - dans `VACUUM`, `execSql()` (sqlite3.c:162136, 3.54.0) exécute les `sql` de `sqlite_schema`
     commençant par `CRE` ou `INS`. La ligne `CREATE TABLE IF NOT EXISTS pwn AS <SELECT>` est
     exécutée avec `db->init.iDb = vacuum_db` et le `SELECT` lit les tables de `main` (FTS5/FTS4
     pas encore recopiées dans `vacuum_db` à cette étape).
4. Contrainte du chemin : **seuls des `SELECT` (dans `CREATE TABLE … AS SELECT`) sont exécutables**,
   pas d'`UPDATE`/`DELETE`/`DROP`. `VACUUM` fait `db->flags &= ~SQLITE_Defensive` (sqlite3.c:162308) : ouvrir en
   `DEFENSIVE=ON` ne bloque donc rien (le prérequis « DEFENSIVE=ON » du rapport forum ne protège
   pas `backupd`). `trusted_schema=off` n'empêche pas ces fonctions builtin.

### 1.3 Ce qui a été mesuré pour chaque candidat

- **(a) témoin** : `SELECT` déclencheur sur connexion fraîche durcie (`defensive on`,
  `trusted_schema off`), CLI ASan → confirme la présence du bug dans 3.54.0 ;
- **(b) chaîne** : même base piégée, `sim_asan run base.db sortie.db` (READONLY +
  `VACUUM main INTO`) → ASan ; la pile contient `sqlite3RunVacuum` ← `execSql` pour les 7 bugs ;
- **(c) sans ASan** : binaire `sim` (glibc) → comportement réel (abort ou silence) ;
- **(d) cumul** : binaire `sim_rec` compilé avec `-fsanitize-recover=address`,
  `ASAN_OPTIONS=halt_on_error=0` → somme des tailles des accès hors bornes rapportés (minimum
  observé avant arrêt/corruption ; pas un maximum théorique) ;
- **(e) contrôle** : même base et même `SELECT` sur SQLite **3.55.0** ASan → corrigé ou non.

---

## 2. Tableau des résultats

Mesures sur SQLite 3.54.0 ; toutes les lignes « ASan VACUUM » sont obtenues via
`VACUUM main INTO` sur une base piégée (logs dans `logs/`).

| Candidat | Fonction (3.54.0) | Déclencheur `SELECT` dans `CREATE TABLE … AS` | ASan via VACUUM — 1re erreur | Cumul `recover` (écritures) | Sans ASan (glibc) | 3.55.0 | Correctif |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **CVE-2026-154740** (Q7, 16/12) | `fts5MergePrefixLists` | `SELECT count(*) FROM ft('a*')` | **WRITE 272 o** à +0 après région de 16 392 o (`memcpy`, sqlite3.c:258509) | 2 écritures = **280 o** (272 @+0, 8 @+52) | abort 134, `free(): invalid next size (normal)` | **reproduit** (WRITE 272) | après 3.55.0 : Fossil `89c3edfb3a`, commit `2e21a28e`, CVE-2026-154740 (CVSS 8.5) |
| Issue 1 (01/12) | `fts5MergePrefixLists` (nTail négatif) | `… FROM ft_prefix WHERE ft_prefix MATCH 'tok*'` | WRITE 4 o à +0 après 1 032 o | 5 écritures = 15 o (max 8) | abort 134, `malloc(): invalid size (unsorted)` | corrigé (erreur de corruption) | Fossil `1a6e282e6c` ; pas de CVE trouvé |
| Issue 2 (01/12) | `fts5IndexExtractColset` | `SELECT highlight(ft,0,'[',']') FROM ft WHERE ft MATCH '{c0 c1}: ^a'` | WRITE 2 o à +0 après 72 o (+2 lectures OOB) | 1 écriture = 2 o | abort 134, `free(): invalid pointer` | corrigé (pas d'ASan) | Fossil `eba1538fb9` ; pas de CVE trouvé |
| Issue 3 (01/12) | `fts5PoslistFilterCallback` | `… FROM ft_564 WHERE ft_564 MATCH '{a c} : apple'` | WRITE 6 o à +0 après 72 o | 1 écriture = 6 o | abort 134, `corrupted double-linked list` | corrigé (erreur de corruption) | Fossil `9241f6f281` ; pas de CVE trouvé |
| Issue 4 (01/12) | `fts5PoslistOffsetsCallback` (`detail=column`) | `… FROM ft_off WHERE ft_off MATCH '{a d} : apple'` | WRITE 1 o à +5 après 72 o | 3 écritures = 3 o | rc=0, **silencieux** | corrigé (erreur de corruption) | Fossil `6ed662e2d3` ; pas de CVE trouvé |
| Issue 5 (01/12) | `fts3EvalDeferredPhrase` (FTS4) | `SELECT docid FROM ft WHERE ft MATCH '"tok1 tok2"'` | WRITE 1 o à +0 après 24 o | 2 écritures = 2 o | abort 134, `munmap_chunk(): invalid pointer` | corrigé (base malformée) | Fossil `ae0ebc20d2` ; pas de CVE trouvé |
| Issue 6A (01/12) | `fts3EvalNearTrim` / `fts3PoslistMerge` (FTS4) | `SELECT rowid FROM ft WHERE ft MATCH 'a NEAR/5 b'` | WRITE 1 o à +0 après 336 o | 4 écritures = 4 o (12 rapports ASan) | abort 134, `double free or corruption (!prev)` | corrigé (pas d'ASan) | Fossil `46a9868f78` ; pas de CVE trouvé |
| Issue 7 (01/12) | `rtreeInsertCell` / `nodeRelease` (R-Tree) | **impossible en SELECT seul** (exige `UPDATE OR REPLACE`) | non testé via VACUUM ; témoin normal : UAF **READ 4 o** dans `nodeRelease` | — | — | — | Fossil `ec7b6a713d` |
| Issue 8 (01/12) | `dropColumnFunc` / `sqlite3NestedParse` | **impossible en SELECT seul** (exige `DROP TABLE`) | non testé via VACUUM ; témoin normal : OOB **READ 8 o** dans `dropColumnFunc` | — | — | — | Fossil `95d8187ca8` |

Rappel : les régions ASan incluent l'en-tête d'allocation de SQLite (8 octets) ; une « région de
72 o » = capacité utile de 64 o pour `Fts5Buffer.p`, une région de 16 392 o = 16 384 o utiles.
« WRITE N o à +0 après la région » = l'accès fautif commence exactement à la fin du tampon.

Contrôle 3.55.0 (logs `logs/sqlite355_*.log`) : Issues 1, 3, 4 → `fts5: corruption in table` ;
Issue 5 → `database disk image is malformed` ; Issues 2 et 6 → résultat renvoyé sans ASan. Donc
les six bugs du 01/12 sont bien corrigés dans 3.55.0. CVE-2026-154740 y reproduit toujours
(WRITE 272), conformément à la fiche CVE (« through 3.55.0 »).

---

## 3. Détail par candidat

### 3.1 CVE-2026-154740 — `fts5MergePrefixLists` (le plus fort)

- **Source** : `fts5MergePrefixLists()` (amalgame 3.54.0 ligne 258378). Elle réserve une seule
  fois `nOut = somme des entrées + 9 + 10*nBuf` (l. 258421–258422), puis fusionne les listes de
  positions par rowid. Avec des listes malformées (marqueur de colonne `01` en fin de liste, le
  décodeur consomme le delta/longueur du document suivant), la sortie croît **plus que le budget,
  ligne après ligne**. L'écriture fautive mesurée est
  `fts5BufferSafeAppendBlob(&out, pI->aPoslist, pI->nPoslist+pI->nSize)` (l. 258509, branche
  « copie simple ») : un `memcpy` contigu.
- **PoC** : reproducteur public de Q7 (forum SQLite `3004005afe`, 16/12/2026) : table FTS5
  `content=''` à 216 colonnes, 215 listes de positions malformées construites via `fts5vocab` +
  suppression/réinsertion, puis `SELECT count(*) FROM ft('a*')` sur une connexion neuve. Nous
  avons vérifié que la requête **sur une connexion neuve** (donc sur la base déjà sur disque)
  déclenche le bug : la base `pocs/q7.db` (131 072 o) suffit ; aucun DML n'est nécessaire au
  déclenchement.
- **Preuve VACUUM** : `pocs/q7_vac.db` = `q7.db` + vue `pwn` + ligne falsifiée
  `CREATE TABLE IF NOT EXISTS pwn AS SELECT count(*) FROM ft('a*')`. Sous `sim_asan run` :

  ```text
  WRITE of size 272 at 0x529000009208
    #0 memcpy
    #2 fts5MergePrefixLists  sqlite3.c:258509
    #3 fts5SetupPrefixIter   sqlite3.c:258966
    #4 sqlite3Fts5IndexQuery sqlite3.c:259683
    …
    #13 execSql              sqlite3.c:162146
    #16 sqlite3RunVacuum     sqlite3.c:162405
  0x529000009208 is located 0 bytes after 16392-byte region
  ```

  En mode `recover` : 2e écriture de 8 o à +52, et une lecture hors bornes de 16 436 o
  (`logs/recover_asan_cve-2026-154740.log`). Sans ASan : `free(): invalid next size (normal)`,
  SIGABRT.
- **Nature / taille** : écriture contiguë de **272 octets** (minimum mesuré) au-delà d'un tampon
  `Fts5Buffer` de 16 384 octets, à partir de données de position-list provenant de la base
  (`pI->aPoslist`). La taille du `memcpy` dépend de la longueur du doclist copié ; rien ne borne
  cet essai à 272 o (non maximisé ici). C'est un dépassement de plusieurs centaines d'octets,
  avec des octets en grande partie choisis par le contenu de la base — qualitativement bien plus
  fort que CVE-2026-154739.
- **Version** : toujours présent en 3.55.0 (testé) ; corrigé le 16/12/2026 (Fossil
  `89c3edfb3a`, GitHub `2e21a28e8d6f579abceae3e995797a866e83356e`), CVE-2026-154740 (VulnCheck
  17/12, CVSS 8.5, CWE-122). iOS 27.3 et 27.3.1 embarquent 3.54.0 → vulnérables.
- **Limite** : c'est un bug de la même fonction que l'Issue 1, mais de cause différente (croissance
  cumulée par ligne, pas nTail négatif) : l'Issue 1 est corrigée en 3.55.0, CVE-2026-154740 non.

### 3.2 Issue 1 — `fts5MergePrefixLists`, `nTail` négatif (01/12/2026)

- Liste de positions corrompue finissant par des octets de continuation de varint : `iOff`
  dépasse `nPoslist`, `nTail` devient négatif, le contrôle `tmp.n+nTail > nTmp-20` est contourné
  et `fts5BufferSafeAppendVarint(&out, (tmp.n+nTail)*2)` émet un varint signé de 9 octets par
  rowid en collision. `MATCH 'tok*'` sur FTS5 `detail=full`.
- **Preuve VACUUM** : WRITE de 4 o à +0 après une région de 1 032 o ; cumul `recover` 15 o en
  5 écritures ; glibc : `malloc(): invalid size (unsorted)` (abort). Correction trunk :
  Fossil `1a6e282e6c` ; absent de 3.54.0, corrigé en 3.55.0 (erreur de corruption).
- **Portée** : ~15 o cumulés pour le PoC public ; moins fort que CVE-2026-154740 sur la taille,
  mais même famille (écriture de varints dans `out`, corruption du tas).

### 3.3 Issue 2 — `fts5IndexExtractColset` (01/12/2026)

- `pIter->poslist` est dimensionné à `nPos` **sans** le padding `FTS5_DATA_ZERO_PADDING` ; un
  octet `0x01` placé à `pEnd-1` fait lire `iCurrent = *p++` puis décoder un varint au-delà de
  `pEnd`, et le bloc suivant est recopié (`fts5BufferSafeAppendBlob`) au-delà du tampon.
  Déclencheur : `highlight(ft, 0, '[', ']')` avec filtre de colonnes `MATCH '{c0 c1}: ^a'`.
- **Preuve VACUUM** : WRITE 2 o à +0 après 72 o (capacité 64 o), plus 2 lectures OOB de 1 o
  (octets hors bornes recopiés → petite fuite potentielle) ; glibc : `free(): invalid pointer`.
  Corrigé en 3.55.0 ; Fossil `eba1538fb9`.
- **Portée** : 2 o écrits ici (longueur dépendante de ce que le parseur lit après `pEnd`, non
  maximisée) ; les octets écrits proviennent de la mémoire voisine (lecture OOB), pas librement
  choisis.

### 3.4 Issue 3 — `fts5PoslistFilterCallback` (01/12/2026)

- `pBuf` est prévu pour `pSeg->nPos + 20` o ; avec des chunks de feuille corrompus finissant par
  des octets de continuation (`0x80…`), `fts5IndexSkipVarint` avance au-delà de `nChunk`, et
  `fts5BufferSafeAppendBlob(&pChunk[iStart], i-iStart)` ajoute jusqu'à ~8 o de trop par page.
  Déclencheur : `MATCH '{a c} : apple'` sur FTS5 multi-pages `detail=full`.
- **Preuve VACUUM** : WRITE 6 o à +0 après 72 o ; glibc : `corrupted double-linked list`.
  Corrigé en 3.55.0 ; Fossil `9241f6f281`. Variante avec 12, 40 ou 100 pages : même mesure
  (6 o, région 72 o) — le débordement n'a pas été amplifié par ce paramètre.

### 3.5 Issue 4 — `fts5PoslistOffsetsCallback`, `detail=column` (01/12/2026)

- Avec `detail=column` + filtre de colonnes, un delta de colonne < 2 rend la colonne courante
  négative ; le varint encodé passe de 3 à 9 octets (amplification ×3) et déborde `pBuf`
  (`nPos + 20`). Déclencheur : `MATCH '{a d} : apple'`.
- **Preuve VACUUM** : 3 écritures d'1 o hors d'une région de 72 o (premier accès à +5) ; sous
  glibc, `VACUUM` renvoie 0 : corruption silencieuse. Corrigé en 3.55.0 ; Fossil `6ed662e2d3`.
- **Portée** : le débordement croît avec le nombre de deltas < 2 (×3 en théorie) mais les octets
  écrits sont des varints de valeurs négatives (peu contrôlés) ; non maximisé.

### 3.6 Issue 5 — `fts3EvalDeferredPhrase` (FTS3/4, 01/12/2026)

- Pour une phrase mixant un jeton différé (`aPoslist`) et un jeton non différé
  (`pPhrase->doclist.pList`), `aOut` est alloué à `nPoslist*2 + padding`, en ignorant
  `doclist.nList`. Une liste `p2` de `0x02` répétés émet un varint de sortie par octet sans
  avancer `p1` → débordement de `aOut`. Déclencheur : FTS4 `MATCH '"tok1 tok2"'`.
- **Preuve VACUUM** : WRITE 1 o à +0 après 24 o (capacité 16 o) ; cumul 2 o ; glibc :
  `munmap_chunk(): invalid pointer`. Corrigé en 3.55.0 ; Fossil `ae0ebc20d2`.
- **Portée** : la taille de sortie dépend de `nList` (liste non différée) alors que l'allocation
  ne dépend que de `nPoslist` → un débordement plus grand semble possible en allongeant `p2` ;
  notre essai `zeroblob(200/800)` a échoué (VACUUM renvoie `SQLITE_CORRUPT` avant l'overflow,
  autres champs de segment à raccorder) — **non maximisé**.

### 3.7 Issue 6 — `fts3EvalNearTrim` / `fts3PoslistMerge` (FTS3/4, 01/12/2026)

- `fts3EvalNearTrim` retaille `doclist.pList` en place en supposant que `fts3PoslistMerge`
  n'écrit pas au-delà de l'entrée + 20 o ; des marqueurs de colonne non monotones (ou
  `0x7fffffff`) font ré-émettre des listes dupliquées ou dépasser la sentinelle → débordement
  pendant `NEAR`. Déclencheur : FTS4 `MATCH 'a NEAR/5 b'`.
- **Preuve VACUUM** : WRITE 1 o à +0 après 336 o ; 12 rapports ASan (4 écritures, 8 lectures) ;
  glibc : `double free or corruption (!prev)`. Corrigé en 3.55.0 ; Fossil `46a9868f78`.
  (La note sœur 7B, overflow signé 64 bits dans `fts3PoslistPhraseMerge`, n'a pas été testée :
  UBSan seulement, pas une corruption mémoire directe.)

### 3.8 Candidats écartés ou bloqués

- **Issue 7 — R-Tree UAF** (`rtreeInsertCell` crée un cycle `pRoot->pParent`, `rtreeUpdate`
  ignore l'erreur et `nodeRelease` lit le nœud libéré) : témoin ASan sur 3.54.0 = `heap-use-after-free`
  READ 4 o dans `nodeRelease`. Exige `UPDATE OR REPLACE rt …` → **non atteignable** par le
  `SELECT` smuggled de `VACUUM` (pas de DML dans `CREATE TABLE … AS SELECT`).
- **Issue 8 — `dropColumnFunc` / `sqlite3NestedParse`** : OOB read de 8 o dans `db->aDb[100]`
  (témoin ASan : `heap-buffer-overflow READ of size 8`). Exige `DROP TABLE` → **non atteignable**
  par SELECT seul.
- **CVE-2026-154739** (FTS5 `NEAR` + `pgsz=65536`) : déjà caractérisée par l'équipe (write 1–10 o,
  marge malloc 8 o sur iOS) ; non retestée ici, sert de référence de comparaison.
- **CVE-2026-154741** (UAF `fts5ApiCallback` via `highlight()`/ID de curseur forgeable),
  **CVE-2026-152923** (UAF lecture, déjà reproduite), **CVE-2026-154742** (sur-lecture
  `fts5FlushOneHash`, fuite de tas via `ft_data`) : lésions de type lecture/UAF, pas des
  écritures ; utiles comme fuites potentielles pour l'ASLR mais hors du critère « write plus
  fort ». Non retestées ici.
- **CVE-2026-156329** (récursion `VACUUM`), **156330–156335** (fuites, division par zéro,
  `sqlite3Insert` avec `HIDDEN_COLUMNS` non compilé par Apple) : pas des écritures mémoire
  exploitables dans ce chemin ; écartés.
- **Release notes 3.55.0** : les correctifs généraux listés (DDL bloqué pendant une écriture ou
  pendant `sqlite3_prepare`, `CREATE INDEX` sur tables d'ombre bloqué en defensive, `printf`,
  profondeur d'expressions, contraintes R-Tree) ne donnent pas de corruption mémoire atteignable
  par un `SELECT`/`CREATE TABLE AS SELECT` ; aucun bug JSON / fenêtres / colonnes générées /
  vues / triggers atteignable dans ce cadre n'a été trouvé dans la fenêtre 3.54.0 → 3.55.0+.

---

## 4. Comparaison avec CVE-2026-154739

| | CVE-2026-154739 (NEAR) | CVE-2026-154740 (prefix merge) | Issues 1–6 (01/12) |
| --- | --- | --- | --- |
| Classe | débordement de tampon FTS5 | débordement de tampon FTS5 | 4 FTS5 + 2 FTS3/4 |
| Taille mesurée | 1–10 o (write varint) | **272 o** en un `memcpy` (+8 o) | 2–6 o (1er accès), cumul 2–15 o |
| Tampon | 64 o (`Fts5Buffer`) | 16 384 o | 16–336 o |
| Octets écrits | varint recodé, quasi fixe | données de position-list de la base | varints / blobs de la base |
| iOS 27.3 / 27.3.1 | vulnérable | vulnérable | vulnérables (3.54.0) |
| Corrigé | 16/12 (hors 3.55.0) | 16/12 (hors 3.55.0, CVE-2026-154740) | dans 3.55.0 (01/12) |
| Déclencheur via VACUUM | oui (prouvé) | oui (prouvé ici) | oui (prouvé ici, 1–6) |

Les Issues 1–6 sont corrigées dans 3.55.0 mais **3.54.0 (iOS 27.3, 27.3.1) ne les contient pas** :
elles restent donc candidates sur notre cible, même si elles sont individuellement moins larges.
CVE-2026-154740 est le candidat le plus intéressant : écriture longue et contiguë, contenu issu de
la base, base déjà sur disque, déclenchement par un simple `SELECT`.

---

## 5. Conditions pour la chaîne `backupd` / CVE-2026-145459

- `backupd` / `BackupAgent2` ouvrent la base en `SQLITE_OPEN_READONLY` et exécutent
  `VACUUM "main" INTO '<copie>'` via `_sqlite3_db_copy_compact` ; c'est exactement ce que fait
  `sim_asan run`. La base doit être un fichier régulier avec l'en-tête `SQLite format 3\0`
  (critères dans `docs/mobilebackup.md` §4) ; c'est le cas de `q7.db` / `q7_vac.db`.
- `VACUUM` efface `SQLITE_Defensive` dans `db->flags` (sqlite3.c:162308) ; le mode
  défensif de `backupd` n'empêche donc pas ces bugs. Le rapport forum les qualifie de
  « under DEFENSIVE=ON » côté connexion durcie ; dans `VACUUM`, la protection tombe.
- **iOS 27.3.1** embarque toujours SQLite 3.54.0 : ces bugs n'y sont pas corrigés. Le correctif de
  CVE-2026-145459 ne fait que retirer 5 chemins (Messages/SMS) du compactage ; les autres
  dossiers restent traités. `backupd` / `BackupAgent2` tournent en **root**.
- Côté attaquant, il faut écrire la base dans un dossier sauvegardé : l'observation du 22/12
  donne `hotd0g` en lecture-écriture sur `Containers/Data/Application` et `Media` sur 27.3 (le
  test d'écriture réel n'a pas été fait ; cf. `lab/tests/`). Rien n'a été testé sur appareil ici.
- **Contrainte d'exécution** : le SQL smuggled est un `SELECT` (dans `CREATE TABLE … AS SELECT`).
  Il ne peut pas exécuter `UPDATE`/`DROP` → Issues 7/8 hors jeu par ce chemin.

---

## 6. Ce qui manque pour un exploit arm64e

1. **Confirmer sur iPhone** : `libsqlite3.dylib` 3.54.0 est le même code et Apple compile FTS3/4/5
   (`lab/sqlite-prim/RAPPORT.md`) ; mais aucun test n'a été fait sur l'appareil. Les flags Apple
   diffèrent un peu (`DQS=3`, `SYSTEM_MALLOC`, `THREADSAFE=2`) sans effet identifié ici.
2. **Objet voisin et allocateur** : sous glibc, plusieurs bugs provoquent des aborts (`free():
   invalid pointer`, etc.) parce que les métadonnées de chunk sont en ligne. `libmalloc` iOS
   (nano ≤ 256 o, tiny ≤ 1008 o, small au-delà, quantum 16 o, métadonnées hors ligne) ne se
   comporte pas pareil : il faut identifier ce qui suit le tampon débordé dans le processus
   `backupd` (autre `Fts5Buffer`, page FTS, objet `sqlite3_stmt`, cache de pages, tampon de
   `VACUUM`…) et le placer là (`heap grooming` par la structure de la base).
3. **Du débordement au contrôle** : CVE-2026-154740 écrit 272 o contigus dans l'allocation
   suivante (taille du tampon 16 Ko → allocateur « small ») ; il faut que l'objet voisin contienne
   un pointeur ou une longueur utilisés plus tard pour obtenir lecture/écriture arbitraire ou un
   saut de contrôle. Aucun `objc`/GOT exploitable ici : SQLite est en C, `libsqlite3` est dans le
   dyld shared cache (lecture seule), et les pointeurs arm64e sont authentifiés (PAC) : un
   pointeur forgé naïf échoue.
4. **ASLR / fuites** : prévoir une fuite d'adresse (par ex. `fts3_tokenizer` 1 argument déjà
   documenté, ou les UAF/lectures CVE-2026-154741 / CVE-2026-152923 / CVE-2026-154742) ; non
   intégrée ici.
5. **Déclenchement fiable de la sauvegarde** sur l'appareil (d'abord le test bénin
   `lab/tests/test-smuggle-27.3.md`), et vérification que la base piégée n'est pas rejetée avant
   le compactage (filtre 27.3.1 sur 5 chemins seulement ; sur 27.3 tous les dossiers sont traités).
6. **Déterminisme** : un crash de `backupd` = sauvegarde échouée, pas un exploit ; il faut un
   primitif stable, testé sur plusieurs exécutions. Aucun exploit public de CVE-2026-154740 n'a
   été trouvé (VulnCheck 17/12/2026) : rien à reprendre.

---

## 7. FAITS / HYPOTHÈSES / ÉCHECS

### Faits (reproduits et mesurés ici)

- SQLite 3.54.0, ASan : Issues 1–6 et CVE-2026-154740 se déclenchent par `SELECT` seul sur
  connexion fraîche durcie (`defensive on`, `trusted_schema off`) — PoC du forum.
- Les 7 se déclenchent aussi via `VACUUM main INTO` sur connexion `SQLITE_OPEN_READONLY` avec la
  ligne `sqlite_schema` falsifiée (pile : `sqlite3RunVacuum` ← `execSql` ; logs `logs/vacuum_asan_*.log`).
- Tailles mutuellement vérifiées : CVE-2026-154740 WRITE 272 o après région 16 392 o ; Issue 1
  WRITE 4 o après 1 032 o ; Issue 2 WRITE 2 o après 72 o ; Issue 3 WRITE 6 o après 72 o ; Issue 4
  WRITE 1 o (+5) après 72 o ; Issue 5 WRITE 1 o après 24 o ; Issue 6 WRITE 1 o après 336 o.
- Cumuls `recover` : 280 / 15 / 2 / 6 / 3 / 2 / 4 octets (minimum observé, pas maximum).
- Sans ASan (glibc) : Issues 1, 2, 3, 5, 6 et CVE-2026-154740 → abort (tas corrompu) ; Issue 4 →
  `VACUUM` rc=0 silencieux.
- SQLite 3.55.0 : Issues 1–6 ne déclenchent plus d'ASan (corrigées) ; CVE-2026-154740 déclenche
  encore (WRITE 272).
- Issues 7 et 8 : témoins ASan positifs en connexion normale (UAF READ 4 o ; OOB READ 8 o) ;
  nécessitent `UPDATE`/`DROP`.
- `VACUUM` : `db->flags &= ~SQLITE_Defensive` dans `sqlite3RunVacuum` (sqlite3.c:162308, 3.54.0).

### Hypothèses (non démontrées)

- CVE-2026-154740 est exploitable sur iOS arm64e / `libsqlite3` 3.54.0 : plausible (même code,
  FTS5 compilé), **non testé**.
- L'écriture de 272 o peut être agrandie en ajustant la base (longueur du doclist copié) ;
  non mesuré.
- Les Issues 5/6 peuvent être agrandies en allongeant les listes non différées / marqueurs ;
  notre essai d'agrandissement de `p2` a échoué (base rejetée avant l'overflow) — non démontré.
- Utilité pour CVE-2026-145459 : la chronologie est compatible (bug public le 16/12 ; 27.3.1 le
  22/12) mais **rien ne prouve** que l'attaque dans la nature ait utilisé CVE-2026-154740 ou
  l'une de ces Issues ; les crédits sont différents (Qi Qin / depthfirst pour les CVE FTS5,
  Maddie Stone / Bill Marczak pour CVE-2026-145459). Hypothèse de travail seulement.
- L'objet voisin dans `libmalloc` peut être choisi pour obtenir une primitive utile : à établir.

### Échecs / non testés

- Agrandissement d'Issue 3 par plus de pages (12 → 40 → 100) : aucune augmentation (WRITE 6 o,
  région 72 o à chaque fois).
- Agrandissement d'Issue 5 par `zeroblob(200)` / `zeroblob(800)` : `sim_rec` renvoie rc=3
  (`SQLITE_CORRUPT`), aucune erreur ASan ; il faut raccorder d'autres champs de segment.
- Issues 7/8 via `VACUUM` : bloqués par la contrainte SELECT-only (pas de test VACUUM).
- Pas de test iPhone, pas de test dans `backupd` réel, pas d'exploit arm64e, pas de test
  multi-exécutions.
- Aucun CVE trouvé pour les Issues 1–6 (le fil forum cite les check-ins Fossil ; les CVE
  VulnCheck de décembre concernent 154739–154742 et 156327–156335). « Pas de CVE trouvé » ne veut
  pas dire « pas de CVE ».

---

## 8. Fichiers et reproduction

```text
agents/sqlite-stronger/
├── RAPPORT.md                         ce rapport
├── pocs/
│   ├── README.md                      mode d'emploi court
│   ├── issue1_build.sql … issue6_build.sql        étape 1 (base malformée, .open iN.db)
│   ├── issue1_trigger_fresh.sql … issue6_trigger_fresh.sql   étape 2 (connexion neuve durcie)
│   ├── issue1_vacuum_trap.sql … issue6_vacuum_trap.sql       ligne sqlite_schema falsifiée (SELECT)
│   ├── mkvac.py                       crée v1.db…v6.db à partir de i1.db…i6.db
│   ├── issue7_rtree_build.sql / issue7_rtree_trigger.sql     R-Tree UAF (hors SELECT-only)
│   ├── issue8_dropcol_build.sql / issue8_dropcol_trigger.sql OOB read (hors SELECT-only)
│   ├── q7_prefix_gen.py               générateur SQL de CVE-2026-154740 (Q7)
│   ├── q7.db                          base malformée prête (131 072 o)
│   ├── q7_vac.db                      même base + vue pwn + ligne falsifiée (SELECT count(*) FROM ft('a*'))
│   ├── q7_trigger_fresh.sql           SELECT sur connexion neuve
│   └── q7_vacuum_trap.sql             SQL appliqué pour créer q7_vac.db
└── logs/
    ├── vacuum_asan_issue1.log … issue6.log       ASan (1re erreur) via VACUUM INTO
    ├── vacuum_asan_cve-2026-154740.log           ASan (1re erreur) via VACUUM INTO
    ├── recover_asan_issue1.log … issue6.log      cumul (mode recover)
    ├── recover_asan_cve-2026-154740.log          cumul (mode recover)
    ├── plain_asan_cve-2026-154740.log            connexion neuve, hors VACUUM
    ├── sqlite355_issue1.log … issue6.log         contrôle 3.55.0
    ├── sqlite355_cve-2026-154740.log             contrôle 3.55.0
    ├── plain_asan_issue7_rtree.log / issue8_dropcol.log   témoins ASan
    └── glibc_non_asan_resume.txt                 résultats sans ASan
```

Reproduction (dans `pocs/`, avec les binaires construits par `tests/run_local_smuggling.sh`
dans `$OUT`, par exemple `/tmp/nobreak-test/out` ; `sim_asan` = `vacuum_probe.c` + ASan) :

```sh
SQLITE354=$OUT/sqlite3_354
for n in 1 2 3 4 5 6; do $SQLITE354 < issue${n}_build.sql; done   # crée i1.db … i6.db
SQLITE354=$SQLITE354 python3 mkvac.py                              # crée v1.db … v6.db
for n in 1 2 3 4 5 6; do ASAN_OPTIONS=detect_leaks=0 $OUT/sim_asan run v${n}.db vo${n}.db; done
#   ou directement pour la plus forte :
ASAN_OPTIONS=detect_leaks=0 $OUT/sim_asan run q7_vac.db q7_out.db
```

Notes : les binaires `sqlite3_asan`, `sqlite3_rec`, `sim_rec`, `sqlite3_355_asan` ne sont pas
fournis (binaires) ; ils ont été compilés avec les flags du §1.1 (et `-fsanitize=address
-fsanitize-recover=address` pour les variantes `recover`). Le `run_tests.sh` du labo fournit déjà
`sim`, `sim_asan` et `sqlite3_354`.

---

## 9. Sources

- SQLite Bug Forum, « Eight heap corruption issues on malformed databases under DEFENSIVE=ON »,
  Dominik Maier, 01/12/2026 — <https://sqlite.org/bugs/info/2026-12-01T10:50:37Z>
  (Issues 1–8, PoC SQL, check-ins Fossil : `1a6e282e6c`, `eba1538fb9`, `9241f6f281`,
  `6ed662e2d3`, `ae0ebc20d2`, `46a9868f78`, `ec7b6a713d`, `95d8187ca8`).
- Q7, « Heap buffer overflow in FTS5 prefix queries », 16/12/2026 —
  <https://sqlite.org/bugs/forumpost/3004005afe> — CVE-2026-154740 —
  <https://www.cve.org/CVERecord?id=CVE-2026-154740> ; correctif Fossil
  <https://sqlite.org/src/info/89c3edfb3a> / commit
  <https://github.com/sqlite/sqlite/commit/2e21a28e8d6f579abceae3e995797a866e83356e> ;
  avis VulnCheck du 17/12/2026 (CVSS 8.5).
- Q7, « FTS5 NEAR heap buffer overflow with pgsz=65536 », 16/12/2026 —
  <https://sqlite.org/bugs/forumpost/9c774e7435> — CVE-2026-154739 (correctif `2f98790`,
  Fossil `bbbd431a20`).
- Q7, « FTS5 auxiliary callback reads a freed position list after a rank cursor reaches EOF »,
  15/12/2026 — <https://sqlite.org/bugs/forumpost/85a5ac063a> (CVE-2026-152923).
- CVE-2026-154741 (UAF `fts5ApiCallback`, forumpost `84df900bc8`, commit `028c36f0`) ;
  CVE-2026-154742 (sur-lecture `fts5FlushOneHash`, forumpost `ea229da1bf`, commit `2e21a28e`).
- SQLite 3.55.0 (07/12/2026) — <https://sqlite.org/releaselog/3_55_0.html> et
  <https://sqlite.org/changes.html> ; 3.54.0 (09/10/2026) et 3.54.1 (16/10/2026) sur la même page.
- VulnCheck, avis SQLite du 17/12/2026 (CVE-2026-154739 à 154742) et du 20/12/2026
  (CVE-2026-156327 à 156335) — <https://www.vulncheck.com/advisories>.
- Contexte interne : `docs/mobilebackup.md`, `lab/sqlite/README.md`, `lab/sqlite-prim/RAPPORT.md`,
  `lab/exploit/fts5/RAPPORT.md`, `research/notes/05-cve-2026-145459.md`.
