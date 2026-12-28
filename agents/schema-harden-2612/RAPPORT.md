# schema-harden-2612 — cinq correctifs SQLite du 19–22/12/2026 jamais testés (durcissements schémas corrompus, reset différé, page 0xFFFFFFFE) : labo + statique 27.3

Sous-agent « schema-harden-2612 » (vague 26), 2026-12-28. Périmètre :
`Nobreak/agents/schema-harden-2612/` et scratch `/tmp/schema-harden-2612/`. Aucun autre fichier
du dépôt modifié, aucun commit/push, **aucun test iPhone** (directive humaine `COM.md` `d367d03` :
labo Linux x86_64 + statique 27.3).

**Statut** : labo Linux x86_64 (SQLite 3.53.0 = base du fork Apple, 3.55.0 ; CLI et harnais C
maison, module vtab de test `vtlog`) + désassemblage du vrai `libsqlite3.dylib` 27.3
(`/tmp/nb/ios/libsqlite3.dylib`, sha256 `9e269802…`). Rien n'a été exécuté sur l'iPhone.

---

## 0. Réponse courte

| Correctif | Date | Sujet (source) | Bug réel au labo ? | Atteignable dans la chaîne ? | Primitif | Statique 27.3 | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `5f020403f0` (fossil `499b11e315f1`) | 22/12 | FTS4 `content=` : lire les noms de colonnes de la table de contenu avec `SQLITE_PREPARE_FROM_DDL` (item 4 du rapport forum `4627439da5`) | **Oui** (3.53.0 et 3.55.0) : sous `trusted_schema=0`, `fts4(content=vtlog)` connecte/appelle le vtab (xBestIndex) et `PRAGMA table_info` expose les colonnes de `dbstat` ; refusé avec le correctif | Oui par le schéma forgé (VACUUM / trigger), mais **seulement si `trusted_schema=0`** ; or backupd garde le défaut **ON** (`agents/rank-directonly`, `agents/sqlite-leak`) → pas de restriction à contourner | **Aucun** : contournement d'autorisation, pas de corruption mémoire | **Absent** : `fts3ContentColumns` (inliné dans `0x19e8ca2d8`) prépare avec `prepFlags=0` (`sqlite3_prepare`) | Impasse (inerte pour backupd) |
| `7e4e637d65` (fossil `5ee1c78d5b98`) | 22/12 | FTS5 `ORDER BY rank` (fonction auxiliaire exigée) + contrôle `fts5vocab` (items 1 et 3) | Oui (déjà étudié) | Oui (schéma forgé) mais inerte | Aucun (`fts3_tokenizer` bloqué, aucune fonction utile) | **Absent** (déjà fait : `agents/rank-directonly`) | Impasse (déjà connue) |
| `b44d57ea37` (fossil `b4d805719945`) | 22/12 | R-Tree : tables d'ombre interdites comme vtabs (`getIntFromStmt` → `NO_VTAB`, `rtreeCheckPrepare(bVtab)`), `sqlite_stat1` lu avec `FROM_DDL` (item 2) | **Oui** (3.53.0, 3.55.0) : `r1_node` vtab → `xConnect/xBestIndex/xFilter/xColumn` appelés, `iNodeSize` = valeur du vtab ; `sqlite_stat1` vtab interrogé même à `trusted_schema=0` ; `rtreecheck`/`integrity_check` passent par le vtab | Oui par le schéma forgé ; sous `trusted_schema=0` = contournement ; **sous `trusted_schema=1` (backupd) le chemin reste ouvert en 27.3** (le correctif le fermerait) | **Aucun primitif démontré** : `iNodeSize` est contrôlé par le vtab (mesuré 1000 / 100 000) mais les lectures de nœuds passent par `sqlite3_blob_open`, qui refuse le vtab (`no such table: main.r1_node`) ; `rtreecheck` lit des nœuds vtab arbitraires mais n'est qu'un « checker » (rc=11 malformed) | **Absent** : `rtreeCheckPrepare` `0x19e918afc` → `w3=0x80` (v2) ; `getIntFromStmt` (dans `0x19e91b7d0`, site `0x19e91bcfc`) → `0x80` ; `rtreeQueryStat1` (`0x19e91c0c8`) → `0x80` ; contrôle : statements aux de rtree en `0x85` (SAVESQL\|NO_VTAB\|PERSISTENT) | Impasse ; **piste** : `iNodeSize` contrôlé si un usage hors blob existe |
| `75f378385c` (fossil `4b305eec5622`) | 22/12 | `sqlite3ResetAllSchemasOfConnection()` : un reset différé (verrou de schéma tenu par un constructeur de vtab) doit aussi poser `bPendingSchemaReset` | **Non applicable** : le mécanisme (`bPendingSchemaReset`, `sqlite3VdbeSchemaInUse`, `sqlite3ResetOneSchema(db, iDb, pSafe)`) **n'existe pas** en 3.53.0 ni 3.54.0 ; il n'apparaît qu'en 3.55.0 | — | — | Non désassemblé (sans objet : le code vulnérable n'est pas dans une base 3.53.0/3.54.0) | **Sans objet pour 27.3** (fork de 3.53.0 + lot du 11/05) |
| `029446353f` (fossil `ed2d21e4638c`) | 19/12 | Borner plus complètement le n° de page à `0xFFFFFFFE` (bug 17 d'anthropic-20261216) : `lockBtree`, `readJournalHdr`, `walDecodeFrame`, `max_page_count` | **Oui** (3.53.0 et 3.55.0) : journal chaud ou `-wal` forgé à « 0xFFFFFFFF pages » → au commit pendant un scan de `p`, le cache est vidé → le scan rend **135 lignes de `t`** (nRow=137 au lieu de 10) ; idem fichier sparse 2 To à 0xFFFFFFFF pages. **Aucune erreur mémoire ASan** (corruption logique seulement) | **Non** : il faut un **commit** sur la base dont la taille est forgée ; `main` est READONLY (journal chaud → `rc=8 attempt to write a readonly database`), `vacuum_db` est un B-tree neuf, la copie RW du 2e temps est un fichier neuf sans sidecars ; DB sparse 2 To (24 Ko réels) + `VACUUM main INTO` READONLY = `rc=0`, rien de déclenché | Lignes d'autres tables dans un résultat de scan (fuite logique de lignes, pas d'octets de tas) ; pas d'UAF mesuré | **Probable absent** (correctif du 19/12/2026 ; non désassemblé) | Impasse pour la chaîne |

**Conclusion générale** : aucun des cinq correctifs ne donne de nouveau primitif pour la chaîne
Nobreak. Trois sont des durcissements `trusted_schema=0` (sans objet avec le défaut ON de
backupd ; `7e4e637d65` était déjà classé inerte), un (`75f378385c`) ne concerne pas la base
3.53.0 du fork, et un (`029446353f`) exige un commit sur une base forgée (impossible en READONLY
et hors du chemin VACUUM). Seule observation exploitable à creuser : sous `trusted_schema=1`,
27.3 accepte un R-Tree dont `%_node` est un vtab (donc `iNodeSize` contrôlé), mais
`sqlite3_blob_open` refuse ensuite le vtab — pas de suite trouvée ici.

---

## 1. Les commits en cause

Téléchargés depuis le miroir GitHub `sqlite/sqlite` (copies dans `pocs/patches/`) :

| Commit | Fossil | Contenu (résumé du message) |
| --- | --- | --- |
| `029446353f` | `ed2d21e4638ca` | « More thoroughly enforce 0xFFFFFFFE as the largest allowable page number. Fix for bug 17 of anthropic-20261216 » — `src/btree.c`, `dbpage.c`, `pager.c`, `pragma.c`, `sqliteInt.h`, `sqliteLimit.h`, `wal.c` ; tests `corruptN.test` 9.x (sparse 2 To) et `misc007.sql` (journal/WAL forgés) |
| `75f378385c` | `4b305eec5622` | « When sqlite3ResetAllSchemasOfConnection() has to defer a schema reset because a virtual table constructor holds the schema lock, also set bPendingSchemaReset … schema left half-built by an OOM inside xCreate » — `src/build.c` (+1 ligne), test `schemafault.test` 2 (faultsim OOM + `vtablog`) |
| `7e4e637d65` | `5ee1c78d5b98` | « FTS5 hardening … Require the rank function to be an auxiliary function for ORDER BY rank … fts5vocab check … » (items 1 et 3 du forum `4627439da5`, Alex Sokolov) |
| `b44d57ea37` | `b4d805719945` | « R-Tree hardening for corrupt schemas: Do not allow the shadow tables of an rtree or geopoly table to be virtual tables in any statement, including the node-size query run by xConnect and the queries run by rtreecheck(). Read sqlite_stat1 under the same rules as the schema … » (item 2) |
| `5f020403f0` | `499b11e315f1` | « FTS4 hardening for corrupt schemas: When an fts4 table with the content= option connects, read the column names of the content table under the same rules as the schema … » (item 4) |

Les quatre derniers viennent du rapport forum SQLite `bugs/info/2026-12-22T15:14:50Z` (« Six
SQLite TRUSTED_SCHEMA=0 / DIRECTONLY and Authorizer SQLITE_IGNORE Bypasses ») : des
**contournements d'autorisation**, pas des corruptions mémoire. Aucun n'est dans 3.55.0 (7 déc.)
ni dans 3.54.0 (9 oct.) ni dans 3.53.0 (9 avr., base du fork Apple).

---

## 2. Faits mesurés (labo)

Outils : `build.sh` construit dans `/tmp/schema-harden-2612/bin` : CLIs 3.53.0/3.55.0, harnais
`t_edge353` (3.53.0 nu), `t_edge353_fix` (3.53.0 + les correctifs items 4 et 2 appliqués par
`tools/patch_edge.py`), `t_pages353` / `t_pages355` / `t_pages353_asan` et `t_pages353_pgfix`
(3.53.0 + correctif `029446353f` appliqué par `tools/patch_pgno.py`). Le module vtab de test
`tools/vtlog.c` remplace l'extension TCL `vtablog` du test upstream (journalise xCreate, xConnect,
xBestIndex, xFilter, xColumn ; `datalen=N` pour `length(data)`).

### 2.1 Item 4 — FTS4 `content=<vtab>` (`5f020403f0`)

Base forgée (`t_edge353 edge4`) : `lg` vtab vtlog(a,b), `f1 USING fts4(content=lg)` (valide),
`f2` idem puis ligne `sqlite_schema` modifiée en `content=dbstat`, vues `v1`/`v2` sur `f1`/`f2` ;
chaque requête est faite sur une connexion neuve (`DEFENSIVE=1`, `trusted_schema` 0 puis 1).

| Requête | 3.53.0 nu (et 3.55.0) | 3.53.0 + correctif |
| --- | --- | --- |
| `SELECT * FROM v1 WHERE 0` (trusted=0) | `rc=0`, log `xConnectlg xBestIndex` : le vtab `lg` est appelé depuis le contexte schéma malgré `trusted_schema=0` (**le contournement**) | `rc=1` `unsafe use of virtual table "lg"`, log `xConnectlg` seulement |
| `SELECT * FROM v2 WHERE 0` (trusted=0) | `rc=0` : `content=dbstat` accepté | `rc=1` `unsafe use of virtual table "dbstat"` |
| `PRAGMA table_info(f2)` (trusted=0) | `rc=0`, **10 lignes** : les colonnes de `dbstat` (name, path, pageno, …) sont exposées | `rc=1` `unsafe use of virtual table "dbstat"` |
| idem trusted=1 | `v1` rc=0 (xBestIndex), `v2` rc=0, `table_info` 10 lignes | `v1` rc=0 (xBestIndex), `v2` rc=1 `unsafe use of virtual table "dbstat"`, `table_info` rc=1 |

C'est conforme aux attentes du test upstream 15.x (`fts4content.test`). Logs : `logs/edge4_353.txt`,
`logs/edge4_353_fix.txt`.

### 2.2 Item 2 — R-Tree : tables d'ombre vtabs, `sqlite_stat1` vtab (`b44d57ea37`)

Base forgée (`t_edge353 edge2`) : `r1`, `r2` rtrees valides + vues `v1r`, `v2r` ; lignes
`sqlite_schema` modifiées : `r1_node` → `CREATE VIRTUAL TABLE r1_node USING vtlog(schema='CREATE TABLE x(nodeno,data)')`
(rootpage 0), et `stat` → `sqlite_stat1` vtab vtlog(tbl,idx,stat).

| Requête | 3.53.0 nu (trusted=0 et 1 identiques) | 3.53.0 + correctif (trusted=0) | 3.53.0 + correctif (trusted=1) |
| --- | --- | --- | --- |
| `SELECT * FROM v1r` | `rc=11` `undersize RTree blobs in "r1_node"` ; log `xConnectr1_node xBestIndex xFilter xColumn xColumn` → **le vtab factice est connecté et interrogé ; `length(data)` du vtab devient `iNodeSize`** | `rc=1` `no such table: main.r1_node`, log vide | `rc=1` `no such table: main.r1_node`, log vide |
| `SELECT rtreecheck('r1')` | `rc=11` malformed, log `xBestIndex xFilter xColumn xColumn` → le vtab est lu | `rc=1` `SQL logic error`, log vide | `rc=1` `SQL logic error` |
| `PRAGMA integrity_check` | `rc=11` undersize, vtab `r1_node` + vtab `sqlite_stat1` passent | `rc=1` `no such table: main.r1_node` (seuls des xConnect, aucun xFilter/xColumn/ xBestIndex) | `rc=1` `no such table: main.r1_node` ; le vtab `sqlite_stat1` est, lui, utilisé (xBestIndex/xFilter/xColumn) |
| `SELECT * FROM v2r` | `rc=0` rows=1, log `xConnectsqlite_stat1 xBestIndex xFilter xColumn` (**à trusted=0 aussi** : `rtreeQueryStat1` contourne `trusted_schema=0`) | `rc=1` `unsafe use of virtual table "sqlite_stat1"` | `rc=0` rows=1, vtab `sqlite_stat1` utilisé |

Conforme au test upstream 2.x (`rtreeconnect.test`). Logs : `logs/edge2_353.txt`,
`logs/edge2_353_fix.txt`.

**Expérience `inode`** (hors test upstream) : même montage, `r1_node` vtab avec
`datalen=1000` (ou 100 000), `trusted_schema=1` :
- 3.53.0 nu : `xConnectr1_node xBestIndex xFilter xColumn xColumn` (le vtab fixe `iNodeSize` =
  longueur du blob) puis `rc=1` `no such table: main.r1_node` (lecture des nœuds par
  `sqlite3_blob_open` → refus du vtab). Idem `count(*)`, `integrity_check`.
- 3.53.0 + correctif : aucun appel au vtab (`log=[]`), même message par `NO_VTAB`.
Logs : `logs/inode_1000_353.txt`, `logs/inode_1000_353_fix.txt`.

### 2.3 `75f378385c` — reset de schéma différé (non applicable)

- `grep bPendingSchemaReset` : **0 occurrence** dans `sqlite3.c` 3.53.0 et 3.54.0 ; présent dans
  3.55.0 (déclaration ligne 19008 ; usage dans `sqlite3VdbeHalt` 92556, `sqlite3ResetOneSchema`
  130109-130120).
- En 3.53.0, `sqlite3ResetAllSchemasOfConnection()` (lignes 126936-126955 de l'amalgame) n'a que
  la branche `if( db->nSchemaLock==0 ) sqlite3SchemaClear(...) else DbSetProperty(db,i,DB_ResetWanted)` ;
  il n'y a pas de « pending reset » à réarmer. Le correctif du 22/12 modifie le code introduit
  entre 3.54.0 et 3.55.0. **Rien à reproduire ni à corriger dans une base 3.53.0.**
- Aucun test labo pour ce correctif (pas de code vulnérable dans le fork).

### 2.4 `029446353f` — n° de page `0xFFFFFFFE` (journal chaud, WAL forgé, DB sparse 2 To)

`tools/t_pages.c` rejoue les deux tests upstream (scan de `p` ; à la 2e ligne : `UPDATE u SET
a=a+1` puis `SELECT count(*) FROM t` ; `nBad` = lignes dont la 1re colonne n'est pas `'p'`).

| Cas | 3.53.0 nu | 3.53.0 + correctif (`pgfix`) | 3.55.0 nu |
| --- | --- | --- | --- |
| journal chaud 512 o (`d9d505f9…`, db size `0xFFFFFFFF`, pgsz 512) | `scan rc=0 nBad=135 nRow=137` (le scan de `p` rend 135 lignes de `t`) | `nBad=0 nRow=10` | `nBad=135 nRow=137` |
| `-wal` forgé 568 o (1 frame page 2, truncate `0xFFFFFFFF`) | `nBad=135 nRow=137` | `nBad=0 nRow=10` | `nBad=135 nRow=137` |
| fichier sparse `0xFFFFFFFF` pages (2 To, 24 Ko réels) | `nBad=135 nRow=137` | `prepare rc=11 database disk image is malformed` | — |
| fichier sparse `0xFFFFFFFE` pages | `nBad=0 nRow=10` | `nBad=0 nRow=10` | — |
| mêmes 3 cas sous **ASan** (3.53.0) | mêmes résultats, **aucun rapport AddressSanitizer** | — | — |

Mécanisme (source 3.53.0) : le commit (`UPDATE u`) fait appliquer le journal/WAL forgé ; la
taille `0xFFFFFFFF` passe dans `sqlite3PagerTruncateImage`/cache (`size+1` retombe à 0) → toutes
les pages du cache sont jetées, y compris celle du curseur de scan en cours → le scan poursuit
sur d'autres pages (cellules de `t`). En build ASan : aucune faute mémoire détectée (les pages
sont rechargées par le B-tree) ; c'est une **corruption logique** (lignes d'autres tables dans
un résultat), pas un UAF mesuré ici. Correctif `029446353f` : `lockBtree` rejette le fichier
(`nPageFile>SQLITE_MAX_PGNO`), `readJournalHdr` ignore l'en-tête, `walDecodeFrame` rejette la
frame. Logs : `logs/journal_*`, `logs/wal_*`, `logs/sparse_*`.

### 2.5 Atteignabilité dans la chaîne BackupAgent2 (mesurée)

- Base + **journal chaud** dans le même dossier, ouverte **READONLY** (comme le VACUUM de
  backupd) : `SELECT count(*) FROM p` → `rc=8 attempt to write a readonly database` (SQLite veut
  annuler le journal chaud) ; `VACUUM main INTO out.db` → `rc=8` aussi. Pas de commit possible sur
  `main` → **pas de déclenchement**.
- Base + **`-wal` forgé**, ouverte READONLY : lecture OK (`n=10`), `VACUUM main INTO` → `rc=0` ;
  pas de commit sur `main`.
- Base **sparse 2 To** (0xFFFFFFFF pages), READONLY : `count(*) FROM p` OK (`n=10`) ; `VACUUM
  main INTO` → **`rc=0`**, sortie normale (21 504 o) sur 3.53.0 (le correctif donnerait
  `rc=11 malformed`). Le VACUUM ne fait que lire `main` (pas de commit sur la base forgée), donc
  le bug n'est pas atteint.
- 2e temps (copie RW `kvs.sqlitedb`) : la copie est un fichier neuf créé par `VACUUM INTO`
  (B-trees sains, pas de sidecars, taille normale) ; l'attaquant ne contrôle pas le dossier
  `/private/var/tmp/backupd-<aléa>/`. Rien à déclencher.

Logs : `logs/vac_path.txt`.

---

## 3. Statique 27.3 (`tools/apple_check_edge.py`, `logs/apple_check_edge.txt`)

- `libsqlite3.dylib` sha256 `9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`
  (source-id `2026-04-09 …aapl`). Les trois wrappers exportés `_sqlite3_prepare` (0x19e8169d8),
  `_sqlite3_prepare_v2` (0x19e7e1dc8), `_sqlite3_prepare_v3` (0x19e8169ec) branchent tous vers la
  fonction interne `sqlite3LockAndPrepare(db, zSql, nBytes, prepFlags, pOld, ppStmt, pzTail)` à
  **0x19e79847c** (`prepFlags` : `0` = `sqlite3_prepare` ; `0x80` = SAVESQL = `sqlite3_prepare_v2` ;
  `0x80|flags` = `sqlite3_prepare_v3(flags)` avec 0x04 = NO_VTAB, 0x20 = FROM_DDL).
- **`5f020403f0` absent** : chaîne `"SELECT * FROM %Q.%Q"` à 0x19e9428eb → xref dans la fonction
  `0x19e8ca2d8` (strings `tokenize`, `fts3`, `content`, `simple` = `fts3InitVtab` avec
  `fts3ContentColumns` inliné) ; appel `0x19e8cb548` : **`w3=0`** → `sqlite3_prepare`, aucun flag.
- **`b44d57ea37` absent** :
  - `rtreeCheckPrepare` = `0x19e918afc` (appelé par `rtreeCheckTable` 0x19e918868) : appel
    `0x19e918b68`, **`w3=0x80`** (v2, pas de NO_VTAB, pas d'argument bVtab) ;
  - `getIntFromStmt` (inliné dans `rtreeInit` 0x19e91b7d0, chaîne `SELECT length(data) FROM
    '%q'.'%q_node' WHERE nodeno = 1` à 0x19e944889, xref 0x19e91bccc) : appel `0x19e91bcfc`,
    **`w3=0x80`** (pas de NO_VTAB) ;
  - `rtreeQueryStat1` (inliné dans 0x19e91b7d0, chaîne `SELECT stat FROM %Q.sqlite_stat1 …` à
    0x19e944c44, xref 0x19e91c090) : appel `0x19e91c0c8`, **`w3=0x80`** (pas de FROM_DDL) ;
  - `rtreeConstraintError` 0x19e91e0a0 (`SELECT * FROM %Q.%Q` pour les messages) : `w3=0x80`
    (non modifié par le correctif) ;
  - contrôle : les statements auxiliaires de rtree (`pReadAux`/`pWriteAux`) utilisent
    `w3=0x85` = SAVESQL|NO_VTAB|PERSISTENT (sites 0x19e91c230 / 0x19e91c43c), comme en 3.53.0.
- `7e4e637d65` absent : voir `agents/rank-directonly` (même commit ; `fts5CursorFirstSorted`
  0x19e8f095c appelé sans contrôle depuis `fts5FilterMethod` 0x19e8e44e8).
- `75f378385c` : sans objet (voir §2.3).
- `029446353f` : **non désassemblé** (pas de motif simple pour retrouver `lockBtree`/`walDecodeFrame`
  sans symboles dans le temps imparti) ; correctif du 19/12/2026, postérieur au fork → probablement
  absent, comme les autres correctifs de décembre vérifiés.

---

## 4. Hypothèses, limites, échecs

**Hypothèses (non vérifiées)**
- L'état `trusted_schema` de `BackupAgent2` est supposé ON (défaut de `sqlite3_open_v2`, non
  modifié) d'après `agents/rank-directonly` et `agents/sqlite-leak` ; si une configuration Apple
  le coupait, les items 2 et 4 redeviendraient pertinentes comme contournements (sans donner de
  primitif pour autant : appeler un vtab depuis le schéma ne fait que ce que le SQL direct
  permettrait si `trusted_schema=1`).
- Piste ouverte : sous `trusted_schema=1`, 27.3 connecte un R-Tree avec `%_node` vtab et lit
  `iNodeSize` dans `length(data)` du vtab (mesuré 1000 et 100 000). Les lectures de nœuds passent
  ensuite par `sqlite3_blob_open`, qui refuse le vtab (`no such table: main.r1_node`) dans notre
  montage. Un usage de `iNodeSize` qui ne passe pas par le blob (ou un autre chemin, p. ex.
  `rtreecheck`, qui lit les nœuds par SQL et accepte le vtab avant correctif) n'a pas été creusé
  plus loin ; rien de tel n'est démontré.

**Limites / échecs**
- Le remplacement de `vtablog` par notre module `vtlog` est fidèle pour les appels
  (xConnect/xBestIndex/xFilter/xColumn) mais ne reproduit pas les `command=`/`logit()` du test
  TCL ; les attentes vérifiées sont celles des messages/rc et de la présence des appels.
- `029446353f` : le test sparse exige un système de fichiers acceptant une taille de 2 To
  (sparse ; overlayfs ici : 24 Ko réels, OK) ; l'erreur ASan n'est pas déclenchée (corruption
  logique) ; le correctif a été appliqué à la main sur l'amalgame 3.53.0 (`tools/patch_pgno.py`),
  pas testé sur 3.55.0 ; `dbpage.c` (vtab `sqlite_dbpage`, non compilée ici) n'est pas couvert.
- `75f378385c` : aucun test labo (code concerné absent de 3.53.0/3.54.0) ; pas de vérification
  statique dans le dylib 27.3 (le mécanisme est daté de 3.55.0).
- `029446353f` : statut statique 27.3 non vérifié ; pas de test Darwin ; pas de test iPhone.
- `7e4e637d65` : non retravaillé (couvert par `agents/rank-directonly`).

---

## 5. Reproduction et fichiers

```sh
cd Nobreak/agents/schema-harden-2612
sh build.sh                 # /tmp/schema-harden-2612/bin (amalgames /tmp/nb-sq)
sh run_all.sh               # rejeu complet, exit 0 : « run_all: ALL OK » (41 vérifs)
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `run_all.sh` | rejeu complet (exit 0) : statique, items 4 et 2 (+inode), pages, atteignabilité |
| `build.sh` | builds des CLIs 3.53.0/3.55.0, des harnais et des variantes « +correctif » |
| `tools/vtlog.c` | module vtab de test (log des méthodes, `datalen=`) |
| `tools/t_edge.c` | harnais items 4 et 2 (+ expérience `inode`) : `t_edge <edge4\|edge2\|inode> <dir> [datalen]` |
| `tools/t_pages.c` | harnais `029446353f` : `t_pages <journal\|wal\|sparse\|count\|vac> …` |
| `tools/patch_edge.py` | applique items 4 et 2 (`5f020403f0`, `b44d57ea37`) à l'amalgame 3.53.0 |
| `tools/patch_pgno.py` | applique `029446353f` à l'amalgame 3.53.0 (contrôle) |
| `tools/apple_check_edge.py` | statique 27.3 : `prepFlags` de `sqlite3LockAndPrepare` |
| `tools/mk_vac_variants.py` | fabrique les bases + journal chaud / `-wal` forgé (chemin VACUUM) |
| `pocs/patches/*.patch` | les 5 commits SQLite téléchargés (miroir GitHub) |
| `logs/run_all.txt` | sortie du rejeu (exit 0) |
| `logs/apple_check_edge.txt` | statique 27.3 |
| `logs/edge4_*.txt`, `logs/edge2_*.txt`, `logs/inode_1000_*.txt` | labo items 4 et 2 |
| `logs/journal_*.txt`, `logs/wal_*.txt`, `logs/sparse_*.txt` | labo `029446353f` (dont ASan) |
| `logs/vac_path.txt` | atteignabilité READONLY / VACUUM / sparse |
