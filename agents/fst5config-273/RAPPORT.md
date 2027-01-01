# fst5config-273 — layout Apple 27.3 de `Fts5Config` (dont `t`), `Fts5FullTable` et `Fts5TokenizerModule` ; **le maillon `free(vtab)` → `concat` est fermé dans le VACUUM** (la libération tombe à la fin, après tout SQL attaquant) ; preuve labo `DROP TABLE` → `concat(X'79')` sur une même connexion

Sous-agent « fst5config-273 », vague 32, 2027-01-01. Périmètre : `Nobreak/agents/fst5config-273/`
et scratch `/tmp/fst5config-273/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : statique 27.3 + labo Linux seulement).

Statut : **analyse statique du vrai `libsqlite3.dylib` d'iOS 27.3** (sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base image `0x19e790000`,
identique 27.3.1) + **laboratoire Linux x86_64** SQLite 3.54.0, modèle XZone « arène »
(`xz_arena.c` repris d'`arbwrite-xz`/`leak256-273`), `-DNDEBUG`, `-DSQLITE_DEFAULT_MEMSTATUS=0`.
Rien n'est exécuté sur iPhone ; pas de source Apple ; aucun exploit arm64e.

---

## 0. Réponse courte

| # | Question de la mission | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Layout Apple 27.3 de `Fts5Config` (0x100 o), surtout `t` (`Fts5TokenizerConfig`) et `Fts5Table`/`Fts5FullTable` ? | **Identique à vanilla 3.54.0, champ par champ.** `Fts5Config` = 0x100 o : `db` +0x00, `pGlobal` +0x08, `zDb` +0x10, `zName` +0x18, `nCol` +0x20, `azCol` +0x28, `abUnindexed` +0x30, `nPrefix` +0x38, `aPrefix` +0x40, `eContent` +0x48, `bContentlessDelete` +0x4c, `bContentlessUnindexed` +0x50, `zContent` +0x58, `zContentRowid` +0x60, `bColumnsize` +0x68, `bTokendata` +0x6c, `bLocale` +0x70, `eDetail` +0x74, `zContentExprlist` +0x78, **`t` +0x80..+0xb7** (`pTok` +0x80, `pApi2` +0x88, `pApi1` +0x90, `azArg` +0x98, `nArg` +0xa0, `ePattern` +0xa4, `pLocale` +0xa8, `nLocale` +0xb0), `bLock` +0xb8, `iVersion` +0xbc, `iCookie` +0xc0 (init -1), `pgsz` +0xc4, `nAutomerge` +0xc8, `nCrisisMerge` +0xcc, `nUsermerge` +0xd0, `nHashSize` +0xd4, **`zRank` +0xd8, `zRankArgs` +0xe0** (correction : `leak256-273` indiquait +0xd0/+0xd8), `bSecureDelete` +0xe8, `nDeleteMerge` +0xec, `bPrefixInsttoken` +0xf0, `pzErrmsg` +0xf8. `Fts5Table` = 0x28 : base 0x00..0x17, `pConfig` +0x18, `pIndex` +0x20. **`Fts5FullTable` = 0x48** (classe 80, req 72) : `pStorage` +0x28, `pGlobal` +0x30, `pSortCsr` +0x38, `iSavepoint` +0x40. | **Fait** (statique 27.3 : 100 assertions, + layout vanilla compilé) |
| 2 | Quels offsets de `Fts5Api`/`fts5_tokenizer` sont appelés, à quel moment, et avec quelle signature PAC ? | `t.pApi1` pointe un `fts5_tokenizer` (xCreate +0x00, **xDelete +0x08, xTokenize +0x10**) ; `t.pApi2` pointe un `fts5_tokenizer_v2` (iVersion +0x00, xCreate +0x08, **xDelete +0x10, xTokenize +0x18**). Appels : **xCreate** dans `sqlite3Fts5LoadTokenizer` (`0x19e8e9c64: blraaz x10`, quand `pTok==0` : 1er jetonnage ou préchargement à la connexion si `bCreate` ou « trigram ») ; **xTokenize** dans `sqlite3Fts5Tokenize` inliné (ex. `0x19e8f1d2c: blraaz x8` via `pApi1+0x10`, `0x19e8f1d78` via `pApi2+0x18` ; `x0=pTok`, `x1=pCtx`, `x2=flags`, `x3=pText`, `x4=nText`, `x5=xToken` ; v2 ajoute `x5=pLocale` (+0xa8), `x6=nLocale` (+0xb0)) pendant MATCH (parse d'expression), `xUpdate` (documents) et `fts5_locale` (0x19e90658c, flags 8) ; **xDelete** dans `sqlite3Fts5ConfigFree` (`0x19e8ea360: blraaz x8`, `x0=pTok`) à la fermeture du vtab (`xDisconnect`/`xDestroy`/erreur d'init). **Tous les appels sont `blraaz` (clé IA, modificateur 0)** ; `pTok` est une donnée (pas de PAC), `pApi1`/`pApi2` sont des pointeurs de données non signés. | **Fait** (statique 27.3) |
| 3 | Y a-t-il un moment, dans un `VACUUM main INTO` READONLY (chemin BackupAgent2), où le vtab FTS5 est libéré **alors qu'une allocation SQL de classe 80 à contenu choisi peut encore avoir lieu** ? | **NON — le maillon est fermé.** Dans le VACUUM, la seule libération du vtab est `sqlite3ResetAllSchemasOfConnection` en fin de `sqlite3RunVacuum` (après commit / avant `return`), donc **après tout le SQL attaquant**. Labo : ordre mesuré `CONCAT80` (trigger) → `RESETALL` → `XDISCONNECT` → `FREEVTAB` → `CONFIGFREE` → `VACUUM end` (rc=0 ; identique en erreur rc=19 avec `RAISE(ABORT)`). Les allocations qui suivent sont internes : `_sqlite3_db_copy_compact` (0x19e820edc) rouvre le **fichier de sortie** sur une **nouvelle connexion** et exécute deux PRAGMA fixes (`journal_mode=wal`, `user_version`) ; la **première allocation de classe 80 après le free est `sizeof(Btree)=72`** (`sqlite3MallocZero` dans `sqlite3BtreeOpen` appelé par `sqlite3_open_v2`) et **reprend exactement le bloc du `Fts5FullTable` libéré**, mais avec un contenu interne (Btree zéroé), pas choisi, et plus rien ne pointe vers l'ancien vtab. Aucun SQL attaquant n'est exécuté après le free. | **Fait** (statique + labo tracé) |
| 4 | Peut-on forcer une libération plus tôt par du SQL pur (reset de schéma, DROP, PRAGMA) ? | **Non dans le VACUUM.** `execSql` (vacuum.c) n'exécute une ligne de `sqlite_schema` que si son texte commence par `CRE` ou `INS` (source 3.54.0 ; `execSql` 0x19e854890 sur 27.3) : une ligne `PRAGMA…`/`DROP…` donne `malformed database schema` rc=11 (labo) ou est ignorée. Un trigger ne peut contenir ni DDL ni PRAGMA. Les TVF `pragma_*` sont en lecture seule et refusent l'argument pour `writable_schema` (`too many arguments … max 0`), `temp_store`, `schema_version` (labo). `PRAGMA writable_schema=RESET` n'existe pas comme chaîne dans le dylib (seulement `writable_schema` à `0x19e93d14e`, aucun `RESET` seul) → même `OP_SqlExec` avec un pointeur dsc ne peut pas l'exécuter. Les autres `ResetAll` (rollback avec `DBFLAG_SchemaChange`, `DROP`, `OP_ParseSchema`) exigent DDL/PRAGMA ou une erreur qui interrompt le VACUUM. | **Fait** (source + statique + labo) |
| 5 | Et si SQL pouvait tourner après le free (contrôle) ? | **Labo `freevt` : OUI, le bloc est repris.** `DROP TABLE ft` (xDestroy) → `FREEVTAB` → `SELECT concat(X'<79 o>')` sur la **même connexion** : `z == vtab` (même adresse), classe 80, `content_match=1` (79 octets choisis + NUL). C'est la preuve que le maillon allocateur existe ; c'est le **moment** dans le VACUUM qui manque. | **Mesuré** (labo) |
| 6 | Payload dynamique (`zMalloc=vtab` depuis la fuite `bytecode()`) ? | La fuite `vtab:%p` est disponible en SQL dans le même VACUUM (`bytecode()`), et la construction d'un pointeur 8 o en SQL à partir de cette fuite est déjà démontrée (`dyn-payload`, `dyn-read`) : la charge `zMalloc=vtab` est constructible par la même mécanique. Mais sans allocation SQL après le free, elle ne sert pas ici. | **Hypothèse** (mécanique existante, non assemblée ici) |

---

## 1. Méthode et outils

- **Statique** : `/tmp/nb/ios/libsqlite3.dylib` (sha256 vérifié), venv `/tmp/nb-ios-venv`
  (capstone 5.0.7 + LIEF 1.0.0), `agents/ios-sqlite/tools/disasm_libsqlite.py`.
  Table `sqlite3_module` fts5 à `0x1e41548f8` : les pointeurs `__AUTH_CONST` sont des
  *chained fixups* auth rebase → cible = `0x180000000 + (valeur & 0xffffffff)` (les 23 méthodes
  décodent vers `0x19e8e2c00 … 0x19e8e6b88`).
- **Layout vanilla compilé** : `tools/vanilla_layout.c` inclut l'amalgame 3.54.0
  (`/tmp/nb-sq/sqlite-amalgamation-3540000`) et imprime `sizeof`/`offsetof` de `Fts5Config`,
  `Fts5TokenizerConfig`, `Fts5Table`, `Fts5FullTable`, `Fts5TokenizerModule`, `fts5_tokenizer`,
  `fts5_tokenizer_v2`, `fts5_api` (`logs/vanilla_layout.txt`, 31 valeurs comparées).
- **Statique Apple** : `tools/check_apple.py` → **100 « ok », 0 FAIL** (`logs/check_apple.txt`).
- **Labo** : `build.sh` construit `sim_fc` à partir de l'amalgame 3.54.0 patché
  (`patch_sim_xz.py` : `SQLITE_MALLOC/FREE/REALLOC/MALLOCSIZE` → `nb_*` XZone arène, puis
  `patch_trace_fc.py` : traces `FC FREEVTAB / CONFIGFREE / INITVTAB / CONCAT80 / XDISCONNECT /
  RESETALL / VACUUM begin|end / POSTMALLOC`).
  `sim_fc` : `mk <db> [plain|pragma|drop|raise]`, `run <db> <out> [post|prag]` (ouvre en
  READONLY puis `VACUUM main INTO 'out'` ; `prag` = PRAGMA fixes sur la copie comme
  `_sqlite3_db_copy_compact`), `freevt`, `probe`.
- **Rejeu** : `sh run_all.sh` → **exit 0**, `tools/checks.py` : **25 « ok », 0 FAIL**
  (`logs/run_all.txt`).

---

## 2. Faits statiques (Apple 27.3)

### 2.1 `Fts5Config` = 0x100 o, identique à 3.54.0

`fts5InitVtab` (`0x19e8e797c`) : alloue `0x48` (`0x19e8e79d0`, Fts5FullTable) puis `0x100`
(`0x19e8e7a28`, Fts5Config) via `sqlite3Malloc` (`0x19e807130`), zéroïe les 0x100 octets
(8 `stp q0,q0, [x0,#…]` de +0x00 à +0xe0), écrit `iCookie = -1` à `+0xc0`
(`0x19e8e7a60/64`), `stp x27,x25,[x0]` (`db` +0x00 / `pGlobal` +0x08, `0x19e8e7a70`), puis les
champs listés au §0.1. Stores vérifiés (adresses) : `nCol +0x20` (0x19e8e8248), `azCol +0x28`/
`abUnindexed +0x30` (`stp` 0x19e8e7ad4), `nPrefix +0x38` (0x19e8e81d4), `aPrefix +0x40`
(0x19e8e835c), `eContent +0x48` (0x19e8e86b0), `bContentlessDelete +0x4c` (0x19e8e87d4),
`bContentlessUnindexed +0x50` (0x19e8e8938), `zContent +0x58` (0x19e8e86cc),
`zContentRowid +0x60` (0x19e8e8b60), `bColumnsize +0x68` (0x19e8e8c1c), `bTokendata +0x6c`
(0x19e8e8e00), `bLocale +0x70` (0x19e8e8c78), `eDetail +0x74` (init 0, 0x19e8e7b04),
`zContentExprlist +0x78` (0x19e8e90cc), `t.azArg +0x98` (0x19e8e8858), `t.nArg +0xa0`
(0x19e8e885c), `pzErrmsg +0xf8` (0x19e8e90dc).

`sqlite3Fts5ConfigSetValue` (`0x19e8ecf60`) : chaînes `pgsz`, `hashsize`, `automerge`,
`usermerge`, `crisismerge`, `deletemerge`, `secure-delete`, `insttoken` ; stores `+0xc4`
(0x19e8ed34c), `+0xd4` (0x19e8ed474), `+0xd0` (0x19e8ed6e0), `+0xc8` (0x19e8ed7ec), `+0xcc`
(0x19e8ed938), `+0xec` (0x19e8ed818), `+0xe8` (0x19e8ed858), `+0xf0` (0x19e8ed444) ;
`zRank`/`zRankArgs` relus à `+0xd8`/`+0xe0` (0x19e8ed900/908) et réécrits par paire
`stp x8,x9,[x20,#0xd8]` (0x19e8ed918) — **d'où la correction +0xd8/+0xe0** (le rapport
`leak256-273` citait +0xd0/+0xd8 par recopie de la liste sans vérifier ce point).
`fts5BestIndexMethod` (`0x19e8e2c40`) lit `t.ePattern +0xa4` (2 fois : 0x19e8e2d54,
0x19e8e2e84) et `bLock +0xb8` (0x19e8e2c68). `fts5RollbackToMethod` (`0x19e8e6b28`) écrit
`pgsz = 0` : `ldr x8,[x0,#0x18]` (pConfig) puis `str wzr,[x8,#0xc4]` (0x19e8e6b44).

### 2.2 `Fts5Table`, `Fts5FullTable`, `Fts5TokenizerModule`

- `Fts5FullTable` (0x48 o, req 72 → classe 80) : `pConfig` +0x18 (`str x21,[x20,#0x18]`,
  0x19e8e90e0), `pIndex` +0x20 (`str x0,[x20,#0x20]`, 0x19e8e9218), `pStorage` +0x28
  (`str x0,[x20,#0x28]`, 0x19e8e9468), `pGlobal` +0x30 (`str x25,[x20,#0x30]`, 0x19e8e90e4),
  `pSortCsr` +0x38 (`ldr x8,[x0,#0x38]` dans `xFilter`, 0x19e8e4118), `iSavepoint` +0x40
  (`str w8,[x19,#0x40]` dans `xSavepoint`, 0x19e8e6a5c ; lu/écrit dans `xRelease`,
  0x19e8e6aa0/0x19e8e6adc ; `xRollbackTo` 0x19e8e6b34).
- `Fts5TokenizerModule` (0x60 o) : `bV2Native` +0x10, `x1` +0x18 (`xCreate` +0x18), `x2` +0x30
  (`xCreate` +0x38), `pNext` +0x58 (`ldr x20,[x20,#0x58]` dans LoadTokenizer, 0x19e8e9be0).
- `sqlite3Fts5LoadTokenizer` (`0x19e8e9b74..0x19e8e9cfc`) : lit `t.azArg +0x98`,
  `t.nArg +0xa0`, cherche le module dans `pGlobal+0x48`/`pGlobal+0x50` ; si `bV2Native` :
  `pApi2 = &x2` (`str x11,[x19,#0x88]`) et `xCreate = [x20,#0x38]` ; sinon `pApi1 = &x1`
  (`str x11,[x19,#0x90]`) et `xCreate = [x20,#0x18]!` ; appelle `xCreate(pUserData, azArg+1,
  nArg-1, &t.pTok)` avec `add x3,x19,#0x80` puis **`blraaz x10`** (0x19e8e9c64) ; écrit
  `t.ePattern +0xa4` (0x19e8e9ce0) ; en erreur remet `+0x80..+0x97` à zéro
  (`stp xzr,xzr,[x19,#0x80]`, `stur xzr,[x19,#0x90]`).
- `sqlite3Fts5Tokenize` inliné : motif répété dans 8 fonctions ; ex. `0x19e90658c` :
  `ldr x8,[x22,#0x80]` (pTok), `ldr x8,[x22,#0x90]` (pApi1), `ldr x8,[x8,#0x10]` (xTokenize),
  `blraaz x8` ; si `pApi1==0` : `ldp x0,x8,[x22,#0x80]` + `ldr x8,[x8,#0x18]` (pApi2 xTokenize)
  + `ldr x5,[x22,#0xa8]` (pLocale) + `ldr w6,[x22,#0xb0]` (nLocale). Idem en
  `0x19e8f1cf4..0x19e8f1d78`.
- `sqlite3Fts5ConfigFree` (`0x19e8ea314..0x19e8ea980`) : `pTok +0x80` ; si `pTok` :
  `pApi1 +0x90` → `add x8,x8,#8` → `blraaz x8` (xDelete) sinon `pApi2 +0x88` →
  `add x8,x8,#0x10` → `blraaz x8` (0x19e8ea360) ; puis libère `azArg +0x98`, `zDb +0x10`,
  `zName +0x18`, boucle `nCol +0x20` sur `azCol +0x28` puis `azCol`, `aPrefix +0x40`,
  `zRank +0xd8`, `zRankArgs +0xe0`, `zContent +0x58`, `zContentRowid +0x60`,
  `zContentExprlist +0x78`, puis `pConfig` elle-même (dernier `sqlite3_free`).

### 2.3 `xDisconnect` et libération du vtab

`fts5DisconnectMethod` (`0x19e8e3254..0x19e8e3328`) : `pIndex +0x20` →
`sqlite3Fts5IndexClose` (`0x19e8eb49c`, 0x19e8e3274) ; `pStorage +0x28` →
`sqlite3Fts5StorageClose` (`0x19e8ec978`, 0x19e8e327c) ; `pConfig +0x18` →
`sqlite3Fts5ConfigFree` (`0x19e8ea314`, 0x19e8e3284) ; puis `sqlite3_free(pTab)` (via
`sqlite3Config.xFree`, `0x1edec2218`). `xDestroy` (`0x19e8e3328`) ajoute `DropAll` avant le même
`fts5FreeVtab`. `sqlite3VtabUnlock` appelle `xDisconnect` quand `nRef` tombe à 0.

---

## 3. Le temps du `VACUUM main INTO` (labo tracé)

Base piégée (`sim_fc mk <db> plain`) : `go(x)`, vtab `ft` FTS5, vues `pwn`/`lp`, lignes
`sqlite_schema` forgées `lp`, `pwn` et un trigger `tr` (type='index', rootpage=0,
`CREATE TRIGGER tr AFTER INSERT ON go BEGIN … concat(X'<79 o>') … END`) — la même mécanique que
`dyn-payload`/`kvs-reopen-lab`. `sim_fc run <db> <out> prag` : ouverture READONLY neuve,
`VACUUM main INTO '<out>'`, puis PRAGMA fixes sur le fichier de sortie (voir §3.2).

### 3.1 Ordre mesuré (VACUUM réussi, rc=0 ; identique en erreur `RAISE(ABORT)`, rc=19)

```text
FC VACUUM begin db=0x600000004000 iDb=0
FC INITVTAB pTab=0x600000010780 pConfig=0x600000040400
FC CONCAT80 z=0x6000000105a0 n=79                 <- SQL attaquant (trigger de copie)
FC RESETALL db=0x600000004000                     <- fin de sqlite3RunVacuum
FC XDISCONNECT p=0x600000010780
FC FREEVTAB pTab=0x600000010780 pConfig=0x600000040400
FC CONFIGFREE pConfig=0x600000040400
FC VACUUM end rc=0
FC SIM step vacuum rc=101 (DONE)
FC SIM finalize vacuum rc=0
FC POSTMALLOC n=72 p=0x600000010780               <- 1re alloc classe 80 après le free
FC SIM outprag open rc=0
FC SIM outprag journal_mode rc=11 err=malformed database schema (pwn) - table pwn already exists
FC SIM outprag user_version rc=0 err=not an error
FC SIM outprag close rc=0
```

- **Tout le SQL attaquant (le trigger `concat`) passe avant le free.** Le free a lieu dans
  `sqlite3ResetAllSchemasOfConnection` appelé par `sqlite3RunVacuum` à `end_of_vacuum`
  (juste avant `return rc`), c.-à-d. après la copie, le commit et, en erreur, après le
  rollback. `VACUUM end rc=19` (mode `raise`, `SELECT RAISE(ABORT,'FCABORT')`) donne exactement
  le même ordre.
- `INITVTAB` est le vtab FTS5 de `vacuum_db` (recréé pendant la copie du schéma) ; le bloc
  libéré à `FREEVTAB` est le `Fts5FullTable` (0x48 o, classe 80) de ce vtab.
- **Après le free** : la première allocation qui reprend le bloc est `n=72` (`POSTMALLOC n=72
  p=<même adresse>`), identifiée par traçage `sqlite3Malloc` + `addr2line` comme
  `sqlite3MallocZero(sizeof(Btree))` dans `sqlite3BtreeOpen`, appelée par `sqlite3_open_v2`
  (ouverture du fichier de sortie par `_sqlite3_db_copy_compact`). Contenu = structure `Btree`
  zéroée + pointeurs internes, **pas choisi** ; plus aucun objet ne référence le vtab disparu.
- Aucun `CONCAT80` ni autre SQL attaquant n'a lieu après le free (`checks.py`).

### 3.2 Ce que fait Apple après le VACUUM

`_sqlite3_db_copy_compact` (`0x19e820edc..0x19e82113c`, `libsqlite3` 27.3) :
`sqlite3_mprintf("VACUUM \"%w\" INTO '%q'", …)` (`0x19e93a14b`) puis `sqlite3_exec`
(`0x19e797f74`, 0x19e82101c) ; si `rc==0` : `sqlite3_open_v2(zOut, &db2, READWRITE, 0)`
(`0x19e79099c`, 0x19e8210c0) sur le **fichier de sortie**, `sqlite3_exec(db2, "PRAGMA
journal_mode=wal")` (`0x19e93a161`, 0x19e8210e8), `sqlite3_exec(db2, "PRAGMA user_version")`
(`0x19e93a179`, 0x19e821108), `sqlite3_close` (`0x19e819e44`, 0x19e82111c). C'est une
**deuxième connexion** (même processus) sur la copie, avec deux PRAGMA fixes : pas de SQL
attaquant. Dans notre base piégée (table `pwn` + vue `pwn` en double dans la copie),
`journal_mode=wal` rend rc=11 `malformed database schema (pwn) - table pwn already exists` ;
`user_version` rend rc=0. (En VACUUM en erreur, `rc≠0`, `_sqlite3_db_copy_compact` ne fait pas
ces PRAGMA ; le labo `raise` montre quand même le `n=72` suivant qui reprend le bloc.)

### 3.3 Pourquoi aucun free plus tôt par SQL pur

- `execSql` (vacuum.c) : n'exécute un texte de `sqlite_schema` que s'il commence par `CRE` ou
  `INS` ; sinon la ligne est ignorée. Une ligne forgée `PRAGMA writable_schema=RESET` ou
  `DROP TABLE ft` (type='index', rootpage=0) n'est jamais exécutée et rend le schéma de la
  copie malformé → VACUUM rc=11 (mode `pragma`/`drop` : `VACUUM end rc=11` sans `INITVTAB`
  ni `CONCAT80`).
- Un trigger ne peut contenir que SELECT/INSERT/UPDATE/DELETE : ni PRAGMA, ni DROP/ALTER.
  `ATTACH`/`DETACH`/`VACUUM` imbriqué refusés.
- Les TVF `pragma_*` : `SELECT * FROM pragma_writable_schema` existe mais rend seulement la
  valeur (0), sans argument ; `pragma_writable_schema('RESET')` est refusé au prepare
  (`rc=1 too many arguments on pragma_writable_schema() - max 0`), idem `pragma_temp_store`,
  `pragma_schema_version`. `pragma_journal_mode('wal')` accepte l'argument mais rend rc=1 au
  step. Aucun `FC RESETALL` dans la sonde.
- Les autres `sqlite3ResetAllSchemasOfConnection` (rollback avec `DBFLAG_SchemaChange`,
  `DROP`, `OP_ParseSchema`) exigent du DDL, un PRAGMA ou une erreur qui interrompt le VACUUM
  (le caller `execSql` s'arrête alors).
- `PRAGMA writable_schema=RESET` n'existe pas comme chaîne dans le dylib : `writable_schema`
  seul à `0x19e93d14e`, `RESET` seulement dans `OMIT_AUTORESET`. Un `OP_SqlExec` avec p4 vers
  le dsc ne peut donc pas l'exécuter tel quel.

### 3.4 Contrôle : `DROP TABLE` puis `concat` sur une même connexion (`sim_fc freevt`)

```text
FC INITVTAB pTab=0x600000010410 pConfig=0x60000003c200
FC SIM freevt leak_vtab=0x600000010410             (bytecode(), P4_VTAB vtab:%p)
FC FREEVTAB pTab=0x600000010410 pConfig=0x60000003c200
FC CONFIGFREE pConfig=0x60000003c200
FC SIM freevt drop rc=0
FC SIM freevt after_drop known=1 req=72 block=80 alive=0
FC CONCAT80 z=0x600000010410 n=79
FC SIM freevt concat step rc=100
FC SIM freevt after_concat known=1 req=80 block=80 alive=1 reuse=1
```

→ `free(vtab)` par SQL (`DROP` → `xDestroy`) suivi de `SELECT concat(X'79')` **reprend le
bloc exact** (`z == vtab`, 79 octets choisis + NUL). Le maillon allocateur classe 80 est donc
réel ; dans le VACUUM, c'est le **moment** qui est fermé (free à `ResetAll`, après le SQL).

---

## 4. Ce que ça change pour la chaîne

1. **Layout Apple 27.3 confirmé** : `Fts5Config.t` est bien à `+0x80` (mêmes offsets que
   3.54.0) ; écraser `pTok` (`+0x80`), `pApi1` (`+0x90`), `pApi2` (`+0x88`), `pLocale` (+0xa8),
   `nLocale` (+0xb0) ou `pConfig` (`vtab+0x18`) donne les effets attendus :
   `pApi1->xTokenize(pTok, …)` par `blraaz` (clé IA mod 0) via `pApi1+0x10` ;
   `pApi1->xDelete(pTok)` via `pApi1+8` à la fermeture. `x0 = pTok` est une valeur 64 bits
   choisie → même famille `fn(x0)` que `xLog`/`Mem.xDel`. Pour un `pApi1` forgé, il faut un
   pointeur de données lisible vers une structure dont le slot `+0x10` contient un pointeur
   signé valide (ou `pApi1` = slot copiable de l'univers) ; `pApi2` idem avec `+0x18`.
2. **Maillon `free(vtab) → concat(X'79')` dans le VACUUM : fermé.** Le free du vtab par
   `xDisconnect` arrive à `ResetAll` en fin de VACUUM, après tout le SQL attaquant ; les
   allocations suivantes (Btree 72 de la 2e connexion sur la copie, PRAGMA fixes) ne portent
   pas de contenu choisi et plus rien ne pointe vers le vtab. La variante « free arbitraire »
   par `Mem.zMalloc` d'un `aColName` corrompu (`memxdel-lab`/`acolname-lab`) libère, elle, au
   moment du `finalize`/rollback (donc également après le SQL, au teardown) : même limite de
   temps ; non assemblée ici.
3. **Reste ouvert** : (a) un moyen d'obtenir un free **ou** une allocation SQL après le free
   dans le même VACUUM — par ex. si un programme VDBE forgé pouvait exécuter un reset de
   schéma au milieu d'un trigger (mais la chaîne SQL `PRAGMA writable_schema=RESET` n'est pas
   dans le dsc et `OP_SqlExec` exige une chaîne à adresse connue) ; (b) le portage de
   l'écrasement `pConfig`/vtab avec payload dynamique (la fuite `vtab:%p` + CTE `dyn-payload`
   fournissent déjà l'adresse dans le même VACUUM) ; (c) la lecture chaînée `pConfig→db→pVdbe`
   (déjà notée par `leak256-273`).

---

## 5. Hypothèses, échecs, limites

**Faits (mesurés / statiques)**
- 100 assertions statiques 27.3 (`logs/check_apple.txt`), 31 valeurs de layout vanilla
  (`logs/vanilla_layout.txt`), 25 vérifications de logs (`tools/checks.py`).
- Apple 27.3 : module fts5 (23 méthodes décodées), `Fts5Config` champs et `t` (§2.1),
  `Fts5FullTable` champs (§2.2), `LoadTokenizer`, `ConfigFree`, `Tokenize` inliné,
  `xSavepoint`/`xRelease`/`xRollbackTo`, `xDisconnect`, `_sqlite3_db_copy_compact`.
- Labo : ordre `CONCAT80 < RESETALL < XDISCONNECT < FREEVTAB < CONFIGFREE < VACUUM end`
  (rc=0 et rc=19) ; première allocation post-free `n=72` = `Btree` (addr2line) reprenant le
  bloc du vtab ; `DROP TABLE` + `concat(X'79')` → même bloc, contenu choisi ; TVF `pragma_*`
  sans argument de réglage ; lignes `PRAGMA…`/`DROP…` dans `sqlite_schema` → rc=11.

**Hypothèses (non vérifiées)**
- La géométrie XZone réelle/iOS de BackupAgent2 (arène, ordre des allocations, occupation du
  lookaside) reste inconnue (directive `d367d03` : pas de mesure appareil) ; le modèle
  XZone arène est mono-thread.
- Le `Btree` 72 qui reprend le bloc au labo pourrait différer sur iOS (même demande 72 o
  `sizeof(Btree)` en 3.54.0 ; Apple 27.3 : `sizeof(Btree)` non mesuré ici, l'ordre
  d'allocation de `sqlite3_open_v2` peut différer).
- La variante « free arbitraire via `aColName` corrompu » libère bien un bloc classe 80/256
  pendant le rollback (`memxdel-lab`), mais aucune allocation SQL attaquante ne suit dans le
  VACUUM ; son exploitation demanderait un autre chemin (non construit).

**Échecs / pièges**
- `tools/sim_fc mk` modes `pragma`/`drop` : la ligne `type='index'` avec un texte non-CRE/INS
  rend le schéma malformé → VACUUM rc=11 avant toute copie (c'est le résultat attendu de
  l'essai, pas un bug du harnais).
- `PRAGMA journal_mode=wal` sur la copie rend rc=11 dans notre base piégée (table `pwn` en
  double) ; `user_version` rc=0. Ce n'est pas le chemin d'exploitation, seulement la 2e
  connexion d'Apple.
- `pragma_writable_schema('RESET')` : le parseur refuse l'argument (`max 0`), pas de reset.
- `tools/checks.py` : deux corrections de forme (groupe de capture `pConfig`, PRAGMA à rc=11
  toléré dans la base piégée) avant le rejeu final exit 0.

**Limites**
- Aucun test iPhone ; pas de source Apple ; les nombres du binaire sont statiques (adresses
  dans `libsqlite3` 27.3, identique 27.3.1).
- Le labo utilise SQLite 3.54.0 vanilla + modèle XZone ; seul le layout a été vérifié dans le
  vrai dylib Apple (pas d'exécution du dylib).
- Pas de payload dynamique assemblé ici (la CTE `bytecode()` → pointeur existe déjà dans
  `dyn-payload`/`dyn-read`) ; pas de chaînage `pConfig` ; pas de contournement PAC/AMFI.

---

## 6. Reproduction et fichiers

```sh
cd Nobreak/agents/fst5config-273
sh run_all.sh        # build + statique + labo + checks ; exit 0 (25 ok, 100 statiques)
# détail :
sh build.sh
/tmp/fst5config-273/work/vanilla_layout
LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python tools/check_apple.py
W=/tmp/fst5config-273/work
$W/sim_fc mk /tmp/fst5config-273/d.db plain
$W/sim_fc run /tmp/fst5config-273/d.db /tmp/fst5config-273/d_out.db prag
$W/sim_fc freevt
$W/sim_fc probe
python3 tools/checks.py
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | construit `sim_fc` (amalgame 3.54.0 + patchs XZone/traces) et `vanilla_layout` |
| `run_all.sh` | rejeu complet (build, statique, labo, checks), exit 0 |
| `tools/check_apple.py` | 100 assertions statiques dans `libsqlite3` 27.3 |
| `tools/vanilla_layout.c` | `sizeof`/`offsetof` des structures FTS5 en 3.54.0 |
| `tools/sim_fc.c` | pilote labo (`mk`, `run`, `freevt`, `probe`) |
| `tools/patch_sim_xz.py`, `patch_trace_fc.py` | patch de l'amalgame (XZone + traces `FC …`) |
| `tools/xz_arena.c`, `xz_sim.h`, `flags.txt` | modèle XZone arène + options (copies `leak256-273`) |
| `tools/checks.py` | 25 vérifications des logs |
| `logs/run_all.txt` | sortie du rejeu (exit 0) |
| `logs/check_apple.txt`, `logs/vanilla_layout.txt` | sorties statiques |
| `logs/lab_plain.txt`, `lab_raise.txt`, `lab_freevt.txt`, `probe_pragma.txt` | sorties labo |

Non versionné (`/tmp/fst5config-273/`, `/tmp/fst5config-273/work/`) : amalgame copié,
`sqlite3_fc.c`, binaires, bases et logs bruts.
