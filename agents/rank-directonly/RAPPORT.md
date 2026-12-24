# rank-directonly — contournement `ORDER BY rank` (correctif SQLite du 22/12/2026) : présent sur 27.3, mais sans levier pour notre chaîne

Sous-agent « rank-directonly », 2026-12-24. Périmètre : `Nobreak/agents/rank-directonly/` et
scratch `/tmp/rank-directonly/`. Aucun autre fichier du dépôt modifié, aucun commit/push, aucun
appareil touché (directive humaine du 24/12 : labo Linux + statique uniquement).

**Statut** : labo Linux x86_64 (SQLite 3.53.0 et 3.54.0, options proches d'Apple) + désassemblage
du vrai `libsqlite3.dylib` 27.3 (sha256 `9e269802…`, base `0x19e790000`). Aucun test iPhone.

---

## 0. Réponse courte

| Question | Réponse | Statut |
| --- | --- | --- |
| Le contournement `ORDER BY rank` (commit `7e4e637d`, 22/12/2026) existe-t-il dans le fork Apple 27.3 ? | **Oui** : le correctif est absent du binaire. `fts5FilterMethod` (`0x19e8e366c`) appelle `fts5CursorFirstSorted` (`0x19e8f095c`) à `0x19e8e44e8` sans le contrôle `fts5FindRankFunction` ; la seule occurrence de `no such function: %s` est dans `fts5ColumnMethod` (`0x19e8e4840`, fonction inlinée), sans appel depuis xFilter. | **FAIT** (statique) |
| Le bug est-il réel au labo (3.53.0 / 3.54.0, `DEFENSIVE=1`, drapeau FTS3-tokenizer OFF comme BackupAgent2) ? | **Oui** : avec `%_config.rank = 'dfunc()'` (fonction scalaire `SQLITE_DIRECTONLY`), `SELECT … MATCH … ORDER BY rank` appelle `dfunc` 3 fois (3 lignes) au lieu de renvoyer `no such function: dfunc` ; le contrôle par la colonne `rank` refuse bien ; un **trigger** qui appelle directement `dfunc()` est refusé (`unsafe use of dfunc()`), mais le même trigger avec `ORDER BY rank` appelle `dfunc` 3 fois → le bypass traverse `SQLITE_PREPARE_FROM_DDL`. Avec le correctif appliqué à 3.54.0 : `no such function: dfunc`, 0 appel (B5 et E4). | **FAIT** (labo) |
| Est-ce que cela rouvre la fuite dsc par `fts3_tokenizer` (fermée en C1, drapeau OFF dans BackupAgent2) ? | **Non.** Le nom interpolé est `%s("%w"%s%s)` : le 1er argument est le nom de table entre guillemets, qui se résout en **colonne cachée homonyme** de la vtab FTS5 (entier = id de curseur), pas en chaîne. `fts3_tokenizer(<id>)` → erreur `unknown tokenizer: <id>` (1 arg) ; la forme 2 args exige `sqlite3_value_frombind(argv[1])` ou le drapeau → refusée (`fts3tokenize disabled` en amont ; message Apple `fts3_tokenizer requires bound parameters`). Les arguments supplémentaires ne peuvent être que des **littéraux SQL** (pas de `?`, pas d'expression, pas d'injection). | **FAIT** (labo + statique) |
| Autres fonctions `DIRECTONLY` utiles dans le binaire Apple ? | Inventaire : `fts3_tokenizer` (présent, durci par Apple : contrôle « bound parameters »), `sqlite_log` (présent ; `errlogFunc` formate en `"%s"` → simple trace), `load_extension` **absent** (`OMIT_LOAD_EXTENSION`), `geopoly_*` **absent** (0 chaîne), ICU absent. Aucun autre. | **FAIT** (statique) |
| Apport concret pour la chaîne VACUUM / backupd ? | **Aucun primitif nouveau.** Le mécanisme permettrait d'appeler une fonction `DIRECTONLY` depuis un trigger (contexte schéma) avec des arguments littéraux, mais la seule fonction intéressante (`fts3_tokenizer`) reste bloquée par ses contrôles d'exécution, et le 1er argument est imposé (id de curseur entier). Le contournement est donc réel mais **inerte** pour notre chaîne (ni fuite, ni écriture, ni appel arbitraire). | **Conclusion** |

---

## 1. Mécanisme dans la source (3.53.0 = fork Apple ; 3.54.0 identique ; corrigé le 22/12)

- `sqlite3Fts5ConfigParseRank()` (`sqlite3.c:245906-245967` en 3.53.0) analyse la chaîne `rank`
  stockée dans la table d'ombre `%_config` : `nom(args)` où `nom` est un mot simple et `args`
  une liste de **littéraux** (`fts5ConfigSkipLiteral` : `NULL`, `X'…'`, `'…'`, nombres) —
  `fts5ConfigSkipArgs` (`245882`).
- `fts5FilterMethod` (xFilter) : quand `bOrderByRank` (`… MATCH … ORDER BY rank`), il appelle
  `fts5CursorParseRank()` (qui charge `pConfig->zRank`/`zRankArgs`) puis
  `fts5CursorFirstSorted()` (`sqlite3.c:261211-261215`) **sans** `fts5FindRankFunction()`.
- `fts5CursorFirstSorted()` (`260682-260715`) prépare (via `fts5PrepareStatement`, `260660`,
  ⇒ `sqlite3_prepare_v3(db, zSql, -1, SQLITE_PREPARE_PERSISTENT, …)` **sans**
  `SQLITE_PREPARE_FROM_DDL`) la requête :
  `SELECT rowid, rank FROM %Q.%Q ORDER BY %s("%w"%s%s) %s` → `ORDER BY <nom>("<table>", <args>) ASC|DESC`.
- Le contrôle `SQLITE_DIRECTONLY` (`sqlite3ExprFunctionUsable`, `114110-114140`) ne s'applique
  que si `EP_FromDDL` ou `prepFlags & SQLITE_PREPARE_FROM_DDL`. La requête interne n'a ni l'un
  ni l'autre → toute fonction enregistrée (même `DIRECTONLY`, même avec `trusted_schema=0` et
  `defensive=1`) est appelable. Le chemin colonne `rank` (`fts5ColumnMethod` →
  `fts5FindRankFunction`, `260800-260848`) vérifie, lui, `fts5FindAuxiliary()` (« no such
  function: %s »). C'est l'asymétrie corrigée le 22/12.
- Correctif `7e4e637d` (`fix.patch` dans ce dossier, hunk `ext/fts5/fts5_main.c`) : dans
  `fts5FilterMethod`, avant `fts5CursorFirstSorted` :
  ```c
  rc = fts5FindRankFunction(pCsr);
  if( rc==SQLITE_OK ){ rc = fts5CursorFirstSorted(pTab, pCsr, bDesc); }
  ```
- La source 3.53.0 et 3.54.0 contiennent toutes deux le code vulnérable (3.54.0, ligne 262893,
  a toujours `ORDER BY %s("%w"%s%s)` et l'appel direct `263398`).

### Arguments réellement passés à la fonction `rank`

Format `%s(\"%w\"%s%s)` : le 1er argument est `"<nom de table>"` (identifiant entre guillemets
doubles). Une vtab FTS5 a toujours une **colonne cachée portant le nom de la table**
(`CREATE TABLE x(…, %Q HIDDEN, rank HIDDEN)`) dont la valeur est `pCsr->iCsrId` (entier) :
- `printf("simple", 77)` reçu par la fonction = `printf(<entier>, 77)` (a marché) ;
- `fts3_tokenizer("simple")` reçu = `fts3_tokenizer(<entier>)` → `unknown tokenizer: 1`
  (constaté en CLI dans la requête équivalente) ;
- on ne peut donc **pas** choisir le nom de chaîne passé en 1er argument : il est toujours
  l'id de curseur. Les arguments suivants sont des littéraux uniquement.

---

## 2. Résultats labo (3.53.0 et 3.54.0, `rd_test.c`)

Configuration : `:memory:`, `SQLITE_DBCONFIG_DEFENSIVE=1`, `trusted_schema` = 1 (défaut de
backupd) et testé aussi à 0, `ENABLE_FTS3_TOKENIZER` = 0 (comme BackupAgent2, Test C1) et
testé à 1 en contrôle ; fonction de test `dfunc` enregistrée avec `SQLITE_UTF8|SQLITE_DIRECTONLY`.
Sorties : `out353_off_ts1.txt`, `out354_off_ts1.txt`, `out353_off_ts0.txt`, `out354_off_ts0.txt`,
`out353_on_ts1.txt`, `out354_on_ts1.txt`, `out354fix_off_ts1.txt`.

| Test | Résultat 3.53.0 (flag OFF, trusted_schema=1, defensive=1) | 3.54.0 | 3.54.0 + correctif |
| --- | --- | --- | --- |
| A — `SELECT dfunc(1)` au niveau supérieur | 1 appel, rc=0 | idem | idem |
| B5 — `ft` avec `rank='dfunc()'`, `SELECT rowid FROM ft WHERE ft MATCH 'a' ORDER BY rank` | **3 appels** (`dfunc`), rc=0, lignes 1,2,3 | idem | **`no such function: dfunc`**, 0 appel |
| C — contrôle colonne : `SELECT rowid, rank FROM ft WHERE ft MATCH 'a'` | `no such function: dfunc`, 0 appel | idem | idem |
| D4 — trigger `INSERT INTO sink VALUES(dfunc())` | **`unsafe use of dfunc()`** (prepare) | idem | idem |
| E4 — trigger `INSERT INTO sink SELECT rowid FROM ft WHERE ft MATCH 'a' ORDER BY rank` | **3 appels** (`dfunc`), sink = 1,2,3, rc=0 | idem | **`no such function: dfunc`**, 0 appel |
| trusted_schema=0 | B5 = 3 appels ; le trigger direct est refusé encore plus tôt ; le trigger E4 échoue sur `unsafe use of MATCH()` (vtab FTS5 non innocuous, indépendant du bug) | — | — |

Autres essais (table `simple`, flag OFF sauf mention) :
- `F4` `SELECT hex(fts3_tokenizer('simple'))` direct : NULL (flag OFF) / pointeur (flag ON) —
  conforme au Test C1.
- `F5` `rank='fts3_tokenizer()'` → `ORDER BY fts3_tokenizer(<id>)` : **erreur** (unknown
  tokenizer : l'id de curseur est passé comme nom de tokenizer), pas de fuite.
- `F6` `rank="fts3_tokenizer(X'4142')"` → 2 args `(<id>, X'4142')` : **erreur** (drapeau OFF :
  refus ; ON : `argument type mismatch`, 2 octets ≠ taille d'un pointeur).
- `F7` `rank="json_extract('x')"` → erreur `malformed JSON` ⇒ la fonction est bien appelée
  avec `(<id>, 'x')`.
- `F8` `rank="printf('%d', 77)"` / `F12` `bm25(10.0)` : rc=0, lignes rendues.
- `F9` `rank='fts3_tokenizer(?)'` : refusé à l'écriture de la config (parse error) → pas de
  paramètre lié possible (`sqlite3_value_frombind` ne peut pas devenir vrai).
- `F10` tentative d'injection `json_extract('x') -- ` : la liste d'arguments s'arrête au
  littéral (`skipLiteral`) ; pas d'injection SQL.
- `F11` `fts3_tokenizer('simple')` (2 args texte) : erreur (type/drapeau).

**Portée du contournement (mesurée)** : exécuter n'importe quelle fonction scalaire
enregistrée, y compris `DIRECTONLY`, depuis un **contexte préparé en DDL** (corps de trigger →
le cas de notre étage dynamique en trigger dans `vacuum_db`), à condition que le nom soit placé
dans `%_config.rank` par l'attaquant (ce que permet le schéma forgé : `INSERT INTO v(v,rank)
VALUES('rank', …)` ou une ligne `%_config` copiée), et avec : 1er argument = id de curseur
(entier), suivants = littéraux SQL. Sans le correctif, le contrôle par colonne `rank` reste
strict (il appelle `fts5FindRankFunction`).

---

## 3. Vérification statique dans le binaire Apple 27.3

Outil : `apple_static.py` (décodage mot par mot des 425 988 mots de `__TEXT.__text`, xrefs
ADRP+ADD, prologues `pacibsp`/`paciasp`, appels `BL`). Sortie :
`apple_static_out.txt`, `apple_static_evidence.txt`, `apple_tokenizer_disasm.txt`.

| Élément | Adresse / fait |
| --- | --- |
| Chaîne `SELECT rowid, rank FROM %Q.%Q ORDER BY %s…` | VA `0x19e943d2e` ; xref `0x19e905c94` dans `fts5PrepareStatement` (fonction `0x19e905c2c`) |
| `fts5CursorFirstSorted` | `0x19e8f095c` (référence `'ASC'`/`'DESC'`, appelle `fts5PrepareStatement` à `0x19e8f0a44`, `fts5SorterNext` `0x19e905df0`) |
| Chaîne `parse error in rank function: %s` | VA `0x19e943d08` ; xref `0x19e8e42c0` dans xFilter (`fts5CursorParseRank` inlinée) |
| `fts5FilterMethod` (xFilter) | fonction `0x19e8e366c`–`0x19e8e44f0` (0xe84 o) ; chaînes : `unknown special query: %.*s`, `%s: table does not support scanning`, `parse error in rank function: %s`, `bm25` ; **appelle `fts5CursorFirstSorted` à `0x19e8e44e8`** |
| Chaîne `no such function: %s` | VA `0x19e943d65` ; **une seule occurrence dans tout le binaire**, xref `0x19e8e527c` dans `0x19e8e4840`–`0x19e8e52cc` (`fts5ColumnMethod`, avec `SELECT %s` et `string or blob too big` = `fts5FindRankFunction` inlinée) ; cette fonction n'a **aucun** appelant `BL` (appelée indirectement via la table de méthodes du module FTS5) |
| xFilter appelle-t-il `fts5FindRankFunction` (ou un code équivalent) ? | **Non** : aucun xref à `no such function: %s` ni à `SELECT %s` dans xFilter ; aucun `BL` vers `0x19e8e4840` ; la branche `bOrderByRank` appelle directement `fts5CursorFirstSorted`. ⇒ **correctif du 22/12 absent de 27.3** |

Contrôle source : `fts5FindRankFunction` est `static` et n'est appelée qu'à un seul endroit
dans 3.53.0/3.54.0 (xColumn, ligne 262677) → inlinée dans `0x19e8e4840` côté Apple. Le
correctif ajoute un second appel dans xFilter : on devrait voir soit une 2e référence à
`no such function: %s`, soit un appel depuis xFilter — absent ici.

**`fts3_tokenizer` côté Apple** (`0x19e8c6978`, `ios-sqlite`/`jop-tokenizer`) : chaînes
référencées `argument type mismatch` (`0x19e94279e`), `fts3_tokenizer requires bound
parameters` (`0x19e9427b5`, xref `0x19e8c6e1c`), `out of memory` (`0x19e93b7bd`). Apple a donc
ajouté un contrôle « paramètres liés » en plus du drapeau ; cohérent avec le Test C1 (1 arg →
NULL) et avec le labo (2 args → refus). Même atteinte par `ORDER BY rank`, cette fonction ne
peut pas produire de pointeur avec un argument littéral.

**Inventaire `DIRECTONLY` dans la source** (toutes occurrences de `SQLITE_DIRECTONLY`) :
`SFUNCTION` = `load_extension` (omis : `OMIT_LOAD_EXTENSION`), `sqlite_log`
(`errlogFunc` : `sqlite3_log(int, "%s", texte)` → trace sans format), `fts3_tokenizer`,
`geopoly_*` (`SQLITE_ENABLE_GEOPOLY` non compilé : 0 chaîne `geopoly` dans le binaire),
`icu_load_collation` (absent). Aucun autre.

---

## 4. Utilisable dans le contexte VACUUM / chaîne actuelle ?

- Le contexte exact de nos étages dynamiques est un **trigger de `vacuum_db`** (créé par une
  ligne `sqlite_schema type='index'`, méthode `agents/dml-triggers` / `agents/dyn-payload`).
  Les corps de trigger sont préparés avec `SQLITE_PREPARE_FROM_DDL` (d'où le refus
  `unsafe use of dfunc()` / `unsafe use of MATCH()` en trusted_schema=0). Le test E4 montre que
  `ORDER BY rank` **à l'intérieur d'un trigger** contourne ce refus pour la fonction `rank`.
  Transposable à un trigger de `vacuum_db` (mêmes règles de préparation).
- Mais les fonctions `DIRECTONLY` présentes côté Apple ne donnent rien :
  - `fts3_tokenizer` : bloqué (drapeau OFF dans BackupAgent2 ; arguments non liés refusés par
    le durcissement Apple ; 1er argument = id de curseur entier) → **pas de fuite dsc** ;
  - `sqlite_log` : écrit une ligne de log, pas de primitive mémoire ;
  - `load_extension` absent, `geopoly` absent.
- Les autres fonctions (innocuous/unsafe) restent soumises aux mêmes contrôles qu'avant ; le
  contournement ne change rien pour elles (elles étaient déjà utilisables en trigger avec
  `trusted_schema=1`, défaut de backupd, ou via les statements de schéma exécutés par `execSql`).
- Conclusion : **le bug est bien présent sur 27.3, mais n'apporte ni fuite, ni lecture/écriture,
  ni contrôle de flot supplémentaire à notre chaîne**. À noter comme fait (CVE-like corrigée le
  22/12, absente du fork Apple) et comme brique éventuelle si un autre chemin avait besoin
  d'appeler une fonction `DIRECTONLY` depuis un trigger.

---

## 5. Hypothèses / limites

- Labo = amalgames upstream 3.53.0 et 3.54.0 avec options proches d'Apple (FTS3/4/5,
  FTS3_TOKENIZER, RTREE, DBSTAT, BYTECODE, DQS=0, …) ; le binaire Apple est un fork d'avril 2026
  (écarts connus ailleurs, ex. `fts3TokenizerFunc` durci) : les comportements de `ORDER BY rank`
  mesurés ici sont cohérents avec le désassemblage Apple (même code `fts5CursorFirstSorted` sans
  contrôle) mais non exécutés sur appareil (directive).
- Le test « trigger » est fait sur une connexion normale (corps de trigger = DDL), pas rejoué
  dans un `VACUUM main INTO` complet avec vtab en `vacuum_db` ; l'équivalence tient au mode de
  préparation (`FROM_DDL`), pas au VACUUM lui-même.
- `trusted_schema=0` bloque plus tôt l'usage de `MATCH`/vtab FTS5 dans un trigger (mesuré) ;
  backupd utilise le défaut (`trusted_schema=1`), contexte retenu pour les conclusions.
- Les messages d'erreur FTS5 remontent parfois génériques (`SQL logic error`) via la vtab ; les
  causes exactes ont été confirmées par les requêtes directes équivalentes (CLI) et la source.
- Aucune autre classe d'effet (ex. fonction avec effet de bord dans un trigger via `ORDER BY
  rank`) n'a été trouvée au-delà de ce qui est décrit.

---

## 6. Fichiers livrés et reproduction

```text
agents/rank-directonly/
├── RAPPORT.md                     ce rapport
├── rd_test.c                      harnais C (dfunc DIRECTONLY, rank config, trigger, fts3_tokenizer)
├── apple_static.py                xrefs/ADRP+ADD + fonctions + appelants dans libsqlite3 27.3
├── apple_static_out.txt           sortie de apple_static.py
├── apple_static_evidence.txt      chaînes par fonction (xFilter, xColumn) + appelants
├── apple_tokenizer_disasm.txt     désassemblage ciblé fts3TokenizerFunc (chaînes durcies)
├── dbg_static4.py, dbg_static5.py, dbg_tokenizer.py   scripts d'analyse utilisés
├── fix.patch                      commit 7e4e637d (correctif 22/12/2026) récupéré
├── out353_off_ts1.txt             3.53.0, flag OFF, trusted_schema=1, defensive=1 (contexte backupd)
├── out354_off_ts1.txt             3.54.0 idem
├── out353_off_ts0.txt / out354_off_ts0.txt   idem trusted_schema=0
├── out353_on_ts1.txt / out354_on_ts1.txt     flag FTS3-tokenizer ON (contrôles)
└── out354fix_off_ts1.txt          3.54.0 + correctif appliqué (contrôle de causalité : refus)
```

Reproduction (dans `/tmp/rank-directonly`) :

```sh
# amalgames : sqlite-amalgamation-3530000 (sqlite.org/2026) et 3540000 (/tmp/nb-sq)
FLAGS="-DSQLITE_ENABLE_FTS5 -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_FTS3_PARENTHESIS \
 -DSQLITE_ENABLE_FTS3_TOKENIZER -DSQLITE_ENABLE_FTS4 -DSQLITE_ENABLE_RTREE \
 -DSQLITE_ENABLE_DBSTAT_VTAB -DSQLITE_ENABLE_MATH_FUNCTIONS -DSQLITE_ENABLE_COLUMN_METADATA \
 -DSQLITE_ENABLE_PERCENTILE -DSQLITE_ENABLE_PREUPDATE_HOOK -DSQLITE_ENABLE_STMT_SCANSTATUS \
 -DSQLITE_ENABLE_BYTECODE_VTAB -DSQLITE_ENABLE_NORMALIZE -DSQLITE_ENABLE_CARRAY -DSQLITE_DQS=0 \
 -DSQLITE_DEFAULT_RECURSIVE_TRIGGERS=1"
(cd sqlite-amalgamation-3530000 && gcc -O1 $FLAGS -c sqlite3.c -o ../sqlite3_353.o)
(cd amal354 && gcc -O1 $FLAGS -c sqlite3.c -o ../sqlite3_354.o)
SRC=/workspace/chats/1649b7e087be247c5252312a/Nobreak/agents/rank-directonly/rd_test.c
gcc -O1 -I sqlite-amalgamation-3530000 -o rd353 $SRC sqlite3_353.o -lpthread -ldl -lm
gcc -O1 -I sqlite-amalgamation-3530000 -o rd354 $SRC sqlite3_354.o -lpthread -ldl -lm
./rd353 off ts1 def1      # B5 : dfunc count = 3 ; C : no such function ; D4 : unsafe ; E4 : 3
./rd354 off ts1 def1      # idem
# contrôle corrigé : copier amal354/sqlite3.c, insérer le hunk fts5_main.c de fix.patch, recompiler
/tmp/nb-ios-venv/bin/python agents/rank-directonly/apple_static.py \
   /tmp/nb-ios-sqlite/out/libsqlite3.dylib
```

---

## 7. Ce qui reste / suite proposée

- Rien à porter dans la chaîne d'exploit : le contournement est inerte ici (à conserver dans la
  doc comme fait : correctif SQLite du 22/12 absent de 27.3, sans levier).
- Si un autre chemin de la chaîne a besoin d'appeler une fonction `DIRECTONLY` depuis un trigger
  (par ex. une fonction utilitaire), le mécanisme `%_config.rank` est le moyen (littéraux only,
  1er arg = id de curseur).
- Pour la veille : les 6 items du rapport forum `4627439da5` (22/12) sont à classer de la même
  façon (R-Tree/Geopoly/`fts5vocab`/FTS3-4/authorizer) — non traités ici hors item 1.
