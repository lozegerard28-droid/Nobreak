# batch-0112 — lot SQLite du 01/12/2026 (9 problèmes de corruption) dans iOS 27.3 : **tout le lot est ABSENT** (correctifs trunk-seul, jamais rétro-portés sur branch-3.53) → le débordement FTS5 de l'Issue 1 (57 o de la repro publique `acheong08`, `17ca6256`) et six bugs SELECT-only sont OUVERTS en 27.3

Sous-agent « batch-0112 », vague 28, 2026-12-28. Périmètre : `Nobreak/agents/batch-0112/` et
scratch `/tmp/batch-0112/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : statique + web + labo Linux).

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Quel est le lot ? | Rapport public SQLite du **01/12/2026** « Eight heap corruption issues on malformed databases under DEFENSIVE=ON » (Dominik Maier, `sqlite.org/bugs/info/2026-12-01T10:50:37Z`) : **8 issues** + note 7B (débordement signé 64 bits). Correctifs du 01/12 14:49→21:30 UTC (8 check-ins + l'issue 6 qui en couvre 2). | Fait (web, `report.txt`) |
| 2 | Ces correctifs sont-ils sur `branch-3.53` (que Apple rétro-porte) ? | **NON — trunk-seul.** `branch-3.53` n'a que 3 commits depuis le 20/11 (dont « Version 3.53.7 » du 04/12) ; les sources `branch-3.53` (HEAD 23/12) n'ont **aucune** des signatures corrigées (`nTail<0`, `nByte = nPos + FTS5_DATA_ZERO_PADDING`, `if( i>nChunk )`, `iPrevCol1`, `nAlloc = pPhrase->doclist.nList`). Les correctifs sont dans **3.55.0** (07/12/2026). | Fait (`branch-3.53` GitHub, amalgames 3.54.0/3.55.0) |
| 3 | Sont-ils dans `libsqlite3` 27.3 ? | **AUCUN : les 9 items sont ABSENTS** (motifs d'instructions + adresses ci-dessous, `tools/check_batch.py`, 12 vérifs). 27.3 = code 3.54.0 pour ces fonctions. | Fait statique (`logs/check_batch.txt`) |
| 4 | Le débordement public de 57 o (repro CVE-2026-145459 d'`acheong08`) est-il disponible en 27.3 ? | **OUI** : il cite le correctif SQLite `17ca6256` = commit GitHub `17ca62567f73` = check-in fossile **`1a6e282e6c`** = **Issue 1** (`fts5MergePrefixLists`, `nTail < 0`), absent de 27.3 (le test `nTail<0` manque à `0x19e903e30..0x19e903e40`). | Fait statique + labo |
| 5 | Le labo reproduit-il les issues ? | **Oui, les 8 sur 3.54.0 ASan** (écritures de 2–6 o, UAF lecture 4 o, lecture hors bornes 8 o) ; **aucune** sur 3.55.0 ASan (contrôle). Issue 6B : UBSan seulement (silencieuse sous ASan). | Mesuré (`logs/lab_matrix.txt`, `logs/asan_stacks.txt`) |
| 6 | Verdict pour la chaîne ? | **27.3 est vulnérable à tout le lot du 01/12** : l'Issue 1 (écriture FTS5 par préfixe avec `nTail` négatif) et les Issues 2–6 (écritures FTS5/FTS3-4 à 1–6 o, atteignables en `SELECT` seul dans `VACUUM main INTO` READONLY : cf. `agents/sqlite-stronger/RAPPORT.md`) s'ajoutent à CVE-2026-154740 (16/12, autre bug dans la même `fts5MergePrefixLists`, absent aussi). Issues 7 (R-Tree UAF, exige `UPDATE`) et 8 (`dropColumnFunc`, exige `DROP TABLE`) : hors du `SELECT` smuggled de VACUUM. | Fait statique + labo |
| 7 | Nouveauté par rapport aux vagues 25–26 ? | Les correctifs testés jusqu'ici étaient ceux de **mai, juin** (présents) et du **16–27/12** (absents). Le lot du **01/12** n'avait jamais été vérifié : il est **absent en entier** (cohérent avec le correctif trunk-seul de juin `9d0e394080`, absent lui aussi). | Fait |

---

## 1. Le lot du 01/12/2026 (rapport 1) et ses correctifs

Source : `https://sqlite.org/bugs/info/2026-12-01T10:50:37Z` (copie texte `report.txt` dans
`/tmp/batch-0112/`). Rapport contre 3.55.0 trunk, check-in `2aa730c28e` (30/11/2026).

| Issue | Bug (résumé) | Check-in fossile | GitHub | Heure UTC | Fichier(s) touché(s) |
| --- | --- | --- | --- | --- | --- |
| 1 | FTS5 `fts5MergePrefixLists` : `nTail` négatif (poslist corrompue finissant par des octets de continuation) → `fts5BufferSafeAppendVarint` émet une varint 9 o négative par rowid en collision → débordement de `out.p` | `1a6e282e6c` | `17ca62567f73` | 14:49 | `ext/fts5/fts5_index.c` |
| 2 | FTS5 `fts5IndexExtractColset` : marqueur `0x01` en `pEnd-1` → lecture du n° de colonne au-delà de `pEnd` et copie hors bornes dans `pIter->poslist` (non padé) | `eba1538fb9` | `64146c28125f` | 15:28 | `ext/fts5/fts5_index.c` |
| 3 | FTS5 `fts5PoslistFilterCallback` : varints à cheval sur une fin de chunk → `i` dépasse `nChunk`, append > `nChunk` o par page | `9241f6f281` | `a5c32159d460` | 16:29 | `ext/fts5/fts5_index.c` |
| 4 | FTS5 `fts5PoslistOffsetsCallback` (`detail=column`) : deltas < 2 / colonnes non monotones → varints 9 o (amplification ×3) et débordement | `6ed662e2d3` | `2e39bda0a913` | 17:18 | `ext/fts5/fts5_index.c` |
| 5 | FTS3/4 `fts3EvalDeferredPhrase` : `aOut` dimensionné sur `nPoslist*2+8` en ignorant `doclist.nList` → un varint de sortie par octet `0x02` de `p2` | `ae0ebc20d2` | `1b33c3b53971` | 18:03 | `ext/fts3/fts3.c` |
| 6A | FTS3/4 `fts3EvalNearTrim`/`fts3PoslistMerge` : marqueurs de colonne non monotones, colonne `0x7fffffff` (sentinelle), positions non croissantes → `fts3PoslistMerge` écrit plus que l'entrée en place | `46a9868f78` | `7deb69c2c6d3` | 19:13 | `ext/fts3/fts3.c` |
| 6B/7B | Compagnon : `fts3PoslistPhraseMerge` `iPos1 + nToken` en 64 bits signé → débordement UBSan (et `fts3GetDeltaVarint` en arithmétique non signée) | `46a9868f78` | idem | 19:13 | `ext/fts3/fts3.c` |
| 7 | R-Tree : `rtreeInsertCell` crée un cycle `pRoot->pParent` puis `rtreeUpdate` (`UPDATE OR REPLACE`) ignore l'erreur et appelle `rtreeDeleteRowid` → UAF dans `nodeRelease` | `ec7b6a713d` | `9f51a81f8b38` | 20:06 | `ext/rtree/rtree.c` |
| 8 | Core : `sqlite_drop_column` (`SQLITE_FUNC_INTERNAL`) évaluable dans une expression de schéma pendant un `sqlite3NestedParse` (`DROP TABLE` → `sqlite3ClearStatTables`) → lecture hors bornes `db->aDb[100]` | `95d8187ca8` | `40fed3d94c15` | 21:30 | `src/resolve.c`, `src/sqliteInt.h` |

Autre rapport du même jour, **11:02:31** (« Six memory-safety issues under DEFENSIVE=ON »),
hors périmètre de ce tableau (annexe § 5).

---

## 2. Statique 27.3 — les 9 items sont ABSENTS

`tools/check_batch.py` (LIBSQLITE=`/tmp/nb/ios/libsqlite3.dylib`, sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`) → **12 ok, 0 FAIL**
(`logs/check_batch.txt`).

| Item | Fonction 27.3 (adresse) | Correctif attendu (3.55.0) | Constat dans 27.3 (preuve) |
| --- | --- | --- | --- |
| 1 | `fts5MergePrefixLists` **0x19e90345c** | `if( nTail<0 \|\| tmp.n+nTail > nTmp-8 )` | **ABSENT** : `0x19e903e30 sub w25,w8,w9` (nTail) ; `0x19e903e34 add w8,w26,w25` ; `0x19e903e38 sub w9,w20,#8` ; `0x19e903e3c cmp w8,w9` ; `0x19e903e40 b.gt 0x19e9041d0` (bloc corruption `0x19e9041dc mov w8,#0x10b`) — **aucun test de signe de `w25`** avant. Le `memcpy` non borné de CVE-2026-154740 est au même endroit (`0x19e90390c bl 0x1a00cf690`, fix 89c3edfb3a absent aussi) |
| 2 | `fts5IterSetOutputs_Full` **0x19e905174** (contient `fts5IndexExtractColset` inlinée) | `nByte = nPos + 8`, `memset(&p[nPos],0,8)` | **ABSENT** : `0x19e9051a8 ldrsw x24,[x1,#0x78]` (nPos) ; `0x19e905218 cmp w9,w24` (nSpace ≥ nPos) ; `0x19e905224 mov w8,w24` (croissance = nPos) ; ni `+8` ni `str xzr`/`bzero` dans la fonction |
| 3 | `fts5PoslistFilterCallback` **0x19e9057c8** | après `fts5FastGetVarint32(&pChunk, i, iCol)` : `if( i>nChunk ) FTS5_CORRUPT_IDX` | **ABSENT** : `0x19e905a20 add w25,w0,w25` puis `0x19e905a24 ldr x9,[x21,#8]` (test colset) ; aucun `cmp i,nChunk` ; pas de `0x10b` ni de `bl 0x19e8eaeb0` (helper de log de `FTS5_CORRUPT_IDX`). La garde de juin `e583a723fa` est bien là (`0x19e90592c add w9,w9,#8`) |
| 4 | `fts5PoslistOffsetsCallback` **0x19e905abc** | `i64 iRead/iWrite`, `nCol = p->pConfig->nCol`, rejet `i>nChunk \|\| iVal<2 \|\| iRead>=nCol` | **ABSENT** : `0x19e905b80 ldr w9,[x21,#0x10]` ; `0x19e905b84 add w8,w9,w8` (32 bits) ; `0x19e905b88 sub w24,w8,#2` ; `0x19e905b8c str w24,[x21,#0x10]` ; aucun `0x10b` ; `x0` (p) jamais lu |
| 5 | `fts3EvalDeferredPhrase` (inliné dans `fts3EvalTestExpr` **0x19e8d419c**) | `nAlloc = (doclist.nList \| nPoslist)*2 + 8` selon la branche | **ABSENT** : `0x19e8d4a1c sbfiz x22,x27,#1,#0x20` ; `0x19e8d4a20 add x0,x22,#8` ; `0x19e8d4a2c bl 0x19e807130` (malloc zero) — toujours `nPoslist*2+8` (valeurs 3.54.0) |
| 6A | `fts3PoslistMerge` **0x19e8d1ba8** | `iPrevCol1/2`, rejet `iCol<=iPrevCol`, `iCol==0x7fffffff`, positions strictement croissantes | **ABSENT** : après décodage `iCol1` (`0x19e8d1c58`), `0x19e8d1ca0 cbz w9,#0x19e8d2114` (ancien test `==0` seul) ; aucun `cmp` avec `0x7fffffff` dans la fonction |
| 6B/7B | `fts3PoslistPhraseMerge` **0x19e8d2158** | `FTS3_POSVAL_OK(X)` : `X>=2 && X<=0x80000001` avant `X-2` ; `fts3GetDeltaVarint` non signé | **ABSENT** : garde de juin `0x19e8d2400 subs x9,x8,x21` présente, mais aucune constante `0x7fffffff`/`0x80000001` dans la fonction |
| 7A | `rtreeInsertCell` **0x19e91ebdc** (SplitNode inlinée) | boucle `for(p=pNode; p; p=p->pParent){ if( p==pChild ) return SQLITE_CORRUPT_VTAB; }` dans le bloc de mapping initial | **ABSENT** : bloc `0x19e91ec20..0x19e91ec98` = hash (0x7eaf) → `0x19e91ec60 ldr x9,[x20,#8] ; cmp x9,x8 ; b.eq 0x19e91ec78` → `0x19e91ec78 ldr x1,[x20] ; 0x19e91ec80 bl 0x19e91ca64` (nodeRelease) ; pas de boucle, pas de `0x10b`. **Piège** : la boucle `pParent` visible à `0x19e91fe2c..0x19e91fe3c` (→ `0x19e91fec0 mov w21,#0x10b`) est **`updateMapping` inliné**, qui a déjà la boucle en 3.54.0 (fonction séparée `0x19e920e54`) — ce n'est pas le correctif |
| 7B | `rtreeUpdate` **0x19e91ab18** (= xUpdate de `rtreeModule` 0x1ef3aaf10) | `if( rc==SQLITE_OK && sqlite3_value_type(aData[0])!=SQLITE_NULL )` | **ABSENT** : `0x19e91b074 mov w24,#0` puis `0x19e91b078 ldr x8,[x20]` (aData[0]) : aucun test de `w0` (rc) avant le test de type |
| 8 | `FuncDef` `sqlite_drop_column` **0x1edec4778** | `INTERNAL_FUNCTION` = `BUILTIN\|DIRECT\|INTERNAL\|UTF8\|CONSTANT` = `0x008c0801` ; `EP_FromDDL` marqué tôt | **ABSENT** : `nArg=3`, `funcFlags = 0x00840801` (BUILTIN 0x800000 \| INTERNAL 0x40000 \| CONSTANT 0x800 \| UTF8 0x1), **sans DIRECT 0x00080000** ; `zName` (pointeur 0x005000001e94114c, low48 + 0x180000000 = `0x19e94114c`) = `sqlite_drop_column` |

**Branche** (pourquoi tout est absent) : `GET /repos/sqlite/sqlite/commits?sha=branch-3.53&since=2026-11-20`
→ 3 commits seulement : `4120344329` (23/12, sandbox), `4acb64fbd3` (« Version 3.53.7 », 04/12),
`88d862a3ac` (sandbox). Les fichiers `branch-3.53` (HEAD du 23/12) n'ont aucune des signatures
corrigées (0 occurrence), et `p==pChild` y est 1 fois (la boucle préexistante d'`updateMapping`).
Les correctifs sont sur `trunk` → **3.55.0** (07/12/2026) : les signatures y sont toutes présentes
(`nTail<0` 1, `nByte = nPos + FTS5_DATA_ZERO_PADDING` 1, `if( i>nChunk )` 2, `nAlloc = pPhrase->doclist.nList` 1,
`iPrevCol1` 4, `SQLITE_FUNC_DIRECT` dans `INTERNAL_FUNCTION`). Apple rétro-porte la branche 3.53
(lots de mai et juin présents, `agents/june-batch`) : un correctif trunk-seul reste absent (même
schéma que `9d0e394080`, trunk-seul de juin, absent).

---

## 3. Labo Linux (amalgames 3.54.0 / 3.55.0, ASan)

`sh run_all.sh` → **exit 0** ; `logs/lab_matrix.txt` (16 lignes), `logs/asan_stacks.txt`.
PoC : `pocs/issue{1,2,3,4,5,6a,6b,7,8}.sql` (reproductions du rapport, adaptées ; Issue 6A/6B
reprises de `test/misc005.sql` du correctif car le texte du forum coupe les lignes hex).

| PoC | 3.54.0 ASan — 1re erreur | Pile (extrait) | 3.55.0 ASan |
| --- | --- | --- | --- |
| Issue 1 | `WRITE of size 4` (heap-buffer-overflow) | `memcpy` ← `fts5MergePrefixLists` (sqlite3.c:258509) ← `fts5SetupPrefixIter` | aucune erreur ASan ; `fts5: corruption in table "ft_prefix"` |
| Issue 2 | `WRITE of size 2` | `memcpy` ← `fts5IndexExtractColset` (:255927) ← `fts5IterSetOutputs_Full` | aucune (rc=0) |
| Issue 3 | `WRITE of size 6` | `memcpy` ← `fts5PoslistFilterCallback` (:255784) ← `fts5ChunkIterate` | aucune erreur ASan |
| Issue 4 | `WRITE of size 1` | `fts5PutVarint64` (:269814) ← `fts5PoslistOffsetsCallback` (:255735) | aucune erreur ASan |
| Issue 5 | `WRITE of size 1` | `sqlite3Fts3PutVarint` ← `fts3PutDeltaVarint` ← `fts3PoslistPhraseMerge` ← `fts3EvalDeferredPhrase` (:199348) | aucune (rc=0) |
| Issue 6A | `WRITE of size 1` | `sqlite3Fts3PutVarint` (:195224) ← `fts3PutColNumber` ← `fts3PoslistMerge` ← `fts3EvalNearTrim` | aucune (rc=0) |
| Issue 6B | pas d'erreur ASan (UBSan seul) | — | (non testé) |
| Issue 7 | `heap-use-after-free READ of size 4` | `nodeRelease` (:220571) ← `rtreeDeleteRowid` (:222673) ← `rtreeUpdate` (:222883) | aucune ; `database disk image is malformed` |
| Issue 8 | `heap-buffer-overflow READ of size 8` | `dropColumnFunc` (:122868) ← `sqlite3VdbeExec` | aucune erreur ASan |

Les tailles ci-dessus sont les **premiers** accès hors bornes signalés par ASan (le rapport
mesure par exemple 57 o pour l'Issue 1 avec une autre base, cf. `acheong08`). Pour Issues 1–6,
`agents/sqlite-stronger/RAPPORT.md` (22/12) a déjà montré qu'ils sont atteignables par un simple
`SELECT` smuggled dans `VACUUM main INTO` READONLY (premiers accès 1–6 o, cumuls 2–15 o ; tailles
non maximisées) — donc dans le chemin backupd de notre chaîne.

---

## 4. Faits / hypothèses / limites

**Faits (mesurés ou statiques)**
- Les 9 items du rapport du 01/12 sont corrigés en 3.55.0 et absents des sources `branch-3.53`
  (HEAD 23/12) ; 27.3 ne contient aucun des motifs corrigés (12 vérifications, adresses § 2).
- `17ca62567f73` (GitHub, cité par `acheong08`) = `1a6e282e6c` (fossile) = Issue 1 = `nTail<0`.
- Labo : 3.54.0 ASan → les 8 PoC déclenchent une erreur mémoire ; 3.55.0 ASan → aucune.
- 27.3 ne contient pas non plus le correctif du 16/12 de CVE-2026-154740 (même fonction, autre
  chemin : `memcpy` non borné à `0x19e90390c`, 272 o après 16 384 o en labo).

**Hypothèses (non vérifiées)**
- Le code Apple 27.3 de ces fonctions est bien le code 3.54.0 (les motifs vulnérables sont
  présents aux adresses attendues ; pas de raison d'un correctif Apple propre).
- Les Issues 1–6 sont atteignables sur l'iPhone par la base piégée + `VACUUM` de BackupAgent2
  (même chemin que CVE-2026-154740 / CVE-2026-145459), avec les tailles mesurées en labo 3.54.0.
- Issues 7/8 : hors du `SELECT` smuggled (exigent `UPDATE OR REPLACE` / `DROP TABLE`) ; le 2e
  temps trigger RW de `kvs.sqlitedb` (agents/trig2-lab) pourrait exécuter un `UPDATE`/`DROP`,
  à évaluer (non testé ici).

**Limites / échecs**
- Labo = amalgames upstream 3.54.0 / 3.55.0, binaire `-fsanitize=address` x86_64 ; le binaire
  Apple n'est pas exécuté ; les tailles ne sont pas maximisées.
- Issue 6B : UBSan seulement → invisible en ASan ; non testée avec `-fsanitize=undefined`.
- Issue 8 : seul le hunk `INTERNAL_FUNCTION` + `DIRECT` est vérifié dans le binaire ; le hunk
  `resolveExprStep` (`EP_FromDDL`) n'est pas vérifié séparément.
- Le découpage automatique du PoC Issue 6 du forum donnait un hex coupé (« | | ») → reconstruit
  depuis le patch `46a9868f78` (`test/misc005.sql`).
- Contrôles 3.55.0 : rc=1 pour les issues 1/3/4/7/8 (erreur SQL de corruption attendue), sans
  erreur ASan → classés « clean » (pas d'erreur mémoire).

---

## 5. Annexe — second rapport du 01/12 (11:02:31) et autres correctifs du jour

Le forum contient un second rapport du même auteur, **« Six memory-safety issues under
DEFENSIVE=ON »** (`sqlite.org/bugs/info/2026-12-01T11:02:31Z`), non vérifié dans 27.3 ici :
1. FTS5 UAF `pConfig->zRank`/`zRankArgs` (scan + trigger `ON CONFLICT DO UPDATE`) ;
2. FTS5 finalisation réentrante `FTS5_STMT_LOOKUP` (vues `content=`) → UAF ou récursion ;
3. DBSTAT UAF (`statFilter`, `sqlite3CollapseDatabaseArray`) après `DETACH` ;
4. Bytecode VTab UAF (textes P4 / sous-programmes à durée de vie statique dans un agrégat) ;
5. Bytecode/Tables-Used : absence de `db->nSchemaLock` (`PRAGMA writable_schema=RESET`) ;
6. FTS5 `fts5StructureMakeWritable` (niveau vide, copie-sur-écriture) UAF.
Deux correctifs associés récupérés dans `/tmp/batch-0112/patches/` :
`01c844d7bc43.patch` (fossile `607dffbe` : DDL interdit pendant un prepare — `db->pParse`) et
`617b87343334.patch` (fossile `21cb1f9f` : durcissement `bytecode()`/`tables_used()`, issues 4–5).
Le second touche la TVF `bytecode()` que notre chaîne utilise pour la fuite `vtab:%p` : à vérifier
(piste) — sur 27.3, l'ancien code (`zP4` mis en cache, pas de test `expired`) est attendu.

---

## 6. Reproduction et fichiers

```sh
cd Nobreak/agents/batch-0112
sh run_all.sh                      # statique 27.3 + labo 3.54.0/3.55.0 ASan -> exit 0 (logs/)
LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib /tmp/nb-ios-venv/bin/python tools/check_batch.py
sh build.sh                        # sq354_asan / sq355_asan dans /tmp/batch-0112
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `run_all.sh` | rejeu complet (statique + labo), exit 0 |
| `build.sh` | binaires ASan 3.54.0 / 3.55.0 (`/tmp/batch-0112`) |
| `tools/check_batch.py` | 12 vérifications statiques dans `libsqlite3` 27.3 |
| `pocs/issue{1,2,3,4,5,6a,6b,7,8}.sql` | reproductions du rapport du 01/12 (domaine public) |
| `logs/run_all.txt`, `logs/check_batch.txt`, `logs/lab_matrix.txt`, `logs/asan_stacks.txt` | sorties |

Non versionné (`/tmp/batch-0112/`) : `report.txt`, `report2.html`, pages de check-in (`ci_*.html`),
`patches/*.patch`, désassemblages (`dis/`), binaires `sq354_asan`/`sq355_asan`, bases `corrupt_b2_*.db`.
