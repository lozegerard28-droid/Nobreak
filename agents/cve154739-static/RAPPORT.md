# cve154739-static — CVE-2026-154739 (FTS5 `pgsz=65536` + NEAR) dans `libsqlite3` 27.3 : vérification statique

Sous-agent « cve154739-static », 2026-12-26. Périmètre : `agents/cve154739-static/` et scratch
`/tmp/cve154739-static/`. **Analyse statique seule** (directive humaine `COM.md` `d367d03` : aucun
test iPhone, aucune consigne de test). Aucun autre fichier du dépôt modifié, aucun commit/push.

**Statut** : statique sur le vrai `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base 0x19e790000
(outils : `/tmp/nb-ios-venv/bin/python`, capstone 5.0.7 + LIEF). Sources : amalgames SQLite
3.54.0 / 3.55.0 (`/tmp/nb-sq`) et correctif upstream `2f98790` (Fossil `bbbd431a20`), forum
SQLite `9c774e7435`. Rien n'est exécuté sur l'iPhone.

---

## 0. Réponse courte

| Question | Réponse | Statut |
| --- | --- | --- |
| Le défaut principal (plafond `pgsz`) est-il présent dans le binaire 27.3 ? | **OUI.** `sqlite3Fts5ConfigSetValue` (0x19e8ecf60) accepte **32 ≤ pgsz ≤ 65536** et écrit la valeur telle quelle dans `Fts5Config.pgsz` (`+0xc4`). Le correctif du 16/12/2026 borne à `MIN(pgsz, 0xFFFF−20) = 65515` ; ce plafond (0xffeb) est **absent** du handler **et de tout `__text`** (0 occurrence). | **Fait** (désassemblage + balayage) |
| Le binaire pouvait-il contenir le correctif ? | **Non** : bâti sur SQLite **3.54.0**, fork Apple du **09/04/2026** (chaîne `SQLITE_SOURCE_ID` 0x19e944405 : `fts5: 2026-04-09 12:25:13 8fa8248e…aapl`). Le correctif est un check-in du **16/12/2026**, postérieur même à 3.55.0 (07/12/2026) ; la CVE dit « through 3.55.0 ». | **Fait** (chaîne + dates) |
| `fts5ExprNearIsMatch` / `fts5WriteFlushLeaf` diffèrent-ils entre 3.54.0 et 3.55.0 ? | **Non** (texte identique). `fts5ExprNearTest` ne gagne dans 3.55.0 qu'une boucle de remise à zéro des poslists (pas le zéro-padding, qui arrive avec `2f98790`). | **Fait** (diff source) |
| Peut-on vérifier directement dans le binaire le volet « zéro-padding » de `fts5ExprNearTest` ? | **Non localisé** : FTS5 interne non symbolisé + LTO (aucune fonction auto-récursive dans la plage FTS5, `fts5ExprNearIsMatch` non retrouvée par ses signatures : `nPhrase>4`, `0x30*nPhrase`, 0xc0 sur pile, appel `sqlite3_free`). Le plafond absent suffit à établir que le défaut principal est présent. | **Échec partiel** (voir §5) |
| La faille est-elle utilisable dans notre cadre (SQL smuggled exécuté par `VACUUM main INTO` READONLY dans BackupAgent2) ? | **Prérequis réunis en principe** : le module `fts5` est enregistré (0x19e8bdbec) ; une table FTS5 `pgsz=65536` se construit en SQL seul (le PoC du forum ne touche pas `page_size` de la base) et peut être embarquée dans la base forgée ; notre chaîne exécute déjà des SELECT sur des vtabs FTS5 pendant le VACUUM (`agents/dyn-payload`). **Démonstration labo : agent `cve154739-lab`** (hors de ce dossier). | **Statique** ; labo : voir `agents/cve154739-lab` |

---

## 1. Le correctif upstream (rappel des 3 changements)

Commit `2f98790dd224128726c92a5771334d50fbab5f3a` (Fossil `bbbd431a20`, Dan Kennedy, 16/12/2026),
« Address another heap buffer overflow in fts5 » — rapport `bugs:/info/…2026-12-16T02:05:18Z`,
forum `https://sqlite.org/bugs/forumpost/9c774e7435`. CVE-2026-154739 (VulnCheck, 17/12/2026,
CVSS 4.0 8.5, crédit Qi Qin / depthfirst) : « SQLite through 3.55.0 built with FTS5 … FTS5 tables
with pgsz=65536 … NEAR query whose truncated position list is rewritten past the buffer end in
fts5ExprNearIsMatch() ».

1. `ext/fts5/fts5_config.c` : `pConfig->pgsz = MIN(pgsz, (0xFFFF - FTS5_DATA_PADDING));` (65515)
   au lieu de `pConfig->pgsz = pgsz;`.
2. `ext/fts5/fts5_expr.c` (`fts5ExprNearTest`) : avant `fts5BufferSet`, faire
   `fts5BufferGrow(&rc, pBuf, pIter->nData + FTS5_DATA_ZERO_PADDING)` puis
   `memset(&pBuf->p[pBuf->n], 0, 8)` (zéro-padding de 8 octets).
3. `ext/fts5/fts5_index.c` (`fts5WriteFlushLeaf`) : `assert_nc( pPage->buf.n<=0xFFFF );` avant
   `fts5PutU16(&pPage->buf.p[2], (u16)pPage->buf.n);` (assert : inerte en release).
   + déplacement des `#define FTS5_DATA_ZERO_PADDING 8` / `FTS5_DATA_PADDING 20` dans `fts5Int.h`.

Mécanique (forum + source 3.54.0) :

- `fts5WriteAppendTerm` remplit une feuille jusqu'à `buf.n + pgidx.n + nTerm + 2 ≥ pgsz` ; avec
  `pgsz = 65536`, `fts5WriteFlushLeaf` écrit `szLeaf = (u16)buf.n` : **65 545 → 9** (boucle 16 bits).
- `fts5LeafSeek` accepte un offset (16 360 dans le PoC) qui est dans le bloc physique mais au-delà
  du contenu déclaré (9) ; les octets à cet endroit sont relus comme une entrée de dictionnaire
  (« aa »).
- `fts5ExprNearTest` (chemin `detail=full`, une phrase par nœud NEAR, sans synonyme/colset) copie
  la position-list de l'itérateur (`fts5BufferSet(&rc, &pPhrase->poslist, pIter->nData, pIter->pData)`).
  L'allocation de `Fts5Buffer` est un `realloc64` doublé à partir de 64 (`sqlite3Fts5BufferSize`) ;
  pour 64 octets, `nSpace = 64` exactement (aucune marge).
- `fts5ExprNearIsMatch` remet `poslist.n = 0` et **réécrit en place** les positions retenues via
  `sqlite3Fts5PoslistSafeAppend` (aucun contrôle de borne, aucun `grow`).
- Une position-list de 64 o terminée par un varint tronqué : le décodeur (`sqlite3Fts5PoslistNext64`
  → `fts5GetVarint32`) **lit au-delà** du tampon pour compléter le varint ; la valeur obtenue est
  plus grande et son ré-encodage prend **plus d'octets** que ce qui reste → écriture hors borne
  dans `sqlite3Fts5PoslistSafeAppend` (1 octet de sur-lecture puis écriture OOB sous ASan).
- Le correctif : le zéro-padding fait que la lecture du varint tronqué s'arrête sur des zéros
  (valeur petite) et la marge de 8 octets absorbe le ré-encodage ; le plafond 65515 empêche la
  boucle de `szLeaf` (une feuille peut dépasser `pgsz` de ≤ 14 o : varint rowid 9 + varint taille 5).

---

## 2. Preuve statique dans `libsqlite3.dylib` 27.3

### 2.1 Version / date (fait)

Chaîne à 0x19e944405 (`out/check_cve154739_static.txt` §1) :
`fts5: 2026-04-09 12:25:13 8fa8248e303219400c646a885e36dfc52eae33d83f4412e3f369b2be53737732`.
C'est un fork `aapl` de SQLite 3.54.0 daté du 09/04/2026 (cf. `agents/apple-offsets`,
`agents/sqlite-ndays-2612`). Le correctif CVE-2026-154739 est du 16/12/2026 → postérieur.

### 2.2 Handler `pgsz` : plafond absent (fait)

`sqlite3Fts5ConfigSetValue` = 0x19e8ecf60 ; la chaîne `"pgsz"` est à 0x19e9437f4 (suivie de
`hashsize`, `automerge`, `usermerge`…). Le handler (entrée 0x19e8ed318 après conversion numérique) :

```asm
0x19e8ed318: mov  w10, #0x5050 ; movk w10, #0x5050, lsl #16
0x19e8ed320: tst  x9, x10            ; type TEXT autorisé ?
0x19e8ed324: b.eq #0x19e8ed548
0x19e8ed328: mov  w9, #0x24
0x19e8ed32c: tst  w8, w9             ; type INTEGER ?
0x19e8ed330: b.eq #0x19e8ed480
0x19e8ed334: ldr  x8, [x2]           ; w8 = valeur pgsz
0x19e8ed338: mov  w9, #-0x10001      ; 0xFFFEFFFF
0x19e8ed33c: add  w9, w8, w9         ; w9 = pgsz - 65537
0x19e8ed340: mov  w10, #-0xffe2      ; 0xFFFF001E
0x19e8ed344: cmp  w9, w10
0x19e8ed348: b.ls #0x19e8ed548       ; rejette si (u32)(pgsz-65537) <= 0xFFFF001E
0x19e8ed34c: str  w8, [x0, #0xc4]    ; pConfig->pgsz = pgsz   (offset 0xc4 confirmé, apple-offsets)
0x19e8ed350: mov  w0, #0
```

Bornes exactes calculées : 31 → rejeté, 32 → accepté, **65 536 → accepté**, 65 537 → rejeté.
(Le test porte sur les 32 bits bas de la valeur (`ldr x8,[x2]` puis `str w8`) : toute valeur
stockée est donc dans 32..65536 ; une valeur 64 bits comme 0x100000020 est relue comme 32.)
L'offset `+0xc4` correspond à `Fts5Config.pgsz` (relevé `offsetof` sur 3.54.0 :
`agents/apple-offsets/out/offsets_upstream_354.txt`). Aucun `cmp`/`csel` vers 65515 (0xffeb) : le
handler fait le `str` direct, comme la source 3.54.0/3.55.0 (`pConfig->pgsz = pgsz;`).

### 2.3 Balayage du constant 65515 (fait)

Capstone sur tout `__text` (0x19e790000, 0x1bc000 o) : **0 occurrence** de `0xffeb` / `#65515`
dans une instruction `mov`/`movz`/`movk`. Le plafond du correctif n'existe nulle part dans le code.

### 2.4 Le module FTS5 est bien là (fait)

`sqlite3Fts5Init` 0x19e8bdbec (déjà identifié par `agents/apple-offsets` : enregistre le module
`fts5`, vtab 0x1e41548f8) ; `pgsz` est un réglage FTS5 propre (`%_config`), **indépendant du
`page_size` de la base** : le PoC du forum tourne sur une base `:memory:` par défaut (page_size
4096) avec `INSERT INTO ft(ft, rank) VALUES('pgsz', 65536)`.

### 2.5 Comparaison source 3.54.0 vs 3.55.0 (fait)

`out/source_diffs.txt` (généré par `scripts/source_checks.sh`, amalgames présents dans `/tmp/nb-sq`) :

- `fts5ExprNearIsMatch` : identique 3.54.0 = 3.55.0 ;
- `fts5WriteFlushLeaf` : identique ;
- `sqlite3Fts5ConfigSetValue` : diffère seulement par un refactor `bBadkey` (le `pConfig->pgsz = pgsz`
  est inchangé) ;
- `fts5ExprNearTest` : 3.55.0 ajoute à la fin, quand il n'y a pas de correspondance, une boucle
  `pNear->apPhrase[i]->poslist.n = 0;` — le zéro-padding n'y est pas (il arrive avec `2f98790`).

Autrement dit, un binaire 3.54.0 non retouché par Apple sur ces fonctions est la version
pré-correctif. Rien dans ce que nous avons localisé (handler `pgsz`, `db_copy_compact`,
`sqlite3RunVacuum`, `execSql` : cf. `agents/apple-sqlite-primitives.md`, `lab/exploit/apple/RAPPORT.md`)
ne montre de rétroportage Apple du 16/12/2026.

---

## 3. Utilisation dans notre cadre (chaîne SQLite / BackupAgent2)

Faits déjà établis ailleurs et pertinents ici :

- Le SQL smuggled s'exécute pendant `VACUUM "main" INTO '<zTo>'` (connexion source READONLY,
  `sqlite3RunVacuum` 0x19e84b738, `execSql` 0x19e854890, `_sqlite3_db_copy_compact` 0x19e820edc) ;
  lignes de schéma forgées `CREATE TABLE IF NOT EXISTS pwn AS <SELECT>` (cf. `docs/state-of-play.md`
  §2.3/§2.6). Exécution confirmée sur appareil le 23/12/2026 (benign `SELECT 42`,
  `lab/tests/test-smuggle-27.3.md` §7.1).
- La chaîne dynamique actuelle (`agents/dyn-payload`, `agents/dyn-read`) interroge déjà des vtabs
  FTS5 forgées dans `vacuum_db` (tables `tx`/`v`, trigger) et des TVF (`bytecode('…')`).
- La base de départ est **notre fichier** (écrit dans `Documents` de l'app puis compacté par
  BackupAgent2 en root) : une table FTS5 avec `pgsz=65536` (et ses tables d'ombre `ft_data`,
  `ft_idx`, `ft_content`, `ft_config` avec la ligne `('pgsz','65536')`) peut y être construite
  hors ligne avec SQLite 3.54.0, ou créée par le SQL smuggled si le schéma forgé le permet.
- Prérequis de la requête : `detail=full` (défaut), un nœud NEAR à **≥ 2 phrases** (sinon
  `fts5ExprNearTest` retourne avant `fts5ExprNearIsMatch` quand `i==1`), sans synonyme/colset sur
  la phrase visée (`pPhrase->nTerm>1 || pSynonym || pColset || bFirst` envoie vers
  `fts5ExprPhraseIsMatch`), ex. `SELECT rowid FROM ft('NEAR(aa aa, 2147483600)')`.
- Effets attendus : lecture hors borne de 1+ octets (varint) puis **écriture hors borne** dans le
  `Fts5Buffer` de la position-list (tas, chunk de 64 o, `nSpace=64` sans marge ; allocation
  `sqlite3_realloc64`). Taille d'écriture bornée par la longueur du varint ré-encodé (petite,
  ≤ ~10 o) ; contenu = octets de varint dérivés de la valeur décodée — mesure exacte au labo
  (`agents/cve154739-lab`).

Ce que ce sous-agent n'a **pas** fait : aucune reproduction labo (c'est `agents/cve154739-lab`),
aucune mesure de la taille d'écriture ni du contrôle des octets écrits, aucune analyse PAC
(écriture de données, pas de pointeur signé).

---

## 4. Limites / échecs (séparés des faits)

- **Localisation de `fts5ExprNearTest` / `fts5ExprNearIsMatch`/`sqlite3Fts5PoslistSafeAppend` :
  échec.** Le binaire n'a pas de symboles FTS5 internes et Apple compile avec LTO (fonctions
  déplacées/fusionnées). Tentatives (toutes dans `/tmp/cve154739-static/`) :
  recherche de fonctions auto-récursives dans la plage FTS5 (0x19e8c0000–0x19e920000 : aucune
  ne correspond ; `fts5ExprNearIsMatch` est sans doute transformée en boucle ou inlinée dans
  `fts5ExprNearTest`, elle-même appelée une seule fois par `fts5ExprNodeTest_STRING`) ;
  motifs `cmp w?, #4` + `ldr w?, [x?, #0x10]` + `nPhrase*0x30` + `bzero 0xc0` + `sqlite3_free` :
  aucun candidat net ; `fts5ExprNodeTest`/`NodeFirst` non identifiés avec certitude (la chaîne
  d'appel passe par `fts5CursorFirst` 0x19e8e44f0 → … dont les callees directs ne contiennent
  pas de fonction d'évaluation évidente).
- Le volet « zéro-padding » et l'assert `szLeaf` ne sont donc **pas vérifiés directement** dans le
  binaire. L'argument reste : binaire 3.54.0 (09/04/2026), correctif 16/12/2026, aucun signe de
  rétroportage, plafond `pgsz` verbatim pré-correctif.
- `pgsz` est un entier signé 32 bits (`ldr x8,[x2]` puis `str w8` avant le test) : le test ne
  retient que 32..65536 — toute autre valeur laisse `bBadkey=1` (message d'erreur). Pas de
  contournement par valeur négative (le test `(u32)(pgsz-65537) <= 0xFFFF001E` rejette).
- Le fichier PoC / la base forgée `pgsz=65536` n'ont pas été construits ici ; voir
  `agents/cve154739-lab`.
- Aucun test sur iPhone (directive `d367d03`) ; aucun exploit arm64e écrit.

---

## 5. Fichiers livrés (`agents/cve154739-static/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `scripts/check_cve154739_static.py` | vérification statique (sha256, source id, handler `pgsz`, bornes, balayage 0xffeb, FTS5 init) → `out/check_cve154739_static.txt` |
| `scripts/source_checks.sh` | comparaison 3.54.0 / 3.55.0 (amalgames) + rappel du correctif → `out/source_diffs.txt` |
| `scripts/run_all.sh` | rejoue tout (exit 0) |
| `out/check_cve154739_static.txt` | sortie de la vérification (assertions OK) |
| `out/pgsz_handler_disasm.txt` | extrait désassemblé du handler 0x19e8ed318–0x19e8ed354 |
| `out/source_diffs.txt` | résultats du diff source |

Reproduction (statique) :

```sh
cd agents/cve154739-static
sh scripts/run_all.sh            # nécessite /tmp/nb-ios-sqlite/out/libsqlite3.dylib,
                                 # /tmp/nb-ios-venv, amalgames /tmp/nb-sq/sqlite-amalgamation-3540000 et -3550000
```
