# dsc-target — cibles de données inscriptibles de `libsqlite3.dylib` 27.3 pour l'écriture 4 o absolue (`OP_SetCookie`)

Sous-agent « dsc-target » (IA 1), 2026-12-24. Périmètre : `agents/dsc-target/` et scratch
`/tmp/dsc-target/`. **Analyse statique uniquement** (directive humaine du 24/12, `COM.md`
`d367d03` : aucun test téléphone, aucune demande de build/install). Aucun autre fichier du dépôt
modifié, aucun commit/push.

**Statut** : statique sur le vrai `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base image `0x19e790000`.
Outils : `/tmp/nb-ios-venv/bin/python` (capstone 5.0.7, lief 1.0.0-d05b3499b). Rien n'est
exécuté sur l'iPhone ni sur un émulateur arm64e. Les faits (lus dans le binaire) sont séparés
des hypothèses et des négatifs.

---

## 0. Réponse courte

| Question | Réponse | Statut |
| --- | --- | --- |
| Où sont les données inscriptibles de la dylib dans le dsc ? | `__DATA` (`0x1eba97e00`, 0x4000), `__DATA_DIRTY` (`0x1edec1b00`, 0x4258) et `__AUTH` (`0x1ef3aaa80`, 0x4000) ; `__DATA_CONST`/`__AUTH_CONST` sont en lecture seule après fixups. Détail §2. | Fait |
| Tous les pointeurs de fonction de ces zones sont-ils signés PAC ? | **Oui** : ~950 emplacements « auth » (clé IA, diversité 0) ; **aucun** pointeur non signé vers `__text` ; histogramme `__text` : `blraaz` 6 030, `retab` 1 659, **0 `blr`**. Un appel indirect passe toujours par `blraaz`/`braaz`. | Fait |
| Une cible utile pour l'écriture 4 o **sans PAC** ? | La plus concrète : le mot `nArg|funcFlags` des `FuncDef` de `aBuiltinFunc` (`0x1edec2888`…) — ex. effacer `SQLITE_FUNC_INTERNAL` (bit `0x40000`) sur `sqlite_rename_column` (mot à `0x1edec46a0`, flags à `0x1edec46a4`) rend appelable depuis SQL une fonction interne (ALTER TABLE) ; **effet réel non démontré** (probablement chaîne de réécriture SQL seulement). Voir §4.2. | Fait (adresse) / Hypothèse (effet) |
| Une cible à fort effet (exécution de code) ? | **`sqlite3Config.m.xFree`** (`0x1edec2218`, appelé via `blraaz` avec `x0` = tampon libéré) et les autres méthodes `m` (`xMalloc` `0x1edec2210`, `xRoundup` `0x1edec2230`…, + hooks Apple `0x1edec2250`/`0x1edec2258`). Rediriger `xFree` vers `system()` = exécution de commande avec le contenu (contrôlable) du tampon libéré. **Bloqué en l'état** : il faut forger un pointeur signé PAC (2 écritures 4 o + calcul QARMA clé IA mod. 0) → hypothèse, §4.1. | Hypothèse |
| Entiers de configuration utiles (sans PAC) ? | Inventoriés avec leur adresse (§4.3) : `mxStrlen`, `szLookaside`, `nLookaside`, `nStmtSpill`, `szPma`, `isInit`… **aucun** ne change une longueur de copie utilisée par la compaction `VACUUM` en cours ; pas de levier direct trouvé. | Fait (inventaire) / Négatif |
| Pointeurs de données non signés redirigeables (low32) ? | `vfsList` `0x1edec5af0`, `unixBigLock` `0x1edec5af8`, `mem0.mutex` `0x1edec5bf0`, `_sqliteZone_` `0x1eba98308`, `sqlite3_temp_directory` `0x1eba9a7d8`, champs `zName/pNext/pAppData` des VFS et `zName/pUserData/pHash` des FuncDef. Rediriger sans contenu contrôlé à destination = crash ou aucun effet ; **aucun levier trouvé**. | Négatif |
| Contrainte de fenêtre (slide) ? | Le dsc iOS est **aléatoirement décalé à chaque boot** (slide 16 Kio-aligné, ≤ ~0x30000000 d'après la doc dyld/iOS 17). Sans fuite préalable (backup précédent du même boot), la low32 d'une cible dsc **n'est pas calculable** ; le pivot ne remplace que la low32 de `aData` et conserve `high32(tas)`, supposé = 1 comme le dsc (non mesuré sur appareil). §3. | Fait (doc) / Hypothèse (high32) |
| Bonus CVE-2026-119374 (`fts5DoSecureDelete`) dans le binaire 27.3 ? | **Code vulnérable présent** dans la boucle de réécriture du footer (inlinée dans `fts5FlushSecureDelete` `0x19e8fd434`, boucle `0x19e8fdb84`–`0x19e8fdc80`) : accumulateur 32 bits `w27`, offset d'écriture courant `w20`, **aucune comparaison avec la taille de page avant les `strb`/`PutVarint`**. Détail et contraste avec 3.53.0/3.54.0 §6. | Fait (statique) |
| Bonus `fce5d43893` (`fts5PoslistFilterCallback`) ? | Non localisée dans cette passe (même état que les rapports antérieurs) ; diff source 3.53→3.54 = remplacement de la boucle `while(pChunk[i]&0x80) i++; i++;` par `fts5IndexSkipVarint` (1 ligne). §6.2. | Non vérifié |

---

## 1. Méthode et artefacts

- Binaire : `libsqlite3.dylib` 27.3 (1 937 408 o), segments listés dans `out/sections.txt` et §2.
  Le fichier est celui du dsc avec les fixups **encodés** (pas de `LC_DYLD_CHAINED_FIXUPS`
  par-dylib ; les pointeurs auth/rebase sont décodés par heuristique sur les motifs
  `auth=1 bind=0 key=0` et `rebase 36 bits`, comme dans `agents/jop-tokenizer/scan_candidates.py`).
- Chaîne d'outils (dans `tools/`) :
  - `disarm.py <va> [func|N]` : désassembleur annoté (résout `adrp`+`add`/`[base,#imm]` vers la VA
    absolue ; **piège** : `adrp` puis `add xD, xD, #imm` réécrit `xD`, les `ldr [xD]` suivants ne
    doivent pas être attribués à la page d'origine — corrigé dans `xrefs_data3.py`).
  - `xrefs_data3.py` : collecte exacte des références PC-relatives de `__text` vers les 5
    régions de données (`refs3.jsonl`, copié en `out/refs_writable_data.jsonl`) ;
    15 723 références, 480 adresses distinctes (dont `DATA` 84, `DATA_DIRTY` 211, `AUTH` 34).
  - `scan_slots.py` : classification des slots de pointeurs (auth / rebase / bind) →
    `out/slots_pointers.tsv`.
  - `funcdef_scan.py` : décode la table `aBuiltinFunc` → `out/funcdefs.tsv`.
  - `hist.py` : histogramme des branches de `__text`.
  - `out/globals_map.txt` : carte lisible des globales référencées (blocs, qwords, fonctions
    appelantes). `out/sqlite_config_layout_353.txt` : offsets `offsetof` de `Sqlite3Config`
    (amalgame 3.53.0/3.54.0 recompilé en local ; **attention**, le fork Apple diffère, §4.3).

Reproduction (depuis `agents/dsc-target/`) :

```sh
PY=/tmp/nb-ios-venv/bin/python
$PY tools/xrefs_data3.py            # écrit /tmp/dsc-target/refs3.jsonl (adapter les chemins)
$PY tools/funcdef_scan.py           # table aBuiltinFunc
$PY tools/disarm.py 0x19e8fd434 func # fts5FlushSecureDelete (fts5DoSecureDelete inlinée)
$PY tools/hist.py                   # histogramme des branches
```

---

## 2. Sections de données inscriptibles (faits)

| Segment | VA | taille | initprot / maxprot | Sections utiles |
| --- | --- | --- | --- | --- |
| `__TEXT` | `0x19e790000` | 0x1bc000 | r-x | `__text` 0x19e790998 (0x1a0010), `__const`, `__cstring`, `__oslogstring` |
| `__DATA_CONST` | `0x1e0d43ae0` | 0x4000 | 3 / 3 | `__const` 0x1e70 (lu seule après fixups) |
| `__AUTH_CONST` | `0x1e41539d8` | 0x4000 | 3 / 3 | `__const` 0x1230 (tables signées : modules, io_methods, templates), `__auth_got` |
| `__AUTH` | `0x1ef3aaa80` | 0x4000 | 3 / 3 | `__data` 0x878 : table `aSyscall` (nom, pCurrent signé, pDefault) + autres tables signées |
| `__DATA` | `0x1eba97e00` | 0x4000 | 3 / 3 | `__data` 0x190 (pointeurs vers chaînes), `__bss` 0x2700 (état runtime), `__common` 0x10 |
| `__DATA_DIRTY` | `0x1edec1b00` | 0x4258 | 3 / 3 | `__data` 0x3f50 (VFS, `sqlite3Config`, `aBuiltinFunc`), `__bss` 0x308 (`vfsList`, compteurs, `mem0`) |

`initprot = maxprot = 3` (RW) pour les 4 segments de données dans le Mach-O ; dyld repasse
`__DATA_CONST` et `__AUTH_CONST` en lecture seule après fixups (`__AUTH` reste inscriptible :
`aSyscall[].pCurrent` est modifié par `sqlite3_vfs.xSetSystemCall`).

**Contenu remarquable (adresses non décalées, telles quelles dans le fichier) :**

- `0x1edec1b00`..`0x1edec21a8` : 10 `sqlite3_vfs` (stride 0xa8) : `memvfs` (0x1edec1b00),
  `unix` (0x1edec1bc0), `unix-none` (0x1edec1c68), `unix-dotfile` (0x1edec1d10),
  `unix-excl` (0x1edec1db8), `unix-posix` (0x1edec1e60), `unix-flock` (0x1edec1f08),
  `unix-afp` (0x1edec1fb0), `unix-nfs` (0x1edec2058), `unix-proxy` (0x1edec2100).
  Méthodes (`xOpen` +0x28 … `xNextSystemCall` +0xa0) **toutes auth-signées** ; `zName` (rebase
  vers `__cstring`), `pNext` (=0 dans le fichier, chaîné à l'enregistrement), `pAppData` = pointeur
  (rebase) vers un *io-finder* en `__AUTH_CONST` (ex. `unix` → `0x1e4153ba8`), donc lecture seule.
- `0x1edec21a8`..`0x1edec21e0` : table de chaînes de répertoires temporaires
  (`/var/tmp`, `/usr/tmp`, `/tmp`, `.`).
- `0x1edec21e8`..`0x1edec23c4` : **`sqlite3Config`** (taille 0x1dc dans le fork Apple) — §4.3.
- `0x1edec2840`..`0x1edec5a50` : **`aBuiltinFunc`** : tableau de `FuncDef` (0x48 o chacun,
  ~163 entrées valides décodées dans `out/funcdefs.tsv`). Chaque entrée :
  `+0x00 i16 nArg | +0x02 pad | +0x04 u32 funcFlags | +0x08 pUserData | +0x10 pNext |
  +0x18 xSFunc (auth) | +0x20 xFinalize (auth) | +0x28 xValue | +0x30 xInverse | +0x38 zName |
  +0x40 u.pHash`. Exemples : `substr` 0x1edec3770 (nArg=2) / 0x1edec37b8 (nArg=3),
  `printf` 0x1edec2f48 (nArg=-1), `sqlite_rename_column` 0x1edec46a0 (nArg=9, flags 0x00840801),
  `sqlite_rename_table` 0x1edec46e8, `sqlite_rename_test` 0x1edec4730,
  `sqlite_drop_column` 0x1edec4778, `sqlite_rename_quotefix` 0x1edec47c0,
  `sqlite_drop_constraint` 0x1edec4808, `sqlite_fail` 0x1edec4850,
  `sqlite_add_constraint` 0x1edec4898, `sqlite_find_constraint` 0x1edec48e0,
  `json` 0x1edec5030 … `jsonb_group_object` 0x1edec5a08.
- `0x1ef3aaaa0`.. (segment `__AUTH.__data`) : table `aSyscall` stride 0x18
  (`zName` → `__cstring` « open », « close », … ; `pCurrent` auth-signé ; `pDefault` 0).
  Les `pCurrent` sont appelés par `blraaz` (vérifié : aucun `blr` dans `__text`).
- `__DATA.__bss` et `__DATA_DIRTY.__bss` (remplis à l'exécution) — globales identifiées par
  leurs références :
  - `0x1edec5af0` = `vfsList` (tête de liste, lu par `_sqlite3_vfs_find`/`_register`/`_unregister`) ;
  - `0x1edec5af8` = `unixBigLock` (pointeur de mutex, passé à `xMutexEnter`/`Leave`) ;
  - `0x1edec5bf0` = `mem0.mutex` (verrou global mémoire) ; `0x1edec5bf8`/`0x1edec5c00` = limites
    soft/heap (`_sqlite3_soft_heap_limit64`, `_sqlite3_hard_heap_limit64`) ;
  - `0x1edec5a50`.. : compteurs `sqlite3Stat` (ex. octets alloués à `0x1edec5a50`, nb d'allocations
    à `0x1edec5a98`, high-water à `0x1edec5aa0`) ;
  - `0x1eba98308` = `_sqliteZone_` (pointeur `malloc_zone_t*` utilisé par `sqlite3MemMalloc`,
    `sqlite3MemFree`, `sqlite3MemSize`, hooks Apple) ;
  - `0x1eba9a7d8` = `sqlite3_temp_directory` (exporté), `0x1eba9a7e0` = `sqlite3_data_directory` ;
  - divers (statuts, `sqlite3Prng`, paramètres de lookaside/sorter) non détaillés.

---

## 3. Contrainte de fenêtre : slide du dsc et `high32`

Rappel du pivot (`agents/vdbe-rop/RAPPORT.md` §2.7) :
`op0 = OP_SetCookie P1=2, P2=1069, P3=bswap32(newlow)` écrit la low32 de `MemPage.aData`
(page 1 de `vacuum_db`, champ à offset 4312 du slot) ; `op1 = OP_SetCookie P1=2, P2=0, P3=bswap32(V)`
écrit `put4byte(aData'+36, V)` = 4 octets **big-endian** à `aData' + 36`, où
`aData' = high32(aData) | newlow`. Pour écrire `V` (u32 little-endian) à l'adresse `T` :
`newlow = (T - 36) & 0xffffffff`, `P3 = bswap32(V)`.

**Faits :**
- Le dsc iOS est mappé à une base **décalée aléatoirement à chaque boot** (slide 16 Kio-aligné,
  entropie 12–16 bits, max slide ~0x2FF90000–0x33940000 selon les versions : doc dyld
  `cache_builder/BuilderConfig.cpp` « limit the max slide for arm64 based caches to 512MB »,
  en-têtes de cache iOS 15/17). La VA non décalée de `libsqlite3` est `0x19e790000` (offset
  `0x1e790000` dans le cache, base non décalée `0x180000000`). Avec le slide `S`, adresse réelle
  = `0x19e790000 + S` → **la low32 dépend de `S`**.
- Le champ `aData` est un pointeur de tas (XZone). Le pivot **conserve sa high32** et remplace sa
  low32 : il faut donc que la cible et `aData` partagent la même high32. Pour le dsc,
  `0x19e790000 + S + 0x4f00000` reste < `0x2_00000000` pour `S ≤ 0x30000000` → high32 du dsc = 1
  (hypothèse raisonnable, non mesurée sur 27.3). Pour le tas de `BackupAgent2`, la valeur
  `0x1_6f…` (high32=1) est une hypothèse des rapports antérieurs, **non vérifiée sur appareil**.
- Pour l'écriture *relative* sans pivot (`P2` int32 : `aData + 36 + 4*P2`, portée ±8 Gio), la
  distance `cible_dsc − aData` dépend du slide **et** de l'ASLR du tas : pas de `P2` constant.

**Conséquence** : la cible dsc (même un simple entier non signé) n'est adressable **que si le
slide est connu avant de fabriquer la charge utile**. Le slide est constant par boot (tous
processus) mais `BackupAgent2` est one-shot : il faut une fuite dans un backup antérieur du même
boot (ou une autre source de slide), puis une **2ᵉ sauvegarde** avec la charge utile calculée.
La fuite `fts3_tokenizer('simple')` est justement désactivée dans `BackupAgent2` (Test C1 négatif,
drapeau FTS3-tokenizer à 0) ; c'est l'objet d'un autre sous-agent (`heap-leak`).
Un brute-force du slide (2^12–2^16 essais, 16 Kio-aligné) n'est pas pratique : chaque échec tue
`BackupAgent2` (sauvegarde en échec) et demande un nouveau cycle de sauvegarde.

**Écritures multiples** : une injection (3 opcodes VDBE) ne donne qu'**une** écriture 4 o libre
(`op1`) ; `op2` (22 o) peut être un 2ᵉ `OP_SetCookie` avec `P3 = 0x????1001` (octets
`?? ?? 10 01`). Deux écritures 4 o **indépendantes** exigeraient deux injections (deux tables
FTS5 / deux statements smuggled dans le même `VACUUM`) — non démontré à ce jour, à valider par
l'équipe labo.

---

## 4. Cibles examinées

### 4.1 Candidat A (fort effet, bloqué) : les méthodes `sqlite3Config.m` + hooks Apple

Adresses et usages **vérifiés dans le binaire** (base `0x1edec21e8` = `sqlite3Config`, cf. §4.3) :

| Adresse | Champ | Preuve d'appel |
| --- | --- | --- |
| `0x1edec2210` | `m.xMalloc` | `sqlite3Malloc` `0x19e8072c0` `blraaz x8` (et `braaz x1` en 0x19e80723c) |
| `0x1edec2218` | `m.xFree` | `_sqlite3_free` `0x19e7924a8` `blraaz x8` (x0 = tampon libéré) ; 2 647 références / 401 fonctions |
| `0x1edec2220` | `m.xRealloc` | `sqlite3Realloc` (via `0x1edec2218`/`2228` voisins) |
| `0x1edec2228` | `m.xSize` | `_sqlite3_free` `0x19e79247c` ; `sqlite3Malloc` `0x19e8072e4` (`blraaz`) |
| `0x1edec2230` | `m.xRoundup` | `sqlite3Malloc` `0x19e8071a0` `blraaz x8` (x0 = taille demandée) |
| `0x1edec2238` | `m.xInit` | `sqlite3MemInit` (via `m`) |
| `0x1edec2240` | `m.xShutdown` | `sqlite3MemShutdown` |
| `0x1edec2248` | `m.pAppData` | — |
| `0x1edec2208` | drapeau Apple (int, `iVersion`-like) | lu par `sqlite3Malloc`/`sqlite3Realloc` `0x19e8071fc` : si `>= 2` et `[0x1edec2250] != 0` → hook |
| `0x1edec2250` | hook Apple `malloc(n, type)` signé (`0x19e8babec`) | `sqlite3Malloc` `0x19e807394` `braaz x2` |
| `0x1edec2258` | hook Apple `realloc(p, n, type)` signé (`0x19e8bac54`) | `sqlite3Realloc` `0x19e8076d0`/`0x19e807720` |

Le template copié par `sqlite3_config`/`sqlite3_initialize` est à `0x1e4154490` (`__AUTH_CONST`,
donc lecture seule) : `+0x00` = 2, `+0x08` = `sqlite3MemMalloc` 0x19e792350, `+0x10` =
0x19e7924f8, `+0x18` = 0x19e7cb1fc, `+0x20` = 0x19e7965c8, `+0x28` = 0x19e7cb1f0, `+0x30` =
`sqlite3MemInit` 0x19e792200, `+0x38` = 0x19e8babe8, `+0x40` = 0, `+0x48` = 0x19e8babec,
`+0x50` = 0x19e8bac54.

**Pourquoi c'est la meilleure cible si le PAC tombe** : `_sqlite3_free(p)` fait
`sqlite3GlobalConfig.m.xFree(p)` avec `x0 = p`, un pointeur vers un tampon **dont le contenu est
choisi par l'attaquant** (texte SQL, jeton FTS5, chaîne d'un `sqlite3_value`…). Remplacer
`xFree` par l'adresse de `system()` (libsystem_c, dans le dsc, offset à extraire) donnerait
`system("<contenu du tampon>")` dans `BackupAgent2` **root**. `xMalloc`/`xRoundup` sont moins
directs (`x0` = taille).

**Ce qui bloque (faits)** :
1. `xFree` est un pointeur **signé PAC** (fixup auth, clé IA, diversité 0) et le site d'appel
   est `blraaz` (authentification avant saut). Écrire 4 o dans la low32 invalide la signature
   → échec d'authentification (crash), pas de saut contrôlé.
2. Forger un pointeur signé valide demande de connaître : le slide (pour l'adresse cible), la
   valeur PAC = `PACIA(adresse, clé IA, mod. 0)` (QARMA3, calculable hors ligne — p. ex. en
   logiciel — mais non fait ici), et d'écrire **8 octets** = 2 écritures 4 o distinctes (notre
   injection n'en donne qu'une libre).
3. Il faut aussi que l'adresse de `system` (ou d'un équivalent : `popen`, `execl`…) dans le dsc
   27.3 soit connue (extraction `libsystem_c.dylib` à faire, comme pour `libsqlite3`).
→ **Hypothèse, non démontrée.** À traiter comme une piste « 2 injections + forgery PAC ».

### 4.2 Candidat B (data-only, 1 écriture, pas de PAC) : `FuncDef.funcFlags` / `nArg`

- La table `aBuiltinFunc` est en `__DATA_DIRTY` (inscriptible) ; `sqlite3BuiltinFunctions` (table
  de hachage en bss) pointe sur **ces objets**, et `sqlite3FindFunction` les parcourt en lisant
  `p->nArg`, `p->funcFlags`, `p->zName` **à chaque résolution**.
- `SQLITE_FUNC_INTERNAL = 0x00040000` (`sqlite3.c:19249`) : une fonction marquée interne est
  refusée par le résolveur (`sqlite3.c:111701` et `118309` : « unknown function ») sauf si
  `pParse->nested` ou `DBFLAG_InternalFunc`. Les 9 fonctions ALTER TABLE
  (`sqlite_rename_column` 0x1edec46a0, `sqlite_rename_table` 0x1edec46e8, `sqlite_rename_test`
  0x1edec4730, `sqlite_drop_column` 0x1edec4778, `sqlite_rename_quotefix` 0x1edec47c0,
  `sqlite_drop_constraint` 0x1edec4808, `sqlite_fail` 0x1edec4850, `sqlite_add_constraint`
  0x1edec4898, `sqlite_find_constraint` 0x1edec48e0) ont `funcFlags = 0x00840801` (bit 0x40000
  présent) ; les fonctions normales ont p. ex. `0x00800801`.
- **Écriture** : 4 o à `entrée+4` (ex. `0x1edec46a4`) avec `0x00800801` → efface
  `SQLITE_FUNC_INTERNAL` (et garde le reste). Coût : **une seule écriture 4 o, aucune
  signature PAC en jeu**. Ensuite, le SQL smuggled peut appeler p. ex.
  `sqlite_rename_column(...)` (9 arguments) dans la connexion de `BackupAgent2`.
- **Ce que ça donne** : non démontré. Lecture du code 3.53.0 (`sqlite3.c:122213`–`123700`) :
  ces fonctions prennent des chaînes (SQL de schéma, nom de base/table/colonne) et un index de
  colonne, créent un `Parse` local et appellent `sqlite3RunParser`/`sqlite3WalkExpr` pour
  réécrire le SQL, puis renvoient le texte réécrit. Elles lisent le schéma réel (`main`) et
  peuvent échouer/crasher sur des arguments incohérents (candidat DoS), mais je n'y ai pas vu
  d'exécution de SQL ni d'écriture hors du `Parse` local. À tester au labo (3.53.0) ; impact
  probablement limité. Autre usage possible : `PRAGMA function_list` révèle alors ces fonctions
  (info seulement).
- **Variante `nArg`** (mot à `entrée+0`, 2 o) : changer le nombre d'arguments attendu. Les
  arguments surnuméraires lus par la fonction sont `argv[i] = &aMem[p2+i]` (registres VDBE
  contigus, `OP_Function`), donc des `Mem` **valides** (pas de pointeur arbitraire) — confusion
  sémantique au mieux, pas de corruption directe identifiée. Négatif de principe.

### 4.3 `sqlite3Config` : cartographie (base `0x1edec21e8`, layout Apple ≠ upstream)

Le fork Apple **diffère** de l'amalgame upstream : `sizeof` ≈ 0x1dc au lieu de 0x1b8 ; champs
supplémentaires avant `m` et entre `m` et `mutex`. Adresses établies par désassemblage
(`_sqlite3_initialize` 0x19e7917f0, `_sqlite3_config` 0x19e791ca4, `_sqlite3_free`,
`sqlite3Malloc` 0x19e807130, `_sqlite3_vfs_find`, `_sqlite3_mutex_alloc`, `_sqlite3_shutdown`) :

| Adresse | Champ (preuve) | Valeur fichier |
| --- | --- | --- |
| `0x1edec21e8` | `bMemstat` (int) — testé en tête de `sqlite3_free`/`Malloc` | 0 |
| `0x1edec21ec` | `bCoreMutex`, `bFullMutex`, `bOpenUri`, `bUseCis` (u8 ×4) | 1, 0, 1, 1 |
| `0x1edec21f0` | `bSmallMalloc`, `bExtraSchemaChecks` (u8 ×2) | 0, 1 |
| `0x1edec21f4` | `mxStrlen` | 0x7ffffffe |
| `0x1edec21f8` | `neverCorrupt` | 0 |
| `0x1edec21fc` | `szLookaside` | 1200 |
| `0x1edec2200` | `nLookaside` | 40 |
| `0x1edec2204` | `nStmtSpill` | 0x20000 |
| `0x1edec2208` | drapeau Apple + `m` (0x1edec2210..2248) + hooks 2250/2258 | 0 / cf. §4.1 |
| `0x1edec2260` | `mutex` : `xMutexInit` 2260, `xMutexEnd` 2268, `xMutexAlloc` 2270, `xMutexFree` 2278, `xMutexEnter` 2280, `xMutexTry` 2288, `xMutexLeave` 2290, `xMutexHeld` 2298, `xMutexNotheld` 22a0 (tous signés, appelés `blraaz`, ex. 0x19e792700) | 0 (rempli à l'init) |
| `0x1edec22a8` | `pcache2` (104 o, méthodes signées) | 0 (rempli à l'init) |
| `0x1edec2338` | (champ non nommé ; lu par `_sqlite3_initialize`) | 0 |
| `0x1edec2350` | `szPma` | 250 |
| `0x1edec2354` | `isInit` (lu par `_sqlite3_initialize`, `_sqlite3_config`) | 0 |
| `0x1edec2358` | `inProgress` | 0 |
| `0x1edec235c` | `isMutexInit` | 0 |
| `0x1edec2360` | `isMallocInit` | 0 |
| `0x1edec2364` | `isPCacheInit` | 0 |
| `0x1edec2368` | `nRefInitMutex` | 0 |
| `0x1edec2370` | `pInitMutex` | 0 |
| `0x1edec2378` | `xLog` (appelé via `blraaz` par `_sqlite3_log`) | 0 |
| `0x1edec2380` | `pLogArg` | 0 |
| `0x1edec2398` | `mxMemdbSize` (semble décalé de 8 vs 3.53 ; valeur 0x40000000) | 0x40000000 |
| `0x1edec23a0` | `xTestCallback` (appelé `blraaz x8` avec `w0=0x64` = `sqlite3FaultSim(100)`) | 0 |
| `0x1edec23a8` | `bLocaltimeFault` (`str w8` par `sqlite3_test_control`) | 0 |
| `0x1edec23b0` | `xAltLocaltime` | 0 |
| `0x1edec23b8` | `iOnceResetThreshold` = 0x7ffffffe ; `szSorterRef` (`+4`) = 0x7fffffff ; `iPrngSeed` (`+8`) = 0 | — |

**Effet d'une écriture sur ces scalaires (analyse, aucun levier direct trouvé) :**
- `szLookaside`/`nLookaside` : lus à l'ouverture d'une connexion (`sqlite3_open`), pas pendant le
  `VACUUM` (connexion déjà ouverte ; `vacuum_db` est une base attachée, pas une connexion).
- `mxStrlen` : utilisé par le formatage/limites de chaînes ; le baisser tronque, le monter ne
  change rien au chemin `VACUUM`.
- `nStmtSpill` : seuil de spill du journal de statement (`vdbe.c:63516`, `64859`) ; 0/−1 gardent
  le journal en mémoire — pas de corruption.
- `szPma` : `pSorter->mnPmaSize = szPma * pgsz` (`vdbe.c:107500`) ; une valeur énorme
  multiplierait en 32 bits → valeur négative/`MAX` ; au pire comportement erratique du sorter,
  aucun OOB identifié. Piste faible.
- `bExtraSchemaChecks=0` : relâche la vérification `type/name/tbl_name` au chargement du schéma
  (`sqlite3InitCallback`) — peut servir d'auxiliaire à un autre primitif (schémas tordus), pas
  un levier en soi.
- `isInit=0` / `inProgress=0` : la prochaine API rappelle `sqlite3_initialize`, qui refait
  `sqlite3MallocInit`/`sqlite3MutexInit`/`sqlite3OsInit` sur un état vivant ; effets non
  analysés (risque de crash) — **piste non explorée**, pas un levier démontré.
- `bMemstat` (0→1) : active les compteurs ; sans effet mémoire notable.
- `iOnceResetThreshold`, `szSorterRef`, `iPrngSeed`, `bLocaltimeFault` : sans effet utile.
- `mxParserStack`, `sharedCacheEnabled` : non utilisés dans le flux `VACUUM` (ou seulement à
  l'ouverture).

### 4.4 Pointeurs de données non signés : redirection low32 (négatif)

| Adresse | Pointeur | Utilisation | Pourquoi pas de levier |
| --- | --- | --- | --- |
| `0x1edec5af0` | `vfsList` | `sqlite3_vfs_find(0)`, register/unregister, `_sqlite3_os_init` | rediriger vers une donnée du dsc : il faut que `+0x18` soit un `zName` valide et `+0x28`… des pointeurs **signés** valides ; aucun candidat naturel trouvé. |
| `0x1edec5af8` | `unixBigLock` | `xMutexEnter`/`xMutexLeave` (pthread) | pointeur non signé passé à `xMutexEnter` → pthread sur une fausse structure = crash (pas d'écriture utile). |
| `0x1edec5bf0` | `mem0.mutex` | idem dans `sqlite3_malloc`/`free` | idem. |
| `0x1eba98308` | `_sqliteZone_` | `malloc_type_zone_malloc(zone, n, type)` (via hooks Apple) | `malloc_zone_t` non contrôlé ; aucune zone utile à portée ; crash probable. |
| `0x1eba9a7d8` | `sqlite3_temp_directory` | chemins de fichiers temporaires (`%s/etilqs_…`) | ne peut pointer que vers une chaîne existante du dsc ; pas de gain (pas de format string). |
| `0x1eba9a7e0` | `sqlite3_data_directory` | remis à 0 au shutdown | inutilisé. |
| VFS +0x10 `pNext`, +0x18 `zName`, +0x20 `pAppData` | — | liste des VFS | rediriger `pAppData` vers un io-finder en `__AUTH_CONST` (lecture seule) : au mieux un autre io_methods légitime ; pas de levier. |
| `FuncDef` +0x08 `pUserData`, +0x10 `pNext`, +0x40 `u.pHash`, +0x38 `zName` | — | résolution des fonctions | rediriger `zName`/`pHash` : les noms pointent vers `__cstring` (RO) ; un `pHash` forgé ferait lire un faux `FuncDef` dans des données existantes — pas de faux FuncDef crédible (il faudrait `xSFunc` signé valide aligné, `nArg`, `zName`) ; non trouvé. |
| `aSyscall[i].zName` (`__AUTH`, ex. 0x1ef3aaaa0) | — | noms des syscalls | chaîne lue par `strcmp` seulement. |
| `sqlite3Stat` (`0x1edec5a50`…) | compteurs | statut mémoire | aucune longueur ni pointeur. |

Négatif commun : sans possibilité de **déposer du contenu contrôlé** à l'adresse visée (ou
d'écrire 8 o), rediriger un pointeur de données non signé ne fait que faire lire le code dans
des structures existantes du dsc.

### 4.5 Pointeurs signés réutilisables (JOP)

Toute cible de code doit être un emplacement déjà signé compatible (`auth=1, key=IA, div=0`,
appel `blraaz`). Recensement antérieur (`agents/jop-tokenizer`) : 881 emplacements, 539 cibles.
Ici, les tables signées inscriptibles utiles sont `aSyscall[].pCurrent` (`__AUTH`), les méthodes
des VFS/FuncDef (`__DATA_DIRTY`), et `sqlite3Config.m/mutex/pcache2`. Remplacer un pointeur
signé par un **autre** pointeur déjà signé (recopier 8 o) exige de toute façon 2 écritures 4 o
avec les 2 bonnes moitiés (la high32 contient la signature PAC, variable avec le slide) ; avec
une seule écriture 4 o on ne peut pas déplacer un pointeur signé d'un emplacement à l'autre
(la low32 et la high32 changent toutes deux). Aucun couplage « pointeur de données → table
signée » n'a été identifié qui contournerait ce point.

---

## 5. Classement et chaîne concrète pour le candidat n°1 (hypothèse)

1. **`m.xFree` 0x1edec2218 → `system`** (si 2 écritures + forgery PAC + slide connus) :
   - prérequis : slide (fuite d'un backup précédent du même boot), `high32(heap)=high32(dsc)=1`
     (à vérifier), offset de `system` dans le dsc 27.3 (extraire `libsystem_c.dylib` via
     `ipsw dyld extract`), valeur PAC `PACIA(addr_slid, IA, 0)` calculée hors ligne ;
   - écriture 1 (si deux injections disponibles) : low32 de `xFree` = `addr_slid(system) & 0xffffffff` ;
     écriture 2 : high32 (avec PAC) = `(addr_slid(system) | PAC) >> 32` — l'ordre et l'alignement
     des deux écritures 4 o sur `0x1edec2218` sont à valider au labo (le tampon `MemPage.aData`
     utilisé par le pivot est réutilisé entre les deux : chaque injection refait op0→op1) ;
   - déclenchement : libérer un tampon contenant la commande (chaîne SQL/jeton) → `system(...)`
     dans `BackupAgent2` root.
2. **`aBuiltinFunc` flags** (`0x1edec46a4` etc.) : 1 écriture, pas de PAC — piste data-only à
   tester au labo, effet attendu faible (appel de fonctions internes ALTER TABLE).
3. Scalaires `sqlite3Config` : rien de concluant ; `isInit=0` non exploré.
4. Pointeurs de données / mutex / zone / tempdir : négatif.

Séquence d'opcodes du pivot (rappel, pour une cible `T` et une valeur `V` little-endian) :
`op0 = OP_SetCookie(2, 1069, bswap32((T-36)&0xffffffff))` ;
`op1 = OP_SetCookie(2, 0, bswap32(V))` ; `op2 = OP_Halt`. La contrainte `aData.high32 == T.high32`
et le slide connu sont indispensables.

---

## 6. Bonus : état statique des deux correctifs SQLite post-fork dans le binaire 27.3

### 6.1 CVE-2026-119374 (`fts5DoSecureDelete`) — **code vulnérable présent**

- Localisation : chaîne `"REPLACE INTO %Q.'%q_config' VALUES ('version', %d)"` à `0x19e943b99`,
  référencée par la fonction **`0x19e8fd434..0x19e8fe758`** = `fts5FlushSecureDelete`, dans
  laquelle `fts5DoSecureDelete` est **inlinée** (entrée : `0x19e8fd6ac`.. `0x19e8fd738` =
  `pLeaf->p/nn/szLeaf`, `nIdx = nn - szLeaf`, `malloc(nIdx+16)`, `memcpy` du footer).
- Contrôle `iStart > nPg` : **présent** (0x19e8fd75c `cmp w22, w27 ; b.le 0x19e8fd78c`, sinon
  `FTS5_CORRUPT_IDX` code `0x10b` + message « fts5: corruption in table »). Attention : ce
  contrôle fait partie des ajouts 3.54.0 par rapport à 3.53.0 upstream → le fork Apple **n'est
  pas exactement 3.53.0** (il contient ce hunk).
- Boucle de réécriture du footer (`0x19e8fdb84`–`0x19e8fdc80`) :
  `0x19e8fdc28 add w27, w8, w27` (iKeyIn **32 bits**), `0x19e8fdc2c cmp w27, w26` (iDelKeyOff),
  `0x19e8fdc34 cmp w27, w22 ; csel …` (iOff/nShift), puis écriture du varint à
  `aPg + w20` (`0x19e8fdc40 add x0, x21, w20, sxtw` → `0x19e8fdb9c strb w1,[x0]` /
  `0x19e8fdc64 strb w8,[x0]` / chemin lent `0x19e84cd70`), `add w20, w0, w20` : **aucune
  comparaison de `iKeyIn` (w27) ni de l'offset courant (w20) avec la taille de page** avant
  l'écriture ; longueur passée à `fts5DataWrite` (`0x19e8eb934`, appels `0x19e8fdfc8` /
  `0x19e8fe444` / `0x19e8fe618`) = `w20` (offset courant). C'est la forme **3.53.0 vulnérable**
  (`int iKeyIn`, `nPg` muté, pas de garde) ; le correctif 3.54.0 (`i64 iKeyIn`, `nNewPg`,
  `if( iKeyIn>nPg ){ FTS5_CORRUPT_IDX; break; }`) est **absent** de cette boucle.
- Diff source 3.53.0 → 3.54.0 complet : `out/sd_353_vs_354.diff` ; extrait désassemblé :
  `out/fts5_secure_delete_loop_excerpt.txt` ; fonction complète :
  `out/fts5FlushSecureDelete_disasm.txt`.
- Conclusion : le chemin d'explosion de CVE-2026-119374 (footer forgé → écritures de varints
  au-delà de l'allocation) est **toujours présent** dans `libsqlite3` 27.3 à l'emplacement
  attendu ; le hunk `iStart>nPg` présent ne bloque pas ce mécanisme (il porte sur un autre
  offset). Statique uniquement — le PoC `agents/dml-triggers/poc/trig1.db` reste à rejouer
  contre le comportement 3.53.0 + hunk1 (rien ici ne l'exclut).

### 6.2 `fce5d43893` (`fts5PoslistFilterCallback`) — non localisée ici

Diff 3.53.0 → 3.54.0 de la fonction : la boucle `while( pChunk[i] & 0x80 ) i++; i++;` devient
`fts5IndexSkipVarint(pChunk, i);` (1 ligne). La fonction n'a pas été localisée dans le binaire
dans cette passe (pas de chaîne distinctive proche, pas d'export) ; état inchangé par rapport à
`agents/apple-353/RAPPORT.md` (§3) : présence déduite de la date du source-id, pas vérifiée par
désassemblage.

---

## 7. Limites / restes à faire

- Tout est **statique** : pas de test dynamique (ni iPhone ni émulateur arm64e). Le calcul du
  PAC (QARMA3) n'est pas fait ; l'offset de `system` dans le dsc 27.3 n'est pas extrait ; la
  high32 du tas de `BackupAgent2` n'est pas mesurée.
- Les noms de certains champs `sqlite3Config` du fork Apple (zones 0x1edec22e0–0x1edec2350) sont
  déduits ou non identifiés ; la table §4.3 couvre les champs utilisés par le chemin
  malloc/free/mutex/vfs/log/test_control.
- La piste « 2 injections dans un même VACUUM » (2 tables FTS5 / 2 statements) n'est pas
  vérifiée ; c'est le prérequis de toute écriture 8 o.
- `fce5d43893` non localisée (§6.2).
- Les 9 fonctions internes ALTER TABLE déblocables (§4.2) n'ont pas été exécutées ; impact réel
  inconnu.

## 8. Fichiers livrés

```text
agents/dsc-target/
├── RAPPORT.md                              ce rapport
├── tools/
│   ├── disarm.py                           désassembleur annoté (adrp/add/ldr → VA)
│   ├── xrefs_data3.py                      références PC-relatives exactes (refs3.jsonl)
│   ├── scan_slots.py                       classification des slots de pointeurs
│   ├── funcdef_scan.py                     table aBuiltinFunc (FuncDef)
│   └── hist.py                             histogramme des branches de __text
└── out/
    ├── funcdefs.tsv                        ~163 FuncDef : entrée, nArg, funcFlags, xSFunc, zName
    ├── globals_map.txt                     globales référencées de DATA/DATA_DIRTY (par blocs)
    ├── slots_pointers.tsv                  slots auth/rebase des sections de données
    ├── refs_writable_data.jsonl            références (adresse → fonctions/instructions)
    ├── sqlite_config_layout_353.txt        offsetof de Sqlite3Config (amalgame upstream)
    ├── sd_353_vs_354.diff                  diff source fts5DoSecureDelete 3.53.0 → 3.54.0
    ├── fts5FlushSecureDelete_disasm.txt    désassemblage complet (fts5DoSecureDelete inlinée)
    └── fts5_secure_delete_loop_excerpt.txt extraits : contrôle iStart, boucle footer
```
