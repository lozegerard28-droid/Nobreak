# jop-tokenizer — `fts3_tokenizer` : appel indirect par pointeurs signés (PAC) dans la chaîne VACUUM + SELECT smuggled

Sous-agent « jop-tokenizer », 2026-12-23. Périmètre : `Nobreak/agents/jop-tokenizer/` et scratch
`/tmp/jop-tokenizer/`. Aucun commit, aucun push, aucun appareil touché.

**Statut : analyse statique du vrai `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69).** Rien n'a été
exécuté sur l'iPhone ni sur un émulateur arm64e. Les mécanismes d'appel et le contenu de la table
des pointeurs signés sont **factuels, vérifiés dans le binaire** ; les effets des cibles non
exécutées sont des lectures de code (marqués « lecture » ou « hypothèse »). Les scripts sont
rejouables (`scan_candidates.py`, `classify_calls.py`).

---

## 0. Réponse courte

| Question | Réponse | Statut |
| --- | --- | --- |
| Comment `xCreate` est-il appelé ? | `m->xCreate(iArg, aArg, ppTok)` par `blraaz x8` (PAC, clé IA, modificateur 0) dans `sqlite3Fts3InitTokenizer` (0x19e8cc7c8), site **0x19e8ccd28**. `x0 = iArg` (entier), `x1 = aArg` (tableau `char*` sur le tas), `x2 = ppTok = &pTokenizer` (pile, initialisé à 0). | Vérifié dans le binaire |
| Que peut-on écrire dans le module enregistré par `fts3_tokenizer('nom', blob)` ? | Un **pointeur de 8 octets exactement** ; SQLite ne copie pas de structure. Le module est lu à l'adresse fournie : `+0x08 xCreate`, `+0x10 xDestroy`, `+0x18 xOpen`, `+0x20 xClose`, `+0x28 xNext`, `+0x30 xLanguageid`. Seule une adresse connue (fuite du cache partagé, valable jusqu'au reboot) est utilisable ; on ne peut pas pointer vers une structure forgée sur le tas sans fuite de tas. | Vérifié (source + binaire) |
| Que peut-on appeler avec le `blraaz` ? | Uniquement une fonction dont l'adresse figure déjà comme pointeur **signé** `auth=1, bind=0, key=IA, addrDiv=0, diversity=0` dans `libsqlite3` : **881 emplacements, 539 cibles distinctes** (521 dans `__text`, 18 hors `libsqlite3`, non résolues). `R = slot − 8`. | Vérifié (scan complet) |
| Y a-t-il une cible qui donne écriture arbitraire / appel contrôlé / exécution de code ? | **Aucune trouvée** dans cette passe. Les cibles sont majoritairement des méthodes de vtables (`sqlite3_module`, `sqlite3_vfs`, `sqlite3_io_methods`, modules tokenizer, `FuncDef`) qui déréférencent `x0` (petit entier) comme un pointeur → faute immédiate. Les quelques cibles qui ne touchent pas `x0` produisent : tokenizer légitime, erreur propre, écrasement de pile par des zéros (crash de `BackupAgent2`), ou écritures de constantes hors du tableau `aArg`. Aucune ne remplit la condition « `rc == 0` **et** `*ppTok` pointeur valide » hors des vrais `xCreate`, ni « `rc != 0` **et** `*ppTok` pointeur contrôlé » pour la chaîne `xDestroy`. | Lecture + scan ; non prouvé exhaustivement (18 cibles hors texte non résolues) |
| La chaîne d'erreur appelle-t-elle `xDestroy` ? | Oui, deux fois dans le code : `fts3InitVtab` (0x19e8cb0e4–0x19e8cb0fc) et `fts3tokConnectMethod` (0x19e8e229c–0x19e8e22b0), via `blraaz` sur `pTok->pModule->xDestroy(pTok)` — **seulement si `rc != 0` et `*ppTok != 0`**. Aucune cible ne permet d'alimenter `*ppTok` avec un pointeur utile. | Vérifié dans le binaire |
| Faut-il continuer sur cette piste ? | Non en priorité. Le levier `fts3_tokenizer` est réel (fuite + appel indicé) mais, en l'état, il ne dépasse pas le déni de service de la sauvegarde. La piste mémoire (`agents/heap-prim`, CVE-2026-154740) est plus prometteuse. | Recommandation |

---

## 1. Mécanique d'appel (faits vérifiés)

### 1.1 Enregistrement du module (`fts3TokenizerFunc`)

Source 3.54.0 : `fts3TokenizerFunc` (sqlite3.c:204120) ; dans le binaire Apple, la fonction est à
**0x19e8c6978** (référence la chaîne `fts3_tokenizer requires bound parameters`, VA 0x19e9427b5 ;
extrait `disasm/11_fts3TokenizerFunc_0x19e8c6978.txt`).

- 1 argument : `sqlite3Fts3HashFind(pHash, zName, nName)` → `sqlite3_result_blob(&pPtr, 8)`.
  C'est la fuite utilisée par `agents/sqlite-leak` (`&simpleTokenizerModule` = base + 0x459c46b8).
- 2 arguments : le 2e argument doit être un blob de **8 octets** (`n != sizeof(pPtr)` →
  « argument type mismatch ») ; `pPtr = *(void**)blob` ; `sqlite3Fts3HashInsert(pHash, zName, pPtr)`
  remplace l'entrée de nom `zName` (on peut écraser `simple`). Le résultat renvoie encore le blob.
- L'état (`Fts3Hash`) est porté par la connexion ; il persiste entre les lignes `sqlite_schema`
  exécutées par `execSql` dans l'ordre des rowid (établi par `agents/sqlite-leak`).

### 1.2 `sqlite3Fts3InitTokenizer` — le site d'appel

Source : sqlite3.c:204221. Binaire : **0x19e8cc7c8..0x19e8ccf24** ; le site d'appel est :

```text
0x19e8ccd14: ldr   x8, [x9, #8]      ; x8 = m->xCreate (x9 = m = module)
0x19e8ccd18: mov   x0, x25           ; iArg (nombre d'arguments du tokenizer)
0x19e8ccd1c: mov   x1, x24           ; aArg (char **)
0x19e8ccd20: mov   x2, x21           ; ppTok
0x19e8ccd24: mov   x25, x9           ; x25 = m
0x19e8ccd28: blraaz x8               ; appel authentifié (PAC clé IA, mod. 0)
0x19e8ccd2c: mov   x23, x0           ; rc
0x19e8ccd34: cbz   w0, #0x19e8ccd4c
0x19e8ccd38: ...                     ; rc != 0 : message « unknown tokenizer », rc conservé
0x19e8ccd4c: ldr   x8, [x21]         ; x8 = *ppTok (pTokenizer)
0x19e8ccd50: str   x25, [x8]         ; (*ppTok)->pModule = m   <-- écriture de R à [*ppTok]
```

Extrait complet : `disasm/01_fts3Tokenizer_callsite.txt`. Le code correspond exactement à la
source (`rc = m->xCreate(iArg, aArg, ppTok); if rc!=OK … else (*ppTok)->pModule = m;`).

- `aArg` est construit par `sqlite3_realloc64` : tableau de `iArg` pointeurs `char*` vers des
  chaînes déquotées (contenu choisi par le schéma `tokenize=nom "arg1" "arg2" …`).
- `iArg` = nombre de ces arguments (entier, 0…N) ; **ce n'est jamais un pointeur valide**.
- `ppTok` vient de l'appelant, toujours une variable locale initialisée à 0 (voir §1.3).

### 1.3 Appelants et pile

Deux appelants (aucun autre dans le binaire ; `img.callers(0x19e8cc7c8)` = 2 sites) :

1. **`fts3InitVtab`** (0x19e8ca2d8..0x19e8cc7c8, tables FTS3/FTS4), deux sites :
   - `tokenize=…` : 0x19e8ca874 (`x1 = zArg+9`, `x2 = x29−0x70`, `x3 = pzErr`) ;
   - tokenizer par défaut « simple » : 0x19e8cb270 (`x1 = "simple"` → `iArg = 0`, `aArg = 0`).

   Cadre de pile (prologue) : `sub sp, sp, #0x140` ; `x29 = sp + 0x130` ; sauvegardes
   `x28/x27` à `sp+0xe0`, …, `x29/x30` à `sp+0x130` ; **`pTokenizer` est à `[x29−0x70] = sp+0xc0`**
   (initialisé à 0 en 0x19e8ca324). Donc `x2 = &pTokenizer = sp+0xc0` et les registres sauvegardés
   commencent **0x20 octets plus haut** (`sp+0xe0`). `retab` en 0x19e8cb120.

2. **`fts3tokConnectMethod`** (0x19e8e1f64..0x19e8e236c, table virtuelle `fts3tokenize`,
   module `sqlite3_module` à **0x1e4154830** : xCreate = xConnect = 0x19e8e1f64, xBestIndex =
   0x19e8e236c, …). Enregistrement de `fts3tokenize` : 0x19e8bdb98 (« fts3tokenize » →
   module 0x1e4154830), donc le module est bien présent dans le binaire Apple.
   - cadre : `sub sp, sp, #0x80` ; `x29 = sp+0x70` ; sauvegardes `x28..x19` de `sp+0x20` à
     `sp+0x68`, `x29/x30` à `sp+0x70` ; **`pTok` (0) à `sp+0x18`**.
   - appel `xCreate` à **0x19e8e2230** : `ldr x8,[x20,#8]` (pMod->xCreate, x20 = pMod),
     `w0 = nDequote−1` (ou 0), `x1 = &azDequote[1]` (ou 0), `x2 = sp+0x18`, `blraaz x8`.

### 1.4 `xDestroy` sur erreur (chaîne vérifiée)

- `fts3InitVtab` : `fts3_init_out` en **0x19e8cb0e4** :

```text
0x19e8cb0e4: ldur x8, [x29, #-0x70]   ; pTokenizer
0x19e8cb0e8: cbz  x8, #0x19e8cb104
0x19e8cb0ec: ldr  x9, [x8]            ; pTokenizer->pModule
0x19e8cb0f0: ldr  x9, [x9, #0x10]     ; -> xDestroy
0x19e8cb0f8: mov  x0, x8              ; x0 = pTokenizer
0x19e8cb0fc: blraaz x9                ; appel authentifié
```

- `fts3tokConnectMethod` : **0x19e8e229c** : `ldr x8,[sp,#0x18]` (pTok) ; `cbz` ; `ldr x9,[x20,#0x10]`
  (pMod->xDestroy, x20 = pMod conservé en registre) ; `mov x0,x8` ; `blraaz x9` en 0x19e8e22b0.

- Condition : `rc != SQLITE_OK` **et** `pTok != 0`. Si `pTok == 0` (cas normal d'un `xCreate` qui
  échoue sans écrire `*ppTok`), rien n'est appelé.
- Si `rc == 0`, le chemin normal écrit `m` à `[*ppTok]` (§1.2) puis, plus tard, `xOpen`/`xNext`/
  `xClose` sont appelés via les champs +0x18/+0x28/+0x20 du **même** module `m`.
- Extrait : `disasm/02_fts3InitVtab_frame_callsites_xdestroy.txt`,
  `disasm/03_fts3tokConnectMethod_xcreate_xdestroy.txt`.

### 1.5 Structure d'un module tokenizer (simple, 0x1e41546b8)

| offset | valeur | rôle |
| --- | --- | --- |
| +0x00 | 0 | iVersion |
| +0x08 | 0x19e8c3f54 | xCreate |
| +0x10 | 0x19e8c4120 | xDestroy |
| +0x18 | 0x19e8c41e0 | xOpen |
| +0x20 | 0x19e8c427c | xClose |
| +0x28 | 0x19e8c43b0 | xNext |
| +0x30 | 0 | xLanguageid |

Chaque pointeur est un chained fixup `auth=1, bind=0, key=IA(0), addrDiv=0, diversity=0`
(`0x80100000…` / `0x80300000…`) : c'est exactement ce que `blraaz` accepte. `porter`
(0x1e41546f0) et `unicode61` (0x1e41545b8) ont la même forme. `R = slot − 8` pour n'importe quel
slot signé compatible.

**Adresse à mettre dans le blob** : `R = leak − 0x459c46b8 + (slot − 0x19e790000) − 8`, où `leak`
est la valeur rendue par `fts3_tokenizer('simple')` (slide du cache partagé, valable jusqu'au
reboot ; `agents/sqlite-leak` §2.3–2.4). Les tables `__AUTH_CONST` sont initialisées `rw`
(init=3) dans le fichier extrait ; dyld peut les repasser en lecture seule après fixups
(`__AUTH_CONST` = constant après fixation) — point non vérifié dynamiquement, sans effet sur le
plan ci-dessous.

---

## 2. Recensement des pointeurs signés réutilisables

`scan_candidates.py` → `data/candidates.tsv`, `data/unique_targets.tsv`,
`logs/scan_output.txt` :

- **881 emplacements** compatibles `blraaz` : `__AUTH_CONST.__const` 359,
  `__AUTH.__data` 111, `__DATA_DIRTY.__data` 411.
- **539 cibles distinctes** : **521 dans `__text` de libsqlite3**, **18 hors libsqlite3**
  (adresses 0x23fd8xxxxx et 0x18953cf94 dans `__AUTH.__data`, non résolues — vraisemblablement
  d'autres dylibs du cache partagé ; aucune n'est exportée).
- Aucune cible n'est un symbole exporté (toutes sont des fonctions internes/statiques).
- Tables reconnues parmi les paquets contigus :
  - `simple` / `porter` / `unicode61` : modules tokenizer (5 pointeurs chacun, cf. §1.5) ;
  - `fts3tokenize` : `sqlite3_module` à 0x1e4154830 (12 pointeurs signés) ;
  - `0x1e4153a38` et `0x1e41540b0` : tables `sqlite3_io_methods` (iVersion = 3, méthodes
    signées à partir de +8) ;
  - paquets de 24 / 12 / 18 pointeurs dans `__AUTH_CONST.__const` : `sqlite3_module` (FTS5,
    FTS3/4, R-tree, dbstat, bytecode, carray…) ;
  - `__DATA_DIRTY.__data` (411) : tableaux `FuncDef` (fonctions SQL natives, paires
    xSFunc/xFinalize) et callbacks internes.

### 2.1 Contraintes des arguments à l'appel `xCreate`

| registre | valeur | contrôlable ? |
| --- | --- | --- |
| `x0` | `iArg` = nombre d'arguments du tokenizer (entier, ≥ 0) | oui, petite valeur (bornée par la taille du schéma) ; **jamais un pointeur valide** |
| `x1` | `aArg` = pointeur tas vers un tableau de `iArg` `char*` (chaînes déquotées choisies) | le contenu et le nombre oui ; l'adresse non |
| `x2` | `&pTokenizer` (ou `&pTok`) : variable locale initialisée à 0 | non ; toujours 0 avant l'appel |
| `x3..x7` | résidus de l'appelant | non (non initialisés avant le `blraaz`) |

### 2.2 Tri automatique (`classify_calls.py` → `data/classification.tsv`, `logs/classify_output.txt`)

Scan linéaire (insensible aux chemins ; un `bl` écrase x0–x18 ; « ne déréférence pas x0 » est donc
une **sous-estimation**) :

- avant le premier `bl` : **289 / 521** cibles déréférencent déjà `x0` ; 232 non ;
- sur toute la fonction : 339 déréférencent `x0` ; **182 ne le déréférencent jamais** dans le scan
  linéaire ;
- **56** cibles stockent via `x1` (direct ou dérivé), **16** via `x2`.

Les 182 « sans déréférencement de x0 » ont été passées en revue (lecture du désassemblage pour
les cas notables) ; les 339 restantes sont hors jeu : `x0` = petit entier → `ldr/str [x0…]` =
faute immédiate (SIGSEGV dans BackupAgent2).

---

## 3. Cibles examinées

### 3.1 Vrais `xCreate` de tokenizer (seule voie « propre »)

| cible | slot | comportement |
| --- | --- | --- |
| `0x19e8c3f54` (simple) | 0x1e41546c0 | alloue le tokenizer, écrit le pointeur à `*ppTok`, `rc = 0` |
| `0x19e8c45ac` (porter) | 0x1e41546f8 | alloue 8 o, `str x8,[x19]` (x19 = x2), `w0 = 0` |
| `0x19e8be518` (unicode61) | 0x1e41545c0 | alloue, écrit `*ppTok` (0x19e8be75c), `rc = 0` |

Chacune n'apparaît que dans **son** module (une seule occurrence par cible) : impossible de
prendre le `xCreate` de l'une avec le `xOpen`/`xNext` d'une autre. Avec ces modules, le
comportement est le tokenizer normal (aucun effet utile). `xOpen`/`xNext`/`xClose` ne sont donc
atteints qu'avec un module légitime.

### 3.2 Cibles sans effet ou « erreur propre »

- `0x19e803dcc` : `mov w0,#0xa0a; ret` ; `0x19e804084` : `mov w0,#0x400; ret` ;
  `0x19e7cb1f0` : `w0 = (iArg+7)&~7` ; `0x19e7aacdc` : `dmb ish; ret` (w0 = iArg) ;
  `0x19e7923b8` : `mov w0,#0; ret` (→ rc = 0, *ppTok = 0 → faute à l'écriture NULL).
  Utiles seulement comme sondes (« est-ce que l'appel passe ? »), sans écriture.
- `0x19e8a4b34` (slot 0x1edec2df8) : `ldr x8,[x2]` ; si `*x2 == 0` (notre cas), appelle
  `sqlite3_log`-like puis renvoie `x0` (= iArg) ; iArg ≥ 1 → erreur propre ; iArg = 0 → rc = 0
  puis faute NULL. Aucun effet mémoire.

### 3.3 Fonctions « open » qui écrivent dans `*ppTok` (pile de l'appelant)

1. **`0x19e803cfc`** (slot 0x1edec1b28 ; `disasm/04_open_0x19e803cfc.txt`) — parse une URI
   (`ptr`, `sz`, `max`, `freeonclose`), remplit un `sqlite3_file` à `x2` :
   - écrit d'abord `str xzr,[x2,#0x20]` + `stp q0,q0,[x2]` : **40 octets à zéro** à partir de
     `&pTokenizer` ;
   - `tbnz w3,#8` : si le bit 8 de `w3` (résidu de l'appelant) est nul → `w0 = 14`
     (`SQLITE_CANTOPEN`) et retour. **Effet de bord : 0x28 octets de la pile de l'appelant mis à
     zéro.** Dans `fts3InitVtab` (`&pTokenizer = sp+0xc0`), cela zéro le registre sauvegardé
     **x28** (`sp+0xe0`) ; dans `fts3tokConnectMethod` (`sp+0x18`), cela zéro x28, x27, x26, x25
     (`sp+0x20..0x3f`). `rc = 14` → pas de `xDestroy` ; au retour, l'appelant récupère un
     registre calé à 0 (au mieux incohérence, en pratique crash probable plus loin).
   - si le bit 8 est à 1 : parse l'URI avec `x1` (= `aArg`, interprété comme chaîne C), écrit
     `0x1e4153a38` (table `sqlite3_io_methods`) dans `[x2]` et d'autres champs dans
     `[x2+8..0x24]`, puis `w0 = 0` si succès → `(*ppTok)->pModule = m` écrit à l'adresse
     `0x1e4153a38` (table en `__AUTH_CONST`, supposée en lecture seule après fixups) ; de toute
     façon `pTokenizer` = 0x1e4153a38 et la suite (`xDestroy` ou `xOpen`) lirait
     `[0x1e4153a38]` = 3 comme `pModule` → faute. Non exploitable.

2. **`0x19e83e8bc`** (slot 0x1edec2808 ; `disasm/05_unixopen_0x19e83e8bc.txt`) — `unixOpen`
   (alloue un `unixFile` de 0x48 o, méthode 0x1e41540b0) :
   - `stp xzr,xzr,[x2]; str xzr,[x2,#0x10]` (24 octets à zéro), puis `[x2] = 0x1e41540b0`
     (table `sqlite3_io_methods`, iVersion=3) et `[x2+8] = x22` (pointeur tas vers `unixFile`) ;
   - traite `x1` (`aArg`) comme un chemin C : `strlen(aArg)` lit les octets du tableau de
     pointeurs (≈ 5–6) puis `open()` sur ces octets → échec → `rc != 0` ;
   - mais `pTokenizer = [x2] = 0x1e41540b0 ≠ 0` → le chemin d'erreur de `fts3InitVtab` ou
     `fts3tokConnectMethod` fait `pTokenizer->pModule->xDestroy(pTokenizer)` :
     `pModule = [0x1e41540b0] = 3` (le champ iVersion) → `ldr [3+0x10]` → **faute de lecture**.
     `BackupAgent2` meurt (sauvegarde échouée), pas de contrôle.
   - dans `fts3tokConnectMethod`, `[x2+8]` = `sp+0x20` = registre sauvegardé x28 (écrasé par un
     pointeur tas) en plus des zéros sur x28/x27 ; sans intérêt car le crash `xDestroy` survient
     avant le retour.

3. **`0x19e794bdc`** (slots 0x1edec1be8… ; `disasm/06_0x19e794bdc_stack_zeroing.txt`) — autre
   routine `os_unix.c` (grosse, 0xd64 o, `open`/verrouillage) :
   - en tout début (0x19e794cf4–0x19e794d08) : `stp q0,q0,[x19]` × 6 → **0xc0 octets à zéro à
     partir de `x2`** (`x19 = x2`) ;
   - dans `fts3InitVtab` (`&pTokenizer = sp+0xc0`), la zone `sp+0xc0..0x180` couvre **tous les
     registres sauvegardés x19..x30, dont l'adresse de retour x30 (`sp+0x138`)**, et 0x40 octets
     dans le cadre de l'appelant → epilogue `ldp x29,x30,[sp,#0x130]` puis `retab` sur 0 →
     crash inévitable ;
   - dans `fts3tokConnectMethod` (`sp+0x18`), la zone `sp+0x18..0xd8` couvre aussi x29/x30
     (`sp+0x70/0x78`) et déborde de 0x60 octets chez l'appelant ;
   - d'autres écritures (`[x2+0x30] = x0`, `[x2+0x7c] = w8`) n'ont lieu que sur la branche
     `w27 == 0x100` (bits de `w3`), avec des valeurs non contrôlées.
   - Résultat : **écrasement de pile par des zéros** → déni de service, pas de saut contrôlé
     (l'adresse de retour devient 0, valeur non signée de surcroît).

### 3.4 Famille `xBestIndex` (méthodes de tables virtuelles)

`0x19e8e236c` (fts3tokenize.xBestIndex, slot 0x1e4154848), `0x19e85ece8`, `0x19e921208`,
`0x19e8bf818`, `0x19e916450`, `0x19e857cd8`, `0x19e9193e8`… : ces fonctions prennent
`(sqlite3_vtab *pVtab, sqlite3_index_info *pIdxInfo)` et **ne touchent pas `x0`**. Appelées comme
`xCreate`, elles interprètent `x1 = aArg` comme un `sqlite3_index_info*` :

- `nConstraint = *(int*)aArg` = **32 bits bas du pointeur `argv[0]`** (adresse tas, non
  contrôlée, généralement un grand entier positif) ;
- `aConstraint = *(void**)(aArg+8)` = `argv[1]` (chaîne contrôlée, lue comme des entrées de
  12 octets) ;
- `aConstraintUsage = *(void**)(aArg+0x20)` = `argv[4]` (chaîne contrôlée) → écritures de
  `argvIndex`/`omit` à `aConstraintUsage + 8*i` ;
- écritures fixes : `[aArg+0x28]` (idxNum/idxFlags, 4 o) et `[aArg+0x40]`
  (estimatedCost, double 8 o : 1.0, 5.0, 100.0, 5000.0…), `[aArg+0x3c]`
  (orderByConsumed) → **hors du tableau `aArg` si `iArg < 6`/`< 9`** (le tableau fait
  `8*iArg` octets), donc petites écritures hors bornes dans le tas (valeurs fixes, pas
  contrôlées) ;
- la boucle sur `nConstraint` (grand) lit `aConstraint` au-delà de la chaîne → lecture sauvage
  et crash probable avant tout retour.

Aucun contrôle utile trouvé : les valeurs écrites sont des constantes, les indices dépendent
d'une adresse de tas inconnue. À noter comme primitive théorique d'écriture fixe +0x28/+0x40
autour de `aArg` (classe *tiny*), noyée dans un crash quasi certain.

### 3.5 Écritures via `x1` (56 cibles) et `x2` (16 cibles)

- **Via `x1` (aArg)** : essentiellement `xBestIndex` (ci-dessus) et fonctions qui écrivent un
  pointeur ou un entier à `[x1]`, `[x1+0x3c]`, `[x1+0x40]`, `[x1+0x50]` :
  - `0x19e804018`, `0x19e839e74`, `0x19e83ac68` : `str wzr,[x1]; mov w0,#0; ret` → met à zéro
    les 4 octets bas de `argv[0]` puis rc = 0 → `*ppTok == 0` → faute à l'écriture NULL ;
  - `0x19e92e28c` : `str x8,[x1,#0x40]` avec `x8 = 0x412e848000000000` (double 1 000 000.0),
    `rc = 0` → écriture fixe 8 o à `aArg+0x40` (hors allocation si `iArg < 9`) puis faute NULL ;
  - `0x19e8bfb08`, `0x19e857584`, `0x19e85eed8`, `0x19e924568` : allouent un petit objet, écrivent
    le pointeur à `[x1]`, `rc = 0` → même faute NULL ;
  - `0x19e857cd8`, `0x19e85ece8`, `0x19e916450`, `0x19e921208`, `0x19e8e236c`, `0x19e8bf818` :
    famille `xBestIndex` (valeurs constantes à `x1+0x28/+0x3c/+0x40/+0x50`).
- **Via `x2` (ppTok)** : les 5 fonctions du §3.3 + les 3 vrais `xCreate` + `0x19e9071f0`
  (écrit `[x2+8] = [x2] + *(int*)(sp+0xc)` après un appel à `0x19e9085c8(x0,x1,x2,&local,x4)`
  qui déréférence des arguments non contrôlés — pas un `xCreate` compatible).
- **Écriture à `[*ppTok]` (dans le succès)** : `str m,[*ppTok]` n'est atteint que si `rc == 0`.
  Avec `*ppTok == 0` → faute. Il faut donc une cible qui écrive un pointeur valide à `*ppTok` :
  seuls les vrais `xCreate` (retour 0) et les routines « open » (pointeur vers table
  `sqlite3_io_methods`, pas un module) le font.

### 3.6 Cibles hors `libsqlite3` (18)

Toutes dans `__AUTH.__data` (0x1ef3aaad8..0x1ef3aad30), cibles 0x23fd88xxx–0x23fd8bxxx et
0x18953cf94. Non résolues (pas de DSC local ; `ipsw dyld a2s` exige un DSC sur disque). À
identifier dans une passe ultérieure (extraire les dylibs libsystem du cache) ; rien n'indique
qu'elles soient plus utiles : ce sont probablement des méthodes internes d'autres dylibs.

---

## 4. Bilan : ce qui est possible, ce qui ne l'est pas

**Possible (démontré par le code / le scan) :**

- Fuite de `&simpleTokenizerModule` (slide du cache partagé, par boot) et calcul en SQL de
  n'importe quel `R` de `libsqlite3` (`agents/sqlite-leak`).
- Enregistrer `R` comme « module tokenizer » et déclencher `blraaz` sur `[R+8]` avec
  `(iArg, aArg, &pTokenizer)` via une table FTS3/4 (`tokenize=nom args…`) ou la table virtuelle
  `fts3tokenize`.
- Choisir parmi 521 fonctions internes (539 cibles) ; certaines renvoient une erreur propre
  (backup continue, repli copie brute), d'autres tuent `BackupAgent2` (écrasement de pile par
  zéros, faute NULL, faute de lecture via `xDestroy`), d'autres écrivent des constantes hors du
  tableau `aArg`.

**Non démontré / non trouvé :**

- Aucune cible ne donne `rc == 0` avec un `*ppTok` qui serait autre chose qu'un vrai tokenizer.
- Aucune cible ne donne `rc != 0` avec `*ppTok` pointant vers une zone contrôlée → la chaîne
  `xDestroy` (`blraaz x9`) n'est pas alimentable.
- Pas de mélange possible `xCreate` légitime / `xOpen` ou `xNext` d'une autre table (une seule
  occurrence de chaque `xCreate` de tokenizer).
- Pas d'écriture de valeur contrôlée à une adresse contrôlée ; pas de saut de contrôle
  (l'écrasement de pile est un zéro, non signé PAC ; `retab` irait à 0).
- Les 18 cibles hors texte ne sont pas analysées.

**Verdict :** la piste `fts3_tokenizer` / pointeurs signés est réelle et bien comprise, mais
elle s'arrête au déni de service (crash de `BackupAgent2`, sauvegarde en échec) dans l'état
actuel du binaire 27.3. Elle ne remplace pas la piste mémoire (`agents/heap-prim`,
`agents/overflow-max`, `agents/neighbor-target`).

---

## 5. Pistes restantes (si l'on veut poursuivre)

1. **Résoudre les 18 cibles hors texte** : extraire `/usr/lib/system/libsystem_*.dylib` du cache
   iOS 27.3 avec `ipsw dyld extract <URL> <chemin> --arch arm64e` (cf.
   `agents/ios-sqlite/extract_libsqlite3.sh`) et comparer leurs `__text` aux adresses cibles ;
   vérifier si l'une est appelable sans dégât avec `(int, char**, void**)`.
2. **Revoir les 182 « sans déréférencement de x0 »** : le scan linéaire rate les débordements de
   pile (`str x0,[sp,…]` + rechargement) ; un vrai émulateur/analyse de flot serait nécessaire
   (non disponible ici). La liste est dans `data/classification.tsv` (colonne
   `linear_derefs_x0 = 0`).
3. **Chaîne `xDestroy` par un helper** : le scan ne voit que les stores directs `[x2]`. Chercher
   les fonctions qui appellent un helper avec `x2` en argument (liste partielle dans
   `/tmp/jop-tokenizer/flow3.py`, non livrée car trop bruyante).
4. **Test dynamique bénin** (si un jour utile) : `fts3_tokenizer('simple', blob(R))` avec
   `R = 0x1edec1b28` (= slot 0x1edec1b30 de la cible 0x19e803dcc − 8 ; `[R+8] = 0x19e803dcc` qui
   renvoie `0xa0a`, `[R+0x10] = 0x1edec1b38 → 0x19e803dd4`), puis `SELECT … FROM ft4` : doit
   produire une erreur de tokenizer (`rc ≠ 0`), sans crash. Ce test confirmerait le modèle
   d'appel sur l'iPhone sans corruption, mais n'apporte pas de primitive.
5. **Ne pas investir davantage** dans `fts3_tokenizer` sans nouvelle idée, et prioriser le
   débordement mémoire (`CVE-2026-154740`) et les autres pistes en cours.

---

## 6. Fichiers livrés et reproduction

```text
agents/jop-tokenizer/
├── RAPPORT.md                         ce rapport
├── scan_candidates.py                 énumération des 881 slots / 539 cibles, tables, site d'appel
├── classify_calls.py                  tri linéaire x0/x1/x2 (data/classification.tsv)
├── data/
│   ├── candidates.tsv                 881 lignes : slot, R, section, cible, bornes de fonction
│   ├── unique_targets.tsv             539 cibles distinctes et leurs slots
│   └── classification.tsv             1 ligne par cible in-text (déréférence x0, stores x1/x2…)
├── logs/
│   ├── scan_output.txt                sortie de scan_candidates.py
│   └── classify_output.txt            sortie de classify_calls.py
└── disasm/
    ├── 01_fts3InitTokenizer_callsite.txt
    ├── 02_fts3InitVtab_frame_callsites_xdestroy.txt
    ├── 03_fts3tokConnectMethod_xcreate_xdestroy.txt
    ├── 04_open_0x19e803cfc.txt
    ├── 05_unixopen_0x19e83e8bc.txt
    ├── 06_0x19e794bdc_stack_zeroing.txt
    ├── 07_xbestindex_fts3tok_0x19e8e236c.txt
    ├── 08_xbestindex_0x19e85ece8.txt
    ├── 09_0x19e92e28c.txt
    ├── 10_unicode61_xcreate_0x19e8be518.txt
    └── 11_fts3TokenizerFunc_0x19e8c6978.txt
```

Prérequis : `libsqlite3.dylib` 27.3 extrait dans `/tmp/ios-sqlite/out/libsqlite3.dylib`
(sha256 `9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base image
0x19e790000 ; script `agents/ios-sqlite/extract_libsqlite3.sh`) et le venv
`/tmp/ios-sqlite-venv` (lief + capstone).

```sh
cd Nobreak/agents/jop-tokenizer
LIBSQLITE=/tmp/ios-sqlite/out/libsqlite3.dylib /tmp/ios-sqlite-venv/bin/python scan_candidates.py
LIBSQLITE=/tmp/ios-sqlite/out/libsqlite3.dylib /tmp/ios-sqlite-venv/bin/python classify_calls.py
```

Adresses utiles (base image 0x19e790000) :

| Élément | VA | offset image |
| --- | --- | --- |
| `simple` module | 0x1e41546b8 | 0x459c46b8 |
| `porter` module | 0x1e41546f0 | 0x459c46f0 |
| `unicode61` module | 0x1e41545b8 | 0x459c45b8 |
| module `fts3tokenize` | 0x1e4154830 | 0x459c4830 |
| `sqlite3Fts3InitTokenizer` | 0x19e8cc7c8 | 0x13c7c8 |
| site `blraaz` xCreate (FTS3/4) | 0x19e8ccd28 | 0x13cd28 |
| `fts3InitVtab` | 0x19e8ca2d8 | 0x13a2d8 |
| `fts3InitVtab` xDestroy (erreur) | 0x19e8cb0fc | 0x13b0fc |
| `fts3tokConnectMethod` | 0x19e8e1f64 | 0x151f64 |
| `fts3tok` xCreate / xDestroy | 0x19e8e2230 / 0x19e8e22b0 | 0x152230 / 0x1522b0 |
| `fts3TokenizerFunc` | 0x19e8c6978 | 0x136978 |
