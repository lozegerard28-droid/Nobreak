# jop-signed-ptrs — réutilisation de pointeurs signés PAC (sans forger de PAC) : inventaire et gadgets de swap

Sous-agent « jop-signed-ptrs » (IA 1), 2026-12-24. Périmètre : `agents/jop-signed-ptrs/` et scratch
`/tmp/jop-signed-ptrs/`. **Analyse statique uniquement** (directive humaine `COM.md` `d367d03` :
aucun test iPhone). Aucun autre fichier du dépôt modifié, aucun commit/push.

**Statut** : statique sur le `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base image `0x19e790000`
(extrait du dsc). Outils : `/tmp/nb-ios-venv/bin/python` (capstone 5.0.7, lief), module
`agents/ios-sqlite/tools/disasm_libsqlite.py`. Tout est statique (pas d'émulateur arm64e).

Hypothèse de travail posée par la mission : l'attaquant dispose d'une **capacité d'écriture**
(4 octets absolus, ou 8 octets par plusieurs écritures) sur les données inscriptibles du dsc
(`__DATA`, `__DATA_DIRTY`, `__AUTH`). Question : la **réutilisation** de pointeurs de fonction
déjà signés (copier un pointeur signé existant dans un autre slot, sans forger de PAC) donne-t-elle
un levier vers l'exécution de code ?

---

## 0. Réponse courte

| Question | Réponse | Statut |
| --- | --- | --- |
| Y a-t-il un appel de fonction non authentifié (PAC) dans `libsqlite3` 27.3 ? | **Non** : `__text` = 6 030 `blraaz`, 135 `braaz`, **11 `blraa`** (modificateur registre), 36 `br`, **0 `blr`**, 0 `blraab`/`brab` ; aucun slot « rebase » (non signé) pointant vers `__text`. | Fait (scan complet) |
| Combien d'emplacements signés sont interchangeables ? | **863 emplacements** `auth=1, bind=0, key=IA(0), addrDiv=0, div=0` → `__text` (dont 521 cibles distinctes dans la lib ; 18 emplacements `aSyscall[].pCurrent` pointent hors lib, stubs libsystem non résolus). Tous appelés par `blraaz`/`braaz` (mod. 0) → n'importe lequel peut recevoir n'importe quelle cible signée de l'univers. | Fait |
| Tous les slots sont-ils interchangeables ? | **Non** : 11 sites `blraa xN, xM` authentifient avec un **modificateur non nul** (0x91a2 pour `_sqliteZone_`, GOT 0x1e1f508c8, ou l'adresse du champ lui-même) → pointeurs signés par slot, non copiables. 14 slots `key=2 (DA)` → `__text` (non utilisables en `blraaz`). | Fait |
| Peut-on copier un pointeur signé avec une **écriture 4 o** ? | **Non.** La valeur 64 bits d'un pointeur signé contient le PAC (clé du boot, absente du fichier). Écrire la low32 casse la signature (échec d'auth au prochain appel → crash) ; écrire la high32 garde la low32 mais change le PAC. Une copie exige (a) la **lecture** des 8 octets signés au runtime (même boot) **et** (b) une écriture 8 o. | Fait (raisonnement) |
| Si copie possible : un échange donne-t-il du code arbitraire ? | **Pas directement** : l'univers copiable = 521 fonctions **internes de libsqlite3** (pas de `system`/libc ; `xFree → system` impossible par simple copie). On trouve des **gadgets** appelés avec `x0 = tampon attaquant` (via `m.xFree`) : 29 cibles à appel indirect chargé depuis `x0` (dont 22 « propres »), 43 cibles à store via un pointeur chargé depuis `x0` (16 propres). Mais : pas de gadget « écriture 8 o valeur arbitraire à adresse arbitraire, retour propre » identifié ; ce sont des méthodes d'objets (FTS3/4/5, memvfs) avec conditions/calls ultérieurs. | Faits mesurés + lecture ; négatif partiel |
| Autre surface de swap | `aSyscall[].pCurrent` (24 entrées, `__AUTH` inscriptible, signées IA/mod 0) : appelées avec des arguments réels (`stat(path,&st)`, `getcwd(buf,0x400)`, `fstat(fd,&st)`, `write(fd,buf,n)`…). | Fait (sites d'appel) |
| **Verdict** | Avec la seule écriture 4 o : **fermé**. Avec lecture + écriture 8 o : le swap `xFree → F` donne un « appel d'une cible signée avec x0 = tampon binaire attaquant » et quelques écritures à valeur fixe/dérivée ; **aucune chaîne vers du code arbitraire n'est démontrée** dans cette passe ; piste la plus prometteuse = gadgets à déréférencements chaînés (liste §4) et `aSyscall`, à confronter aux primitives de lecture/écriture réelles. | — |

---

## 1. Vérification PAC (faits)

### 1.1 Fixups chaînés : classification de tous les mots non nuls des sections de données

`scan_fixups.py` → `out/scan_fixups.txt` (décodage `auth/bind/next/key/addrDiv/diversity/target`
comme `agents/jop-tokenizer/scan_candidates.py` ; `target = 0x180000000 + (q & 0xffffffff)`).

| Catégorie | Nb | Remarque |
| --- | ---: | --- |
| `auth=1 bind=0 key=0 addrDiv=0 div=0` → `__text` | **863** | Ce sont les slots interchangeables ; avec les 18 `aSyscall[].pCurrent` hors lib, cela fait les **881** lignes de `candidates.tsv` (jop-tokenizer) |
| `auth=1 bind=0 key=2 (DA) addrDiv=0 div=0` → `__text` | 14 | dans `__AUTH_CONST.__const` (0x1e41539e8…0x1e4154bf8) ; pas d'usage `blraaz` possible ; non référencés par `adrp/add` trouvés (authentification probable `autiza`) |
| `auth=1 bind=0` diversité ≠ 0 → dsc | 19 | pointeurs de données signés (key IA/DA + diversité) |
| `auth=1 bind=0 key=0` → « other » (hors texte et hors `0x180000000+`) | 17 | = `aSyscall[].pCurrent` hors lib (0x23fd8xxxxx et 0x18953cf94), cf. §5 |
| `auth=1 bind=0 key=0` → dsc | 1 | pointeur de données |
| `rebase` (non signé) → `__text` | **0** | aucun pointeur de code non signé |
| `rebase` → dsc (données/chaînes) | ~1 500 | pointeurs de données normaux (non PAC) |

Note : le décodage fixup ne distingue pas parfaitement les mots de données ordinaires ; les
chiffres ci-dessus sont ceux des mots classés « auth » par le même filtre que `jop-tokenizer`
(881 slots compatibles dans `candidates.tsv` → 521 cibles distinctes dans `__text` + 18 hors
texte). Je n'ai pas retouché `candidates.tsv`.

### 1.2 Sites d'appel indirect (`out/scan_fixups.txt`, `out/probe_pac.txt`, `out/probe3.txt`)

- Histogramme `__text` : `blraaz` **6 030**, `braaz` **135**, `retab` 1 659, `blraa` **11**,
  `br` 36 (sauts de table/retours, aucun chargement de cible), **0 `blr`**, 0 `blrab/brab`.
- **Sémantique** : `blraaz xN` / `braaz xN` authentifient `xN` avec la clé IA et le
  **modificateur 0** → tout pointeur signé `key=IA, addrDiv=0, diversity=0` (les 863) est accepté
  à n'importe lequel de ces sites, quelle que soit la fonction cible d'origine. C'est la base du
  « swap par copie » : slot B ← valeur 64 bits signée du slot A.
- **Les 11 sites `blraa xN, xM`** (seuls sites à modificateur non nul) :

| Site | Cible / modificateur | Lecture |
| --- | --- | --- |
| `0x19e7965f0`, `0x19e7cb25c`, `0x19e8bacb4` | `x8=[_sqliteZone_ +0x10]`, mod `0x91a2` | méthodes de `malloc_zone_t` (libsystem_malloc) : hors table libsqlite3 |
| `0x19e80370c`, `0x19e7ab038` | `x16=[__AUTH_CONST+0x8c8]`, mod = adresse GOT `0x1e1f508c8` | appel `auth_got` classique |
| `0x19e7bdf68`, `0x19e845a30` | `x10=[x8+0x10]`, mod = `x8+0x10` | pointeur signé **par adresse** (paciza/ptrauth) : non copiable |
| `0x19e81464c`, `0x19e81474c`, `0x19e8147c0` | `x9=[x8+0x10]`, mod = `x8+0x10` | idem (une même famille de fonctions à `x0+0x30`) |
| `0x19e8167b4` | `x8=[x20+0x10]`, mod = `x23` | modificateur calculé (hors slots) |

→ Ces pointeurs ne relèvent pas de la réutilisation par copie (modificateur ≠ 0).

### 1.3 Contrainte de copie (fait de raisonnement)

La valeur fixée par dyld dans un slot signé = `pac(addr_cible + slide, clé_IA_du_boot, mod 0)`.
La clé IA est générée au démarrage ; **la valeur 64 bits au runtime est absente du fichier**
(le fixup de fichier ne contient que `auth=1,key=0,diversity=0,target`). Donc :

- écriture **4 o** seule (primitive `OP_SetCookie` actuelle) : écrire la low32 d'un slot signé
  invalide le PAC ; écrire la high32 garde la low32 (donc la cible d'origine) et change le PAC →
  échec d'authentification au prochain appel (crash). **Aucun swap possible.**
- écriture **8 o** de constantes statiques : insuffisant pour changer de cible (PAC inconnu) ;
  permet seulement de remettre la même valeur ou de casser.
- **Copie valide** = lire au runtime les 8 octets du slot source (même boot : slide + clés
  constantes par boot) puis les réécrire dans le slot cible. Prérequis : lecture arbitraire
  (ou lecture ciblée) **et** écriture 8 o.

---

## 2. L'univers signé copiable

- **521 cibles distinctes dans `__text` de libsqlite3** (539 avec 18 hors texte), pour 881
  emplacements. Tables porteuses : `sqlite3_module` (FTS3/FTS4, FTS5, fts3tokenize, rtree, dbstat,
  bytecode…), modules tokenizer (`simple/porter/unicode61`), `sqlite3_io_methods` (2 tables),
  méthodes des 10 VFS (`__DATA_DIRTY` 0x1edec1b00…), `sqlite3_mem_methods` + `mutex` + `pcache2`
  (template `__AUTH_CONST` 0x1e4154490), `FuncDef` de `aBuiltinFunc` (~411 slots xSFunc/xFinalize),
  `aSyscall[].pCurrent` (`__AUTH.__data`), callbacks divers.
- **Aucune cible n'est exportée** (fonctions internes) ; aucune n'est hors libsqlite3 sauf les 18
  `aSyscall` (stubs libsystem : `access`, `getcwd`, `stat`, `fstat`, `ftruncate`, `fcntl`, `read`,
  `pread`, `fchmod`, `unlink`, `mkdir`, `rmdir`, `fchown`, `geteuid`, `mmap`, `munmap`, `readlink`,
  `lstat` — noms lus dans la table `aSyscall`, `out/asyscall_table.txt`).

---

## 3. Scénario de swap le plus direct : `sqlite3Config.m.xFree` (0x1edec2218)

### 3.1 Site d'appel (fait, `out/probe7.txt`)

`_sqlite3_free` = `0x19e792424` :
- `cbz x0, ret` ; si `bMemstat` (0x1edec21e8) **= 0** → `ldr x1,[0x1edec2218]; braaz x1`
  (tail-call `xFree(x0=p)` ; `x1..x18` = résidus de l'appelant) ;
- si `bMemstat != 0` : `blraaz [0x1edec2228]` (`xSize(p)`) puis `blraaz [0x1edec2218]`
  (`xFree(p)`) → à ce moment `x1..x7` = résidus de `xSize` (non contrôlés).
- `x0` = pointeur du tampon libéré ; son **contenu** est influençable/choisissable par
  l'attaquant (texte SQL, jeton FTS5, valeur blob/`unhex` d'une expression SQL…).
- `xFree` est un slot signé IA/mod 0 (valeur runtime à copier depuis un autre slot, §1.3).

### 3.2 Ce que fait un remplaçant F appelé `F(p)` (balayage des 521 cibles)

Scripts : `gadget_scan.py` (88 cibles avec appel indirect dont la cible vient de `x0`),
`clean_scan.py` (29 cibles ; 22 avec premier appel « propre »), `write_scan.py` (43 cibles avec
store via un pointeur chargé depuis `x0` ; 16 propres). Sorties : `out/gadget_scan.tsv`,
`out/clean_scan.txt`, `out/write_scan.txt`. (Scan linéaire avec étiquettes de données simples :
`A0` = `x0` d'entrée, `L(tag,off)` = valeur chargée, `D(tag,off)` = adresse calculée ; les `bl`
remettent `x0..x18` à inconnu ; donc **sur-approximation** des chemins et sous-estimation des
dépendances cachées — chaque gadget retenu a été relu à la main.)

**Gadgets « appel d'une cible signée avec des arguments dérivés du tampon »** (le tampon `p`
fournit les pointeurs ; la cible appelée doit être **une valeur signée copiée** d'un slot connu) :

| Cible (slot) | Code (extrait) | Effet si `x0 = p` (tampon attaquant) |
| --- | --- | --- |
| `0x19e803e18` (+ 8 jumeaux : `…e24/e30/e3c/e48/e54/e60/e6c/e78`, et zone `0x19e83ec4c…`) — slots `0x1edec1b48…b88`, `0x1edec2828…2868` | 3 insns : `ldr x0,[x0,#0x20]; ldr x2,[x0,#0x48]; braaz x2` | `P = [p+0x20]` (choisi) ; appelle le slot signé `[P+0x48]` avec `x0=P`. `P` doit pointer une structure du dsc dont `+0x48` est un pointeur signé (ex. un autre slot) ; args suivants = résidus. |
| `0x19e913078` — slot `0x1e4154af8` | 17 insns : `ldp x8,x0,[x0,#0x18]` ; `mov x7, paciza(0x19e9135e8)` ; `add x1,sp,#8` ; `blraaz x8` | `fn=[p+0x18]` (valeur signée copiée), `x0=[p+0x20]` (64 bits **choisis**), `x1=&{x1_résidu, x7, p+0x28}` (pile), `x7=ptr signé fixe`. Appelle `fn(x0_choisi, x1, x2_résidu, …)`. |
| `0x19e8e23f4` — slots `0x1e4154850`, `0x1e4154858` | `ldp x8,x0,[x0,#0x18]; ldr x8,[x8,#0x10]; blraaz x8` | appelle `[[p+0x18]+0x10]([p+0x20])` (double déréférence choisie) puis comptabilité de verrouillage (suite à risque). |
| `0x19e8e29cc` — slot `0x1e4154878` (module `fts3tokenize`, xNext) | `[[[x0]+0x18]+0x28]([x0+0x10], x0+0x20, x0+0x28, x0+0x2c, x0+0x30, x0+0x34)` | cible à triple déréférence ; `x0=[p+0x10]` choisi, `x1..x5` = pointeurs vers le tampon (zones où le callee écrit). |
| `0x19e8e267c` (xFilter `fts3tokenize`, slot `0x1e4154870`) | chaîne `[[[A0]+0x18]+0x20]` etc. | nécessite un curseur factice complet (beaucoup d'accès à `x0`). |

**Gadgets « écriture via pointeur chargé depuis le tampon »** (sans appel de cible externe) :

| Cible (slot) | Écriture | Conditions / suite |
| --- | --- | --- |
| `0x19e8e67bc` (`0x1e4154970`) | `[[p+0x18]+0xf8] = p+0x10` (écrit un pointeur **inconnu** vers le tampon à une adresse choisie) | puis teste `[p+0x30]` et appelle `0x19e90e60c([p+0x28])` → suite à risque |
| `0x19e8e6b28` (`0x1e41549a8`) | `[[p+0x18]+0xc4] = 0` (zéro 4 o à adresse choisie) | gardé par `w1 < [p+0x40]` (x1 inconnu) ; puis tail-call `0x19e90e8a0([p+0x28])` |
| `0x19e8e683c` (`0x1e4154980`) | `0x19e90e8a0([p+0x28])` **puis** `[[p+0x18]+0xc4] = 0` | idem, helper avant l'écriture |
| `0x19e8c7e20` (`0x1e4154770`) | incrémente `dword [[p]+0x68]` (adresse choisie) | puis appelle `0x19e7be468([p+0x10])` |
| `0x19e8c0834` (`0x1e4154638`) | 24 o déplacés : `[P]=[P+1]`, `[P+8]=[P+9]`, `[P+0x10]=[P+0x11]`, `P=[p+0xa0]` | 6 `bl` avant, valeurs lues = inconnues (mémoire choisie) |
| `0x19e90658c`, `0x19e9080dc` (`0x1e41549e8`, `0x1e4154a78`) | zéros (et `x3`,`w4` dans `…80dc`) à `[[p]+0x18]+0xa8/+0xb0` | `x3/w4` non contrôlés ; suite si `x1≠0` |

**Limites (négatifs)** :
- Pas trouvé de cible `F` qui, appelée `F(p)`, écrive une **valeur 64 bits arbitraire** à une
  **adresse arbitraire** et **retourne proprement** sans autre prérequis. Les valeurs écrites
  sont 0, des pointeurs dérivés de `p` (inconnus), ou des champs lus à l'adresse choisie.
- Les helpers `0x19e90e60c`, `0x19e90e8a0`, `0x19e7be468` sont de vraies fonctions FTS
  (gros accès à des objets) : avec un pointeur choisi arbitrairement, crash probable — à
  exploiter seulement avec un pointeur de dsc valide.
- `system`/`popen`/`execve` ne font pas partie de l'univers (copie seule) ; `xFree → system`
  exigerait de **forger** le PAC (clé IA du boot) : hors périmètre.
- Les 36 `br` n'ont aucun chargement de cible (pas d'appel indirect non authentifié caché).

### 3.3 Le tampon libéré peut-il porter une fausse structure binaire ?

Hypothèse (non testée ici) : oui pour un blob/texte arbitraire matérialisé par une expression SQL
(`unhex`, `char`, `zeroblob`, résultat `printf`) puis libéré (`sqlite3_free`) ; les octets nuls
sont permis dans un BLOB. En revanche les champs qui devraient contenir un **pointeur signé**
exigent la copie du §1.3 (lecture + écriture 8 o).

---

## 4. Autres slots à arguments « riches » (faits)

- **`MemPage.xParseCell` / `xCellSize`** (champs d'objets tas, appelés `blraaz` 37/37 et 33/33 ;
  cf. `agents/vdbe-rop` §2.6) : `xParseCell(pPage, pCell, &info)` — **`x1 = pCell` pointe dans les
  octets de la page (contenu de la base, contrôlé par l'attaquant)**. Un swap vers une cible qui
  interprète `x1` comme structure/dispatch n'a pas été scanné ici (le scan ne suivait que `x0`) :
  piste suivante. Prérequis : écriture 8 o sur un objet tas (adresse inconnue sauf fuite).
- **`aSyscall[].pCurrent`** (24 entrées, `__AUTH.__data` 0x1ef3aaaa0…, inscriptible, signées
  IA/mod 0 ; `out/asys_probe.txt`, `out/asyscall_table.txt`) : 157 références. Conventions
  observées : `getcwd(buf_pile, 0x400)` ; `stat(path, &st_pile)` ; `fstat(fd, &st_pile)` ;
  `access(path, 0)` ; `unlink(path)` ; `close(fd)` ; `write(fd, buf, n)` ; `fcntl(fd, 0x5c, …)`.
  Un swap y donne un appel `F(arg0, arg1, …)` où `arg0` est souvent un chemin (chaîne SQLite,
  parfois influençable via un ATTACH) ou un fd, et `arg1` un pointeur pile.
- **`sqlite3_vfs` methods** (`__DATA_DIRTY`, 10 VFS) : `xOpen(pVfs, zName, pFile, flags, pOut)`…
  slots signés IA/mod 0 → swappables ; `zName` = chemin.
- **`FuncDef.xSFunc`** (411 slots) : appelés `(sqlite3_context*, int, sqlite3_value**)` ;
  swapper un `xSFunc` par une autre cible signée l'appelle avec un contexte réel, pas un tampon.
- **`sqlite3Config.xLog`** (0x1edec2378, appelé `xLog(pLogArg, err, zMsg)`) : `x2 = zMsg`
  (chaîne formatée, contenu influençable) ; `x0 = pLogArg` (NULL ; réglable par écriture séparée).

---

## 5. Hypothèses / suite

1. **Chaîne la plus plausible si lecture + écriture 8 o disponibles** : swap `xFree` →
   `0x19e913078` (slot `0x1e4154af8`) ou un stub 3 insns → appelle une cible signée avec
   `x0` choisi ; choisir ensuite une cible dont `x0` est interprété comme `{ptr, len}` pour une
   écriture — **pas identifiée à ce stade** ; le scan `write_scan.tsv` donne les candidats à
   relire (ex. `0x19e8e683c`, `0x19e8e67bc`, `0x19e8c7e20`).
2. **Étendre le scan à `x1`/`x2`** (utile pour `xParseCell(pPage, pCell, &info)` et `xSFunc`) et
   aux **sources** de pointeurs signés hors libsqlite3 (les 18 stubs `aSyscall` : extraire
   `libsystem_kernel`/`libsystem_c` du dsc pour voir si un stub « system-like » existe ; sans
   cela, l'univers reste interne à libsqlite3).
3. **Vérifier le scénario `xFree` sur appareil (si la directive est levée)** : un swap réel n'est
   pas testable sans forge/copie ; un test de lecture des 8 octets signés (fuite) serait le
   prérequis à valider.
4. Ne pas compter sur le JOP-par-copie pour contourner PAC **sans** lecture arbitraire : le verrou
   §1.3 est absolu pour une écriture 4 o.

---

## 6. Fichiers livrés

```text
agents/jop-signed-ptrs/
├── RAPPORT.md              ce rapport
├── scan_fixups.py          classification de tous les fixups + histogramme des branches
├── probe_pac.py            contexte des 11 blraa + refs des slots key=2
├── probe2..8.py            sondes ciblées (io_methods, fonctions hôtes, helpers, tables)
├── gadget_scan.py          balayage des 521 cibles (tags x0, appels indirects, écritures)
├── clean_scan.py           passe « propre » (sans bl ni accès non-x0 avant l'appel)
├── write_scan.py           stores via pointeur chargé depuis x0
├── asys_probe.py           sites d'appel de aSyscall[].pCurrent + conventions d'arguments
└── out/                    sorties : scan_fixups.txt, probe*.txt, gadget_scan.tsv,
                            clean_scan.txt, write_scan.txt, asys_probe.txt,
                            asyscall_table.txt, outside_targets.txt
```

Reproduction (depuis `agents/jop-signed-ptrs/`, binaire `/tmp/nb-ios-sqlite/out/libsqlite3.dylib`) :

```sh
PY=/tmp/nb-ios-venv/bin/python
$PY scan_fixups.py | tee out/scan_fixups.txt
$PY clean_scan.py  | tee out/clean_scan.txt
$PY write_scan.py  | tee out/write_scan.txt
$PY asys_probe.py  | tee out/asys_probe.txt
```
