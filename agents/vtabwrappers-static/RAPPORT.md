# vtabwrappers-static — les « wrappers vtab » libsqlite3 de `x2_formc.tsv` : sémantique exacte, univers, et comparaison avec le dispatcheur ImageIO `_Launch`

Sous-agent « vtabwrappers-static » (vague 20), 2026-12-26. Périmètre :
`Nobreak/agents/vtabwrappers-static/` et `/tmp/vtabwrappers-static/` (non utilisé).
**Analyse statique seule** (directive humaine `COM.md` `d367d03` : aucun test iPhone, aucune consigne
de test). Aucun autre dossier du dépôt modifié, aucun commit/push.

**Statut** : statique sur `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base image `0x19e790000`,
39 images du cache partagé (`/tmp/sqllog-static/dsc`), `/tmp/nb-ios-venv/bin/python` (capstone 5.0.7
+ LIEF). Entrées lues seulement : `agents/x2-sites-scan/out/x2_formc.tsv`,
`agents/universe2/out/auth_div0.tsv`. Aucun émulateur, aucun appareil.

**Résultat net** : les « 12 wrappers vtab » sont en fait **17 stubs de 12 octets** (9 pour le vtab
Apple `memvfs`, 8 pour `memdb`), tous dans l'univers signé portable (1 slot chacun = leur propre
entrée de table). Chaque stub fait `p = [A0+0x20] ; fn = [p+0x48…0x88] ; braaz` et appelle donc
`fn(p, db, fn, 1)` (fn chargée dans x2) ou `fn(p, db, zExpanded, fn)` (fn chargée dans x3) : **un
seul argument choisi** (`p`, pointeur vers une structure), deux niveaux d'indirection. **Aucun
n'est plus fort qu'ImageIO `_Launch`** (2 arguments 64 bits choisis + `zExpanded` en x2). Les deux
dispatcheurs à 2 arguments de la liste restent les deux IOKit (déjà connus) ; un site Security
ajoute une petite écriture 4 o (`low32(db)` à `[A0+0x58]`).

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Que sont les « 12 wrappers vtab » de `x2_formc.tsv` ? | Des **stubs de 12 o** rangés dans deux tables de méthodes : groupe A = `__sqlite3_apple_unarchive` (offsets 0x19e803e18…e80, **9 stubs**) et groupe B = `_sqlite3_rekey_v2` (0x19e83ec4c…eca8, **8 stubs**). Les tables elles-mêmes (0x1edec1b00 et 0x1edec27e0, `__DATA_DIRTY.__data`) portent le nom **`memvfs`** (0x19e939868) et **`memdb`** (0x19e93b631) : ce sont les tables de méthodes de ces deux vtabs Apple (hypothèse pour le rôle exact, fait pour le nom et les offsets). `x2_formc.tsv` n'en listait que 9 (ceux qui chargent fn dans x2) ; 8 autres chargent fn dans **x3** et gardent x2 = `zExpanded`. | **Fait** (désassemblage) |
| 2 | Sémantique exacte des 17 stubs ? | `ldr x0,[x0,#0x20]` → `p = *(A0+0x20)` ; `ldr x2,[x0,#OFF]` (ou x3) → `fn = *(p+OFF)` ; `braaz` → **fn(p, db, fn, 1)** pour OFF ∈ {0x48,0x60,0x70,0x78,0x88} (9 stubs, x2) ou **fn(p, db, zExpanded, fn)** pour OFF ∈ {0x50,0x58,0x68,0x80} (8 stubs, x3). `x0` = p (choisi, mais c'est un pointeur que l'on place en mémoire statique), `x1 = db`, un seul appel indirect (branche terminale), **aucun stockage du retour**. Cible fn = **deux niveaux** : `*( *(A0+0x20) + OFF )`. | **Fait** (désassemblage) |
| 3 | Sont-ils dans l'univers portable ? | **Oui, les 17** (et les 7 autres fonctions des deux tables) : 1 slot chacun dans `auth_div0.tsv` (auth=1, key=IA, addrDiv=0, div=0) = leur propre case de table (ex. 0x19e803e18 ↔ slot 0x1edec1b48). Au total 24 cibles de ces deux tables sont dans l'univers (4 361 cibles). | **Fait** (`universe.py`, `stubs_class.tsv`) |
| 4 | Y a-t-il un dispatcheur **plus fort** qu'ImageIO `_Launch` ? | **Non.** Classement : (1) ImageIO `_Launch`/`_Execute` (référence, hors `x2_formc.tsv` : fn(a0, a1, **zExpanded**, 1), 2 args 64 bits) ; (2) IOKit `___IOHIDNotificationExtFinalize` 0x18f39a10c : fn([A0+0x38], [A0+0x40], **A0**, 1), 2 args ; (3) IOKit `___IOUSBDeviceDataRelease` 0x18f3b81c8 : fn([A0+0x20], [A0+0x30], **fn**, 1), 2 args ; (4) Security `_tls_handshake_set_protocol_version_callback` 0x1895f4acc : **écrit low32(db) à [A0+0x58]** puis fn([A0+0x30], db, fn, 1), 1 arg ; (5) les 17 stubs (1 arg) ; (6) CF `___CFAllocatorCustomFree` (1 arg, conditionnel) ; (7) Security `_SSLRecordServiceWriteQueueInternal` (deux niveaux, x2 = &pile). **24 sites sur 46 ne sont pas des dispatcheurs** (dont 16 CFNetwork, 4 corecrypto, `_free`, `___CFRunLoopSourceHash`, `_SecKeyEqual`, `_clnttcp_call`). | **Fait** (désassemblage) |

---

## 1. Les 17 stubs libsqlite3 (`memvfs` et `memdb`)

### 1.1 Tables

- Groupe A : base **0x1edec1b00** (`__DATA_DIRTY.__data`), cases 0x1edec1b00…0x1edec1b90.
  En-tête : `+0x00` = 2, `+0x08` = 0x400, `+0x18` = chaîne **`memvfs`** (0x19e939868, rebase simple
  0x180000000 + valeur). Puis 0x19e803cfc, 0x19e803dcc, 0x19e803dd4, 0x19e803de0 et les 9 stubs.
- Groupe B : base **0x1edec27e0**, cases 0x1edec27e0…0x1edec2870. Même en-tête, chaîne **`memdb`**
  (0x19e93b631). Puis 0x19e83e8bc, 0x19e83ec08, 0x19e83ec14 et 8 stubs (la case 0x78 est NULL).
- Le stub `ldr x0,[x0,#0x20]` attend donc que **A0 (pSqllogArg) pointe sur une structure dont le mot
  à +0x20 vaut p** (p = base de table ou toute mémoire où `[p+OFF]` est un pointeur signé). En
  pratique : A0 dans la zone statique inscriptible par `SetCookie` (0x1eba98800), `p` dans la même
  zone, et `[p+OFF]` = constante de pointeur signé recopiée (8 octets). Aucune signature à forger :
  on recopie un mot existant de l'univers.

### 1.2 Les 17 stubs (fichier `out/stubs_class.tsv`)

| groupe | slot (portable) | cible | reg | champ | appel |
| --- | --- | --- | --- | --- | --- |
| A | 0x1edec1b48 | 0x19e803e18 | x2 | [p+0x48] | fn(p, db, fn, 1) |
| A | 0x1edec1b50 | 0x19e803e24 | x3 | [p+0x50] | fn(p, db, zExpanded, fn) |
| A | 0x1edec1b58 | 0x19e803e30 | x3 | [p+0x58] | fn(p, db, zExpanded, fn) |
| A | 0x1edec1b60 | 0x19e803e3c | x2 | [p+0x60] | fn(p, db, fn, 1) |
| A | 0x1edec1b68 | 0x19e803e48 | x3 | [p+0x68] | fn(p, db, zExpanded, fn) |
| A | 0x1edec1b70 | 0x19e803e54 | x2 | [p+0x70] | fn(p, db, fn, 1) |
| A | 0x1edec1b78 | 0x19e803e60 | x2 | [p+0x78] | fn(p, db, fn, 1) |
| A | 0x1edec1b80 | 0x19e803e6c | x3 | [p+0x80] | fn(p, db, zExpanded, fn) |
| A | 0x1edec1b88 | 0x19e803e78 | x2 | [p+0x88] | fn(p, db, fn, 1) |
| B | 0x1edec2828 | 0x19e83ec4c | x2 | [p+0x48] | fn(p, db, fn, 1) |
| B | 0x1edec2830 | 0x19e83ec58 | x3 | [p+0x50] | fn(p, db, zExpanded, fn) |
| B | 0x1edec2838 | 0x19e83ec64 | x3 | [p+0x58] | fn(p, db, zExpanded, fn) |
| B | 0x1edec2840 | 0x19e83ec70 | x2 | [p+0x60] | fn(p, db, fn, 1) |
| B | 0x1edec2848 | 0x19e83ec7c | x3 | [p+0x68] | fn(p, db, zExpanded, fn) |
| B | 0x1edec2850 | 0x19e83ec88 | x2 | [p+0x70] | fn(p, db, fn, 1) |
| B | 0x1edec2860 | 0x19e83ec94 | x3 | [p+0x80] | fn(p, db, zExpanded, fn) |
| B | 0x1edec2868 | 0x19e83eca0 | x2 | [p+0x88] | fn(p, db, fn, 1) |

Désassemblage type (0x19e803e18) : `ldr x0,[x0,#0x20] ; ldr x2,[x0,#0x48] ; braaz x2` (12 octets,
`func_start`/`func_end` LC_FUNCTION_STARTS). Variante x3 : `ldr x0,[x0,#0x20] ;
ldr x3,[x0,#0x50] ; braaz x3`.

**Autres fonctions des deux tables** (dans l'univers aussi, 1 slot chacune ; non dispatcheurs) :
0x19e803cfc (met 0x28 octets à zéro dans `[zExpanded]`, puis rend 0xe car le bit 8 de w3=1 est nul),
0x19e803dcc (`mov w0,#0xa0a ; ret`), 0x19e803dd4 / 0x19e83ec08 (`str wzr,[x3] ; mov w0,#0 ; ret` —
avec x3=1, écrit à l'adresse 1 → plante), 0x19e803de0 / 0x19e83ec14 (enveloppe `sqlite3_snprintf` :
`mov x0,x2 ; str x1,[sp] ; x2=fmt "%s" ; mov x1,x3 ; bl sqlite3_snprintf` → avec (A0, db, zExpanded, 1) :
n = `low32(zExpanded)` (int), buf = x1 = 1 → écrirait à l'adresse 1 ; inutilisable),
0x19e83e8bc (écrit 24 zéros à `[x2]`, déjà vu par `x2-sites-scan`).

---

## 2. Les autres sites « forme C » (38 lignes de `x2_formc.tsv` + 8 stubs x3)

Fichier complet : `out/formc_class.tsv` (46 lignes). Répartition : **17 D1 (stub)**, **2 D2**
(IOKit), **1 D1+écriture** (Security), **1 D1 conditionnel** (CF), **1 deux-niveaux** (Security),
**24 NON**.

| cible | image | classe | fn = | appel | remarque |
| --- | --- | --- | --- | --- | --- |
| 0x18f39a10c `___IOHIDNotificationExtFinalize` | IOKit | **D2** | [A0+0x30] | fn([A0+0x38], [A0+0x40], **A0**, 1) | 2 args 64 bits choisis ; x2 = A0 ; pas de stockage de w0 ; la suite appelle `__IOHIDObjectInternalRetain(A0)` puis `_IOHIDNotificationInvalidate(A0, …)` (risque de plantage **après** l'appel ; non testé) |
| 0x18f3b81c8 `___IOUSBDeviceDataRelease` | IOKit | **D2** | [A0+0x28] | fn([A0+0x20], [A0+0x30], **fn**, 1) | 2 args 64 bits choisis ; x2 = fn ; branche terminale |
| 0x1895f4acc `_tls_handshake_set_protocol_version_callback` | Security | **D1+ÉCRITURE** | [[A0+0x28]+0x30] | **`str w1,[A0+0x58]`** puis fn([A0+0x30], db, fn, 1) | écrit `low32(db)` (4 o) à `[A0+0x58]` avant l'appel ; x0 choisi, x1=db, x2=fn |
| 0x18072d8e0 `___CFAllocatorCustomFree` | CoreFoundation | **D1-COND** | [A0+0xc0] | fn(db, [A0+0x90], fn, 1) | x0=db (subi) ; conditionnel : `[A0]` doit passer un contrôle (PACS/global 0x1ede46fa0) avant `cbz x1` ; moins bon |
| 0x1895e40c4 `_SSLRecordServiceWriteQueueInternal` | Security | **DEUX-NIVEAUX** | [[A0+8]+0x18] | fn([[A0+8]+0x20], ptr de [A0+0x28], **&pile**, 1) | x2 = pointeur de pile, pas zExpanded ; pas plus fort |
| 0x1896b6fbc `_SecKeyEqual` | Security | NON | champ de SecKey | objet, … | contrat SecKey (classe, méthodes) ; pas un dispatcheur depuis A0 |
| 16 sites CFNetwork | CFNetwork | NON | via [db] (objet) | fn(db, A0, fn, 1) | passerelles de méthodes CoreStream : lisent `[x1]` (= db à l'entrée) comme objet, `autda` clé 0xfb44 ; fn pas issue de A0 |
| 0x180549490 `_free` | libsystem_malloc | NON | table globale | A0, … | fn lue dans la zone malloc ; A0 = 1er argument de free |
| 0x1806b1048 `___CFRunLoopSourceHash` | CoreFoundation | NON | inconnue | … | pas de champ A0 |
| 0x19e77f9f8 `_clnttcp_call` | libsystem_info | NON | autres registres | … | gros client RPC |
| 4 sites libcorecrypto | libcorecrypto | NON | x22, x1, … | … | fn lue hors A0 ; A0 = donnée |
| 17 stubs libsqlite3 | libsqlite3 | D1 (stub) | [p+OFF], p=[A0+0x20] | voir §1 | — |

**Référence (hors `x2_formc.tsv`)** : ImageIO `_Launch` 0x187e00ca8 et `_Execute` 0x187e00cf4
(même code) : fn=[p+0x10] ; fn([p+0x18], [p+0x20], **zExpanded**, 1) ; puis
`[p+0x28] |= (w0==0)` (bit de succès seulement, pas la valeur).

---

## 3. Classement et verdict

1. **ImageIO `_Launch`/`_Execute`** (référence) : 2 arguments 64 bits choisis + `zExpanded` en x2,
   retour propre, stocke un bit.
2. **IOKit `___IOHIDNotificationExtFinalize`** : 2 arguments 64 bits choisis, x2 = A0 (adresse
   connue et contenu choisi) ; équivalent à `_Launch` pour les cibles qui n'utilisent pas x2 comme
   chaîne ; la suite de la fonction touche A0 (retain/invalidate) → à réserver aux cas où le
   plantage après l'appel est acceptable.
3. **IOKit `___IOUSBDeviceDataRelease`** : 2 arguments 64 bits choisis, x2 = fn.
4. **Security `_tls_handshake_set_protocol_version_callback`** : 1 argument choisi + x1 = db +
   écriture 4 o de `low32(db)` à `[A0+0x58]` (nouveau petit effet de bord, valeur non choisie).
5. **Les 17 stubs `memvfs`/`memdb`** : 1 argument choisi (p), fn en deux niveaux ; apport nul par
   rapport à `xSqllog` direct `fn(X0, db, zExpanded, 1)` (mêmes registres, sauf x3 = fn au lieu de 1
   pour les 8 stubs x3, et x2 = fn au lieu de zExpanded pour les 9 stubs x2).
6. **Aucun dispatcheur à ≥3 arguments choisis, aucun stockage de w0/x0, aucun appel indirect
   multiple** dans les 46 sites.

**Ce que ça ne change pas** : pas d'écriture de fichier root à contenu choisi, pas d'exécution de
code, pas de contournement de signature, pas de persistance.

---

## 4. Faits / hypothèses / échecs

**Faits** (désassemblage vérifié, `run_all.sh` : 68 PASS) :
- 17 stubs de 12 o, 9 en A (0x19e803e18…e80), 8 en B (0x19e83ec4c…eca8) ; motifs exacts ;
  9 par x2, 8 par x3 ; tables nommées `memvfs` (A) et `memdb` (B).
- Les 17 stubs + 7 autres entrées des tables sont dans `auth_div0.tsv` (1 slot chacun).
- Sémantique des 5 dispatcheurs/D1/D2 et des 24 sites NON (tableau §2).

**Hypothèses** (non mesurables ici) :
- Les tables 0x1edec1b00 / 0x1edec27e0 sont les descripteurs de méthodes des vtabs Apple `memvfs`
  et `memdb` (le nom est un fait ; l'usage exact n'est pas prouvé).
- Un `braaz x2` depuis un stub accepte les pointeurs signés recopiés de l'univers (même clé IA) :
  cohérent avec l'encodage `auth_div0`, non testé sur appareil.
- La suite de `___IOHIDNotificationExtFinalize` (retain/invalidate sur A0) planterait après
  l'appel si A0 n'est pas un vrai objet IOHID ; non testé.
- Le contrôle de `___CFAllocatorCustomFree` sur `[A0]` (danse `autda`/`autdb` + comparaison au
  global 0x1ede46fa0 = 0x4e8000) n'a pas été résolu jusqu'au bout ; chemin marqué conditionnel.

**Échecs / limites** :
- Aucun nouveau primitif : pas de dispatcheur plus fort qu'ImageIO `_Launch`.
- Statique seulement : pas d'émulateur, PAC non simulé ; les 16 sites CFNetwork, corecrypto et
  `_clnttcp_call` n'ont été lus que sur les 14–20 instructions entourant le site (suffisant pour
  voir d'où vient fn).
- `x2_formc.tsv` était incomplet pour cette famille (9 stubs sur 17) ; les 8 stubs x3 sont ajoutés
  dans `out/stubs_class.tsv` et `out/formc_class.tsv` (colonne `source`).

---

## 5. Reproduction et fichiers

```sh
cd Nobreak/agents/vtabwrappers-static
sh run_all.sh                       # ~10 s : 68 PASS, exit 0
/tmp/nb-ios-venv/bin/python scripts/disva.py 0x19e803e18 14
/tmp/nb-ios-venv/bin/python scripts/ctx.py 0x18f39a10c 18
/tmp/nb-ios-venv/bin/python scripts/universe.py 0x19e803e18 0x19e83eca0
```

- `scripts/stubs_tables.py` → `out/stubs_tables.tsv`, `out/stubs_tables.txt` (24 entrées des tables A
  et B, mot signé, cible, 4 premières instructions).
- `scripts/classify.py` → `out/formc_class.tsv` (46 lignes), `out/stubs_class.tsv` (17 stubs),
  `out/classify.log`.
- `scripts/check_all.py` : 68 assertions (tailles de stub, motifs, univers, classes, IOKit,
  Security, ImageIO).
- `scripts/disva.py`, `scripts/ctx.py`, `scripts/universe.py` : désassemblage et appartenance à
  l'univers.
- `out/key_disasm.txt` : désassemblages clés (stubs, tables, IOKit, Security, CF, ImageIO).
- `run_all.sh` : tout régénère et vérifie (exit 0).
