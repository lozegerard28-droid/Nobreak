# x2-sites-scan — que font les cibles signées à 4 arguments de `x2` (= `zExpanded`, la chaîne SQL contrôlée) ?

Sous-agent « x2-sites-scan », 2026-12-26. Périmètre : `agents/x2-sites-scan/` et scratch
`/tmp/x2-sites-scan/` (non utilisé). **Analyse statique seule** (directive humaine `COM.md`
`d367d03` : aucun test iPhone, aucune consigne de test). Aucun autre dossier du dépôt modifié,
aucun commit/push.

**Statut** : réponse **négative** sur la question posée. Parmi les 4 361 cibles signées appelables
sous la forme à 4 arguments `fn(x0=A0, x1=db, x2=STR, x3=1)` (cible `STR` = `zExpanded`, chaîne
du tas au contenu contrôlé, préfixe `"-- "`), **aucune** n'appelle une fonction de fichier ou
d'exécution (`open`, `unlink`, `stat`, `dlopen`, `system`, `posix_spawn`, `execve`, `fopen`,
`write`, `mkdir`, …) avec `x2` comme chemin, et **aucune** ne copie le contenu de `x2` vers un
endroit choisi. Les seules cibles qui lisent `x2` le font comme **données** (longueur, comparaison,
vérification crypto, conversion de chaîne) et sans effet utile. Deux constats annexes sont notés
plus bas (décrément 4 octets à `[A0+0x4c]`, 24 octets nuls écrits dans `[x2]`).

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Une cible à 4 arguments appelle-t-elle `open/openat/unlink/rename/mkdir/rmdir/stat/access/dlopen/fopen/system/popen/posix_spawn/execve/fchmod/write/setxattr` avec `x2` (= STR) comme chemin ou buffer source ? | **Non.** Aucun appel de ce genre dans le scan (2 872 appels de cibles à 4 arguments, 4 361 cibles). Les seules fonctions de ce type présentes dans le scan sont les wrappers de syscall eux-mêmes (`_unlink` 0x23fd89490, `_rmdir` 0x23fd88b20, `_fchmod` 0x23fd8bbf4), qui passent **`x0 = A0`** (et non `x2`) au syscall brut. | **Fait** (statique) |
| 2 | Une cible copie-t-elle `x2` (pointeur ou contenu) vers un endroit choisi ? | **Non, rien de nouveau.** Seuls stocks du **pointeur** `x2` : `_storePointerAt` 0x180ae4748 (`*(u64*)(x0 + 8×x1) = x2`) et `_tls_handshake_ready_callback` 0x1895e4418 (`*(u32*)(x0+0x4c) = bas32(x2)`), déjà connus de `sqllog-static`. Aucune copie du **contenu** vers `[A0+…]` ou une variable globale. | **Fait** (statique) |
| 3 | Quelles cibles lisent `x2` comme chaîne / données ? | Familles limitées : `_CFStringEncodingPrecomposeLatinCharacter` (30 appels : `x1` = **nombre** de caractères, lit des `UniChar` via `x0`), `__IOHIDStringAppendIndendationAndFormat` (36 appels : `x1` = **nombre** d'espaces d'indentation, boucle `subs w21,w21,#1`), `_SecKeyRSAVerifyAdaptorCopyResult` (13 appels : `x1` = buffer de signature, transmis à `_SecKeyRunAlgorithmAndCopyResult`), `_strcmp` (stub 0x1a00d09b0, 4 appels : comparaison seule), `_cc_cmp_safe_internal`, `___bzero`/`__platform_bzero`, `_sqlite3_log` (x2 = argument variadique d'un format constant), `_CFNumberGetValue`, `_sqlite3_value_*` (lit `[x2]` comme struct `Mem`). **Aucun effet exploitable** : lecture, comparaison, calcul ; au mieux un plantage. | **Fait** (statique, extraits vérifiés) |
| 4 | Formes voisines `fn(…, …, PTR, 1)` avec `x3 = 1` et `x2` = pointeur (à la `___IOUSBDeviceDataRelease` 0x18f3b81c8) ? | **38 sites** (`out/x2_formc.tsv`), dont : 2 IOKit (`___IOUSBDeviceDataRelease` = `fn2(X0, X1, fn2, 1)` ; `___IOHIDNotificationExtFinalize` 0x18f39a10c = `fn(X0, X1, A0, 1)` avec `fn=[A0+0x30]`), **12 wrappers vtab libsqlite3** (`__sqlite3_apple_unarchive` 0x19e803e18…e80, 0x19e83ec4c…ca0 : `x0=[A0+0x20]`, `fn=[x0+0x48…0x88]`, `braaz fn`), 13 callbacks CFNetwork `braa x?` (cible non résolue), 11 divers (malloc, CoreFoundation, Security, libcorecrypto, libsystem_info). | **Fait** (statique) |
| 5 | Constat annexe (hors question) : une cible à 4 arguments qui **écrit** avec `A0` choisi ? | **Oui, une nouvelle** : `0x19e832e78` (cible signée, 4 slots : 0x1e4153cd8, 0x1e4153d70, 0x1e4153e08, 0x1e4153ea0, `libsqlite3 __AUTH_CONST.__const`) = `cbz x2, +0x18 ; *(u32*)(x0+0x4c) -= 1 ; mov w0,#0 ; ret`. Avec `(A0, db, STR, 1)` (`x2 ≠ 0`) : **`*(u32*)(A0+0x4c) -= 1`**, retour 0. | **Fait** (statique, désassemblage vérifié) ; non testé au labo |
| 6 | Autre annexe : cible qui écrit **dans** `[x2]` ? | `0x19e83e8bc` : à l'entrée `stp xzr,xzr,[x2] ; str xzr,[x2,#0x10]` → **24 octets nuls** dans le tampon `zExpanded` (adresse tas inconnue, non choisie). Sans intérêt pratique. | **Fait** (statique) |

Ce que ça ne change pas : toujours pas d'écriture de fichier root à contenu choisi, pas
d'exécution de code, pas de contournement de signature, pas de persistance.

---

## 1. Méthode

Entrées (lecture seule) :

- liste des cibles signées portables : `agents/universe2/out/auth_div0.tsv` (4 361 cibles,
  identique à `agents/sqllog-static`) ;
- 39 images du cache partagé iPhone14,2 27.3 (`/tmp/sqllog-static/dsc`, liste
  `agents/sqllog-static/scripts/fetch_imgs.sh`) + `libsqlite3.dylib` 27.3
  (`/tmp/nb-ios-sqlite/out/libsqlite3.dylib`, base `0x19e790000`, sha256 `9e269802…3e`) ;
- faits du labo (non reproduits ici) : appel `fn(X0, db, zExpanded, 1)` par le hook `xSqllog`
  dans un `VACUUM main INTO` READONLY (`agents/sqllog-lab`), et dispatcheurs signés
  (`agents/sqllog-static` §3–4).

Trois passes, toutes dans `scripts/` (outil : `/tmp/nb-ios-venv/bin/python`, capstone 5.0.7 + LIEF) :

1. `analyze_str.py` — reprend `agents/sqllog-static/out/scan_sqllog.tsv` (trace linéaire
   existant, 16 139 appels), résout chaque `bl#adresse` en symbole (exports/symboles des 39
   images + libsqlite3 + table des stubs 0x1a00… de `agents/stubs-resolve/out/stub_symbols_all.tsv`).
   Sortie : `out/str_sites.tsv` (3 069 lignes avec `STR` dans un argument), `out/summary.txt`.
2. `scan_x2.py` — **traceur d'entrée** propre (indépendant de `lib3.trace_func`) : pour chacune
   des 4 361 cibles, simulation avant des 160 premières instructions avec `x0=A0, x1=DB,
   x2=STR, x3=ONE` (provenance des registres, pas de modèle mémoire ; `cbz/cbnz` sur `STR`
   traité comme non nul ; `bl` = clobber `x0–x18`). Enregistre : appels directs/tail/indirects
   dont un argument porte `STR`, accès mémoire via `x2` (`DEREF`), stocks de `STR` (`STORE`).
   Sortie : `out/x2_entry.tsv` (3 815 lignes : 2 872 `CALL`, 870 `DEREF`, 73 `STORE`),
   `out/x2_calls_str.txt`, `out/x2_summary.txt`. 8 cibles `libsystem_platform` hors `.text`
   (même limite que `sqllog-static`).
3. `callee_uses.py` — filtre : le callee lit-il vraiment le registre d'argument qui porte
   `STR` (avant de l'écraser) ? Sortie : `out/x2_used.tsv`, `out/x2_used.txt` :
   **559 `USED`** (lu), 746 `PASS` (retransmis à un sous-appel), 663 `IGNORED` (argument
   ignoré), 259 `INDIRECT` (cible indirecte non résolue), 645 `NOCALLEEIMG` (callee dans une
   image non extraite). Puis `out/x2_x01_str_x0.txt` / `_x1.txt` : callees recevant `STR`
   **exactement** en `x0` (104 appels, 32 callees) ou `x1` (161 appels, 40 callees).
4. `form_c.py` — liste des appels indirects `(…, …, PTR, ONE)` (`out/x2_formc.tsv`, 38 lignes).
5. `check_cases.py` — assertions de désassemblage sur les cas cités (`out/verified_cases.txt`,
   10/10 `PASS`, exit 0).

Reproduction : `cd Nobreak/agents/x2-sites-scan && sh run_all.sh` (~15 s, exit 0).

---

## 2. Faits mesurés (tous statiques, rejouables)

### 2.1 Aucun « sink » fichier / exécution ne reçoit `x2`

Recherche dans `out/x2_entry.tsv` (2 872 appels) des callees dont le nom contient `open`,
`openat`, `unlink`, `unlinkat`, `rename`, `mkdir`, `rmdir`, `stat`, `lstat`, `fstat`, `access`,
`dlopen`, `dlsym`, `fopen`, `system`, `popen`, `posix_spawn`, `execve`, `fork`, `chmod`,
`fchmod`, `chown`, `setxattr`, `getxattr`, `write`, `pwrite`, `writev`, `send`, `connect`,
`socket`, `mmap`, `sysctl`, `setenv`, `remove` : **seuls 3 hits**, et ce sont les wrappers de
syscall eux-mêmes, qui reçoivent `A0` en `x0` (pas `x2`) :

```asm
; _rmdir 0x23fd88b20 -> ___rmdir(x0=A0, x1=DB, x2=STR, x3=1)
23fd88b20  ...  bl  ___rmdir        ; rmdir(A0)  (A0 = 64 bits choisis, déjà connu)
; _unlink 0x23fd89490 -> ___unlink(x0=A0, ...)
; _fchmod 0x23fd8bbf4 -> ___fchmod(x0=A0, ...)
```

Les callees nommés comme des « écritures » (`_fdWrite` 0x180706ce4, `_fdRead` 0x1806dfcbc,
`__ZN20IIOImageWriteSession8putBytesEPKvm`) sont des callbacks de flux CF/ImageIO : `x2` n'y est
pas une chaîne ni un chemin (`_fdWrite` ne lit que `x3` ; vérifié au désassemblage).

### 2.2 Les callees qui reçoivent `STR` dans un argument (exact en `x0`/`x1` : `out/x2_x01_str_x0.txt`, `_x1.txt` ; variadiques/autres : `out/x2_calls_str.txt`)

Extraits vérifiés (voir `out/verified_cases.txt`) :

| Callee | Appels | Ce que fait `x2` = STR | Verdict |
| --- | ---: | --- | --- |
| `_CFStringEncodingPrecomposeLatinCharacter` 0x180733b38 | 30 | `x1` = **nombre** de caractères (`cmp x1,#1 ; b.lt`) ; lit les `UniChar` par `x0` (= DB) et écrit dans `x2` du callee | non : `STR` sert de compteur géant ; lit le struct `sqlite3` comme texte |
| `__IOHIDStringAppendIndendationAndFormat` 0x18f39df34 | 36 | `x1` = **nombre** d'indentations : `cbz w1` puis boucle `subs w21,w21,#1` autour de `CFStringAppend(x0)` | non : boucle ≈ bas32(STR) itérations sur `x0=DB` → plantage/lenteur ; le format est `x2`, pas `x1` |
| `_SecKeyRSAVerifyAdaptorCopyResult` 0x1895c5954 | 13 | `x1` = buffer de données (signature) conservé dans `x21`, passé à `_SecKeyRunAlgorithmAndCopyResult(x0, x1=STR, 0, ctx)` | non : vérification crypto sur notre texte ; aucun chemin |
| `_strcmp` (stub 0x1a00d09b0, déduit) | 4 | `strcmp(STR, U)` | non : comparaison seule |
| `_sqlite3_log` 0x19e7ab014 | 11 | `x2` = argument variadique d'un format **constant** (`x1=C`) | non : journalisation (le message formaté repart vers le hook `xLog`, déjà connu) |
| `_sqlite3_mprintf` 0x19e7d4d58 / `_sqlite3_str_appendf` 0x19e80ae18 | 9 / 2 | `x2` = argument variadique ; format en `x0`/`x1` **non contrôlé** (`C`/`U`) | non |
| `_sqlite3_snprintf` 0x19e794b24 | 2 | `x0` = `n` = STR (bas32 énorme), `x1` = 1, `x2` = format constant | non : écrit à l'adresse 1 → SIGSEGV |
| `_CGImageMetadataTagCreate`, `_CFNumberGetValue`, `___pinIndex`, `_getCPForPublicSize`, `_doExtract`, `__gai_serv_to_port`, `__xpc_connection_unpack_message`, `_sqlite3_column_value`, `_sqlite3_value_*`, `_CFEqual`, `__platform_strnlen`, `__platform_strlen`, `__libkernel_strlen`, `___bzero`, `__platform_bzero`, `_cc_cmp_safe_internal`, `_cc_clear`, `_ccn_set…`, `_SecKeyCopyDigestForMessage` | — | lecture de `[x2]`, longueur, comparaison, zéro, ou `x2` = compteur | non |
| 45 appels (x0) + 21 (x1) vers `?` | 66 | callee dans une image **non extraite** (ex. 0x18813d400, 0x1900caaa0, 0x1aff9…, 0x1d811f…) | **non résolu** (voir §4) |

Aucun callee ne fait `open(path=x2)`, `strcpy(dst, src=x2)` (sauf `__platform_strlcpy(X0, X1,
zExpanded)` déjà connu, où `x2` est la **taille**, pas la source), ni `CFStringCreateWith…(x2)`.

### 2.3 `_fileOpen` (CoreFoundation, 0x1806deea0) — cible « fichier » la plus proche : inutilisable

`_fileOpen` est appelé par le scan avec `(A0, DB, STR, ONE)` ; il obtient un chemin par
`_CFURLGetFileSystemRepresentation(url, 1, buf, 0x402)` à partir de `[x3]` puis appelle
`0x18813f630` (wrapper `open` de libsystem, image non extraite). Avec la forme à 4 arguments :

```asm
1806deea0  ...
1806deec0  mov  x20, x3            ; x3 = ONE = 1
1806deec4  mov  x25, x2            ; x2 = STR
...
1806deefc  strb w8, [x25]          ; *(u8*)STR = 1   (écrit 1 octet dans zExpanded)
1806def00  ldr  x0, [x20]          ; x0 = *(u64*)1  -> SIGSEGV
```

Le chemin ne vient donc **jamais** de `x2` ; l'appel plante avant tout `open` (déréférence de
l'adresse 1). Rien à en tirer.

### 2.4 Formes voisines `fn(…, PTR, 1)` (`out/x2_formc.tsv`, 38 lignes)

- **IOKit (déjà connus)** : `___IOUSBDeviceDataRelease` 0x18f3b81c8
  `ldp x8,x2,[x0,#0x20] ; ldr x1,[x0,#0x30] ; mov x0,x8 ; braaz x2` →
  `fn2([A0+0x20], [A0+0x30], fn2, 1)` ;
  `___IOHIDNotificationExtFinalize` 0x18f39a10c `ldr x8,[x0,#0x30] ; ldp x0,x1,[x19,#0x38] ;
  mov x2,x19 ; blraaz x8` → `fn([A0+0x38], [A0+0x40], A0, 1)` (ici `x2 = A0`, pas un pointeur
  de fonction).
- **Nouveaux — wrappers vtab libsqlite3** (12) : dans `__sqlite3_apple_unarchive` (0x19e803e18,
  e3c, e54, e60, e78) et `…rekey_v2` (0x19e83ec4c, ec70, ec88, eca0) :
  `ldr x0,[x0,#0x20] ; ldr x2,[x0,#0x48|0x50|0x58|0x60|0x68|0x70|0x78|0x80|0x88] ; braaz x2` →
  tail-appel `fn(*(A0+0x20), DB, fn, 1)` où `fn` est lu dans la table pointée par `*(A0+0x20)`.
  Ce sont des méthodes de vtable (`sqlite3_module`) ; comme `A0` est choisi sur 64 bits, une
  table forgée en BSS (curseur des `SetCookie`) pourrait y placer une copie de slot signé —
  piste de dispatcheur générique, non démontrée ici.
- **CFNetwork** (13) : callbacks `ReadStreamCallbacks::_close/_finalize/_canRead/...`,
  `httpStream*`, `_stream_requestEvents` → `braa x?` avec `x3=1`, `x2` = `U` ou `A0` (cible
  indirecte non résolue).
- **Divers** (11) : `_free` 0x180549490, `___CFRunLoopSourceHash`, `___CFAllocatorCustomFree`,
  `_SSLRecordServiceWriteQueueInternal`, `_tls_handshake_set_protocol_version_callback`,
  `_SecKeyEqual`, `_clnttcp_call`, `_ccentropy_digest_get_seed`,
  `_cckem_xwing…_generate_key`, `_cckem_xwing…_encapsulate`, `_cchybridsig…_sign_prehashed_with_context`.

### 2.5 Annexes

- **Décrément 4 octets à adresse choisie** : cible signée `0x19e832e78` (slots
  0x1e4153cd8, 0x1e4153d70, 0x1e4153e08, 0x1e4153ea0) :

  ```asm
  19e832e78  cbz  x2, #0x19e832e90
  19e832e7c  ldr  w8, [x0, #0x4c]
  19e832e80  sub  w8, w8, #1
  19e832e84  str  w8, [x0, #0x4c]
  19e832e88  mov  w0, #0
  19e832e8c  ret
  ```

  Avec `(A0, DB, STR, 1)` : `*(u32*)(A0+0x4c) -= 1`, retour 0. (La branche `x2==0` appelle un
  pointeur `[x0+0x68]` via `aSyscall`-like — non prise puisque `STR ≠ 0`.)
- **24 octets nuls dans `zExpanded`** : `0x19e83e8bc` commence par `stp xzr,xzr,[x2] ;
  str xzr,[x2,#0x10]` puis utilise `x1=DB` comme chemin (`\` ou `/`) ; adresse `x2` inconnue.

---

## 3. Hypothèses (non vérifiées)

- Les 66 appels vers des callees `?` (images non extraites) pourraient contenir un cas
  pertinent ; vu les appelants (`_CFAllocatorCustomCalloc`, `_SecECPublicKeyInit`,
  `__xpc_connection_handle_async_reply`, `_storeARCWeakAt`, `_sqlite3_randomness`, fonctions
  MobileGestalt/Security), c'est peu probable mais **non prouvé**.
- Les wrappers vtab §2.4 pourraient servir de dispatcheur générique `fn(*(A0+0x20), DB, fn, 1)`
  si l'on sait écrire une table + une copie de slot signé en BSS (budget `SetCookie` ≈ 22
  dwords) ; aucune démonstration.

---

## 4. Échecs / limites

- Analyse **statique seulement**, sans émulateur arm64e : le comportement réel (plantage ou
  non) des cas §2.2–2.5 n'est pas mesuré ; en particulier l'hypothèse « `x1=STR` → boucle de
  ~10⁸ itérations » et « `ldr x0,[x20=1]` → SIGSEGV » sont déduites du code.
- Traceur **linéaire** : pas de suivi des chemins ni des drapeaux ; les `b.cond` ne sont pas
  résolus (continuité linéaire) ; taint sur `mov/add` simple seulement (`csel`, `ldr` indexé
  → `U`). Les listes sont donc exhaustives « à une casse près » mais pas formellement complètes.
- 39 images extraites sur la centaine du cache partagé : 849 lignes de `str_sites.tsv` et 66
  appels `x0/x1=STR` tombent sur des callees d'images absentes (`?`).
- Les noms de cibles sont souvent l'export le plus proche (gap ≠ 0) : `_sqlite3_rekey_v2`,
  `_sqlite3_value_numeric_type+0xb0`… sont des noms approximatifs, les adresses sont exactes.

---

## 5. Fichiers livrés (`agents/x2-sites-scan/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `scripts/lookup.py` | résolution adresse → symbole (39 images + libsqlite3 + stubs 0x1a00…) |
| `scripts/disasm_va.py` | désassemblage d'une plage autour d'une adresse |
| `scripts/analyze_str.py` → `out/str_sites.tsv`, `out/summary.txt` | callees des lignes `STR` existantes, résolus |
| `scripts/scan_x2.py` → `out/x2_entry.tsv`, `out/x2_calls_str.txt`, `out/x2_summary.txt` | traceur d'entrée (4 361 cibles) |
| `scripts/callee_uses.py` → `out/x2_used.tsv`, `out/x2_used.txt` | filtre « le callee lit-il l'argument STR ? » |
| `scripts/x01_table.py` → `out/x2_x01_str_x0.txt`, `_x1.txt` | callees recevant STR exactement en `x0` / `x1` |
| `scripts/form_c.py` → `out/x2_formc.tsv`, `out/x2_formc.txt` | sites `(…, …, PTR, ONE)` |
| `scripts/check_cases.py` → `out/verified_cases.txt` | assertions de désassemblage (10/10 PASS) |
| `run_all.sh` | tout rejouer (exit 0) |
