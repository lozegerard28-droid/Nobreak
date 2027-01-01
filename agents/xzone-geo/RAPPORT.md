# xzone-geo — XZone réel iOS 27 (source libmalloc), fidélité du modèle `xz_arena` et sensibilité de `free(vtab)` → allocation classe 80

Sous-agent « xzone-geo », vague 33, 2027-01-01. Périmètre : `Nobreak/agents/xzone-geo/`
et scratch `/tmp/xzone-geo/`. Aucun autre dossier modifié, aucun commit/push,
**aucun test iPhone** (directive `COM.md` `d367d03` : statique + labo Linux seulement).

Statut : **source publique libmalloc relue** (branche `main`, téléchargée le 01/01/2027),
**statique des vrais binaires 27.3** (`libsystem_malloc.dylib` `94db2418…` extrait et vérifié,
`libsqlite3.dylib` `9e269802…`), **labo SQLite 3.54.0 + modèle XZone à variantes**
(`NB_XZ_FIFO`, `NB_XZ_MAG`, `NB_XZ_ZERO_OFF`). Rien n'est exécuté sur iPhone.

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Comportement réel de XZone sur iOS 27 (sans appareil) ? | Bacs exacts 16..32768 puis multiples de 16 Kio ; **tiny** (bloc ≤ 4096) : chunk de 16 Kio, **liste libre par chunk en LIFO** (bloc poussé en tête, retiré en tête), cookie `zone_cookie ^ adresse` + lien signé PAC dans le bloc ; chunk neuf : bloc 0 puis index **croissants** ; **zéro-sur-free si bloc ≤ 1024** puis cookie + lien ; à l'allocation les 16 premiers octets sont remis à zéro ; **small** (4096 < bloc ≤ 32768) : chunk de 64 Kio, bitmap hors bande, **plus petit bloc libre d'abord** (pas de LIFO), pas de zéro ; **cache par thread seulement pour bloc ≤ 256** (`XZM_THREAD_CACHE_THRESHOLD`), LIFO lui aussi, **activé par xzone/thread après 16384 allocations ou 256 contentions en 1000 ms** (`MallocXzoneThreadCacheActivation*`), **sans capacité fixe** (borné par le chunk) ; activé seulement si `nano_config` (`_malloc_engaged_nano == NANO_V2`), surcharge `MallocXzoneThreadCaching`. Vérifié dans le binaire 27.3 : `cmp x8,#0x100` avant le chemin cache thread (`__xzm_xzone_malloc_tiny`), `cmp x24,#0x400` + `bzero` (`__xzm_xzone_free_freelist`), chaînes d'environnement. | **Fait** (source + statique 27.3 ; seuils d'activation 16384/256/1000 ms : source seule) |
| 2 | Le modèle `xz_arena.c`/`xz_sim.h` est-il fidèle ? | **Oui pour le tiny classe 80** : LIFO, zéro-sur-free ≤ 1024, 16 premiers octets zéro à l'allocation, chunk neuf croissant, cookie vérifié (approximé par un lien magique constant au lieu du lien PAC signé). **Non modélisé** : le cache par thread (bloc ≤ 256), l'arène contiguë (les vrais chunks sont dans des segments séparés), le multi-thread, les pages de garde entre chunks, les buckets de `type_id`. Comme SQLite appelle toujours `malloc_type_zone_malloc(..., 0x1898841e)`, toutes ses allocations classe 80 partagent le même xzone : le bucket ne change rien ici. Aucune fusion de blocs tiny (bacs fixes) : « coalescence » ne s'applique pas. | **Fait** (source + extraits + labo) |
| 3 | Quelles allocations classe 80 après `free(vtab)` dans le vrai chemin 27.3, dans quel ordre ? | Statique `_sqlite3_db_copy_compact` (0x19e820edc) : après le `VACUUM INTO`, si rc=0 → `sqlite3_open_v2(fichier de sortie)` → `sqlite3_exec("PRAGMA journal_mode=wal")` → `sqlite3_exec("PRAGMA user_version")` → `sqlite3_close` (8 appels directs vérifiés, chaînes vérifiées). Labo : `free(vtab)` (`Fts5FullTable`, 72 o → bloc 80) est **le dernier free avant la fin du VACUUM** (juste après `Fts5Config`, 256 o) ; la 1re allocation classe 80 après le VACUUM est `n=72` avec la pile **`sqlite3MallocZero` ← `sqlite3BtreeOpen` ← `openDatabase` ← `sqlite3_open_v2`** ; elle reprend le bloc du vtab avec LIFO (modèle de base). Aucun SQL attaquant n'est exécuté après le free ; aucune autre primitive de réutilisation trouvée dans ce chemin. | **Fait** (statique 27.3 + labo tracé) |
| 4 | Sensibilité aux variantes d'allocateur ? | **LIFO + sans magazine** (base), **zéro-sur-free coupé**, **magazine K ≥ 32** : `n=72` reprend le bloc du vtab. **FIFO** ou **magazine plein** (K = 1 ou 8) : `n=72` prend un **autre** bloc ; le bloc du vtab est recyclé plus tard par une allocation **interne** (POSTMALLOC n=80 / n=79 / n=78 / n=72) ou reste libre. Dans les 8 variantes : ordre identique `CONCAT80 < RESETALL < XDISCONNECT < FREEVTAB < CONFIGFREE < VACUUM end rc=0`, **aucune allocation SQL attaquant après le free**, `outprag` rc=0. **La chaîne `free(vtab)`→`concat` reste fermée par le timing, quel que soit l'allocateur.** | **Mesuré** (labo, 8 variantes + freevt + backtrace) |

---

## 1. Méthode et outils

- **Source libmalloc** (apple-oss-distributions/libmalloc, branche `main`, téléchargée le
  2027-01-01) : `xzone_malloc.c` (308 426 o), `xzone_malloc.h` (47 241 o), `malloc.c`
  (120 200 o), `xzone_inline_internal.h`, `xzone_segment.c`, `malloc_common.h`. Les SHA-256
  sont dans `data/libmalloc_excerpts.txt` (extraits avec numéros de ligne ; le rejeu
  `tools/check_sources.py` lit ces extraits hors ligne).
- **Statique 27.3** : `libsqlite3.dylib` (base `0x19e790000`, sha256 `9e269802…`, identique
  27.3.1) et `libsystem_malloc.dylib` 27.3 (24C69, sha256
  `94db2418889c9f7f81bc31d0f9d7af590caf4ccf840d95c36392529a732c91fd`, `libmalloc-886.60.6`,
  identique 27.3.1 d'après `allocator-273`) extrait par
  `agents/allocator-273/extract_libsystem_malloc.sh /tmp/xzone-geo/out` ;
  venv `/tmp/nb-ios-venv/bin/python` (capstone 5.0.7 + LIEF 1.0.0).
- **Labo** : amalgame SQLite **3.54.0** (`/tmp/nb-sq/sqlite-amalgamation-3540000`), patch
  XZone+traces `FC` repris de `fst5config-273` (`tools/patch_sim_xz.py`,
  `tools/patch_trace_fc.py`, `tools/sim_xg.c`), `tools/xz_arena.c` **modifié** pour trois
  variantes de sensibilité :
  - `NB_XZ_FIFO=1` : retire le plus ancien bloc libre tiny (FIFO) au lieu du plus récent ;
  - `NB_XZ_MAG=K` : magazine LIFO par bac, capacité K, pour les blocs ≤ 256 ; quand il est
    plein, le free tombe dans la liste du chunk alors que malloc retire du magazine
    (modèle de « magazine plein » ; **le vrai XZone n'a pas de magazine à capacité fixe**,
    son cache par thread est borné par le chunk) ;
  - `NB_XZ_ZERO_OFF=1` : pas de zéro-sur-free (le cookie et le lien sont quand même écrits).
- **Rejeu** : `sh run_all.sh` → **exit 0** ; `tools/checks.py` : **77 « ok », 0 FAIL**
  (`logs/checks.txt`) ; `tools/check_sources.py` : 14 ok ; `tools/check_apple.py` : 25 ok.

---

## 2. Faits : le vrai XZone (source + binaire 27.3)

### 2.1 Tailles, chunks, zéro

- Bacs : table de 40 `u64` 16..32768 (`allocator-273`, `_xzm_bin_sizes_step2` 0x18058c0d0) ;
  au-delà, multiple de 16 Kio. Demande 72 → bloc **80** (bac exact), petite classe.
- `XZM_ZERO_ON_FREE_THRESHOLD` = **1024** (`xzone_malloc.h:79`) ;
  `XZM_THREAD_CACHE_THRESHOLD` = **256** (`xzone_malloc.h:80`) ;
  `XZM_FREE_NULL` = `0x400` (`xzone_malloc.h:263`, = `XZM_FREE_LIMIT`).
- Chunk tiny = 16 Kio, 1 tranche ; chunk small = 64 Kio, 4 tranches (`allocator-273`).
- **Binaire 27.3** : `__xzm_xzone_malloc_tiny` (0x180549094), à `0x1805492dc` :
  `ldr x8,[x1,#0x30]` (block_size), `cmp x8,#0x100`, `b.hi #0x180549224`, puis lecture du
  cache thread (`mrs x8, tpidrro_el0 ; ldr x8,[x8,#0x390]`), drapeau `[x1,#0x50]`
  (`xzz_thread_cache_enabled`), test `cmn w9,#1` et compteur d'allocations `[x0,#0x114]`
  comparé au seuil : **le cache par thread n'est consulté que si le bloc fait ≤ 256 o**.
  `__xzm_xzone_free_freelist` (0x18056a354) : `ldr x24,[x1,#0x30]`,
  `cmp x24,#0x400`, `b.hi`, puis `bl #0x180598ec8` (`bzero`) : **zéro-sur-free ≤ 1024 o**.
- Chaînes présentes dans le binaire 27.3 : `MallocXzoneThreadCaching`,
  `MallocXzoneThreadCacheActivationPeriod`, `…Contentions`, `…Time`,
  `corrupt tiny freelist` (et `corrupt tiny local/remote freelist`).

### 2.2 Ordre de la liste libre tiny (LIFO) et chunk neuf

- Free tiny (`_xzm_xzone_free_freelist_inline`, `xzone_malloc.c:3288-3316`) : si
  `block_size <= 1024` → `bzero(block, block_size)` (ligne 3374-3376) ; écrit
  `block->xzb_cookie = zone->xzz_freelist_cookie ^ block` ; construit le lien
  `xzbl_next_offset = old_meta.xca_alloc_head` (signé PAC), puis
  **`new_meta.xca_alloc_head = block_ref`** → **le bloc libéré devient la tête**.
- Alloc tiny (`xzone_malloc.c:1843-1890`) : si `old_meta.xca_alloc_head < XZM_FREE_LIMIT`
  → `block_meta = *(bloc en tête)` ; `new_meta.xca_alloc_head = block_meta.xzbl_next_offset`
  (**retire la tête** → LIFO) ; sinon (tête vide) :
  `offset = (capacity - old_meta.xca_free_count) * block_size` → **blocs frais en ordre
  croissant** (bloc 0, 1, 2…).
- Chunk neuf (`_xzm_xzone_malloc_from_fresh_freelist_chunk` → `xzone_malloc.c:2087-2148`) :
  `xca_alloc_head = XZM_FREE_NULL`, `xca_free_count = capacity - 1` → le 1er appel sert le
  bloc 0, puis les suivants montent.
- Le modèle `xz_arena.c` fait exactement cela pour le tiny (liste `c->fl` LIFO, `fresh_next`
  croissant, `memset` 0 des 16 premiers octets à l'alloc, `memset(bp,0,block)` si ≤ 1024 au
  free avant cookie/lien). Seule différence : le lien est un magique constant
  (`FREELINK_MAGIC`) au lieu d'un lien PAC signé ; le contrôle de cookie/lien est équivalent
  pour détecter une corruption.

### 2.3 Cache par thread (seule couche absente du modèle)

- `CONFIG_XZM_THREAD_CACHE = 1` (`xzone_malloc.h:151`).
- Activation : `thread_caching = true` si `nano_config = (_malloc_engaged_nano == NANO_V2)`
  (`xzone_malloc.c:8108-8137`), surcharge possible par `MallocXzoneThreadCaching` (variable
  de production, pas dans le plist de `BackupAgent2`). Défauts :
  `thread_cache_activation_period = 16384`, `…contentions = 256`,
  `…time_ns = 1000 * nsec_per_msec` (`xzone_malloc.c:8396-8427`).
- Par xzone et par thread, l'état commence `XZM_XZONE_NOT_CACHED` ; chaque allocation
  incrémente `xztc_allocs` ; à 16384 dans la fenêtre de 1000 ms (ou 256 contentions) le
  cache s'active et prend en charge **un chunk** (`xztc_chunk`).
- Free (`xzone_malloc.c:5603-5622`) : si bloc ≤ 256, cache activé, thread a un cache, et
  `cache->xztc_chunk == chunk`, le bloc est poussé **en tête** du cache
  (`_xzm_xzone_thread_cache_free_tiny`, `.xztcam_head = block_ref`) ; sinon il va à la liste
  du chunk.
- Alloc (`xzone_malloc.c:4302-4414`) : si la tête du cache est valide → retire la tête
  (LIFO) ; sinon si tête vide et `free_count > 0` → bloc frais du chunk du cache ; sinon
  remplit/change de chunk. **Pas de capacité fixe** : le cache est borné par la capacité du
  chunk (204 blocs pour 80 o) ; il n'y a pas de « magazine plein » au sens classique.
- `nano_config` : `malloc.c:1337-1360` crée la zone nano seulement si `!initial_xzone_zone`
  ou `mcr_enable_nano_on_xzone` ; `allocator-273` a montré que pour `BackupAgent2`,
  `initial_xzone_zone` est la zone par défaut et `nano_on_xzone` est faux (donc pas de zone
  nano par défaut). `_malloc_engaged_nano` (NANO_V2) reste la valeur de config ; le cache
  thread serait donc susceptible d'être activé — **seuils d'activation non mesurés sur
  appareil** (hypothèse).

---

## 3. Modèle `xz_arena` : fidélité et différences

| Point | Vrai XZone 27.3 | Modèle `xz_arena.c` | Effet sur `free(vtab)` |
| --- | --- | --- | --- |
| Bloc 72 o | bac 80, chunk tiny 16 Kio | idem (bacs, chunk 16 Kio) | identique |
| Liste libre tiny | LIFO (tête) avec cookie + lien PAC | LIFO avec cookie + `FREELINK_MAGIC` | identique (LIFO) |
| Chunk neuf | bloc 0 puis croissant | `fresh_next` croissant | identique |
| Zéro-sur-free ≤ 1024 | oui, puis cookie + lien | oui (sauf `NB_XZ_ZERO_OFF`) | aucun (voir §5) |
| Alloc tiny | 16 premiers octets zéro | idem | identique |
| Small ( > 4096 ) | bitmap, plus petit libre d'abord | bitmap `ctz` | hors classe 80 |
| Cache thread ≤ 256 | LIFO par thread, activé après 16384 allocs / 1000 ms | **absent** ; variante magazine K | détail seulement (§5) |
| Adresses / arène | segments 4 Mio, chunks à adresses imprévisibles | arène contiguë fixe `0x600000000000` | aucun sur l'ordre ; adresses de labo |
| Threads | un ou plusieurs | mono-thread | BackupAgent2 fait VACUUM + `open_v2` sur le même thread (hypothèse) |
| `type_id` SQLite | toujours `0x1898841e` | un bac par taille | identique (même xzone) |
| Pages de garde | entre chunks si config durcie | aucune | aucune dans un chunk |
| Fusion/coalescence | pas de fusion tiny (bacs fixes) | aucune | aucun |

---

## 4. Chemin réel Apple 27.3 et backtrace labo

### 4.1 Statique `libsqlite3` 27.3 (vérifié par `tools/check_apple.py`)

`_sqlite3_db_copy_compact` (0x19e820edc..0x19e82113c) : 8 appels directs, dans l'ordre :

| Adresse | Cible | Rôle / argument |
| --- | --- | --- |
| 0x19e821000 | 0x19e7ac1e4 | `x1` → `"VACUUM \"%w\" INTO '%q'"` (construction de la requête) |
| 0x19e82101c | 0x19e797f74 | `sqlite3_exec` (`x1` → même chaîne VACUUM) |
| 0x19e821030 | 0x19e83206c | appel auxiliaire (entre exec et test rc) |
| 0x19e82108c | 0x19e80c784 | appel auxiliaire |
| 0x19e8210c0 | 0x19e79099c | `sqlite3_open_v2` (thunk export `_sqlite3_open_v2` 0x19e790998 = `b 0x19e79099c`) |
| 0x19e8210e8 | 0x19e797f74 | `sqlite3_exec` (`x1` → `"PRAGMA journal_mode=wal"`) |
| 0x19e821108 | 0x19e797f74 | `sqlite3_exec` (`x1` → `"PRAGMA user_version"`) |
| 0x19e82111c | 0x19e819e44 | `sqlite3_close` (thunk export `_sqlite3_close` 0x19e7f28a8 = `mov w1,#0 ; b 0x19e819e44`) |

Après le `VACUUM INTO`, il n'y a donc qu'une **nouvelle connexion** sur le fichier de sortie
et deux PRAGMA fixes ; aucun SQL attaquant.

### 4.2 Labo : ordre et pile (version de base LIFO, log `logs/bt_base.txt`)

- `FC CONCAT80` (trigger d'attaque) → `FC RESETALL` → `FC XDISCONNECT` →
  `FC FREEVTAB pTab=0x600000014780` → `FC CONFIGFREE` → `FC VACUUM end rc=0`.
- Juste avant la fin : `XZALLOC seq=2058 op=F ptr=…40400 binblk=256 req=256` (Fts5Config),
  puis `XZALLOC seq=2059 op=F ptr=…14780 binblk=80 req=72 block=80` (Fts5FullTable) : le
  bloc du vtab est **le dernier libéré**.
- Après : `XZALLOC seq=2069 op=M ptr=…14780 binblk=80 zone=tiny req=72 block=80 alive=1
  bt=0x446827,0x423362,0x4258f2,0x47fea2,0x4f1f8c,0x4f2c33,0x4f302a` →
  `addr2line` : `sqlite3MemMalloc` → `sqlite3Malloc` → `sqlite3MallocZero` →
  **`sqlite3BtreeOpen`** → `openDatabase` → **`sqlite3_open_v2`** → `main`.
  (`sizeof(Btree)=72` en 3.54.0 ; `sqlite3MallocZero` zérote la structure.)
- Aucune autre allocation de classe 80 par du SQL attaquant après le free ; aucun
  `CONCAT80` après `RESETALL` dans aucune variante.

---

## 5. Variantes de sensibilité (labo)

Chaque variante : base piégée neuve (`mk plain`), ouverture READONLY, `VACUUM main INTO`,
puis PRAGMA sur la copie (`prag`). `vtab` = adresse de `Fts5FullTable` (72 o, bloc 80) ;
`n=72` = 1re allocation classe 80 après `VACUUM end` (Btree).

| Variante | vtab (`FREEVTAB`) | 1er `POSTMALLOC` classe 80 (`n=72`) | Bloc du vtab repris par `n=72` ? | Recyclage ultérieur du bloc vtab |
| --- | --- | --- | --- | --- |
| `base` (LIFO, sans magazine, zéro-sur-free) | `0x600000014780` | `n=72 p=0x600000014780` | **oui** | — |
| `zerooff` (`NB_XZ_ZERO_OFF=1`) | `0x600000014780` | `n=72 p=0x600000014780` | **oui** | — |
| `mag32` / `mag256` / `mag512` | `0x600000014780` | `n=72 p=0x600000014780` | **oui** | — |
| `fifo` (`NB_XZ_FIFO=1`) | `0x6000000145f0` | `n=72 p=0x6000000146e0` | **non** | `POSTMALLOC n=79 p=…145f0` |
| `mag1` (`NB_XZ_MAG=1`, plein) | `0x6000000145f0` | `n=72 p=0x6000000146e0` | **non** | `POSTMALLOC n=80 p=…145f0` (2e) |
| `mag8` (`NB_XZ_MAG=8`, plein) | `0x600000014870` | `n=72 p=0x6000000148c0` | **non** | `POSTMALLOC n=78` puis `n=72` `p=…14870` |

- **Conclusion allocateur** : le détail « la 1re allocation classe 80 reprend exactement le
  bloc du vtab » dépend de l'ordre de la liste libre : il est vrai pour le XZone réel
  (LIFO, zéro-sur-free) tant que le cache par thread n'a pas détourné le bloc (même chunk,
  ou cache non activé) ; il devient faux en FIFO ou si un magazine plein sépare free et
  alloc. Même dans ce cas, le bloc du vtab n'est réutilisé que par des allocations
  **internes** (Btree / structures SQLite) sans contenu attaquant.
- **Conclusion sécurité (inchangée)** : dans **les 8 variantes**, le SQL attaquant
  (`CONCAT80`) passe **avant** `RESETALL`/`FREEVTAB` ; aucune allocation SQL n'a lieu après
  le free ; `VACUUM` et la 2e connexion rendent rc=0. Le maillon `free(vtab)` → `concat`
  reste **fermé par le timing**, indépendamment de l'allocateur.
- `freevt` (contrôle `DROP TABLE ft` → `concat(X'79')` sur la même connexion) : `reuse=1`
  dans `base`, `mag8` et `zerooff` (le bloc est repris avec 79 octets choisis ; 1 seul
  free de classe 80, donc FIFO/magazine vide donnent le même résultat).

---

## 6. Hypothèses, échecs, limites

**Faits (vérifiés)**
- Source libmalloc : seuils 1024 (zéro-sur-free), 256 (cache thread), sentinelle 0x400,
  activation 16384 allocs / 256 contentions / 1000 ms, LIFO tiny (free en tête, alloc en
  tête), chunk neuf croissant (bloc 0 puis 1, 2…), zéro des 16 premiers octets à l'alloc.
- Binaire `libsystem_malloc` 27.3 (sha256 `94db2418…`) : symboles `__xzm_malloc_pac`
  0x1805626d0, `__xzm_free_pac` 0x18054c3a0, `__xzm_xzone_malloc_tiny` 0x180549094,
  `__xzm_xzone_free_freelist` 0x18056a354 ; `cmp x8,#0x100` avant le cache thread
  (0x1805492e0) ; `cmp x24,#0x400` + `bzero` (0x18056a388 / 0x18056a39c) ; chaînes
  `MallocXzoneThreadCaching*`.
- Binaire `libsqlite3` 27.3 : sha256 `9e269802…`, séquence exacte des 8 appels de
  `_sqlite3_db_copy_compact` et chaînes VACUUM / PRAGMA WAL / PRAGMA user_version.
- Labo : 8 variantes + 3 freevt + backtrace, 77 vérifications `ok` ; ordre
  `CONCAT80 < RESETALL < XDISCONNECT < FREEVTAB < CONFIGFREE < VACUUM end` dans les 8 ;
  `free(vtab)` dernier free ; `n=72` = `sqlite3MallocZero ← sqlite3BtreeOpen ←
  sqlite3_open_v2` ; base/zerooff/mag≥32 reprennent le bloc, fifo/mag1/mag8 non.

**Hypothèses (non vérifiées)**
- Les seuils d'activation 16384 / 256 / 1000 ms sont ceux de la source `main` ; les chaînes
  d'environnement et les comparaisons 0x100/0x400 sont dans le binaire 27.3, mais les
  valeurs d'activation n'ont pas été relues dans le binaire (pas de désassemblage complet
  de `_xzm_main_malloc_zone_create`).
- `nano_config` vrai pour `BackupAgent2` (donc cache thread activable) : déduit de la
  source et de `allocator-273`, non mesuré ; en pratique il faut 16384 allocations de
  classe 80 sur le même thread en 1 s (ou 256 contentions) pour l'activer, et si le cache
  est actif avec un autre chunk que celui du vtab, le `n=72` peut ne pas reprendre le bloc
  (même effet que la variante magazine).
- Le thread qui libère le vtab et celui qui rouvre la copie sont le même (chemin
  séquentiel de `_sqlite3_db_copy_compact`) : non mesuré sur appareil.
- `sizeof(Btree)=72` mesuré en 3.54.0 (labo) ; le binaire Apple 27.3 n'a pas été désassemblé
  jusqu'à la constante d'allocation de `Btree` (hypothèse : même source/struct).
- BackupAgent2 sans `OS_SECURITY_CONFIG_HARDENED_HEAP` (pas de pages de garde) : hérité
  d'`allocator-273`, non vérifié ici ; les gardes sont entre chunks de toute façon.

**Échecs / pièges**
- `tools/sim_xg mk` peut imprimer des erreurs de schéma pour les modes `pragma`/`drop`
  (comportement attendu du harnais, pas utilisé ici).
- Premier lancement de `run_all.sh` : `env "" sim_xg …` renvoie 127 (commande vide) ;
  corrigé (appel direct de `sim_xg freevt`), rejeu final exit 0.
- `check_apple.py` : `x1` est suivi par propagation `adrp/add` ; les cibles des appels
  internes 0x19e7ac1e4 / 0x19e83206c / 0x19e80c784 ne sont pas nommées par les symboles
  exportés (seuls `sqlite3_exec`, `sqlite3_open_v2`, `sqlite3_close` le sont).
- Aucune variante n'a été testée sur un iPhone (directive `d367d03`).

**Limites**
- Le labo exécute SQLite 3.54.0 + modèle, pas le dylib Apple ; seul le layout/les appels
  Apple sont statiques.
- Le modèle mono-thread et sans cache thread réel reste une approximation ; les variantes
  FIFO/magazine sont des contre-factuels de sensibilité, pas des descriptions de XZone.
- La branche `main` de libmalloc peut différer de `libmalloc-886.60.6` sur des détails non
  vérifiés dans le binaire ; les constantes et chaînes clés sont recoupées.

---

## 7. Reproduction et fichiers

```sh
cd Nobreak/agents/xzone-geo
sh run_all.sh          # build + sources + statique 27.3 + 8 variantes + freevt + bt + checks
# exit 0 (77 ok dans logs/checks.txt, 14 ok check_sources, 25 ok check_apple)
# détail :
sh build.sh
/tmp/nb-ios-venv/bin/python tools/check_sources.py
LIBSQLITE=/tmp/nb/ios/libsqlite3.dylib MALLOC=/tmp/xzone-geo/out/libsystem_malloc.dylib \
  /tmp/nb-ios-venv/bin/python tools/check_apple.py
W=/tmp/xzone-geo/work
$W/sim_xg mk $W/run/x.db plain
$W/sim_xg run $W/run/x.db $W/run/x_out.db prag
NB_XZ_FIFO=1 $W/sim_xg run $W/run/x.db $W/run/x_out.db prag
NB_XZ_MAG=8 $W/sim_xg run $W/run/x.db $W/run/x_out.db prag
$W/sim_xg freevt
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | construit `sim_xg` (amalgame 3.54.0 patché XZone+traces + `xz_arena.c` variantes) |
| `run_all.sh` | rejeu complet (exit 0) |
| `tools/sim_xg.c` | pilote labo (copie de `sim_fc.c` : `mk`, `run`, `freevt`, `probe`) |
| `tools/xz_arena.c`, `tools/xz_sim.h` | modèle XZone + variantes (`NB_XZ_FIFO`, `NB_XZ_MAG`, `NB_XZ_ZERO_OFF`) |
| `tools/patch_sim_xz.py`, `tools/patch_trace_fc.py`, `tools/flags.txt` | patch SQLite 3.54.0 + traces `FC` |
| `tools/check_sources.py` | vérifie les 14 faits de `data/libmalloc_excerpts.txt` |
| `tools/check_apple.py` | vérifie 25 faits dans `libsqlite3` et `libsystem_malloc` 27.3 |
| `tools/checks.py` | 77 vérifications des logs labo |
| `data/libmalloc_excerpts.txt` | extraits libmalloc + SHA-256 (11,8 Ko) |
| `logs/run_all.txt`, `logs/check_sources.txt`, `logs/check_apple.txt`, `logs/checks.txt` | sorties du rejeu |
| `logs/lab_*.txt` (8), `logs/freevt_*.txt` (3), `logs/bt_base.txt` | logs labo |

Non versionné (`/tmp/xzone-geo/` : `src/` sources libmalloc, `out/libsystem_malloc.dylib`,
`work/` amalgame+binaire+bases, `dis_*.py` sondes).
