# allocator-273 — allocateur iOS 27.3 : XZone, classes de taille et voisin d'un tampon FTS5

Sous-agent « allocator-273 », 2026-12-23. Périmètre : `Nobreak/agents/allocator-273/` et
`/tmp/allocator-273/`. Aucun autre fichier du dépôt modifié, aucun commit/push, aucun appareil.

**Statut : analyse statique du vrai `libsystem_malloc.dylib` d'iOS 27.3 (24C69), recoupée avec les
sources publiques Apple (`libmalloc`, branche `main`, consultées le 23/12/2026). Aucune exécution
sur iPhone, aucune trace dynamique du tas de `BackupAgent2`.**

---

## 0. Réponse courte

1. **`BackupAgent2` utilise XZone malloc** (et non la « scalable/magazine zone ») sur iOS 27.3 :
   le `default zone` du processus est la XZone `initial_xzone_zone`, créée par
   `_xzm_main_malloc_zone_create` (raison « default »). La nano zone n'est **pas** créée comme
   zone par défaut (elle ne l'est que si `MallocNanoOnXzone=1`, variable de développement absente
   du plist de launchd de `BackupAgent2`).
2. **Aucune marge d'arrondi pour les tailles de `out` (CVE-2026-154740)** : `sqlite3MemMalloc`
   appelle `malloc_type_zone_malloc(default_zone, nByte, 0x1898841e)` **sans en-tête +8**, et
   XZone arrondit `nSpace` (puissance de 2 : 64, 128, …, 32768) sur un bac **exact** de la table
   `__xzm_bin_sizes_step2` ; au-delà de 32768, l'arrondi se fait au multiple de 16 Kio (page), ce
   qui est encore exact pour 65536, 131072… **La marge après le bloc est donc 0 octet** pour tous
   les `nSpace` de `sqlite3Fts5BufferSize`.
3. **Conséquence** : le `memcpy` hors bornes de CVE-2026-154740 touche immédiatement le **bloc
   voisin** dans le même chunk XZone (ou la tranche de 16 Kio suivante pour les gros blocs), et
   non une marge de 16 376 octets comme le concluait `agents/heap-prim/RAPPORT.md` §6 (qui
   supposait à tort `nSpace+8` et l'arrondi « large » 16 Kio → 32 Kio).
   - `nSpace = 16384` : bloc de **16 384 o** dans un chunk « small » de **64 Kio** (4 blocs
     contigus) ; les 52 octets hors tampon du PoC (272 o de `memcpy` à partir de l'offset 16164,
     + 8 zéros) tombent dans les **60 premiers octets du bloc de 16 Kio suivant**.
   - `nSpace = 32768` : bloc de 32 768 o, chunk de 64 Kio (2 blocs) ; 270 + 8 octets dans le bloc
     suivant.
   - `nSpace = 65536` / `131072` : « large chunk » (4 / 8 tranches de 16 Kio) dans un segment de
     4 Mio ; 707 / 1580 + 8 octets dans la tranche de 16 Kio suivante.
4. **Petites tailles (≤ 4096, chunks « tiny » de 16 Kio)** : les blocs **libres** contiennent des
   métadonnées *inline* (cookie `zone->xzz_freelist_cookie ^ adresse` + lien signé PAC) ; écrire
   dans un bloc libre voisin fait **avorter** le processus au prochain pop (« corrupt tiny
   freelist »). Les chunks « small » (8192, 16384, 32768) n'ont **pas** de métadonnées inline :
   l'état libre/occupé est une bitmap hors bande (`xzc_free`, `xzc_used`), donc écrire dans un
   bloc voisin libre n'est pas détecté par l'allocateur ; écrire dans un bloc voisin alloué
   corrompt ses données utilisateur (pas de cookie).
5. **Incertitude restante** : l'état d'exécution du tas de `BackupAgent2` (chunk neuf ou partagé,
   index du bloc de `out`, ce qui occupe le bloc voisin) n'est pas observable statiquement. Les
   pages de garde XZone (entre chunks seulement) dépendent de `os_security_config_get()`
   (`OS_SECURITY_CONFIG_HARDENED_HEAP`) et d'un feature flag ; elles ne changent pas le voisinage
   *à l'intérieur* d'un chunk.

---

## 1. Binaire extrait et vérifié

Extraction sans télécharger l'IPSW (lecture par ranges HTTP, ~4 s), script
`extract_libsystem_malloc.sh` :

```sh
/tmp/ios-sqlite/bin/ipsw dyld extract \
  "https://updates.cdn-apple.com/2026FallFCS/a78b8702-7658-49ec-a510-29b8e47ba505/iPhone14,2_27.3_24C69_Restore.ipsw" \
  /usr/lib/system/libsystem_malloc.dylib --arch arm64e -o /tmp/allocator-273/out
```

| Version | Taille | SHA-256 | Version interne |
| --- | --- | --- | --- |
| 27.3 (24C69) | 516 096 o | `94db2418889c9f7f81bc31d0f9d7af590caf4ccf840d95c36392529a732c91fd` | `libmalloc-886.60.6` |
| 27.3.1 (24C101) | 516 096 o | identique octet pour octet | `libmalloc-886.60.6` |
| 27.4 bêta 1 (24D5036h) | 516 096 o | `bd5cadcb0fb4e9cdf99bb6583eb539eb61dc2d88ffa6ee3b35565f0e6d848749` | `libmalloc-886.80.3` (non analysé) |

Binaire : Mach-O arm64e (PAC00), UUID `e9357dd8-733c-f034-8a43-998a5ada6467`, 1 432 symboles.
Sections : `__text` VA `0x180548c98`, `__const` `0x18058be90`, `__cstring` `0x18058c4a4`,
`__const` (pointeurs chainés) `0x1e015f2a0`, `__data`/`__bss`/`__common` `0x1eaf64020` et
`0x1eddf6728`.

Adresses et globales utilisées dans ce rapport (toutes dans `libsystem_malloc.dylib`) :

| Élément | Adresse |
| --- | --- |
| `_malloc_type_zone_malloc` | `0x18054a57c` |
| `_xzm_malloc_zone_malloc_type_malloc_pac` → `__xzm_malloc_pac` | `0x18054c8a0` → `0x1805626d0` |
| `__xzm_malloc_large_huge` | `0x18054f108` |
| `_xzm_xzone_malloc_small` | `0x18054e610` |
| `_xzm_xzone_malloc_tiny` (via `_xzm_xzone_malloc_freelist`) | `0x180549094` |
| `_xzm_good_size` | `0x1805495ec` |
| `__xzm_xzone_small_chunk_alloc` | `0x180562e84` |
| `__xzm_xzone_fresh_chunk_init` | `0x18055040c` |
| `__xzm_xzone_alloc_from_chunk` (inline) | dans `_xzm_xzone_malloc_small` |
| `_xzm_main_malloc_zone_create` | `0x180553910` |
| `_malloc_config_from_input` | `0x180553080` |
| `_malloc_default_zone` | `0x180552ad0` (lit `[0x1eaf64028]`) |
| `___malloc_init` | `0x1805520a4` |
| `___malloc_init.cold.28` / `.cold.29` | `0x180567b18` / `0x180568808` |
| `__xzm_bin_sizes_step2` (table de 40 u64) | `0x18058c0d0` |
| `_malloc_zones` (table des zones, `malloc_zones[0]`) | `0x1eddf6750` |
| `_initial_xzone_zone` | `0x1eddf69b8` |
| `_malloc_internal_security_policy` | `0x1eddf69b4` |
| `_malloc_engaged_nano` | `0x1eddf69a4` |
| `_malloc_process_identity` | `0x1eaf6636c` |
| Table des noms de processus (97 entrées × 16 o) | `0x1e015f498` |
| `__xzm_process_configs` (table d'index `identity`) | `0x1e015f2b8` |

Désassemblages complets : `disasm/` (générés avec `tools/macho_disasm.py`).

---

## 2. Pourquoi la zone par défaut de `BackupAgent2` est XZone

### 2.1 Chemin d'appel de `malloc_zone_malloc`

`sqlite3MemMalloc` (binaire `libsqlite3.dylib` 27.3, cf. `agents/ios-sqlite/RAPPORT.md`) appelle
`malloc_type_zone_malloc(zone, nByte, 0x1898841e)` avec
`zone = _sqliteZone_ = malloc_default_zone()` (car `hw.ncpu > 1`).

- `_malloc_type_zone_malloc` (`disasm/malloc_type_zone_malloc.txt`) : si le chemin rapide est
  actif (`_malloc_logger == 0`, `_malloc_slowpath` bit 0 == 0, taille ≤ `_malloc_absolute_max_size`),
  et si `zone == [0x1eaf64028]` (default zone), il remplace `x0` par `*[0x1eddf6750]`
  (= `malloc_zones[0]`) puis appelle `zone->malloc` (`braa` via `[x0+0xa0]`). Le résultat est le
  même : `malloc_zones[0]` est la zone enregistrée `make_default=true`.
- Le chemin lent (`__malloc_type_zone_malloc_outlined`, `_malloc_zone_malloc`,
  `_malloc_zone_calloc`, etc.) passe aussi par `malloc_zones[0]` / `zone->malloc`.

### 2.2 Création de la zone par défaut dans `___malloc_init`

Extrait de `disasm/malloc_init_default_zone.txt` (`___malloc_init` + cold.28 + cold.29) :

```text
0x1805526c8: bl   _malloc_config_from_input
0x1805526d0: ldrb w8, [x23, #0x7a1]        ; rapport de config éventuel
0x180552700: cbz  w21, 0x18055270c
0x180552708: str  w21, [0x1eaf66000, #0x36c]  ; _malloc_process_identity = low32(config)
0x18055270c: tbz  x21, #0x20, 0x180552720     ; bit 32 = Enable Xzone Malloc
0x18055271c: bl   ___malloc_init.cold.28
...
cold.28 (0x180567b18):
0x180567b3c: bl   _mvm_guarded_range_init
0x180567b98: bl   _xzm_main_malloc_zone_create
0x180567ba0: str  x0, [0x1eddf69b8]           ; initial_xzone_zone = zone
0x180567bac: bl   _malloc_set_zone_name(zone, "DefaultMallocZone")
0x180567bb8: bl   _malloc_zone_register_while_locked(zone, 1)  ; make_default = true
...
0x180552720: ldr  x8, [0x1eddf69b8]           ; initial_xzone_zone
0x180552728: cbz  x8, 0x180552734
0x18055272c: lsr  x9, x21, #0x28              ; bit 40 = Enable Nano On Xzone
0x180552730: tbz  w9, #0, 0x180552740         ; si 0 -> PAS de zone nano, on continue
0x180552734: cmp  x8, #0; cset w0, eq; bl ___malloc_init.cold.29
```

`cold.29` (`0x180568808`) est le seul chemin qui appelle `_create_scalable_zone`
(`0x180568834`) et `_nanov2_create_zone` (`0x1805688b4`). Il n'est pris que si
`initial_xzone_zone == NULL` (XZone désactivée → scalable zone + nano) ou si le bit 40
(nano-on-Xzone) est posé.

La source publique `malloc.c` (`___malloc_init`, lignes ~1273–1345) dit exactement la même chose :

```c
if (malloc_config_result.mcr_enable_xzone_malloc) {
    initial_xzone_zone = xzm_main_malloc_zone_create(...);
    malloc_set_zone_name(initial_xzone_zone, DEFAULT_MALLOC_ZONE_STRING);
    malloc_zone_register_while_locked(initial_xzone_zone, /*make_default=*/true);
}
if (!initial_xzone_zone || malloc_config_result.mcr_enable_nano_on_xzone) {
    ...
    initial_nano_zone = nanov2_create_zone(helper_zone, ...);
    if (initial_nano_zone) { ... make_default ... }
}
```

Donc, XZone activée + `nano_on_xzone` à faux ⇒ **ni zone nano, ni scalable zone par défaut** :
`malloc_zones[0]` = `initial_xzone_zone` (nom « DefaultMallocZone »).

### 2.3 Décision de `malloc_config_from_input` pour `BackupAgent2`

`_malloc_config_from_input` (`disasm/malloc_config_from_input.txt`, source `malloc_config.c`)
renvoie un entier empaqueté : bits 0–31 = identité du processus, bit 32 = `Enable Xzone Malloc`,
bit 40 = `Enable Nano On Xzone`, et un pointeur de chaîne « raison ».

- **Identité** : la table des noms (lue à `0x1e015f498`, 97 entrées) contient launchd, logd,
  notifyd, media*, MessagesBlastDoor/IDSBlastDoor, QuickLook*, Safari/WebKit, callservicesd,
  maild, mDNSResponder, wifid, etc. **`BackupAgent2` n'y figure pas**. Repli (code à
  `0x18055311c` / source `malloc_config.c:199`) :
  - `MALLOC_PROCESS_NONE` (0), ou
  - `MALLOC_PROCESS_HARDENED_HEAP_CONFIG` (46) si `mci_os_security_config &
    OS_SECURITY_CONFIG_HARDENED_HEAP` (bit issu de `os_security_config_get()` de XNU).
- **XZone** : source `_malloc_should_enable_xzone` (`malloc_config.c:272-360`) : LP64 (oui),
  pas de `MallocSecureAllocator` dans l'environnement, pas MTE, plateforme ≠ bridgeOS/tvOS,
  pas Intel, identité ni dans `_malloc_process_identity_disables_xzone_malloc` (AegirPoster 47,
  CollectionsPoster 48, backboardd 49 [watch], ClockFace 50, VTEncoderXPCService 56 — masque
  `0x20f` vérifié dans le binaire à `0x1805532b0`) ni dans la liste « feature flag » → **`true`,
  raison « default »**. Ni 0 ni 46 n'est dans la liste des 5 processus désactivés.
- **Nano-on-Xzone** : `_malloc_should_enable_nano_on_xzone` ne lit que la variable de
  développement `MallocNanoOnXzone` (`malloc_internal_security_policy` requis) et renvoie
  `false` par défaut. Le plist launchd de `BackupAgent2`
  (`lab/plists/24C69__iPhone14,2/System/Library/LaunchDaemons/com.apple.mobilebackup2.plist`) ne
  contient que `EnvironmentVariables = { LLVM_PROFILE_FILE = $(CODE_COVERAGE_PATH) }` : aucune
  variable `Malloc*`. `backupd` (sauvegarde iCloud) n'a pas été vérifié de la même façon, mais
  c'est le même `libsystem_malloc` et la même décision par défaut.

**Conclusion § 2 : `malloc_type_zone_malloc(default_zone, n, …)` dans `BackupAgent2` aboutit à
`__xzm_malloc_pac` (XZone).** Le `type_id` `0x1898841e` (« malloc ») sert au calcul de l'index
de xzone (bucket de type) mais ne change ni la taille de bloc ni le type de chunk.

---

## 3. Classes de taille XZone (extraites du binaire)

`_xzm_good_size(zone, size)` (`0x1805495ec`, `disasm/xzm_good_size.txt`) :

- `size > 0x8000` (32 768) : arrondi au multiple de `0x4000` (16 Kio) supérieur ou égal
  (`(size & ~0x3fff) + 0x4000`, ou `size` si déjà multiple).
- `size ≤ 0x8000` : index dans `__xzm_bin_sizes_step2` (`0x18058c0d0`, 40 `u64`), table lue et
  vérifiée dans le binaire :

```text
16 32 48 64 80 96 112 128 160 192 224 256 320 384 448 512 640 768 896 1024
1280 1536 1792 2048 2560 3072 3584 4096 5120 6144 7168 8192 10240 12288
14336 16384 20480 24576 28672 32768
```

- Pour `size ≤ 128` : index = `(size >> 4) - (size % 16 == 0)` ; pour `129…32768` avec « step »
  = 2 (iOS ; `XZM_DYNAMIC_STEP=0`) : index = `-20 + 4*floor(log2(size-1)) + 2 bits de mantisse`.
  `tools/xzm_sizes.py` réimplémente la fonction et vérifie l'égalité avec « plus petit bac ≥
  size » pour tout `1…32768`.

Demandes exactes de `Fts5Buffer` (`sqlite3Fts5BufferSize` : `nSpace` = puissance de 2 ≥ 64) :

| `nSpace` | Bloc XZone | Classe | Chunk | Capacité | Marge après le bloc | Suite immédiate |
| ---: | ---: | --- | --- | ---: | ---: | --- |
| 64 | 64 | tiny | 16 Kio | 256 | **0** | bloc suivant du même chunk (+64) |
| 128 | 128 | tiny | 16 Kio | 128 | **0** | +128 |
| 256 | 256 | tiny | 16 Kio | 64 | **0** | +256 |
| 512 | 512 | tiny | 16 Kio | 32 | **0** | +512 |
| 1024 | 1024 | tiny | 16 Kio | 16 | **0** | +1024 |
| 2048 | 2048 | tiny | 16 Kio | 8 | **0** | +2048 |
| 4096 | 4096 | tiny | 16 Kio | 4 | **0** | +4096 |
| 8192 | 8192 | small | 64 Kio | 8 | **0** | +8192 |
| **16384** | **16384** | **small** | **64 Kio** | **4** | **0** | **+16384 (bloc suivant)** |
| 32768 | 32768 | small | 64 Kio | 2 | **0** | +32768 |
| 65536 | 65536 | large | 4 Mio (segment) | — (4 tranches) | **0** | tranche de 16 Kio suivante |
| 131072 | 131072 | large | 4 Mio (segment) | — (8 tranches) | **0** | tranche de 16 Kio suivante |

Remarque : pour une demande **non** alignée sur un bac (ex. `pData = 16464` → bac 20480,
marge 4016), une marge existe. Ce n'est pas le cas de `out` : `nSpace` est toujours une puissance
de 2, donc toujours un bac exact (≤ 32768) ou un multiple exact de 16 Kio (> 32768).

Vérification binaire du dispatch (`__xzm_malloc_pac`, `disasm/xzm_malloc_pac.txt`) :
`cmp x1,#0x8000; b.hi __xzm_malloc_large_huge` ; puis `cmp x1,#0x1000; b.hi` →
`__xzm_xzone_malloc_small` (ou `_small_freelist` si `zone->xzz_small_freelist_enabled`,
`[zone+0x10a] == 1`) ; sinon `__xzm_xzone_malloc_tiny`.

`xzz_small_freelist_enabled` : `false` par défaut sur iOS (source `xzone_malloc.c:8623` : affecté
seulement `#if TARGET_OS_OSX`, ou variable de développement `MallocXzoneSmallFreelist`). Donc
`BackupAgent2` utilise les chunks « small » normaux (64 Kio + bitmap `xzc_free`), pas les
« small_freelist » (128 Kio + métadonnées inline).

---

## 4. Disposition des chunks et voisinage d'un bloc

Source publique : `xzone_malloc.h` / `xzone_malloc.c` / `xzone_inline_internal.h`
(`apple-oss-distributions/libmalloc`, `main`, consultés le 23/12/2026 ; les constantes et la
table de bacs ont été recoupées avec le binaire 886.60.6).

### 4.1 Métadonnées hors bande

Les segments XZone sont des zones de données de 4 Mio (normal) ou 16 Mio (multi) ; les
métadonnées (`xzm_segment_s` et son tableau `xzs_slices[]` de `xzm_slice_s`, ~56 o par tranche de
16 Kio) vivent dans un **metapool séparé** (`xzm_metapool_alloc`,
`xzone_segment.c:2535-2554`). Le pointeur utilisateur d'un chunk est
`_xzm_chunk_start` = `_xzm_slice_start` = début de la zone de données + index de tranche ×
16 Kio : **aucun en-tête n'est placé dans la zone de données**, ni avant ni après les blocs.

### 4.2 Chunks « tiny » (`bloc ≤ 4096`) : 16 Kio, 1 tranche

- Taille de chunk `XZM_TINY_CHUNK_SIZE = 16 Kio`, capacité `16384 / block_size` (256 blocs pour
  64 o, 4 blocs pour 4096 o).
- Blocs contigus à partir du début du chunk : `bloc i` à `start + i * block_size`.
- Blocs libres : **métadonnées inline dans le bloc** (`struct xzm_block_inline_meta_s` :
  `uint64_t xzb_cookie` = `zone->xzz_freelist_cookie ^ adresse_du_bloc` ; puis
  `xzm_block_linkage_u` 64 bits avec offset/séquence et lien **signé PAC**
  `ptrauth_sign_unauthenticated(..., ptrauth_key_process_dependent_data,
  discriminator(cur_block, "xzb_linkage"))`). Liste libre chaînée par `xca_alloc_head`.
- À l'allocation d'un bloc tiny : `*block = {0}` (les **16 premiers octets** du bloc sont mis à
  zéro, y compris cookie/lien).
- À la libération : `bzero(block, block_size)` si `block_size ≤ 1024`, puis écriture du cookie et
  du lien signé.
- Au pop suivant : vérification du cookie et du lien ; toute altération déclenche
  `xzm_client_abort_with_reason("corrupt tiny freelist - cookie/linkage, client likely has a
  buffer overflow or use-after-free bug")`.
- `BackupAgent2` n'est pas dans la liste des processus « security critical » (identité 0, ou 46
  `HARDENED_HEAP_CONFIG`, qui est classée « max perf ») ; les chunks tiny ne sont pas
  « sequestered » avec pages de garde sauf si `guard_pages` est actif (voir § 4.5).

### 4.3 Chunks « small » (`4096 < bloc ≤ 32768`) : 64 Kio, 4 tranches

- `XZM_SMALL_CHUNK_SIZE = 64 Kio` = 4 tranches de 16 Kio. Vérifié dans le binaire :
  `__xzm_xzone_small_chunk_alloc` (`0x180562e84`, `disasm/xzm_small_chunk_alloc.txt`) appelle
  `_xzm_segment_group_alloc_chunk(sg, kind=5 /* XZM_SLICE_KIND_SMALL_CHUNK */,
  guard=&xz->xz_guard_config, slice_count=4, …)` (`w3 = 4` à `0x180562f04`).
- Capacité = `65536 / block_size` (16 384 → **4 blocs** ; 8192 → 8 ; 32768 → 2 ; pour les bacs
  non diviseurs, ex. 5120 → 12 blocs + reste partiel en fin de chunk, cf.
  `_xzm_xzone_slice_free_mask`).
- Blocs contigus à partir du début du chunk. État **hors bande** dans `xzm_slice_s` (vue
  `SMALL_CHUNK`) : `xzc_free` (bitmap 32 bits des blocs libres), `xzc_used`, verrou,
  `xzc_alloc_idx`.
- Choix du bloc (`_xzm_xzone_alloc_from_chunk`, `xzone_malloc.c:3800-3850`) : si le chunk est
  vide (neuf) ou si `block_size % 16384 == 0`, `block_index = ffs(xzc_free) - 1` → **bloc 0 en
  premier**, puis blocs suivants en ordre croissant tant que le chunk se remplit. Sinon il
  choisit la tranche « la plus sale » (partial slice) — cas des blocs non multiples de 16 Kio.
- **Pas de métadonnées inline dans les blocs** (ni libres ni alloués) : un bloc libre n'a ni
  cookie ni lien à corrompre. `_xzm_xzone_free_to_chunk` se contente de
  `chunk->xzc_free |= 1u << index; chunk->xzc_used--` (`xzone_malloc.c:4653-4660`).
- `sqlite3Fts5BufferSize` appelle `malloc` (pas `calloc`) : le contenu d'un bloc réutilisé n'est
  pas remis à zéro (sauf options clear/zero-on-free, non applicables ici).

### 4.4 Gros blocs (`> 32768`) : « large chunk » dans un segment de 4 Mio

- `_xzm_malloc_large_huge` (`xzone_malloc.c:1199` / binaire `0x18054f108`) :
  `rounded_size = roundup(size, 16384)` ; `kind = XZM_SLICE_KIND_LARGE_CHUNK` si
  `rounded_size ≤ 2 Mio` et si `zone->xzz_gzones == NULL` (guard objects désactivés) ; le chunk
  est alloué par `xzm_segment_group_alloc_chunk(..., guard_config=NULL, slice_count=size/16384,
  ...)` dans un segment normal de 4 Mio via la file de spans.
- Pointeur utilisateur = `_xzm_multi_chunk_start_ptr` = début du chunk = tranche alignée 16 Kio.
- `131072` → 8 tranches contiguës ; `65536` → 4 tranches. Les tranches voisines dans le même
  segment sont soit un autre chunk alloué (autre gros bloc), soit un span libre (souvent
  `madvise`/reclaim), soit une page de garde (guard objects, si activés).

### 4.5 Pages de garde

`_xzm_initialize_guard_config` (`xzone_malloc.c:7395`) : `XZM_GUARD_TYPE_PAGE` seulement si
`guard_page_config->xgpc_enabled && sequestered && block_size ≤ 32768`. Les gardes sont placées
**entre les chunks** (description dans la source : « Guards are placed in between chunks ») ;
`xzm_segment_group_alloc_chunk` reçoit `&xz->xz_guard_config` pour tiny/small. Les guard objects
pour les gros blocs (`XZM_GUARD_TYPE_OBJECT`, `xzz_gzones`) ne sont activés que par
`security_critical`/feature flag `SecureAllocator_GuardObjects` + bit
`OS_SECURITY_CONFIG_GUARD_OBJECTS` (source `xzone_malloc.c:8628-8645`).

Pour `BackupAgent2` : `_malloc_should_enable_xzone` donne l'identité 0 ou 46. Seul
`MALLOC_PROCESS_HARDENED_HEAP_CONFIG` (46) est « security critical max perf » ; dans ce cas
`guard_pages = true` par défaut (source `xzone_malloc.c:8649`). Un feature flag peut aussi
activer les guard objects. **Cela ne change pas le voisinage à l'intérieur d'un chunk** ; seule
une écriture qui dépasse la fin du chunk (dernier bloc) rencontrerait une page de garde au lieu
du chunk suivant.

### 4.6 Cache par thread

`thread_caching = true` si `nano_config` (`_malloc_engaged_nano == NANO_V2`, source
`xzone_malloc.c:8120-8145`) ; il s'applique aux libérations (listes par thread) et ne change ni
la taille des blocs ni leur disposition. Sans objet pour le bloc `out` fraîchement alloué.

---

## 5. Effet concret d'une écriture de X octets hors du bloc

| `nSpace` (bloc) | Voisin immédiat | X = 52…1581 (PoC/variantes) | Détection |
| ---: | --- | --- | --- |
| 64…4096 (tiny) | bloc suivant du chunk 16 Kio (même bac), ou tranche suivante si dernier bloc | si voisin **libre** : cookie + lien PAC écrasés → `abort` au prochain pop de ce bloc (« corrupt tiny freelist ») ; si voisin **alloué** : 16 premiers octets (mis à zéro à l'alloc) puis données utilisateur écrasés ; si dernier bloc : chunk/tranche suivant(e) | cookie/lien uniquement pour les blocs libres tiny |
| 8192, 16384, 32768 (small) | bloc suivant du chunk 64 Kio (`+8192`, `+16384`, `+32768`), ou tranche suivante si dernier bloc | si voisin **libre** : écriture dans des données sans métadonnées (bitmap hors bande) → **aucune détection** ; le bloc sera distribué plus tard avec ce contenu ; si voisin **alloué** : ses X premiers octets sont écrasés ; si dernier bloc : chunk/tranche suivant(e) | aucune pour un voisin libre small |
| 65536, 131072 (large) | tranche(s) de 16 Kio suivante(s) dans le segment 4 Mio | écriture dans le span voisin : données d'un autre gros bloc, ou span libre (madvise possible), ou garde si guard objects | aucune (pas de métadonnées dans la zone de données) |

Cas de `CVE-2026-154740` mesuré par `agents/heap-prim` (rappel : `memcpy` de 272 o commençant à
`out.n = 16164` pour `nSpace = 16384`) :

- **`nSpace = 16384`** : `out` est un bloc de 16 Kio dans un chunk small de 64 Kio (4 blocs).
  `16164 + 272 = 16436` → **52 octets** hors du bloc (contrôlés : position-list de 270 o de la
  base), puis `memset(&out.p[out.n], 0, 8)` → 8 zéros, soit **60 octets** écrits dans le bloc
  voisin (offsets `+16384 .. +16443`). Si `out` est le bloc 0 d'un chunk neuf (cas attendu d'un
  tirage `ffs(xzc_free)` sur chunk vide), le bloc 1 est **libre** : l'écriture ne touche aucune
  métadonnée et n'est pas détectée ; il faudra qu'un objet utile soit déjà alloué en bloc 1
  (ou que le bloc 1 soit ensuite alloué à un objet dont les 60 premiers octets comptent).
- **`nSpace = 32768`** : chunk small de 64 Kio à 2 blocs ; 270 + 8 octets dans le bloc 1.
- **`nSpace = 65536` / `131072`** : large chunk (4 / 8 tranches) ; 707 + 8 / 1580 + 8 octets dans
  la ou les tranches suivantes (une seule tranche de 16 Kio pour 1588 octets).
- Le tampon `pData` alloué après la fusion vaut `16 + s.doclist.n + 8 = 16464` → bac XZone
  **20480** (marge 4016), pas le bac 16384 : il n'est pas adjacent à `out`.

---

## 6. Correction de `agents/heap-prim/RAPPORT.md` §6–§7

`heap-prim` avait compilé SQLite sur Linux sans `SQLITE_SYSTEM_MALLOC`/`SQLITE_MALLOCSIZE` ; son
trace montre `malloc_zone_malloc(zone, 16392)` (en-tête SQLite de 8 o) et son banc `sim_ios.c`
applique `nSpace + 8` :

- `nSpace = 16384` → il modélisait `malloc(16392)` arrondi au « large » 16 Kio → **32 768**
  (marge 16 376), d'où « le débordement reste dans la marge ».
- Or le binaire Apple (`agents/ios-sqlite/RAPPORT.md` §2.4, revérifié ici) compile SQLite avec
  `SQLITE_MALLOCSIZE` (méthode `size` de la zone) : `sqlite3MemMalloc(nByte)` appelle
  `SQLITE_MALLOC(nByte)` **directement**, sans +8 ni en-tête. `out` est donc un bloc XZone de
  **16 384 o exactement** (bac 0x4000), pas 16 392.
- Dans XZone, `16 384` n'est pas un « large block » arrondi à 32 Kio : c'est un bloc **small**
  de 16 384 o dans un chunk de 64 Kio (capacité 4), avec **zéro marge**. Idem pour 8192 (chunk
  small, 8 blocs), 32768 (chunk small, 2 blocs), 65536/131072 (large chunks, multiples exacts de
  16 Kio). Le `sim_ios.c` de heap-prim doit être refait avec ces bacs exacts (et sans +8) ; ses
  conclusions « le débordement est absorbé » ne s'appliquent pas à iOS 27.3.

Ce qui reste valable de `heap-prim` : contenu contrôlé (position-list recopiée), portée réelle
52 o au PoC (et non 272), tailles réglables 52 → 1580 o, première erreur en branche merge pour
les grandes variantes.

---

## 7. Faits / hypothèses / incertitudes

### Faits (vérifiés dans le binaire 27.3)

- `libsystem_malloc.dylib` 27.3 = `libmalloc-886.60.6`, SHA-256 `94db2418…` ; identique en 27.3.1.
- `sqlite3MemMalloc` (libsqlite3 27.3) = `malloc_type_zone_malloc(default_zone, nByte, 0x1898841e)`
  sans +8 (`agents/ios-sqlite`).
- `___malloc_init` crée `initial_xzone_zone` et l'enregistre `make_default=true` quand le bit 32
  du résultat de `_malloc_config_from_input` est posé ; le seul appel à
  `_nanov2_create_zone`/`_create_scalable_zone` est dans `cold.29`, pris seulement si
  `initial_xzone_zone == NULL` ou bit 40 (nano-on-Xzone).
- La table des noms de `malloc_config_from_input` ne contient pas `BackupAgent2` ; les 5
  identités qui désactivent XZone (masque `0x20f` sur `identity-0x2f`) sont AegirPoster,
  CollectionsPoster, backboardd (watch), ClockFace, VTEncoderXPCService.
- Bacs XZone : table de 40 `u64` (16 … 32768) lue dans le binaire ; `> 32768` → multiple de
  16 Kio ; `_xzm_good_size` désassemblé et réimplémenté (`tools/xzm_sizes.py`).
- Chunk small = 64 Kio, 4 tranches (`slice_count=4` dans `__xzm_xzone_small_chunk_alloc`) ;
  chunk tiny = 16 Kio ; blocs contigus à partir du début du chunk ; métadonnées hors bande.
- Chunk small : bitmap libre `xzc_free` hors bande, bloc 0 d'abord (`ffs`), pas de cookie dans
  les blocs libres. Chunk tiny : cookie + lien PAC inline dans les blocs libres, 16 premiers
  octets mis à zéro à l'allocation.
- Pour `nSpace` puissance de 2, la marge XZone est 0 (64…32768 : bac exact ; 65536+ : page
  exacte).

### Hypothèses (non vérifiées dynamiquement)

- `BackupAgent2` n'a pas `OS_SECURITY_CONFIG_HARDENED_HEAP` (identité 0) sur un iPhone retail
  27.3 → `guard_pages=false`, pas de guard objects. Si ce bit est posé → identité 46
  (« security critical max perf »), `guard_pages=true` ; les gardes restent entre chunks, donc
  le voisin intra-chunk ne change pas.
- Le chunk du bac 16384 est neuf ou partagé au moment du `VACUUM` de `BackupAgent2` : non
  observable ici. Sur chunk neuf, `out` = bloc 0 et le bloc 1 est libre (aucune métadonnée).
- `xzz_small_freelist_enabled` est bien `false` pour `BackupAgent2` (défaut iOS ; seule variable
  de développement `MallocXzoneSmallFreelist` le changerait, absente du plist).
- La source `main` d'Apple (téléchargée) correspond à la version 886.60.6 pour tout ce qui est
  utilisé ici ; les constantes, tables, chaînes et la logique de configuration ont été
  recoupées dans le binaire 27.3, mais `main` peut être légèrement plus récent.

### Non fait / limites

- Aucune trace dynamique (pas d'appareil, pas d'émulateur arm64e) : on ne sait pas quel objet
  occupe le bloc voisin de `out` dans `BackupAgent2` au moment du débordement.
- Le routage par `type_id` (`0x1898841e`) vers les buckets de type XZone n'a pas été décodé en
  détail (index de xzone) ; il ne change pas la taille de bloc.
- `27.4b1` (`libmalloc-886.80.3`) extrait mais non analysé (hors cible).
- Le comportement de `backupd` (chemin iCloud) n'a pas été vérifié séparément ; même
  `libsystem_malloc`, même décision par défaut.

---

## 8. Fichiers et reproduction

```text
agents/allocator-273/
├── RAPPORT.md
├── extract_libsystem_malloc.sh        extraction 27.3 (+ SHA-256 attendu ; URLs 27.3.1/27.4b1 en commentaire)
├── tools/
│   ├── xzm_sizes.py                   relit la table de bacs dans le binaire, réimplémente _xzm_good_size, auto-test 1..32768
│   └── macho_disasm.py                dis/sym/mem/str pour Mach-O arm64e (lief + capstone)
└── disasm/
    ├── malloc_config_from_input.txt   0x180553080 (décision identité / XZone / nano)
    ├── malloc_type_zone_malloc.txt    0x18054a57c (chemin rapide, default zone)
    ├── malloc_default_zone.txt        0x180552ad0
    ├── malloc_init_default_zone.txt   ___malloc_init + cold.28 + cold.29
    ├── xzm_malloc_pac.txt             __xzm_malloc_pac 0x1805626d0 (tiny/small/large)
    ├── xzm_good_size.txt              _xzm_good_size 0x1805495ec
    ├── xzm_small_chunk_alloc.txt      __xzm_xzone_small_chunk_alloc 0x180562e84
    └── xzm_zone_malloc_trampoline.txt 0x18054c8a0
```

```sh
# 1) extraire le binaire (nécessite /tmp/ios-sqlite/bin/ipsw ; sinon voir agents/ios-sqlite/extract_libsqlite3.sh)
agents/allocator-273/extract_libsystem_malloc.sh /tmp/allocator-273/out

# 2) table des bacs + tailles (venv avec lief, ex. /tmp/ios-sqlite-venv)
/tmp/ios-sqlite-venv/bin/python agents/allocator-273/tools/xzm_sizes.py /tmp/allocator-273/out/libsystem_malloc.dylib

# 3) désassemblage
/tmp/ios-sqlite-venv/bin/python agents/allocator-273/tools/macho_disasm.py \
  /tmp/allocator-273/out/libsystem_malloc.dylib dis 0x1805495ec 0xb0
```

Sources publiques consultées le 23/12/2026 (non versionnées, dans `/tmp/allocator-273/libmalloc-src`) :
`apple-oss-distributions/libmalloc`, branche `main` : `src/malloc_config.c`, `src/malloc.c`,
`src/malloc_common.h`, `src/nanov2_malloc.c`, `src/nanov2_zone.h`, `src/nano_zone_common.h`,
`src/xzone_malloc/xzone_malloc.{c,h}`, `xzone_inline_internal.h`, `xzone_segment.c`.

---

## 9. Prochaines étapes proposées

1. **Modéliser les bacs XZone exacts dans le banc labo** (remplacer `sim_ios.c` de heap-prim) :
   bac exact pour chaque puissance de 2, chunk tiny/small, `malloc(16384)` = 16 Kio sans marge ;
   simuler aussi les allocations SQLite voisines (pages pager 16384/8192, `p1`, `pData`, autres
   `Fts5Buffer`) pour voir ce qui peut occuper le bloc voisin.
2. **Trouver l'objet voisin utile** (avec `neighbor-target` / `overflow-max`) :
   - bloc 16 Kio alloué du même xzone : page de cache pager 16 384 o (`page_size=16384`),
     autre `Fts5Buffer` de 16 Kio, tampon de fusion d'une autre table FTS5 ;
   - ou bloc voisin libre small (non détecté) réalloué ensuite à un objet dont les premiers
     octets (pointeur de données non signé, longueur, en-tête) comptent ;
   - pour les tailles ≤ 4096, noter que corrompre un bloc libre tiny = `abort` (cookie + PAC) ;
     viser un bloc **déjà alloué** (ou un chunk dont le bloc suivant est occupé).
3. **Vérifier le bit `OS_SECURITY_CONFIG_HARDENED_HEAP`** sur 27.3 (kernelcache/XNU) pour lever
   l'incertitude sur `guard_pages`.
4. Si un objet voisin est identifié : construire la base piégée correspondante et la tester
   d'abord sous le banc XZone, avant tout test appareil (un crash de `BackupAgent2` = sauvegarde
   échouée, pas de panic).
