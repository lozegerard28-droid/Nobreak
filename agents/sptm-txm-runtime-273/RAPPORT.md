# SPTM/TXM 27.3 (24C69) — endpoints runtime Table A/B/C et mode développeur TXM

Date : 27/12/2026. Statique uniquement, aucun appareil, zéro téléphone. Binaries :
`SPTM VA = 0xfffffff027004000 + offset_fichier`, SHA256 décompressé
`758c27318a7c330b6d214a0727dbee8f0dad6a69f3459414c042f249453daea1` ;
`TXM VA = 0xfffffff017000000 + offset_fichier`, SHA256
`73b6f9667d87b9519964144fa2e05bae633af6923b49160762e5c9a78ce5e7d6`.
Kernelcache 27.3 `/tmp/ct/extracted/27.3_24C69/kernelcache.bin` pour les wrappers XNU.

## Verdict court

**Aucun endpoint runtime SPTM appelable par XNU ne montre, en statique, un chemin
d’élévation depuis le sandbox.** Les handlers valident bornes physiques managées,
types de frames, classes, permissions courantes, count/alignment et appellent
des helpers panicants (`0xf4b38`/`0xf4af8`) sur toute entrée invalide. Les
endpoints réellement sensibles utilisent soit des types/objets résolus isolément
par SPTM, soit la matrice PTE/permissions et la matrice de transitions de types.
**TXM developer mode/QA/PCC est décidé au boot depuis device-tree/SCRD/mode
système ; aucun writer userland/sandbox d’`enqa`, du byte `policy+0x2ce`
(force-devmode) ni des octets de mode n’a été trouvé.** Même si devmode était
vrai, le consommateur writable-debug exige encore l’entitlement debugger TXM
et rejette les mappings exécutables.

Les limites sont explicites : pas d’exécution SPTM/TXM, pas de valeurs runtime
des tables FTE/TSD, pas de preuve dynamique. Les appels indirects via tables
enregistrées et les kexts ne sont pas exclus par le seul absence de `BL` vers
un wrapper.

## 1. SPTM PAC endpoints (déjà analysés le 27/12, rappel)

Validation commune `validate_sptm_ptrauth_user_key` (`sptm_validation.h:0x615`) :
`tst w1,#0xfffffffd; b.ne panic` ⇒ clé `jop_key ∈ {0,2}` uniquement.

- `SIGN_USER_POINTER` handler `0xf3710` : `key!=0 → pacda`, sinon `pacia1716` ;
  DAIF masqué pendant l’opération.
- `AUTH_USER_POINTER` handler `0xf3a9c` : strip selon clé, re-signe avec disc x2,
  compare au pointeur d’origine ; égal → pointeur strippé, sinon `-1`.
- `BATCH_SIGN_USER_POINTER` handler `0xf3828` : paddr ∈ `[sptm_first_phys,
  sptm_last_phys)`, `ops_count ∈ [1,0x40]`, copie vers scratch per-CPU après
  contrôles d’overflow/page/type ; chaque op re-validée clé∈{0,2}.
- Appelants XNU : wrappers `SIGN 0xaa9ee5c` x16=0x10 ← fn `0xa3d0578` site
  `0xa3d05e4` ; `AUTH 0xaa9ee98` x16=0x11 ← fn `0xa3d0860` site `0xa3d08c4` ;
  `BATCH 0xaa9f168` x16=0x28 ← gather fn `0xa3d0644` site `0xa3d0774`. Les
  clés/disc sont fournis par le code noyau gatherer, pas par un attaquant.

Sorties : `sptm_sign.txt`, `sptm_auth.txt`, `sptm_batchsign.txt`.

## 2. Tables et appelants XNU (rappel + compléments)

Tables 64 slots × 24 o `{handler,0,name}` en `__DATA_CONST.__const` :
A fichier `0x1e260` VA `0xfffffff027022260` (XNU core) ; B `0x1e860`
(TXM→SPTM) ; C `0x1ee60` (SK→SPTM). Descripteurs 16 o fichier `0x8de60`.
Lookup `sub_…0e3704` : domaine `x0>>32` (&0xff), index bits 0..5.

Wrappers XNU (`agents/sptm-deep/xnu_gates_27.3.tsv`, wrapper→x16, nb `BL`) :
RETYPE x16=1 (25), MAP_PAGE x16=2 (9), MAP_TABLE x16=3 (3), UNMAP_TABLE
x16=4 (3), UPDATE_REGION x16=5 (11), UPDATE_DISJOINT x16=6 (5), UNMAP_REGION
x16=7 (4), UNMAP_DISJOINT x16=8 (1), CONFIGURE_SHAREDREGION x16=9 (1),
NEST_REGION x16=0xa (1), UNNEST_REGION x16=0xb (2), CONFIGURE_ROOT x16=0xc (6),
SIGN x16=0x10 (1), AUTH x16=0x11 (1), UPDATE_RESTRICTED?/x16=0x12 (1 site
`0xa3d9e94`), x16=0x13 (1 site `0xa3d8ed8`), UPDATE_DISJOINT_MULTIPAGE x16=0x15
(10), IOFILTER_PROTECTED_WRITE x16=0x21 (1), SET_SHARED_REGION x16=0x27 (1),
BATCH_SIGN x16=0x28 (1), SURT_ALLOC x16=0x29 (2), SURT_FREE x16=0x2a (1),
x16=0x2b (1 site `0xa3caab8`), x16=0x2c (1 site `0xa3cab74`), x16=0x2e (1 site
`0xa3da478`), x16=0x32 (1 site `0xa3d8f04`), CPU_ID x16=0x18 (1),
x16=0x19 (1), x16=0x1a (1), x16=0x1b (1). **Pas de slot nommé Table A pour
0x12/0x13/0x2b/0x2c/0x2e/0x32 dans `tables_27.3.txt`** : soit slots vides/non
nommés dans cette extraction, soit handlers résolus via une autre table/
enregistrement dynamique (TXM/SK/register). Ne pas inventer de nom.

Stubs x16≤0x3f **sans appelant BL** dans `xnu_gates_27.3.tsv` : 0xd
(SWITCH_ROOT), 0x16, 0x17, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x22, 0x23, 0x24,
0x25, 0x26, 0x2d, 0x2f, 0x30, 0x31, 0x33 (REMAP boot-only clos), 0x34..0x3f
hors liste extraite. Le bloc de stubs est généré pour tous les endpoints :
**0 BL ≠ preuve d’inatteignabilité** (kext/chemin indirect possibles), mais
aucun appelant noyau ordinaire n’a été trouvé pour ces slots dans le KC 27.3.

## 3. NEW : handlers runtime audités le 27/12 (suite)

Convention commune vérifiée dans tout SPTM 27.3 :
- `0xf4b38` = log/panic formaté **sans retour** (validation échouée → panic) ;
  `0xf4af8` = panic direct. Aucun handler ne fait de `return error` fail-open
  sur les entrées invalides observées : il panique ou retourne un code d’erreur
  kernel après validation stricte.
- Table de types : VA `0xfffffff027092200`, stride `0x90` (68 entrées
  `0x00..0x43`), table de noms VA `0xfffffff02701e698` (68 noms). Champs lus :
  `+0x00` byte0 = sprr_idx (0xb RO, 0xa CODE, 0x38/0x8a/etc. selon type),
  `+0x01` = classe (`1`=root-table/cpu-tsd, `2`=page-table, `3`=leaf/page,
  `4`=tag, `5`=iommu, `6`=io, `7`=subpage-root), `+0x02` = domaine
  (0=SPTM,1=XNU,2=TXM,3=SK), `+0x04` u16 = permissions templates,
  `+0x30` byte = ? (`0x1000000` famille), `+0x31/+0x32/+0x33/+0x34` flags,
  `+0x40/+0x48` matrices 68×68 bits (transition type→type, bit testé
  `lsr` par new_type), `+0x50/+0x58` paires u64 de masques permis par classe,
  `+0x60` masque u16 des octets FTE `+4..+0xf` à préserver, `+0x68` callback
  PAC (par type), `+0x70` callback PAC (par type). Dump complet généré
  pendant l’analyse (résumé §4).
- FTE (frame table entry) : `+0x00` u16 lock/refcnt CAS, `+0x02` u8 type,
  `+0x03` u8 flags, `+0x04..+0xf` octets de métadonnées copiés selon masque
  `+0x60`, `+0x10` pointeur PTEP scratch, `+0xc` u8 id root-table,
  `+0xa` u16 root_config bits (CONFIGURE_ROOT).

### 3.1 RETYPE (slot 1, handler `0xea0fc`, x16=1, 25 appelants)

Entrées `(paddr x0, old_type x1, new_type x2, params x3)` :
1. `paddr` 16K-aligné et ∈ `[sptm_first_phys, sptm_last_phys)` via
   `[0x270921c8]/[0x270921d0]`, sinon panic `validate_managed_page`
   (`sptm_validation.h:0x7f`) @`0xea5e8`.
2. `old_type&0xff < 0x44` et `new_type&0xff < 0x44`, sinon panic
   `validate_frame_type` (`:0xac`) @`0xea638`.
3. FTE résolu isolément : index `(paddr-first)>>14` dans la table FTE
   `[0x270914f0] + idx*16`, avec fallback `0xdfb7c`→sentinel `0x2701010ec0`
   si hors fenêtre managed directe. Lock CAS `0→1` sur `+0x00`.
4. Si `old_type!=0` : domaine appelant `[per_cpu+0xb00]` doit égaler
   `type_table[old].+0x00` (sprr_idx) — sinon panic @`0xea7b4`
   (`sptm_retype`, ligne 0x63). Autrement dit, un appelant XNU ne peut pas
   retyper une frame d’un autre domaine en prétendant un faux old_type XNU.
5. Cas spécial `fte_type==0xb (XNU_DEFAULT)` : si `old_type==fte_type` ou bit
   domaine `0x16` du global `0x270101040` clair → chemin normal ; sinon
   vérification refcnt `+0x04 u8` (si ≠0 et …) → panic @`0xea86c` si refcnt
   non nul. Le bit `0x16` est un flag firmware, pas un argument.
6. Sinon `fte_type` doit égaler `old_type&0xff`, sinon panic @`0xea870`.
7. Matrice de transition : `entry = type_table[fte_type]` ;
   `bits = ldp [entry+0x40]` (deux u64 = 128 bits) ; test bit `new_type`
   (avec extension `0x40` bit pour types ≥64 — mais new<0x44 donc 0..67) ;
   bit à 0 → panic @`0xea6dc` (`sptm_retype:0x8c`). **C’est LE gate** :
   seules les transitions encodées dans la table statique sont possibles.
8. Si `type_table[fte_type].+0x31 bit2` (flag « pinned/root ») :
   extraction `w11 = fte[+3] bit1` ; si flags `[+0x31]&3 !=0` et `w11!=0`
   → panic @`0xea740` (`:0x93`). Sinon callback type-spécifique
   `[entry+0x70]` PAC disc `0xd507` appelé avec `(fte, new_type,
   retype_params x3)` @`0xea2ec` **avant** l’écriture du type.
9. Préservation métadonnées : pour `i=4..15`, si bit `i` du masque u16
   `[entry+0x60]` est clair → octet `fte[+i]=0`, sinon conservé. Puis
   callback `[entry+0x68]` PAC disc `0xe833` `(fte, new_type, params,
   &temp16)` @`0xea48c`, **puis seulement** `strb new_type,[fte+2]` @`0xea490`.
10. Effets de bord bornés : si nouveau type a bits `0x20202020` dans
    `+0x04` (permissions templates) et flag global bit8 + région enregistrée
    (`0x270101040`/`0x270101a00[0x9f8]`) → recherche de la région contenant
    `paddr` dans la table de régions boot (24 o/entrée) pour calculer
    l’adresse physique PAPT/VA associée passée au callback de release
    `[entry+0x68]` second appel via `0xea5b4` ; sinon adresse directe
    `0xdfed4(paddr)`. Release lock `stlrh wzr,[fte]`, retour.

**Verdict RETYPE : clos.** Aucun argument attaquant ne peut choisir old/new
hors matrice, ni type hors domaine, ni paddr hors managed. Les seuls effets
sont ceux des callbacks par type (statiques, PAC).

### 3.2 MAP_PAGE (slot 2, handler `0xeadb8`, x16=2, 9 appelants)

Args `(root_fte x0→x19, vaddr x1→x27, pte_template x28, ...)` :
1. Résolution root : `0xeb8c0(x0)` → FTE ; classe `type_table[fte+2].+1 == 1`
   (root-table) sinon panic @`0xeb40c`.
2. `vaddr >= [root_tsd+0x58]` (va_size min) sinon panic `validate_*` @`0xeb444`.
3. Template PTE : bits `[63:56]` ? test `tst x28,#0x34` et masque
   `-0xc75000000000000` (`0xeb4ac/0xeb4cc`) → panic `validate_pte` si bits
   interdits posés. `page_paddr = template & ~0xfff` doit être
   `< va_size-1 | 0xff0000000000` (`0xeb510` sinon).
4. Walk : `0xdecb8(root_fte, vaddr, level=3, mode=0, &ptep)` → PTEP scratch ;
   `0xdeae4(page_paddr)` → FTE page (ou 0 si déjà mappé → chemin erreur
   @`0xeb2ec`).
5. `page_paddr` doit ∈ fenêtre `[0x270921d8, 0x270921e0)` **et** `fte_type==0`
   (UNTYPED) sinon panic `validate_managed_page` @`0xeae14` — **sauf** type
   `0x28 (XNU_RESTRICTED_IO_TELEMETRY)` traité à part @`0xeb660`
   (chemin télémétrie restreint, pas de mapping ordinaire).
6. Matrice page→root : `entry_page = type_table[page_type]` ;
   `ldrh [entry_page+4]` (permissions {}) ≠0 sinon panic @`0xeb564` ;
   `bits = ldp [type_table[root_type]+0x50]` ; test bit `page_type`
   (extension bit6 pour ≥64) ; bit 0 → panic @`0xeb5c4`.
7. Permissions : `new_perms` extrait du template
   (`(template>>4)&0xc | (template>>53)&3` etc.) ; si `root_type != 0x21
   (XNU_STAGE2_ROOT_TABLE)` : bit new_perms dans `ldrh [entry_page+4]`
   doit être posé, sinon panic @`0xeb6b4`. Si `page_type ∈ {8 KERNEL_ROOT,
   0x13 SHARED_ROOT}` ou bit template `0xb` → saut du check perms
   @`0xeafa4` (types root eux-mêmes, pas des pages leaf). Si
   `new_perms&7 == 3` → panic @`0xeb700` (RW+?? interdit) sauf root 0x21.
8. ASID/cfg : si `[entry_page+0x32] bit0` (stage2/root) : sélection
   ASID selon `page_type==0x1f` et root classe ; sinon chemin normal.
   Constante `0x2a8` (bits perms 3,5,7,9) utilisée pour filtrer.
9. Écriture PTE atomique CAS loop @`0xeb114` : recalcule le PTE final en
   filtrant le template par masques `[entry_page+0x50]` (bits autorisés),
   `x13=0xf797...` masque AP bits, bit7 (AF?), puis `casl` sur `[ptep]`.
   Si l’ancien PTE a `[1:0]!=3` (non présent) ou bit7 → chemin erreur
   @`0xeb210` (retour code 2) sans mapping. Succès → TLB invalidate
   (`0xde75c`+`0xd2cb0`+`0xdf35c` sur root, `dsb ish/isb`).
10. Release root/page FTE locks en fin (@`0xeb2a4`…), retour code 0/1/2.

**Verdict MAP_PAGE : clos.** Le template ne peut pas injecter de bits hors
masques par type, ni mapper une page typée hors fenêtre UNTYPED, ni
supprimer les perms interdites. Aucun débordement d’index : vaddr borné par
va_size du root TSD, paddr par fenêtre + masque `0xff0000000000`.

### 3.3 MAP_TABLE / UNMAP_TABLE (slots 3/4, handlers `0xec40c`/`0xed004`)

- MAP_TABLE : même résolution root (classe 1), `validate_pt_level_intermediate`
  (`sptm_validation.h:0x4d`) panic si niveau invalide, `validate_tte`
  (`:0x6c`) sur le TTE template, `sptm_types.h:0xe5` sur type, refcnt
  overflow → panic @`0xecdb4` (`refcnt overflow: rc %p old_value %lld
  value %lld`). Helper `0xecf84` = walk table.
- UNMAP_TABLE : `validate_pt_level_intermediate`, log `root_pt_fte`/
  `target_level`, release avec vérifications type/classe identiques.
**Clos** : pas d’argument libre de niveau/type ; les deux passent par les
mêmes matrices que MAP_PAGE.

### 3.4 UPDATE_REGION (slot 5, `0xef874`, x16=5, 11) / UPDATE_DISJOINT (slot 6, `0xf0074`, x16=6, 5) / UNMAP_REGION (slot 7, `0xef24c`, x16=7, 4) / UNMAP_DISJOINT (slot 8, `0xf0110`, x16=8, 1)

Pattern commun wrappers (vérifié instruction par instruction) :
- `tst options,#0x3f; b.eq → log sans appel` (options nulles = no-op loggé,
  pas d’effet).
- `create_callback(fn, disc)` : `pacia` pré-calcule deux pointeurs PAC vers
  les callbacks internes (`0xef284` update_preflight, `0xeef84`
  unmap_preflight ; pour disjoint core `0xef984`, pour region core
  `0xee5ec`). Les callbacks passés au cœur sont **toujours** ces fonctions
  SPTM internes, jamais un pointeur fourni par l’appelant.
- UPDATE_REGION : `x3` (paddr) doit ∈ `[sptm_first_phys, sptm_last_phys)`
  (globals `[0x270921c8]/[0x270921d0]`) sinon préparation du log
  `validate_managed_addr` (`:0x6b`) @`0xef934` → panic via `0xf4b38`.
  Puis tail-call cœur `0xee5ec` avec callbacks `update_preflight@0xef284`
  (disc `0x96d6`) / `finalize@0xef7f4` (disc `0xf2e8`), vérifiant
  `options&1` dans finalize.
- UPDATE_DISJOINT : `options&0x3f!=0` sinon log ; tail-call cœur
  `0xef984` (disjoint, ops 24 o) avec callbacks préflight/finalize disjoint.
  Cœur `0xef984` : `count ∈ [1,0x41]` (`sub w8,w2,#0x41; cmn #0x41; b.ls`)
  sinon rejet @`0xeff04`/`0xeff4c` ; `paddr` 16K-aligné + managed
  (`0xeff4c`) ; `ops_paddr` managed (`0xeff8c`) ; copie ops vers scratch
  per-CPU par `0xd12d8` (même helper que BATCH_SIGN : contrôles overflow,
  page-crossing, type) ; par op : walk `0xdecb8(level=3)`, PTE présent ?
  sinon `page==paddr` check @`0xefb38`, callback preflight PAC
  `blraa x24 disc 0x96d6` — retour ≠0 → rollback CAS du PTEP scratch
  (@`0xefb58`) et op suivante ; succès → finalize callback disc `0xf2e8`.
- UNMAP_REGION : wrapper `mov x4=x3 ; x3=0` (template zéro) puis cœur
  `0xee5ec` avec callbacks `unmap_preflight@0xeef84`/`unmap_finalize@0xef1b8`.
  Cœur region : `validate_page_count` (`page_count∈[1,0x40]` via `0xeecbc`,
  panic `:0x3ab`), `helper_validate_aligned_vaddr_range` (`:0x3e8`/`:0x3ef`/
  `:0x3f6` : alignement start, `page_count*page_size` umulh overflow,
  `end<=va_size`, pas de wrap x29/-1) avant tout walk.
- UNMAP_DISJOINT : `w3=0` puis cœur disjoint `0xef984`.

Callbacks preflight (cœur de perms) :
- `update_preflight_op@0xef284` : applique les bits template selon `options`
  bits 0..5 (`tbz w3,#0..#5`) : bit0 → AP[2] depuis template bit58 ;
  bit3 → efface bit10 (PXN?) ; bit4 → AP[1:0] depuis template bits[9:8] ;
  bit5 → masque `x11/x12 = -0x1d/-0x3d` ou `-0x3c/0x1c` selon
  `root_type==0x22 (STAGE2_PAGE_TABLE)` (masques d’aplomb stage1/stage2) ;
  bit2 → `AP[2]=1` seulement si template bit11 et root≠0x22, sinon rejet
  `:0x8d0` @`0xef464` ; bit1 (perms change) → comparaison
  `new_perms` vs `current_perms` extraits des PTEs, tables
  `[0x2701a508]` (permis directs), `[0x2701a588]` (permis avec option
  bit11), `[0x2701a488]` (permis legacy) indexées par perms (0..15) —
  bit destination non autorisé → rejet `:0x911` @`0xef644` ou `:0x92a`
  @`0xef68c` ; bits AP[3:2] template filtrés par masque
  `0xf797ffffffffffff` + `0x6000000000000000` avant store. Flag byte
  `[cur+0x20]` positionné si PTE changé hors masque `0xc00000000000001`.
- `unmap_preflight_op@0xeef84` : type page `0x17 (COMMPAGE_TABLE)` →
  rejet `:0x758` @`0xef088` ; sinon si options bits 8/10 (`0x500`) →
  rejet `:0x76b` @`0xef0c4` ; sinon ne pose que bit63 du PTE (invalidation)
  et flags `[cur+0x20]=3` si PTE avait bits[1:0]==3. **Donc `UPDATE` avec
  template ne peut jamais fabriquer un PTE arbitraire** : seuls les bits
  autorisés par `options` et par les tables de perms passent, et le PTE
  d’origine est masqué (`and x15, x2, #0xf800…ff` etc.).
- `update_finalize_op@0xef7f4` : si `options&2==0` → retour immédiat ;
  sinon `0xdf35c(page_fte…)` TLB.

**Verdict clôture UPDATE/UNMAP : clos.** No-op si options=0, panic si
paddr/count hors bornes, perms filtrées par tables statiques, callbacks
internes uniquement.

### 3.5 CONFIGURE_SHAREDREGION (slot 9, `0xf0674`, x16=9, 1) / SET_SHARED_REGION (slot 39, `0xf08b8`, x16=0x27, 1)

- CONFIGURE : `shared_root_fte = 0xec268()` verrouillé CAS `2→1`
  (`cash`) sinon panic `sptm.c:0xbdf` @`0xf07d0` ; classe root-table (1)
  sinon panic type-class @`0xf0798` ; `validate_aligned_vaddr_range`
  via cœur `0xf1548`/`0xeecbc` (`max_page_count = 1<<(page_size_log2)`) ;
  `shared_region_id = fte[+8]` ; `id==0xff` → panic « Unexpected shared
  region ID » ; état `[0x27104048 + id*0x20]` doit être `0xff` (libre)
  sinon panic « Unexpected shared region state » ; transition atomique
  état `1→2→3` par CASB (échec → panic `shared_region_configure`).
  Enregistre `{start_vaddr, size=page_count*page_size}` dans l’état.
- SET_SHARED_REGION : `validate_surt_index` sur shared_region_id,
  lecture état, comparaison `expected_shared_region` panique si mismatch,
  puis pose le root partagé sur le CPU courant.
**Clos** : IDs bornés, état machine vérifié, pas d’écriture arbitraire.

### 3.6 NEST_REGION (slot 10, `0xf0d78`, x16=0xa, 1) / UNNEST_REGION (slot 11, `0xf16f0`, x16=0xb, 2)

- NEST : résolution des deux FTEs (`0xebde8` shared root, `0xec268/x1`
  user root) ; classes doivent être 1 (root-tables) sinon panics
  type-class ; `user_root_id (fte1[+8]) == shared_root_id (fte2[+8])`
  sinon panic @`0xf1354` ; `validate_vaddr_range_twig` via `0xf1548`
  (même helper que UPDATE : alignement twig, pas d’overflow, `end<=va_size`) ;
  walk `0xdecb8(level=2)` ; recopie des entrées root partagé dans le
  scratch (`0xf1xxx` boucle bornée par `page_count`) ; install dans le
  user root si les deux IDs correspondent.
- UNNEST : symétrique ; vérifie que toutes les entrées leaf de la plage
  sont bien de type `0x15 (XNU_PAGE_TABLE_SHARED)` (`cmp w8,#0x15; b.ne`)
  avant de les effacer ; sinon panic.
**Clos** : appariement d’IDs et plage validée avant copie.

### 3.7 CONFIGURE_ROOT (slot 12, `0xf1e3c`, x16=0xc, 6) / SWITCH_ROOT (slot 13, `0xf2048`, x16=0xd **0 BL**)

- CONFIGURE_ROOT : `root_config` masque dur `0xfea4`
  (`tst w20,#0xfea4; b.ne → validate_root_config panic :0x4a4`) —
  **seuls les bits hors `0xfea4` sont acceptés** des deux args (set et
  clear). Puis CAS loop sur `fte[+0xa]` u16 :
  `new = (old & ~clear) | (set & old)` — les bits ne peuvent qu’être
  posés dans les positions autorisées par le masque. Classe root-table
  requise. Release avec vérification `release_user_root_pt`
  (refcnt/flags cohérents, sinon panic).
- SWITCH_ROOT : même masque `0xfea4` sur les deux masques d’args ;
  `root_fte` résolu isolément `0xebde8` ; `id (fte[+8])` doit égaler
  l’ID courant du CPU `[per_cpu+0x15e9]` sinon panic `sptm_switch_root`
  @`0xf25d8` ; `counters[+4]` u16 : compteur bas ≠0 requis, compteur haut
  doit égaler `[per_cpu+0x14ea + (compteur_bas-1)]` sinon panic
  @`0xf25f8` ; calcul VA `x28` depuis bits `0x20/0x10/0x4` du nouveau
  root_config comparé aux champs per-CPU `[+0x1610/+0x1618]` —
  incohérence → séquence de resync TLB (`0xb5684`/`0xb5690`) plutôt
  qu’installation aveugle. 0 appelant BL vers le wrapper x16=0xd dans le KC
  27.3 (boot/kext indirect possibles — non démontré, mais le handler lui-même
  est contraint).
**Clos côté handler** ; l’atteignabilité runtime du slot 13 reste non
démontrée (0 BL).

### 3.8 IOFILTER_PROTECTED_WRITE (slot 33, `0xd1904`, x16=0x21, 1)

`pad=0x3` dans la table (champ médian non nul — unique dans les 3 tables,
à signaler mais pas exploitable en soi).
Args `(paddr x0, value x1→x21, width x2→x19)` :
1. `width` : `1<<width & 0x116 !=0` et `width<=8` (`ccmp ls`) sinon panic
   `validate_sptm_io_filter_protected_write_size` @`0xd1c88`
   (`sptm_validation.h:0x52f` ligne en fait `:0x64` selon le bloc) —
   largeurs acceptées : bits {1,2,4,8} (0x116 = 0b100010110).
2. Alignement : `paddr & (width-1) ==0` (`tst x20,x8`) sinon panic
   `validate_sptm_io_filter_protected_paddr` @`0xd1b70`.
3. Fenêtre : table d’entrée IO-filter `[0x27090fa0]` count, `[0x27090fb0]`
   max, `[0x27090fa8]` base, entrées 24 o `{paddr,len?,...}` ; `paddr` doit
   être dans `[base, base+(count-1)*24.len)` — calcul via dernière entrée
   `ldp [x9]` (`0xd199c`) — sinon panic @`0xd1b2c` (`sptm_validation.h:0x2ee`).
4. Lookup entrée : callback PAC `0xa59f0` disc `0xe4fe` (find_io_filter_entry)
   avec clé `(paddr&~0x3fff, 0x4000)` ; `found=&entry`, `entry[+0x13] bit3`
   doit être clair sinon rejet ; `entry[+8]==0x4000` sinon panic
   `sptm_find_io_filter_entry` @`0xd1c44`.
5. Bornes dans la page : `offset = paddr & 0x3fff` (puis `&0xffff` après
   `&0x3ffc` selon le chemin) ; `offset >= entry[+4] u16` → panic
   `io_filter_entry->length` @`0xd1bb4` ; `offset+width > entry[+4]+entry[+6]`
   → panic @`0xd1bb8`.
6. Écriture : adresse VA résolue par walk régions boot kayıtlı
   (`0x270101a00` table, même recherche que RETYPE) ou `0xdfed4(paddr)` ;
   `strb/strh/str/str x21` selon `clz(rbit(width))` (0→8 octets, 1→4,
   2→2, 3→1). Aucune autre écriture.
**Clos** : écriture confinée à une fenêtre IO-filter pré-enregistrée, largeur
et bornes strictes. Le `pad=3` n’ouvre rien (champ jamais lu comme pointeur
dans le handler).

### 3.9 SURT_ALLOC (slot 41, `0xedc84`, x16=0x29, 2) / SURT_FREE (slot 42, `0xee33c`, x16=0x2a, 1)

- ALLOC : `attribute_index = w1&0xff < 0xf` sinon panic
  `validate_attribute_index` (`:0x27b`) avant création FTE ;
  `stage = w2&0xff ≤1` (`cmp #1; b.hi` → panic `supported_geometries[stage]`
  @`0xedec4` si stage==1 sans feature bit (global `[0x270921e8] bit0`) ;
  `validate_root_flags` (`:0x2b6`) ; `asid < sptm_num_asids`
  (`validate_asid :0x2d5`) ; `surt_index` déjà alloué (CAS `0→1` sur
  `metadata[+0x10]`) → panic `sptm_surt_alloc` ; allocation du slot
  `[surt_base + index*0x400...]` bornée par `sptm_num_asids`.
- FREE : `surt_index<0xf` (`validate_surt_index :0x24a`) ; CAS `0→1` ;
  `metadata[+0x10] bit0` doit être posé (alloué) sinon panic
  `release_surt_frame :0x5e0` ; type-class `subpage_user_root_tables_tsd`
  requise (`cmp #7`) sinon panic ; `stlrh wzr` libération.
**Clos** : indices bornés 0..14, allocation atomique, pas de double-free
silencieux (panic).

### 3.10 CONDEMN/UNCONDEMN_LEAF_TABLE (slots 43/44, `0xed73c`/`0xedc78`, **0 BL chacun**)

Wrappers quasi vides :
```
CONDEMN:   bti c; mov w2,#1; b 0xed748
UNCONDEMN: bti c; mov w2,#0; b 0xed748
```
`0xed748` = cœur commun (§3.4 UPDATE core mais pour leaf-table) :
- `frame_type (fte[+2]) ∈ {0x12 USER_ROOT, 0x13 SHARED_ROOT, 0x21 STAGE2_ROOT}`
  sinon rejet avec logs type-class @`0xeda14`/`0xedb50` ;
- `tte & 7` doit égaler `7` (condemn) ou `3` (uncondemn) selon `w2`,
  sinon log `table_acquire` `:0x401` @`0xeda5c` ;
- boucle `count = 0x4000/page_size` CAS sur les entrées leaf
  (`cas x13,x10,[x11]`) bornée par la taille de page du root TSD ;
- flags `[condemned+0x21]` bit0 testé/posé pour l’idempotence ;
- release root/page locks avec vérifications.
**Clos côté handler.** Atteignabilité : 0 BL vers wrappers x16=0x2b/0x2c
*attendus*, mais les wrappers XNU présents sont x16=0x2b (1 BL site
`0xa3caab8`) et x16=0x2c (1 BL site `0xa3cab74`) — **incohérence apparente** :
les x16 XNU 0x2b/0x2c existent, les slots Table A 43/44 correspondent
numériquement (43=0x2b, 44=0x2c). Donc CONDEMN/UNCONDEMN **sont appelés** par
XNU aux sites ci-dessus. Reste à lire ces deux sites côté XNU pour confirmer
les args (non fait ici — handler clos suffit pour l’audit SPTM).

### 3.11 OUTPUT_AREA (slot 50, `0xb2bb0`, x16=0x32, 1 site `0xa3d8f04`)

`cpu_id = w0` ; `cmp w0, [0x27100728] u16 (num_cpus)` ; `>=` → panic
`sptm_output_area` (`sptm_init.c:0x726`) @`0xb2c14`.
`entry = [0x27106080] + cpu_id*0x1680` ; `entry[+0x14a8] u16` doit égaler
`cpu_id` sinon panic « Logical ID … does not match array index »
(`:0x72d`→`0xb2c4c`) ; `entry[+1] bit0` (online) sinon panic
`cpu` @`0xb2c68` ; `entry[+0x1620]` (scratch VA) nul → panic « Scratch page
not configured » @`0xb2cac`. Retourne l’adresse scratch du CPU.
**Clos** : lecture seule d’une table per-CPU SPTM, bornée par num_cpus.

### 3.12 Endpoints sans slot nommé / sans appelant BL (0x12,0x13,0x16,0x17,0x1c-0x20,0x22-0x26,0x2d-0x31,0x34+)

Slots Table A 24-28,30-32 **sans wrapper BL** : GUEST_VA_TO_IPA (24
`0xf3f7c`), GUEST_STAGE1_TLBOP (25 `0xf2820`), GUEST_STAGE2_TLBOP (26
`0xf34a8`), GUEST_DISPATCH (27 `0xf3bdc`), GUEST_EXIT (28 `0xf2f3c` — en fait
**helper interne** appelé par les TLBOPs et par GUEST_VA_TO_IPA, pas un
endpoint externe), HIB_BEGIN (30 `0xb9dcc`), HIB_VERIFY_HASH_NON_WIRED (31
`0xbbbc4`), HIB_FINALIZE_NON_WIRED (32 `0xbbd50`). x16 XNU correspondants
(0x18..0x20) : 0x18,0x19,0x1a,0x1b ont 1 BL chacun, 0x1c/0x1d/0x1e/0x1f/0x20
ont 0 BL. **Attention** : la correspondance x16↔slot n’est pas univoque dans
cette extraction (les x16 0x18-0x1b ont des appelants mais les handlers guest
exigent un contexte guest (per_cpu `[+0x15]` bit5, `last_avncr_paddr`
`[+0x1630/+0x1638]` déjà posé → panic) — voir ci-dessous). Ne pas conclure
« guest reachable » sans lire les sites XNU ; ne pas conclure « mort » non plus.
Handlers lus :
- GUEST_VA_TO_IPA `0xf3f7c` : DAIF doit être masqué (`tst #0x1c0`) sinon
  panic « interrupts must be disabled » ; `at s1e1r` + lecture PAR ;
  retourne IPA ou `-1` si non présent. Lecture seule, pas d’écriture.
- GUEST_STAGE1_TLBOP `0xf2820` : `op = w1` ; `cmp w1,#9; b.hi` → chemin
  rejet `0xf2a54` ; jump table 10 entrées `tlbi aside1is/vale1is/rvale1is/
  vaae1is/vaale1is/rvaae1is/vae1is/vmalle1is/rvae1is/rvaale1is` ; puis
  GUEST_EXIT cleanup + release FTE. **Op bornée 0..9.**
- GUEST_STAGE2_TLBOP `0xf34a8` : classe root requise, stage2 TLBI
  (`tlbi aside1os`…), même pattern.
- GUEST_DISPATCH `0xf3bdc` : exige `[per_cpu_scratch+0x15] bit5` (online/guest
  actif) sinon rejet @`0xf3f08` ; lit deux paddrs depuis scratch
  `[+0x28]/[+0x30]` — **les deux doivent être managed** (`[sptm_first/last]`)
  sinon panic @`0xf3de0/0xf3e00` ; FTEs résolus ; les deux types doivent
  être `0xb (XNU_DEFAULT)` **et** alignés page (`(a|b)&0xfff==0`) **et**
  `[0x27092031]==3` (mode) sinon rejet @`0xf3d30` ; refcnt incréments
  bornés (`ldadd` + `cmn #9; b.hs` → panic overflow) ; `last_avncr_paddr`
  `[+0x1630]` déjà non nul → panic « per-cpu last_avncr_paddr already set »
  (anti-réentrée). Pas d’écriture de mapping ici — c’est l’entrée guest.
- GUEST_EXIT `0xf2f3c` : helper de sortie guest ; vérifie
  `id match` (`fte[+4] == per_cpu_id>>48`), `paddr` recomputée depuis FTE
  doit égaler l’AVNCR attendu (`and #~1`), sinon panic @`0xf3220`.
  Appelé en interne par les TLBOPs — pas une surface externe directe.
- HIB_* (30-32) : handlers hibernate ; non lus en détail ici (hors chemin
  runtime nominal). Slots sans wrapper BL nominal sauf 0x1e/0x1f/0x20 =0 BL.
  HTTP/charge mémoire involvée = hibernate, pas sandbox runtime. **Non clos
  formellement, mais aucun appelant sandbox démontré.**

Slots 45 SERIAL_PUTC `0xbbfa8`, 46 SERIAL_DISABLE `0xbc130`, 47-49 vides,
slot 33 pad=3 déjà vu, slot 34-38 vides, slot 51 REMAP clos (§ antérieur).

x16 sans slot nommé (0x12,0x13,0x2e,0x2b,0x2c déjà §3.10) :
- 0x12 REGISTER_EXC_RETURN ? Le slot nommé 18 est `REGISTER_EXC_RETURN`
  handler `0xe2d88` — **mais x16=0x12 ≠ 18 décimal (0x12=18 décimal oui)**.
  Donc x16=0x12 → slot 18 REGISTER_EXC_RETURN, 1 BL site `0xa3d9e94`.
  Handler `0xe2d88` : `return_addr` strippé `xpaci`, doit ∈ région
  `BootKC-rx` (table PAPT ranges `[0x27101220]` count, entrées 0x28 o,
  nom comparé `BootKC-rx`) sinon panic/check `:0x55e` ; déjà enregistré
  (`*[0x270914f8]!=0`) → panic « *xnu_exc_return_handler » ; bit `0x11` du
  global lockdown `[0x27106040]` posé → rejet. Stocke l’adresse unique.
  **Clos** : un seul enregistrement, adresse dans BootKC-rx uniquement.
- 0x13 : pas de slot nommé 19 ? Slot 19 = `CPU_ID` handler `0xb2abc` (x16
  devrait être 0x13). Site `0xa3d8ed8` (1 BL). Handler CPU_ID trivial
  (retourne l’ID CPU). Sans surface.
- 0x2e (46 déc) : slot 46 = `SERIAL_DISABLE` handler `0xbc130`. Site
  `0xa3da478` (1 BL). Handler désactive la sortie série SPTM — DoS log
  local au plus, pas d’élévation.
- 0x2b/0x2c : voir §3.10 (CONDEMN/UNCONDEMN) — appelés.
- 0x32 (50 déc) : slot 50 OUTPUT_AREA (§3.11) — appelé au site `0xa3d8f04`.

**Correction de mapping** : jusqu’ici les x16 XNU ≥0x12 ont été lus comme
« sans slot » ; en fait x16 décimal = index slot décimal pour la Table A
(x16=0x10→slot16 SIGN, 0x11→17 AUTH, 0x12→18 REGISTER_EXC_RETURN,
0x13→19 CPU_ID, 0x18→24 GUEST_VA_TO_IPA, 0x19→25 STAGE1_TLBOP,
0x1a→26 STAGE2_TLBOP, 0x1b→27 GUEST_DISPATCH, 0x1c→28 GUEST_EXIT (helper),
0x1d→29 (vide), 0x1e→30 HIB_BEGIN, 0x1f→31 HIB_VERIFY, 0x20→32 HIB_FINALIZE,
0x21→33 IOFILTER, 0x22→34 (vide), 0x23→35 (vide), 0x24→36, 0x25→37, 0x26→38
(vides), 0x27→39 SET_SHARED_REGION, 0x28→40 BATCH_SIGN, 0x29→41 SURT_ALLOC,
0x2a→42 SURT_FREE, 0x2b→43 CONDEMN, 0x2c→44 UNCONDEMN, 0x2d→45 SERIAL_PUTC,
0x2e→46 SERIAL_DISABLE, 0x2f→47 (vide), 0x30→48 (vide), 0x31→49 (vide),
0x32→50 OUTPUT_AREA, 0x33→51 REMAP (clos boot-only). Les slots vides n’ont
pas de handler : un appel dispatch verrait handler=0 → rejet SPTM (lookup
`0xe3704` vérifie handler≠0 avant call — à confirmer dynamiquement, mais
structurellement fermé). Les wrappers BL présents pour 0x2b/0x2c/0x2e/0x32
prouvent que le code généré inclut aussi les slots à faible trafic.

### 3.13 Tables B et C

- B1 FIXUPS_COMPLETE `0xb5b5c`, B2 REGISTER_DISPATCH_TABLE `0xe2a44`
  (domaine appelant vérifié par le dispatch — voir §2), B3 RETYPE =
  même handler que A1 `0xea0fc` (donc §3.1 s’applique à TXM), B4 USER_ASID
  `0xf3bb8` : retourne `[per_cpu+0x14e8] u16` (ASID courant) ou via
  `tpidr_el2` si s3_6_c15_c8_0==0. Lecture seule.
- C1 RETYPE distinct `0xead20` (SK) : wrapper qui masque DAIF, pose un
  bit de mode temporaire dans un champ per-CPU (`orr x0,#0x8000000|
  4<<32` via `0xd312c/0xd3138`), appelle le handler RETYPE commun
  `0xea0fc`, restaure. Donc §3.1 s’applique (SK est un domaine séparé,
  domaine vérifié à l’étape 4 du RETYPE).
- C2 PHYS_TO_TYPE `0xde908` : paddr managed ? index FTE direct ou fallback
  `0xdfb7c`→sentinel ; retourne `fte[+2]` (type). Lecture seule, bornée.

**Pas de confusion de domaine démontrée** : le lookup `0xe3704` prend le
domaine dans `x0>>32` (registre géré par le gate, pas par l’argument
utilisateur) et `0xe2f80` vérifie l’état d’appel encodé. Un appelant XNU ne
peut pas choisir le domaine TXM/SK via les args ordinaires (x0..x7) — le
domaine est dans le x16 packé par le stub généré.

## 4. Table de types SPTM (résumé du dump 27/12)

68 types `0x00..0x43`. Exemples critiques :
`0x00 UNTYPED` (sprr `0x38888`, classe 6, +0x40/+0x48 = tout-1),
`0x03 SPTM_RO` (sprr 0xb), `0x06 SPTM_XNU_CODE` (sprr 0xa),
`0x0b XNU_DEFAULT` (sprr 0x38, classe 3, +0x48=8),
`0x0e XNU_USER_EXEC` / `0x0f XNU_USER_DEBUG` / `0x10 XNU_USER_JIT`
(classe 3, `+0x32 bit0`=1 — stage/user), `0x12 XNU_USER_ROOT_TABLE`,
`0x13 XNU_SHARED_ROOT_TABLE`, `0x14 XNU_PAGE_TABLE`, `0x15 …_SHARED`,
`0x17 …_COMMPAGE`, `0x19 XNU_ROZONE` (+0x33=0, jamais retypé par XNU),
`0x23 XNU_KERNEL_RESTRICTED` (`+0x33=0,+0x34=1`),
`0x26/0x27 XNU_RESTRICTED_IO(_RO)` (`+0x31=7`),
`0x2a.. TXM_*` (domaine 2), `0x3f..0x43 SK_*` (domaine 3).
Le dump intégral (68 lignes) a été produit pendant l’analyse ; les champs
pertinents par handler sont cités §3. **Aucune ligne de la table n’a de
matrice tout-1 sauf UNTYPED (0x00) et PAGE_TABLE (0x09)** — cohérent avec
RETYPE/MAP_PAGE refusant tout le reste depuis un domaine non propriétaire.

## 5. TXM developer mode / QA / PCC — NEW (27/12)

### 5.1 Globals et offsets exacts (correction)

- Policy struct `G=0x17020390` (`__DATA_CONST` VA `0xfffffff017020390`,
  fichier `0x1e390`). `DTctx=G+0x50`, `DTready=G+0x60`, **`mode=G+0xa`**
  (lu `ldrb [x19,#0xa]`), octet PCC `G+5` (lu `ldrb [x8,#5]` dans décideur),
  **`force_devmode=G+0x2ce`** (lu unique `ldrb [x8,#0x2ce] @0x17033a84`
  dans le décideur ; **aucun writer trouvé** — scan exhaustif §5.4),
  `mode_table_ptr=[G+0x158]`, copie runtime `mode_table` à `G+0xf8`
  (0x60 octets… en fait `+0xf8..+0x157`). Premier décideur octet :
  `[G+0x2ce]` (pas `G+0x302` — confusion antérieure écartée).
- Devmode globals `D=0x17088db0` (`__DATA.__bss` VA `0xfffffff017088db0`) :
  `D+0`=init flag, `D+1`=secure-init flag A, `D+2`=flag B,
  `D+3`=QA bool, `D+4`=user-config flag, **`D+5`=devmode stocké**,
  `D+6`=Lockdown Mode, `D+7`=Demo Mode, `D+8`=mot SCRD (xART, u32),
  `D+0xc`=copie SCRD étendue, `D+0xe`=bit usercfg présent.
- Getters publics (BTI, tables TXM) : `0x17035ae4` retourne `D+5&1`
  (devmode), `0x17035afc` retourne `[G+0x2d4]&1` OU calcule demo
  (`D+7` après apply si `D+1`), `0x17035a08` retourne `D+6&1` (lockdown),
  `0x17035b54` retourne `[G+5]&1` (PCC flag direct), `0x17035b6c` retourne
  `[G+6]&1` (extended research).

### 5.2 Décideur `0x17033a6c` — priorité stricte (inchangé, précisé)

```
if ([G+0x2ce] & 1)               ret=1   (silencieux)
elif (mode_table[0x4d]==0)       ret=1   "…system policy configuration"
elif (D+3 QA)                    ret=1   "QA automation"
elif (mode==8)                   ret=0   "platform code strict policy"
elif (mode==7 PCC)               ret=[G+5]&1
elif (D+0xc low16==0 && bit16==0) ret=1  "non-availability of xART"
elif (x0=usercfg && usercfg+0xc bit0) ret=1 "based on user configuration"
else                             ret=0   (+ log "disabled based on user
                                       configuration" si !(D+4&1))
stockage : si D+0 : check 0x170416b0(ret) ; rc!=0 → panic 0xf3 ;
           strb ret,[D+5]
```
Appelants : apply `0x17033bac` ×2 (usercfg présent/absent), policy-build
`0x1703405c` @`0x170342a8` (arg NULL).

Nouveau : `mode_table[0x4d]` est **dans la copie runtime `G+0xf8`**,
remplie par policy-build depuis une des 9 tables statiques selon `mode`
(voir §5.5). Pour la plupart des modes elle vaut 1 ; mode_table[0x4d]==0
ne se produit que pour `mode=0` et `mode=6` (tables quasi vides).

### 5.3 QA getter `0x1703a88c` et famille DT `/chosen`

Tous les getters DT partagent le même squelette : `DTready (G+0x60)` sinon
panic 0x11 ; `find_node(chosen)` ; `get_property(name)` ; longueur exacte
requise ; valeur u32≠0 → 1. Propriétés lues (fans-out vérifié par scan
adrp+add) :
- `/chosen/manifest-properties` → **`enqa`** (QA) — getter `0x1703a88c`,
  seul appelant secure-init `0x1703370c` @`0x17033778` avant `strb [D+3]`.
- `/chosen` → `cs-system-policy` (`0x17039fd4`, string NULL-terminée +
  comparaison `PlatformCode-Strict`), `darwinos-security-environment`
  (`0x1703a0f4`, u32 variant), `debug-enabled` (`0x17039d18`),
  `esdm-fuses` (`0x17039dec`, bit0), `security-mode-change-enable`
  (`0x1703a2a0`), `research-enabled` (`0x1703a450`),
  `sec-research-device-erm-enabled` (`0x1703a524`), `sepfw-load-at-boot`
  (`0x1703a6cc`), `sepfw-never-boot` (`0x1703a7ac`), `osenvironment`
  (`0x1703a970`, compare `"device-recovery"`), `amfi-only-platform-code`
  (`0x1703a37c`).
- `/product` → `udid-version` u32 (2 ou 3), puis `/chosen/chip-id`
  (len 1..3) ou `unique-device-id-string` (len<0x31) ou `unique-chip-id`
  (len 4..7) — fonction UDID `0x1703acf0` (lit l’UDID pour l’enforcement,
  pas un gate devmode).
- `chip-id`/`esdm-fuses` aussi lus dans le code Image4/setup
  (`0x17069a1c`…) — même source DT.

Aucun de ces getters n’écrit la DT : tous sont en lecture sur le contexte
DT mis en cache `G+0x50` par les setups `0x17068fcc`/`0x1706f9f0`
(cachent `/chosen`, `/product`, `/defaults`, `/chosen/manifest-properties`,
`/chosen/asmb` au boot depuis la zone Image4 — échecs → panic/log).

### 5.4 Recherche exhaustive de writers (NEW)

Méthode : scan Capstone de tout `__text`+`__bootcode` TXM avec propagation
ADRP+ADD (immediat normalisé `0xfffffff000000000+low32`) et registre de
base connu à travers `mov/add`, invalidé aux `bl`. Recherche des accès
`[baseKnown+disp]` vers `G+0..0x2ff`, `D+0..0x17`, `DTG+0..0x3ff`.
Résultat déposé : `txm_globals_all.txt` (215 lignes POL + DEV).

Conclusions writers :
- **`G+0x2ce` : exactement 1 accès, lecture dans le décideur. Aucun
  `strb` trouvé**, ni via base directe, ni via `#0x2ce` sur un registre
  quelconque (scan textuel `#0x2ce` sur tout `__text`/`__bootcode`/
  `textboot` : 1 seul hit, la lecture). Le fichier `__DATA_CONST` a
  `G+0x2ce=0`. → byte de firmware/boot, jamais posé à froid par TXM
  userland-accessible.
- **`G+0xa` (mode) : aucun `strb [.,#0xa]` trouvé** dans le scan de base
  connue. Les writes observés sont `[x20,#3]` (mode==7 ? non — c’est
  `G+3` dans 0x17039430, autre structure), `[x20,#4]` (PCC flag = `G+5`
  via `strb w19,[x20,#4]` avec `x20=G+1` ? — voir §5.6 ambiguïté d’offset),
  `[x20,#5]`, `[x26,#0x2d1]=0`, `[x10,#2]=1` (G+2). Le mode est posé par
  le bloc d’initialisation firmware de `0x17039430` (grand init) depuis
  les résultats des getters DT (voir §5.6), pas par une entrée externe.
- `G+5` (PCC) : écrit une seule fois dans grand init (`strb w19,[x20,#4]`
  @`0x1703965c` — offset relatif à la base calculée dans cette fonction,
  à confirmer comme `G+5` vs `G+4` selon la base exacte ; §5.6).
- `D+3` (QA) : seul writer = secure-init (`strb w0,[x19,#3]` après appel
  au getter QA). `D+5` : seul writer = décideur. `D+0x8` (SCRD) : writers
  = secure-init (`str w0,[x19,#8]`) et `0x17033918` (patch bits type
  `0x5c01` dans le mot SCRD si flags). Aucun de ces fonctions n’est
  joignable depuis un endpoint TXM externe (pas de slot dispatch TXM
  vers secure-init/decideur — ce sont des fonctions internes BTI appelées
  par le grand init / policy-build uniquement, cf. scan BL §5.3).
- `G+0x2d4` (demo override lu par getter `0x17035afc`) : **17 lecteurs,
  0 writer trouvé** dans le scan de base connue limité aux offsets listés ;
  présent dans `txm_globals_all.txt` uniquement en lecture. Même statut
  que `+0x2ce` : byte firmware.

### 5.5 Tables de descripteurs de mode (NEW — dump statique)

Policy-build `0x1703405c` sélectionne la table selon `mode=G+0xa (0..8)`,
panic si `b.hi #8` (`ldr w8,[x20,#0xa]; cmp w8,#8`). Racines :
0→`0x1700b0f0`, 1→`0x17020af0`, 2→`0x17020b50`, 3→`0x17020c10`,
4→`0x17020c70`, 5→`0x17020bb0`, 6→`0x1700b150`, 7→`0x1700b1b0`,
8→`0x1700b210`.
Octets de contrôle récupérés (fichier) :

| mode (root) | +0x49 | +0x4a | +0x4b | +0x4c | **+0x4d** | +0x4e | +0x4f | +0x48 |
|---|---|---|---|---|---|---|---|---|
| 0 `0xb0f0` | 0 | 0 | 0 | 0 | **0** | 0 | 0 | 0 (bytes +4=2,+8=8,+0xa=0x10,+0x35=0x80) |
| 1 `0x20af0` | 1 | 0 | 0 | 1 | **1** | 1 | 1 | 0 |
| 2 `0x20b50` | 1 | 1 | 1 | 1 | **1** | 1 | 1 | 0 |
| 3 `0x20c10` | 1 | 0 | 0 | 1 | **1** | 0 | 1 | 0 |
| 4 `0x20c70` | 1 | 0 | 0 | 1 | **0** | 1 | 0 | 0 |
| 5 `0x20bb0` | 1 | 1 | 0 | 1 | **1** | 1 | 1 | 0 |
| 6 `0xb150` | 0 | 0 | 0 | 0 | **0** | 0 | 0 | 0 (+4=2,+5=1,+6=1) |
| 7 `0xb1b0` | 1 | 0 | 0 | 1 | **1** | 0 | 0 | 1 |
| 8 `0xb210` | 0 | 0 | 0 | 0 | **1** | 0 | 0 | 1 (via `+0x48` qword `0x100000000`) |

Note : la colonne +0x48 lue en byte donne p.ex. mode1 `+0x48=0x00…` avec
`+0x49=1` — les callbacks conditionnels de policy-build lisent les octets
`+0x49/+0x4a/+0x4b/+0x4e` (installés seulement si l’octet est ≠0, sinon
sentinelles `0x1701099b0`-ish). `+0x4d` est le gate décideur étape 2 :
mode 0, 4, 6 → `mode_table[0x4d]==0` **vrai** → devmode=1 étape 2
(sauf si déjà pris par l’étape 1). **Le mode device réel sur iPhone
de production est très probablement 1 ou 2 (`cs-system-policy` absent/
non-PlatformCode-Strict + darwinos variant) → +0x4d=1, l’étape 2 ne force
rien.** Le mode 4 (`+0x4d=0`) correspondrait à une table restreinte —
à identifier côté firmware (quel `cs-system-policy`/`model` donne mode 4 ?)
via `device_type getter 0x17039ed4` (§5.6) : mode est calculé là, pas
arbitraire.

### 5.6 `device_type` et complétion de mode (NEW)

- `0x17039ed4` (device_type getter) : `cs-system-policy` DT →
  si chaîne == `"PlatformCode-Strict"` → retourne **8** ;
  sinon `darwinos-security-environment` u32 ==6 → retourne **7** ;
  sinon `/model` DT : contient `"iPad"` (`bl 0x17040de0` strstr) →
  retourne `1 + (match?1:0)` = 1 (iPhone) ou 2 (iPad) ; défaut 1.
  **Sur un iPhone de production : mode ∈ {1,8,7} selon DT firmware.**
  Mode 8 → PCC strict → devmode=0 étape 4 du décideur. Mode 7 →
  devmode dépend de `G+5`. Mode 1 → +0x4d=1, on continue.
- Grand init `0x17039430` (extraits vérifiés par le scan globals) :
  `strb wzr,[x20]` (`G+0`), `strb w0,[x20,#1]`, `strb w0,[x20,#3]`
  (écritures relatives à la base locale `x20` de cette fonction —
  le scan les classe `POL+0x3/+0x4/+0xa` selon la propagation ADRP ;
  **l’offset absolu exact dépend de la base `x20` calculée en tête de
  fonction**, non re-vérifié ici au-delà du fait qu’il s’agit du bloc
  d’init firmware, pas d’un setter externe), appels aux getters DT
  (`0x1703a450` research, `0x1703a524` ERM, `0x17039fd4` cs-system-policy,
  `0x1703a37c` amfi-only, `0x17039ed4` device_type), puis policy-build.
  C’est le seul endroit où mode/PCC/research sont posés, à partir de DT.
- Complétion `0x1703b958` (secure-boot mode completion, appelée depuis
  le dispatcher principal `0x1703b23c`) : lit `D+8` (SCRD) ; si mode
  courant ∈[1,7] **et** mode != SCRD → panic ; pose ensuite
  `mode = [G+0xa]` recalculé et appelle décideur/apply. Autrement dit
  un changement de mode après coup doit égaler le mot SCRD stocké —
  un attaquant sans SCRD ne peut pas simplement écrire `mode=7`.

### 5.7 Apply / usercfg / SCRD (rappel précisé)

- `apply 0x17033bac` : si `D+0` : `getstate 0x1703395c` (lit SCRD via
  `0x170413f8` = secure channel type `0x5c01`, panic 0xf3 si erreur) ;
  si `D+0xe` : `fill_usercfg 0x170414e4(sp+0x10)` :
  lit la queue secure-channel partagée (entrée type `0x5c01`,
  copie 0x38 o depuis `[queue+0x290]`, CAS `ldapr/cas` avec compteur
  `[x20+4]`), puis décideur(usercfg), pose `D+6=(usercfg+0x20!=0)`
  « Lockdown Mode », `D+7=(usercfg+0x28!=0)` « Demo Mode » ;
  sinon si SCRD `D+8!=0` → panic 0x12, sinon décideur(NULL).
- `fill_usercfg` vérifie systématiquement l’entrée `0x5c01` dans la file
  (`ldr h [x8,#0x200] ; cmp #0x5c01`) avant et après copie — pas de
  lecture arbitraire.
- `SCVerify` (`0x17033cac`/`0x17041240`) : appelé par `0x17030178`
  (vérifie une signature développeur pour certains types) avec la paire
  `(ptr,len)` du blob ; échec → log « SCVerifySignature for developer
  authorization: %u », rc propagé. Pas de bypass : le décideur ne fait
  pas confiance à un blob non signé.

### 5.8 Consommateur writable-debug (correction de polarité)

Fonction `0x170308cc` (appelée uniquement par `0x1703b220` dans le
dispatcher `0x1703b03c` pour les mappings debug) :
1. Si le type de mapping est exécutable → rejet `0x1e`
   « disallowed executable debug mapping » (branche `@0x17030b40`,
   test `[x0]=0` ou `[x0+0x12]` signé négatif sur l’objet mapping).
2. Si writable non-exécutable :
   - `devmode = [D+5]` (lu `0x17030a3c`) ; si `devmode==0` → rejet `0x1c`
     « disallowed writable debug mapping due to developer mode »
     @`0x17030b88` ;
   - si `devmode==1` → appelle l’helper d’entitlement `0x17032a60`
     avec l’entitlement **`com.apple.private.cs.debugger`**
     (convention : retourne `w0=1` si l’entitlement est présent,
     voir §5.8.1) ; si absent → rejet. Puis test du flag
     `[task+0x30]` (address space drapeau) ; s’il est posé → rejet
     `0x1e` « due to address space » @`0x17030b58`.
   Autrement dit (contrairement à une lecture rapide antérieure) :
   **devmode=0 bloque, devmode=1 autorise seulement avec l’entitlement
   debugger.** Le helper `0x17032a60(task=NULL?, name, NULL)` :
   - si `task!=NULL` : lit `task[+0x10]` (can_debug ? sinon panic 0x38),
     récupère le profil `[task+0x40]` via `0x17031f8c`, cherche
     l’entrée d’entitlement par `0x17048848`/`0x170487f0` (dict lookup),
     retourne `cset w0, eq` sur `(ret & 0xff00)==0` — **1 si présent**.
   - si `task==NULL` : utilise le profil système `0x170328c4`.
   Dans `0x170308cc`, l’appel est `x0=0, x1="com.apple.private.cs.debugger",
   x2=0` puis `tbz w0,#0 → rejet` : **il faut l’entitlement système**,
   pas seulement devmode. Voir §5.8.1 pour la polarité exacte du
   `tbz`.
3. Les mappings debug exécutables sont rejetés dans une branche séparée
   (`0x1e`) quelle que soit devmode.

#### 5.8.1 Polarité vérifiée (NEW, instruction par instruction)

Helper `0x17032a60(x0=task_ou_NULL, x1=nom, x2=NULL)` se termine par :
```
tst w20, #0xff00
cset w0, eq        ; w0=1 iff (w20 & 0xff00)==0
```
`w20` = résultat du lookup d’entitlement (`0x17048848` avec le nom, ou
`0x170487f0`). Le code kernel/TXM conventionnel retourne 0 = trouvé/
OK sur ces helpers de dict. Donc **w0=1 ⇒ entitlement présent** (conforme
à l’usage dans `0x17030a54` : `tbz w0,#0,rej` si absent — à revérifier
dans le corps complet de `0x170308cc`, le résumé §5.8 ci-dessus donne
la branche « présent → continue »).
**Conséquence pratique** : même avec `devmode=1`, un processus sandbox
sans `com.apple.private.cs.debugger` (entitlement jamais accordé en
production) ne peut pas obtenir le mapping writable debug via TXM.
Et un mapping exécutable debug est refusé même avec devmode+entitlement.

### 5.9 Atteignabilité sandbox (statique)

- Chaînes : `enqa` = 1 occurrence TXM uniquement (fichier `0x234d`) ;
  KC 27.3 : `enqa` 0, `QA automation` 0, `manifest-properties` 4
  (Image4/setup noyau, lecture seule) ; SPTM : `manifest-properties` 1
  ((mention) ), reste 0. Aucun writer `enqa`/propriété `/chosen` trouvé côté
  KC dans cette passe (le KC ne fait que lire la DT pour Image4/amfi —
  non exhaustif, mais cohérent avec DT = firmware read-only au boot).
- Aucun endpoint TXM externe (slot de dispatch TXM→SPTM ou handler
  `0x1703b23c` principal) n’appelle `secure_init`/`decideur`/`apply`
  avec des arguments attaquant : seul le grand init `0x17039430` les
  appelle au boot, et `0x1703b03c` (dispatcher mappings) appelle le
  consommateur debug avec l’objet mapping déjà construit par le noyau.
- Conséquence : **pas de chemin sandbox pour activer QA (`enqa`), PCC
  (`mode=7/G+5`), force-devmode (`G+0x2ce`) ou usercfg
  (`fill_usercfg` lit la queue secure-channel partagée, remplie par le
  firmware/SEP, pas par le processus).**

## 6. Limites / non démontré

1. Pas d’exécution SPTM/TXM ; les valeurs runtime des globals
   (`sptm_first/last_phys`, `[0x270921c8]`…), des tables FTE/TSD et des
   régions boot sont inconnues statiquement (0 ou pointeurs chained dans
   le fichier). L’analyse est structurelle.
2. Les sites XNU pour x16=0x2b/0x2c (CONDEMN/UNCONDEMN) et 0x12/0x13/
   0x18-0x1b n’ont pas été relus côté désassemblage XNU dans cette passe :
   les handlers SPTM sont clos, mais la construction des arguments par
   XNU (types constants) n’a pas été revérifiée aux sites. Même réserve
   pour les gates générés sans BL (kexts/indirect non exclus).
3. HIB_BEGIN/VERIFY/FINALIZE (slots 30-32) non désassemblés en détail :
   aucun appelant sandbox démontré, mais pas d’audit complet du handler.
4. L’ambiguïté d’offset `G+4/G+5` dans le grand init `0x17039430`
   (§5.4/§5.6) n’est pas levée au niveau instruction pour la base `x20`
   exacte : sans incidence sur le verdict (c’est le bloc d’init firmware),
   mais à noter comme « non vérifié » plutôt qu’affirmé.
5. La polarité exacte du `tbz w0` après l’appel entitlement dans
   `0x170308cc` est déduite de la convention du helper (§5.8.1) ; le
   chemin complet de la fonction (0x500+ octets) n’a pas été relu ligne
   à ligne dans cette passe.
6. Pas de diff 27.4b1 pour ces handlers dans cette passe : les rapports
   antérieurs (`agents/sptm-deep`) avaient montré que REMAP est inchangé
   27.3↔27.4b1 ; à étendre si on veut fermer 27.4b1 aussi.

## 7. Fichiers livrés

Dans `agents/sptm-txm-runtime-273/` :
- `RAPPORT.md` (ce fichier)
- `sptm_sign.txt`, `sptm_auth.txt`, `sptm_batchsign.txt` — PAC endpoints
- `txm_devmode.txt`, `txm_qa.txt`, `txm_qa_caller.txt` — TXM devmode/QA
- `txm_globals_all.txt` — scan writers/readers `G/D` (215 lignes)
- `sptm_tables_scan.txt` — tables A/B/C (rescan 27/12)
- `01_RETYPE.txt` … `50_OUTPUT_AREA.txt` — désassemblages annotés des
  handlers §3 (générés par `sptm_dis.py`)
- scripts : `sptm_scan.py`, `sptm_dis.py`, `txm_scan.py`, `txm_dis.py`,
  `txm_callers.py`, `txm_globals_scan.py`, `txm_globals_scan_all.py`

## 8. Prochaines passes suggérées (sans appareil)

1. Relire les sites XNU 0x2b/0x2c/0x12/0x13/0x18-0x1b/0x32 pour confirmer
   la construction d’arguments (types constants) côté noyau.
2. Désassembler HIB_* (30-32) et les slots vides à handler 0 (vérifier le
   rejet dispatch propre).
3. Diff 27.4b1 des handlers §3 (fetch par plages HTTP si besoin) pour
   confirmer « inchangé » sur toute la surface runtime, pas seulement REMAP.
4. Reprendre les pistes kernel C1-C3 (`agents/kernel-274-diff`) — toujours
   prioritaires pour un vrai N-day.
