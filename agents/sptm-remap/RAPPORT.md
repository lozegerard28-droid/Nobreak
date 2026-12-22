# SPTM 27.3 — `REMAP_REGION_RNX` : références, handler et table de dispatch

Agent : sous-agent `sptm-remap` (IA 1) — 2026-12-22.
Périmètre : `lab/13pro/{27.2.1-24B156,27.3-24C69,27.4b1-24D5036h}/sptm.macho` (statique uniquement, aucun appareil).
Fichiers de données produits dans ce dossier : `tables_27.3.txt`, `table_A_versions.json`,
`disass_REMAP_handler_27.3.txt`, `disass_validator_27.3.txt`, `xrefs_strings.txt`,
`xref_strings.py`.

Convention d'adresse : dans `sptm.macho`, `VA = 0xfffffff027004000 + offset_fichier` pour toutes
les sections utiles (vérifié : `__TEXT.__cstring` fichier 0x8b0 = VA 0xfffffff0270048b0 ;
`__TEXT_EXEC.__text` fichier 0x94000 = VA 0xfffffff027098000 ; `__DATA_CONST.__const` fichier
0x18000 = VA 0xfffffff02701c000). Toutes les VA ci-dessous sont des VA non glissées (non slidées).

---

## 1. Résumé (faits vérifiés)

1. **La table de dispatch des fonction-ID SPTM est localisée.** Elle n'est pas à 0x152cc : elle est
   dans `__DATA_CONST.__const`, à l'offset fichier **0x1e260** (VA `0xfffffff027022260`), avec un
   pas de **0x18 octets (24 o)** et la structure `{ u64 handler_chained; u64 zero; u64 name_chained }`
   (pointeurs « chained fixups » : cible = base image + bits 0..33 ; les noms sont des chaînes
   `SPTM_FUNCTIONID_*` / `TXM_TO_SPTM_ENDPOINTID_*` / `SK_TO_SPTM_ENDPOINTID_*`).
2. Il y a **trois tables de 64 entrées** (0x600 octets chacune), à 0x1e260, 0x1e860 et 0x1ee60,
   pointées par trois descripteurs de 16 octets à l'offset fichier 0x8de60 (VA
   `0xfffffff027091e60`) : `{ptr table, 0}` × 3 (`0x002000000001e260`, `0x002000000001e860`,
   `0x010000000001ee60`).
   - **Table A** (0x1e260, VA `0xfffffff027022260`) : 64 slots, 41 noms `SPTM_FUNCTIONID_*`.
   - **Table B** (0x1e860, VA `0xfffffff027022860`) : 4 endpoints `TXM_TO_SPTM_ENDPOINTID_*`.
   - **Table C** (0x1ee60, VA `0xfffffff027022e60`) : 3 endpoints `SK_TO_SPTM_ENDPOINTID_*`.
3. **`SPTM_FUNCTIONID_REMAP_REGION_RNX` est le slot n° 51 de la table A** (et non « index 40 » :
   40 = `BATCH_SIGN_USER_POINTER` dans cette table ; l'ancien « 40 » venait du comptage des 41 noms
   dans l'ordre des chaînes, pas de la table).
   - Entrée 51 : `name = "SPTM_FUNCTIONID_REMAP_REGION_RNX"`, `handler = 0xfffffff0270b29ec`
     (offset fichier **0xae9ec**, prologue `pacibsp`), champ médian = 0.
4. **Handler `REMAP_REGION_RNX` = `sub_fffffff0270b29ec`** (208 octets, 52 instructions, se termine
   par un tail-call vers `sub_fffffff0270d4138`). Il est précédé immédiatement par un helper de
   validation, **`sub_fffffff0270b2788`** (offset fichier 0xae788, 612 octets).
   - Les deux seules chaînes nouvelles (`sptm_remap_region_rnx` à l'offset 0x29d0, VA
     `0xfffffff0270069d0` ; `sptm_prepare_region_for_remapping` à l'offset 0x2d63, VA
     `0xfffffff027006d63`) ne sont référencées **que dans des blocs de message d'erreur/panic** :
     - `sptm_prepare_region_for_remapping` : chargée dans le helper de validation à la VA
       `0xfffffff0270b29b0` (fichier 0xae9b0), avec `sptm_validation.h`, `validate_page_count`,
       `base_addr`, `page_count`, `num_mappings`, `target_papt_start`, `sptm_init.c` et des numéros
       de ligne (0x5ed, 0x5f2, 0x5fa, 0x65c, …) ; appel au log/panic `0xfffffff0270f4b38`.
     - `sptm_remap_region_rnx` : chargée dans le handler à la VA `0xfffffff0270b2aa0` (fichier
       0xaea0), format `"%s(%s:%d) - papt_start(%#llx), num_mappings(%u), flags(%#x)\n"`,
       `sptm_init.c` ligne 0x6ef, puis `bl 0xfffffff0270f4b38` (w0 = 0x19).
   - Aucun autre usage (pas de table de chaînes de log générique, pas de référence dans une autre
     fonction).
5. **Aucun appel direct (BL/B) au handler ni au validateur** n'existe dans `__text` : le handler
   n'est joignable que par la table A (dispatch). Le validateur a exactement **deux appelants BL** :
   le handler `REMAP_REGION_RNX` (VA `0xfffffff0270b2a24`, w3 = 0x19) et le handler
   `SLIDE_REGION` (slot 20, VA `0xfffffff0270b2574`).
6. **Comparaison 27.2.1 → 27.3** : les trois chaînes et le vocabulaire `papt`/`remap` sont
   **absents** de 27.2.1 ; le slot 51 de la table A est vide ; `OUTPUT_AREA` (slot 50) passe de
   l'offset 0xaea70 (27.2.1) à 0xaebb0 (27.3) ; `__text` gagne 0x444 octets. Le handler et le
   helper occupent, en 27.2.1, des emplacements situés au milieu d'autres fonctions (pas de
   prologue) : c'est du **code nouveau en 27.3**.
7. **Comparaison 27.3 → 27.4b1** : table A identique (mêmes noms, mêmes slots ; handler REMAP
   toujours à l'offset 0xae9ec, `OUTPUT_AREA` à 0xaebb0) ; le code du helper + handler ne diffère
   qu'en **6 octets, tous dans des champs immédiats de BL** (`+0x30` = décalage dû à une insertion
   de code ailleurs) ; la routine `0xfffffff0270d4138` ne diffère qu'en 7 octets (immédiats de BL).
   **La logique de `REMAP_REGION_RNX` est inchangée en 27.4 bêta 1.**
8. **Aucune vulnérabilité n'est démontrée.** Le code est un wrapper de validation + appel interne ;
   les contrôles observés sont stricts (alignement, bornes, appartenance à une région enregistrée,
   bit de capacité). Voir § 6.

---

## 2. Méthode

- Décodage Mach-O et des sections en Python (`struct`), lecture des tables, des pointeurs chained
  fixup (`valeur & 0x3ffffffff` = offset depuis `0xfffffff027004000`), recherche des xrefs
  ADRP+ADD / ADR / LDR littéral / pointeurs 64 bits.
- Désassemblage par `/tmp/ipsw/ipsw macho disass <bin> --vaddr <VA> --count N` (ipsw 3.1.763 ;
  capstone et objdump inutilisables ici). `ipsw` reconnaît les prologues `pacibsp`/`bti c` et
  étiquette les fonctions `sub_<VA>`.
- Vérification des cibles de handler : chaque pointeur non nul de la table A/B/C tombe dans
  `__TEXT_EXEC.__text` et commence par `pacibsp` (0xd503237f) ou `bti c` (0xd503245f), ce qui
  valide le décodage des pointeurs chained.
- Limite : binaire sans symboles (LC_SYMTAB : 1 entrée) ; les noms de fonctions internes sont
  déduits des chaînes de contexte (fichier source, nom de fonction passés aux messages d'erreur)
  et non d'une table de symboles. Pas d'exécution dynamique.

**Correction d'une note antérieure** : `docs/sptm-analysis.md` décrivait un « dispatch à
~0x152cc (file offset) » avec `ldr x3, [x29, x26, lsl #3] ; blr x3`. L'offset fichier 0x152cc
tombe dans `__TEXT.__const` (données), pas dans du code ; l'offset 0x152cc dans `__text` (VA
`0xfffffff0270ad2cc`) correspond à du code UAT (`uat_state_get_root_table_paddr`), sans rapport.
Aucune instruction `ldr x3, [x29, x26, lsl #3]` de ce type n'a été retrouvée. La table réelle est
celle décrite ci-dessus.

---

## 3. Table de dispatch : structure et accès

### 3.1 Structure

Trois tables contiguës de 0x600 octets, 64 entrées de 24 octets :

```c
struct sptm_dispatch_entry {      // 24 octets
    uint64_t handler;             // pointeur chained fixup vers __text (0 si slot vide)
    uint64_t zero;                // toujours 0 dans les 3 tables
    uint64_t name;                // pointeur chained fixup vers __cstring (0 si slot vide)
};
```

Descripteurs (tableau de 16 octets par entrée, indexé par « domain/table id ») à l'offset fichier
0x8de60 :

| Descripteur | Fichier | Valeur qword 0 | Table | Slots nommés |
|---|---|---|---|---|
| 0 | 0x8de60/0x8de68 | `0x002000000001e260` → table A | 0x1e260 | 41 `SPTM_FUNCTIONID_*` |
| 1 | 0x8de70/0x8de78 | `0x002000000001e860` → table B | 0x1e860 | 4 `TXM_TO_SPTM_ENDPOINTID_*` |
| 2 | 0x8de80/0x8de88 | `0x010000000001ee60` → table C | 0x1ee60 | 3 `SK_TO_SPTM_ENDPOINTID_*` |

Chaque slot fait 24 octets, donc l'index est multiplié par 3 puis par 8 : c'est ce que fait le
code de dispatch.

### 3.2 Code qui consomme les tables (faits)

- **`sub_fffffff0270e3704`** (offset fichier 0xdf704) :
  - `w20 = x0 >> 32` ; `x8 = 0xfffffff027091e68 + (w20 & 0xff) * 16` ;
    `ldr x12, [x8, #8]` (champ auxiliaire, stocké dans le bloc per-CPU `tpidr_gl2+0xb08`) ;
  - `ldr x8, [x8]` = pointeur de table ; si nul → échec ;
  - `x12 = x8 + ((x0 & 0x3f) * 3) << 3` = `table + index * 24` ; `ldr x8, [x12]` = handler ;
    si nul → échec ; puis suite de la fonction (état/dispatch, non détaillée ici).
  - Donc : **index = bits 0..5 (0..63)**, table sélectionnée par un champ « domaine ».
- **Fonctions autour de 0xfffffff0270e35e0–0xfffffff0270e3700** (fin à `0xfffffff0270e3700` ; chaînes `register_sptm_iommu_dispatch_table`, `validate_sptm_dispatch_table_id`) : vérifie
  `(x1 & 0xff) < 0x14` (20), indexe le même tableau de descripteurs (`0xfffffff027091e68 + id*16`),
  refuse un doublon (« tried registering the same dispatch table twice »), sinon appelle
  `0xfffffff0270e2a44` (endpoint `REGISTER_DISPATCH_TABLE`, présent dans les tables B et C) puis
  enregistre `{x19, id+1}` dans le descripteur.
- **`sub_fffffff0270e2f80`** (offset fichier 0xdef80 ; chaînes `dispatch.c`,
  `dispatch_state_machine`) : machine à états d'appel
  d'endpoint (chaînes `INVALID_ENDPOINT_ID`, `validate_dispatch_endpoint_id`,
  `DISPATCH_ID_SPTM_CORE`, `INVALID_DISPATCH_ID`, `IOMMU_ID_DART_T8110`, etc.). Elle manipule
  notamment les tables de noms à `0xfffffff02701f520`/`0x1f5e8`/`0x1f6a0` et les descripteurs
  `0xfffffff027091e68`. C'est le chemin d'appel encodé (domaine / table / endpoint) ; son
  analyse complète reste à faire.
- Aucune référence directe (ADRP/ADR/littéral 64 bits) aux adresses 0x1e260/0x1e860/0x1ee60
  n'existe dans le code : les tables ne sont atteintes que **via les descripteurs** à 0x8de68
  (eux-mêmes référencés par ADRP+ADD à `0xfffffff0270e2f48`, `0xfffffff0270e3638`,
  `0xfffffff0270e3730`).

### 3.3 Contenu de la table A (27.3)

Format : `index  nom  handler`. Les slots non listés sont vides (handler = 0, name = 0).
Détail complet (tables A, B, C) : `tables_27.3.txt`.

```text
 0 LOCKDOWN                      0xfffffff0270b1d08     26 GUEST_STAGE2_TLBOP       0xfffffff0270f34a8
 1 RETYPE                        0xfffffff0270ea0fc     27 GUEST_DISPATCH           0xfffffff0270f3bdc
 2 MAP_PAGE                      0xfffffff0270eadb8     28 GUEST_EXIT               0xfffffff0270f2f3c
 3 MAP_TABLE                     0xfffffff0270ec40c     30 HIB_BEGIN                0xfffffff0270b9dcc
 4 UNMAP_TABLE                   0xfffffff0270ed004     31 HIB_VERIFY_HASH_NON_WIRED 0xfffffff0270bbbc4
 5 UPDATE_REGION                 0xfffffff0270ef874     32 HIB_FINALIZE_NON_WIRED    0xfffffff0270bbd50
 6 UPDATE_DISJOINT               0xfffffff0270f0074     33 IOFILTER_PROTECTED_WRITE  0xfffffff0270d1904
 7 UNMAP_REGION                  0xfffffff0270ef24c     39 SET_SHARED_REGION        0xfffffff0270f08b8
 8 UNMAP_DISJOINT                0xfffffff0270f0110     40 BATCH_SIGN_USER_POINTER  0xfffffff0270f3828
 9 CONFIGURE_SHAREDREGION        0xfffffff0270f0674     41 SURT_ALLOC               0xfffffff0270edc84
10 NEST_REGION                   0xfffffff0270f0d78     42 SURT_FREE                0xfffffff0270ee33c
11 UNNEST_REGION                 0xfffffff0270f16f0     43 CONDEMN_LEAF_TABLE       0xfffffff0270ed73c
12 CONFIGURE_ROOT                0xfffffff0270f1e3c     44 UNCONDEMN_LEAF_TABLE     0xfffffff0270edc78
13 SWITCH_ROOT                   0xfffffff0270f2048     45 SPTM_SERIAL_PUTC         0xfffffff0270bbfa8
14 REGISTER_CPU                  0xfffffff0270b213c     46 SPTM_SERIAL_DISABLE      0xfffffff0270bc130
15 FIXUPS_COMPLETE               0xfffffff0270b5810     50 OUTPUT_AREA              0xfffffff0270b2bb0
16 SIGN_USER_POINTER             0xfffffff0270f3710     51 REMAP_REGION_RNX        0xfffffff0270b29ec
17 AUTH_USER_POINTER             0xfffffff0270f3a9c
18 REGISTER_EXC_RETURN           0xfffffff0270e2d88
19 CPU_ID                        0xfffffff0270b2abc
20 SLIDE_REGION                  0xfffffff0270b2540
21 UPDATE_DISJOINT_MULTIPAGE     0xfffffff0270f0144
24 GUEST_VA_TO_IPA               0xfffffff0270f3f7c
25 GUEST_STAGE1_TLBOP            0xfffffff0270f2820
```

(Valeurs exactes, y compris les prologues `bti c` et le champ `extra` non nul de
`IOFILTER_PROTECTED_WRITE` : voir `tables_27.3.txt`.)

Table B (0x1e860) : `[1] FIXUPS_COMPLETE → 0xfffffff0270b5b5c`, `[2] REGISTER_DISPATCH_TABLE →
0xfffffff0270e2a44`, `[3] RETYPE → 0xfffffff0270ea0fc`, `[4] USER_ASID → 0xfffffff0270f3bb8`.
Table C (0x1ee60) : `[0] REGISTER_DISPATCH_TABLE → 0xfffffff0270e2a44`, `[1] RETYPE →
0xfffffff0270ead20`, `[2] PHYS_TO_TYPE → 0xfffffff0270de908`.

Remarque : les tables B et C contiennent, pour les mêmes noms, des handlers différents de ceux de
la table A (ex. `RETYPE` : A→0xea0fc, B→0xea0fc, C→0xead20 ; `REGISTER_DISPATCH_TABLE` n'est pas
dans A). Les slots 0..63 sont indexés directement par les bits 0..5 de l'argument encodé.

---

## 4. Code nouveau : handler `REMAP_REGION_RNX` et helper de validation

### 4.1 Handler `sub_fffffff0270b29ec` (offset 0xae9ec, 0xae9ec–0xaeabc)

Pseudo-code (reconstruit à partir du désassemblage, `disass_REMAP_handler_27.3.txt`) :

```c
void sptm_remap_region_rnx_handler(uint64_t base, uint64_t num_mappings /* ou flags */) {
    uint64_t status = *(uint64_t *)0xfffffff027106040;   // __DATA.__common, lu en ldapr
    if (!(status & 0x10000))                             // bit 16 = 0x10
        panic_stage("bootstrap_stage_enforce_after",
                    "Expected bootstrap stages not reached");  // 0xfffffff0270f4af8
    struct out o;                                         // 32 octets sur pile (zero)
    validate_region(&o, base, (uint32_t)num_mappings, 0x19);   // sub_fffffff0270b2788
    // o = { start (u64), end (u64), desc (u64*), flags (u32) }
    if ((*(uint32_t *)(o.desc + 0x24) & 0x800) == 0)
        panic_ctx("sptm_remap_region_rnx", "sptm_init.c", 0x6ef,
                  "papt_start(%#llx), num_mappings(%u), flags(%#x)", ...,
                  w0 = 0x19, bl 0xfffffff0270f4b38);      // bloc à 0xfffffff0270b2a88
    uint64_t a = o.start + *(uint64_t *)(o.desc + 0x10) - *(uint64_t *)(o.desc + 0x18);
    uint32_t w2 = *(uint8_t *)0xfffffff027090499;         // octet constant = 0x06 (fichier 0x8c499)
    tailcall sub_fffffff0270d4138(a, o.flags, w2, 3);
}
```

Détails vérifiés :
- `sub_fffffff0270b2788(out, base, count, 0x19)` est appelé avec `x0 = argv[0]`, `x1 = argv[1]`,
  `w2 = argv[2]` ; le handler ne transmet pas de 4e argument (x2 perdu) ; `w3 = 0x19`.
- après retour, le handler lit `out.start` (`[fp-0x20]`), `out.desc` (`[fp-0x10]`),
  `out.flags` (`[fp-0x8]`), teste le bit 11 (0x800) de `*(u32*)(desc+0x24)`.
- calcul : `x0 = o.start + [desc+0x10] - [desc+0x18]` (l'offset dans la région + un champ du
  descripteur).
- `w1 = out.flags` ; `w2 = 0x06` (constant) ; `w3 = 3` ; saut (`b`, pas `bl`) à
  `sub_fffffff0270d4138` après `autibsp`.
- `0xfffffff0270d4138` est une routine interne partagée : 3 appelants BL (`0xfffffff0270b5768`,
  `0xfffffff0270d47e0`, `0xfffffff0270db054`) et 2 tail-calls B (le handler REMAP et
  `0xfffffff0270d546c`). Son code n'est pas analysé ici.

### 4.2 Helper de validation `sub_fffffff0270b2788` (offset 0xae788, 0xae788–0xae9ec)

Pseudo-code (d'après `disass_validator_27.3.txt` ; les noms de champs entre guillemets sont ceux
des messages d'erreur) :

```c
void validate_region(out *o, uint64_t base, uint32_t count, int code) {
    if (*(u64*)0xfffffff027106040 & 0x20000)             // bit 17 = 0x11
        panic("Unexpected bootstrap stages reached", "bootstrap_stage_enforce_before", ...);
    if (count == 0) panic_line("page_count", 0x5ed);      // 0xfffffff0270b289c
    uint64_t lo = *(u64*)0xfffffff027090ff8;              // borne basse (données)
    uint64_t hi = *(u64*)0xfffffff027101eb0;              // borne haute (__DATA.__bss)
    if (base < lo || base >= hi) panic_line("base_addr", 0x5f2);      // 0xfffffff0270b28bc
    uint64_t end = base + ((uint64_t)count << 14);        // 16 Kio par page
    if (end < base) panic_line(..., 0x5fa);               // overflow
    if (end - 1 < lo || end - 1 >= hi) panic_line(..., 0x5fa);
    // test de borne sur count : sub w10, w2, #0x40000 ; cmn w10, #0x40000 ; b.ls -> panic
    // (bloc panic vers 0xfffffff0270b2940, lignes 0x5fa..0x65c ; sémantique exacte non détaillée ici)
    if (base & 0x3fff) panic_line("base_addr", ...);      // alignement 16 Kio (0xfffffff0270b2988)
    // recherche linéaire dans la liste de régions :
    n = *(u32*)0xfffffff027101220;                        // __DATA.__bss
    for (i = 0; i < n; i++) {
        desc = *(u64*)(0xfffffff027101228 + i*8) ...      // en réalité parcours par pas de 40 o
        // desc = 0xfffffff027101228 + i*40  (add x15 = 5*i ; x14 = base + x15*8)
        start = *(u64*)(desc + 0x18); pages = *(u32*)(desc + 0x20);
        if (base >= start && end <= start + ((u64)pages << 14))
            found = desc;
    }
    if (!found) panic_line("target_papt_start" / "num_mappings", 0x670/0x65c...); // 0xfffffff0270b29cc
    o->start = base; o->end = end; o->desc = found; o->flags = count;   // stp x1,x9 / str x11 / stp w2,wzr
}
```

Précisions vérifiées :
- La liste de régions est à `__DATA.__bss` : compteur `0xfffffff027101220`, entrées à
  `0xfffffff027101228`, pas de **40 octets** (`i*5*8`). Champs utilisés : `+0x10` (u64, utilisé
  par le handler), `+0x18` (u64, début), `+0x20` (u32, nombre de pages de 16 Kio), `+0x24` (u32,
  bits de capacité ; le handler exige le bit 11 = 0x800).
- Le helper contient plusieurs blocs de panic (0xfffffff0270b289c à 0xfffffff0270b29e8) avec des
  noms de fonction appelante : `sptm_prepare_region_for_remapping` (ligne 0x65c) et
  `sptm_remap_region_rnx` (bloc dans le handler, ligne 0x6ef), `sptm_slide_region` (bloc avant le
  helper, 0xfffffff0270b26xx), plus `validate_page_count`, `base_addr`, `page_count`,
  `num_mappings`, `target_papt_start`. Le helper est donc partagé par `SLIDE_REGION` (slot 20) et
  `REMAP_REGION_RNX` (slot 51), avec des codes w3 différents (0x19 pour REMAP).
- Les blocs de panic chargent le nom de la fonction, le fichier (`sptm_init.c` ou
  `sptm_validation.h`) et un numéro de ligne, puis appellent `0xfffffff0270f4b38` (w0 = code
  d'événement, ex. 0x19) ou `0xfffffff0270f4af8` (message de bootstrap). Aucun retour normal n'est
  visible depuis ces blocs.

### 4.3 Ce que fait réellement l'opération

**Faits** : le handler valide `(base, count)` contre la liste de régions enregistrées, exige le bit
de capacité 0x800 sur le descripteur trouvé, calcule une adresse `base + desc[0x10] - desc[0x18]`
et appelle la routine partagée `0xfffffff0270d4138` avec `(adresse, flags, 0x06, 3)`.
**Hypothèse** : `REMAP_REGION_RNX` sert, pendant l'initialisation SPTM (`sptm_init.c`), à
(re)mapper une région de la table de pages (PAPT) avec des attributs particuliers (« RNX » non
défini : peut-être Read/No-eXecute, ou un nom interne Apple) ; le contrôle « bootstrap stage »
indique une fenêtre d'utilisation liée au démarrage. La routine `0xfffffff0270d4138` est partagée
avec d'autres appelants (dont un proche de `FIXUPS_COMPLETE`), ce qui suggère un mécanisme
générique de mise à jour de mappings.
**Spéculation (à vérifier, pas une faille)** : la validation et l'usage sont dans deux fonctions
différentes (le handler passe à la routine partagée une adresse dérivée du descripteur trouvé) ;
une éventuelle incohérence d'état entre la validation et l'usage (verrou, modification de la liste
de régions, TOCTOU) serait le seul angle à auditer. Rien ne l'étaye à ce stade.

---

## 5. Comparaisons de versions

| Élément | 27.2.1 (24B156) | 27.3 (24C69) | 27.4b1 (24D5036h) |
|---|---|---|---|
| Taille `__text` | 0x5c968 | 0x5cdac (+0x444) | 0x5cddc (+0x30 vs 27.3) |
| Chaînes `sptm_remap_region_rnx`, `sptm_prepare_region_for_remapping` | absentes | présentes (offsets 0x29d0, 0x2d63) | présentes (mêmes offsets) |
| `SPTM_FUNCTIONID_REMAP_REGION_RNX` | absent (40 noms) | présent (41 noms) | présent |
| Table A slot 51 | vide | `REMAP_REGION_RNX` → handler 0xae9ec | idem 27.3 (0xae9ec) |
| Table A slot 50 `OUTPUT_AREA` | handler offset 0xaea70 | 0xaebb0 | 0xaebb0 |
| Helper `sub_fffffff0270b2788` (0xae788) | absent à cet emplacement (milieu d'une autre fonction) | présent (612 o) | présent, code identique à 27.3 aux 4 octets de BL près |
| Handler `sub_fffffff0270b29ec` (0xae9ec) | absent (milieu d'une autre fonction) | présent (208 o) | présent, code identique à 27.3 aux 2 octets de BL près |
| Routine `sub_fffffff0270d4138` | (non comparée en détail) | — | 7 octets de diff. (immédiats BL) sur 768 |
| Table A : handlers décalés | — | référence | 29 handlers décalés (surtout +0x30) ; REMAP, SLIDE_REGION, OUTPUT_AREA, LOCKDOWN inchangés |

Diffs d'octets 27.3 → 27.4b1 (validés comme des déplacements de cibles BL) :
- helper + handler : offsets 0xae898, 0xae93c, 0xae984, 0xae9c8 (helper) et 0xaea84, 0xaeab8
  (handler) ; chaque mot passe p. ex. de `98080194` à `a4080194` (+0x30 sur la cible du BL).
- routine partagée : 0xcd1dc, 0xcd204, 0xcd22c, 0xcd254, 0xcd27c, 0xcd2d4, 0xcd328 (immédiats BL).
- Conclusion : **aucune modification de logique** de `REMAP_REGION_RNX` entre 27.3 et 27.4 bêta 1.

27.2.1 : la table A contient 40 noms ; `OUTPUT_AREA` (slot 50) est le dernier handler nommé avant
les slots vides. `sptm_slide_region` (0xb26xx en 27.3) appelait déjà un code de validation en
27.2.1, mais le helper sous sa forme 27.3 (appelé par REMAP) n'existe pas.

---

## 6. Évaluation honnête

### Faits
- Table de dispatch trouvée (3 tables de 64 entrées, descripteurs à 0x8de68, accès par
  `sub_fffffff0270e3704`/`sub_fffffff0270e2f80`).
- `REMAP_REGION_RNX` = slot **51** de la table A, handler **0xfffffff0270b29ec**, nouveau en 27.3,
  inchangé en 27.4b1.
- Les chaînes nouvelles ne servent qu'à des messages d'erreur/panic ; elles ne sont pas des
  marqueurs de fonctionnalité activée.
- Le handler exige l'état de bootstrap « after » (bit 0x10) et un descripteur de région avec le bit
  de capacité 0x800 ; il valide alignement 16 Kio, bornes globales et appartenance à une région
  enregistrée avant de tail-appeler une routine interne partagée.
- Aucun appel direct au handler : il n'est invoqué que via le mécanisme de dispatch SPTM
  (domaine → table → index).

### Hypothèses (non prouvées)
- Fonction destinée à l'initialisation / au boot de SPTM (`sptm_init.c`), piste « boot-time ».
- Le nom RNX pourrait désigner un attribut de permission (ex. Read/No-eXecute) ; non établi.
- Le handler n'est pas nécessairement appelé sur un appareil donné : dépend des chemins qui
  invoquent le slot 51 (XNU/TXM/SK, hibernation, fixups). Ces appelants ne sont pas dans
  `sptm.macho` (ou passent par le dispatch encodé) et restent à identifier (XNU 27.3, TXM).

### Spéculations
- Aucune faiblesse identifiée. Une piste d'audit (non étayée) serait une incohérence entre la
  validation et l'usage (état de la liste des régions, verrouillage, réutilisation de l'adresse
  calculée) dans la routine partagée `0xfffffff0270d4138`.

### Échecs / limites
- L'ancien motif « `ldr x3, [x29, x26, lsl #3]` à l'offset 0x152cc » n'existe pas dans 27.3 ;
  l'ancien « index 40 » était faux.
- Pas de symboles : la sémantique exacte de `sub_fffffff0270d4138`, des champs de descripteurs
  (+0x10, +0x24) et de la constante 0x06 à `0xfffffff027090499` n'est pas établie.
- Pas d'exécution dynamique de SPTM (pas d'émulateur ni de banc A15 ici) : impossible de confirmer
  qu'un appel au slot 51 est possible depuis XNU/TXM en 27.3, ni ce que fait la routine interne.
- Les appelants côté XNU/TXM n'ont pas été analysés dans cette mission.

---

## 7. Prochaines étapes proposées

1. Analyser les appelants du dispatch encodé dans **XNU 27.3** (kernelcache) et **TXM 27.3** :
   chercher qui appelle les endpoints SPTM avec un ID encodé dont l'index vaut 51, et dans quel
   contexte (boot, hibernation, mémoire media, etc.).
2. Analyser `sub_fffffff0270d4138` (routine partagée) et les autres appelants pour comprendre
   l'effet réel du remap et les éventuels contrôles manquants.
3. Auditer la cohérence validation/usage (verrous, liste de régions à `0xfffffff027101220`,
   modifiabilité après boot) — sans conclure sans preuve.
4. Réévaluer la priorité : `REMAP_REGION_RNX` n'est pas une « fonction accessibles depuis une app
   » ; c'est une fonction ID interne de SPTM, appelable seulement via le mécanisme de dispatch
   privilégié. Le véritable intérêt serait un appelant noyau qui l'expose ou une erreur de
   validation ; à chercher côté XNU/TXM.

---

## 8. Fichiers livrés (tous dans `agents/sptm-remap/`)

| Fichier | Contenu |
|---|---|
| `RAPPORT.md` | Ce rapport |
| `tables_27.3.txt` | Tables A/B/C complètes (index, nom, handler VA/offset, prologue) |
| `table_A_versions.json` | Table A (nom + offset handler) pour 27.2.1, 27.3, 27.4b1 |
| `disass_REMAP_handler_27.3.txt` | Désassemblage ipsw du handler (0xfffffff0270b29ec) |
| `disass_validator_27.3.txt` | Désassemblage ipsw du helper (0xfffffff0270b2788) |
| `xrefs_strings.txt` | Sortie de la recherche de xrefs des 3 chaînes sur les 3 versions |
| `xref_strings.py` | Script de recherche des xrefs (ADRP+ADD, ADR, LDR littéral, pointeurs 64 bits) |
