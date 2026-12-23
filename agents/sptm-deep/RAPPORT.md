# SPTM 27.3 — `REMAP_REGION_RNX` (slot 51) : routine partagée `0xfffffff0270d4138` et appelants

Sous-agent « sptm-deep », 2026-12-23. Périmètre : `Nobreak/agents/sptm-deep/` uniquement
(scratch : `/tmp/sptm-deep/`). Analyse **statique** uniquement : aucun appareil, aucune exécution.

Cibles : iPhone 13 Pro (iPhone14,2, t8110), iOS 27.3 (24C69). Binaires :

- `lab/13pro/27.3-24C69/sptm.macho` + `txm.macho` + `kernelcache.bin` (comparés à
  `lab/13pro/27.4b1-24D5036h/`).
- Convention SPTM : `VA = 0xfffffff027004000 + offset_fichier` (comme `agents/sptm-remap/`).
  Adresses XNU : VA non glissées du fileset `com.apple.kernel` (base `0xfffffff00700c000`).

---

## 0. Résumé

1. **`sub_fffffff0270d4138` est `bootstrap_retype_frames`** (nom donné par ses propres chaînes de
   panic : `bootstrap_retype_frames`, « Called with [num_frames] of zero », « Range overflow while
   attempting to retype frames »). C'est un helper de boot bas niveau : il parcourt des frames de
   16 Kio, **réécrit l'octet de type** dans la table de frames (`+0x2`), met à jour la permission
   PAPT (ou démaple la page), puis fait un TLBI si nécessaire. Il **ne passe pas** par la matrice
   de transitions de `sptm_retype()`.
2. **5 appelants seulement** (scan exhaustif `BL`/`B` du `__text` SPTM) : le handler
   `REMAP_REGION_RNX` (0xfffffff0270b2a60, tail-call) et **4 appelants internes de boot**
   (0xfffffff0270b5768, 0xfffffff0270d47e0, 0xfffffff0270db054, 0xfffffff0270d546c), tous avec des
   types/argguments fixés par le code de boot (aucune donnée attaquant).
3. **Handler `REMAP_REGION_RNX` = `sub_fffffff0270b29ec`** (table A, slot 51). Il exige que
   `*(u64*)0xfffffff027106040` ait le **bit 16 (0x10000)** ; son validateur
   `sub_fffffff0270b2788` **panique si le bit 17 (0x20000)** est positionné ; puis il appelle
   `bootstrap_retype_frames(papt_start, count, 0x6, 0x3)`.
   - Le bit **0x10000** est annoncé par le handler **`FIXUPS_COMPLETE`** (0xfffffff0270b5810, à
     0xb5a34 : `mov w8,#0x10000; ldsetl x8,x8,[x22]`).
   - Le bit **0x20000** est annoncé par le handler **`LOCKDOWN`** (0xfffffff0270b1d08, à 0xb2050 :
     `mov w8,#0x20000; ldsetl x8,x8,[x21]`).
   - **La fenêtre d'appel est donc strictement comprise entre `FIXUPS_COMPLETE` et `LOCKDOWN`**
     (boot uniquement). Après `LOCKDOWN`, toute invocation panique dans le validateur.
4. **XNU 27.3 possède un stub généré pour l'endpoint 51** (x16 = `0x33`) à
   `0xfffffff00aa9ec40`… mais **il n'a aucun appelant** : 0 `BL`, 0 référence `ADRP/ADD`/`ADR`,
   0 pointeur 64 bits dans les données, absent des symboles exportés (`__symbolsets`). Même
   situation en 27.4b1 (stub `0xfffffff00ab56628`, 0 appelant). TXM n'appelle pas 0x33 (SVC 0,
   0x25, 0x26 ; x16 = 0..4 seulement ; sa table B n'a que 4 endpoints).
5. Le boot XNU appelle bien les deux jalons : `FIXUPS_COMPLETE` (x16=0xf) depuis le `__bootcode`
   (gate `0xfffffff00aacc05c`), puis `machine_lockdown` (`0xfffffff00a3e7ca8`, appelée par la
   séquence d'init du noyau `0xfffffff00a2aa00c`), qui appelle `SLIDE_REGION` ×5 puis `LOCKDOWN`
   (x16=0, wrapper `0xfffffff00aa9e844`) à `0xfffffff00a3e7cec`.
6. **Conclusion : aucune surface d'attaque runtime via `REMAP_REGION_RNX` en 27.3 ; aucun bug
   exploitable démontré.** Le seul effet de l'endpoint est de transformer des frames
   `SPTM_XNU_CODE` (6) en `SPTM_RO` (3) — une restriction — dans une fenêtre de boot. Un attaquant
   noyau qui appellerait le stub après le boot déclencherait un panic SPTM (déni de service), pas
   une élévation. Une invocation dans la fenêtre exigerait du code noyau/boot avant
   `machine_lockdown` (pas un chemin userland).
7. Recoupement : une analyse publique d'un autre SoC/build (`AzozzALFiras/iOS-Research`, t8140,
   24C5037i, SPTM-820.60.12) conclut aussi « boot-time only, no runtime GL1 surface » pour
   `REMAP_REGION_RNX` (§ 8). Les adresses et le bit de gate diffèrent de notre binaire t8110 :
   c'est une convergence, pas une preuve pour notre cible.

---

## 1. Méthode

- Python 3.12 + **capstone 5.0.7** (venv `/tmp/sptm-deep-venv`), `md.skipdata=True` pour traverser
  les mots non décodés (`genter`/fallback) sans s'arrêter.
- Parsing Mach-O et fileset noyau (LC_SEGMENT_64, LC_FUNCTION_STARTS, LC_FILESET_ENTRY) maison ;
  `VA = vmaddr + (offset - fileoff)` pour XNU.
- Scanner de références : balayage linéaire de `__text`/`__bootcode`/`__hib_text`, suivi des
  `ADRP+ADD`/`ADR` et des `BL`/`B` immédiats ; index par fonction (LC_FUNCTION_STARTS).
- Vérifications croisées : table de dispatch de `agents/sptm-remap/` (table A, 64 slots × 24 o,
  slot 51 → handler `0xfffffff0270b29ec`), `__symbolsets` de `com.apple.kernel` (noms exportés),
  comparaison octet à octet SPTM 27.3 ↔ 27.4b1.
- Scripts livrés dans ce dossier : `macho_dis.py`, `kernelcache.py`, `scan_xnu.py`,
  `xnu_gates.py` (liste des stubs de gate XNU + valeur x16 + appelants `BL`). Les désassemblages
  sont des sorties annotées (chaînes, cibles) mais **pas** un désassembleur agréé : capstone ne
  connaît ni `genter` ni l'instruction de fallback.

Limites : pas de symboles SPTM/TXM ; noms de fonctions déduits des chaînes de panic ; pas
d'exécution dynamique ; certains globals (pointeurs de tables) valent 0 dans le fichier et ne
sont initialisés qu'au boot.

---

## 2. L'état de bootstrap `0xfffffff027106040` (`__DATA.__common`)

C'est un mot de 32 bits (lu par `ldapr`/`ldar`, modifié par `ldsetl`/`ldclr*`). Il encode les
« bootstrap stages » annoncés (`bootstrap_stage_announce`, chaîne `0xfffffff027011941`).

| Code | Adresse | Contrôle |
|---|---|---|
| Handler REMAP `0xfffffff0270b29ec` | 0xfffffff0270b2a00–0xb2a84 | `ldapr x9,[x8]` ; `tbz w9,#0x10` → panic `bootstrap_stage_enforce_after` (attendu `0x10000`) |
| Validateur `0xfffffff0270b2788` | 0xfffffff0270b2798–0xb27a4, panic 0xb2878 | `tbnz w9,#0x11` → panic `bootstrap_stage_enforce_before` (attendu `0x20000`) |
| `bootstrap_retype_frames` | 0xfffffff0270d415c–0xd4168, panic 0xd4460 | `tbz w8,#8` → panic `bootstrap_stage_enforce_after` (attendu `0x100`) |
| `bootstrap_retype_papt_range` | 0xfffffff0270d538c (ou 0xd546c), panics 0xd5470/0xd5494 | exige `0x100`, refuse `0x20000` |
| Handler `FIXUPS_COMPLETE` `0xfffffff0270b5810` | **0xb5a34** | `mov w8,#0x10000 ; ldsetl x8,x8,[x22] ; tbnz w8,#0x10` → panic « stage already reached » (`bootstrap_stage_announce`, 0xb5adc) |
| Handler `LOCKDOWN` `0xfffffff0270b1d08` | **0xb2050** (et test 0xb1e40) | `mov w8,#0x20000 ; ldsetl x8,x8,[x21] ; tbnz w8,#0x11` → panic « already reached » (0xb2100/0xb2114) |

Autres bits observés dans le même mot (pour mémoire, non analysés ici) : bit 7 (`0x80`) testé par
0xe223c/0xe27b8/0xe3618/0xe3bd0 ; bit 8 (`0x100`) testé par de nombreux handlers (map/retype…),
`0xb4d84` annonce `0x8000` (bit 15 après test du bit 14) ; `0xb5b94` annonce `0x4000` ; `0xb1c38`
annonce `0x2000` ; `0xb2d10` fait `ldsetl #1`.

### Côté XNU : les deux jalons sont dans le boot

- **`FIXUPS_COMPLETE`** : dans `__bootcode`, gate à `0xfffffff00aacc05c`, précédée de
  `mov x16,#0xf` (x16 = endpoint 15, table 0, domaine XNU). C'est le premier appel SPTM de XNU
  (`start_sptm.s` : après `VBAR_EL1`, avant `arm_init`).
- **`LOCKDOWN`** : `machine_lockdown` = fonction `0xfffffff00a3e7ca8` (chaîne
  `"machine_lockdown"` à `0xfffffff007049e7e`). Elle appelle d'abord `0xfffffff00a3dca4c`
  (0xa3e7cb8), qui fait **5 appels `BL` au stub `SLIDE_REGION`** (x16=`0x14`, wrapper
  `0xfffffff00aa9ec04`, sites 0xa3dca74/a4/ec/b08/b20), puis appelle le wrapper `LOCKDOWN`
  (x16=0, `0xfffffff00aa9e844`) à **0xfffffff00a3e7cec**.
  `machine_lockdown` est appelée sans condition par la séquence d'initialisation du noyau
  `0xfffffff00a2aa00c` (site `0xa2aa56c`, juste avant `PE_lockdown_iokit`).
- Conséquence : `FIXUPS_COMPLETE` positionne 0x10000, `machine_lockdown` positionne 0x20000
  pendant le boot, **avant le userland**. La fenêtre où `REMAP_REGION_RNX` accepte un appel est
  donc un intervalle de boot (entre ces deux appels). *(Déduction statique du chemin d'appel ;
  pas de trace dynamique.)*

---

## 3. Handler `REMAP_REGION_RNX` et validateur

### 3.1 Handler `sub_fffffff0270b29ec` (offset fichier 0xae9ec, 208 o)

```c
void sptm_remap_region_rnx_handler(u64 base, u64 count) {
    if (!(*(u64*)0xfffffff027106040 & 0x10000))      // 0xb2a00..0xb2a84
        panic_stage("bootstrap_stage_enforce_after", 0x10000, state);
    struct out { u64 start, end, desc, flags; } o;     // 32 o sur pile, initialisé à 0
    validate_region(&o, base, (u32)count, 0x19);       // 0xb2a24 -> 0xfffffff0270b2788
    if (!(*(u32*)(o.desc + 0x24) & 0x800))             // 0xb2a30/0xb2a34
        panic_ctx(0x19, "sptm_remap_region_rnx", "sptm_init.c", 0x6ef,
                  "papt_start(%#llx), num_mappings(%u), flags(%#x)",
                  papt_start, count, desc->caps);       // bloc 0xb2a88
    u64 papt_start = o.start + *(u64*)(o.desc + 0x10) - *(u64*)(o.desc + 0x18); // 0xb2a38..0xb2a40
    u8  arg2 = *(u8*)0xfffffff027090499;               // = 0x06 (fichier 0x8c499 ; qword 0xc06)
    return bootstrap_retype_frames(papt_start, (u32)o.flags, arg2, 3); // tail b 0xb2a60
}
```

Détail vérifié : `w1 = out.flags` (= `count`), `w2 = 0x06`, `w3 = 3` ; `ldrb w2,[x8,#0x499]` au
0xb2a4c. La constante à `0xfffffff027090499` vaut bien `0x06` (octet bas du qword `0xc06` lu à
`0xfffffff027090498`).

### 3.2 Validateur `sub_fffffff0270b2788` (offset 0xae788, 612 o)

Pseudo-code (contrôles, dans l'ordre) :

```c
void validate_region(out *o, u64 base, u32 count, int code /*0x19*/) {
    if (state & 0x20000) panic_before(0x20000);           // 0xb27a4 -> 0xb2878
    if (count == 0) panic("page_count" / 0x5ed);           // 0xb27a8
    lo = *(u64*)0xfffffff027090ff8; hi = *(u64*)0xfffffff027101eb0; // 0xb27ac..0xb27b8
    if (base < lo || base >= hi) panic(0x5f2);             // 0xb27c0..0xb27c8
    end = base + ((u64)count << 14);
    if (end < base) panic(0x5fa);                          // 0xb27cc/0xb27d0 (overflow)
    if (end - 1 < lo || end - 1 >= hi) panic(0x603);       // 0xb27d4..0xb27e0
    if (count > 0x3ffff) panic("validate_page_count", max=0x3ffff); // 0xb27e4..0xb27ec -> 0xb2940
    if (base & 0x3fff) panic("base_addr" / 0x3ab);         // 0xb27f0..0xb27f4
    n = *(u32*)0xfffffff027101220;                         // nb de régions (0 -> panic 0xb29cc)
    for (i = 0; i < n; i++) {                              // entrées 0x28 o à 0xfffffff027101228
        d = 0xfffffff027101228 + i*0x28;
        if (base < *(u64*)(d+0x18)) continue;              // start
        if (end > *(u64*)(d+0x18) + ((u64)*(u32*)(d+0x20) << 14)) continue; // start + pages*16K
        found = d;                                         // garde le DERNIER descripteur qui contient
    }
    if (!found) panic("target_papt_start"/0x670);          // 0xb285c -> 0xb29cc
    o->start = base; o->end = end; o->desc = found; o->flags = count; // 0xb2860..0xb2868
}
```

Champs du descripteur de région utilisés ailleurs : `+0x10` (u64, « papt base » utilisé par le
handler), `+0x18` (start), `+0x20` (pages en 16 Kio), `+0x24` (capacités u32 ; bit 11 = 0x800
exigé par REMAP). La table des régions (compteur `0xfffffff027101220`, entrées
`0xfffffff027101228`, pas 0x28) est en `__DATA.__bss` : remplie par SPTM au boot, non modifiable
par XNU.

Remarques d'audit :
- le validateur ne vérifie pas l'alignement de `desc+0x10` ; c'est la routine qui borne
  `papt_start` et `papt_start + (count-1)<<14` dans `[*(0xfffffff0270921c8),
  *(0xfffffff0270921d0))` (fenêtre PAPT) — mais elle ne vérifie pas non plus l'alignement 16 Kio
  de `papt_start` (elle arrondit vers le bas via `(papt_start - papt_base) >> 14` pour l'index de
  frame). Voir § 7 : non exploitable, les champs du descripteur sont des données de boot SPTM.
- en cas de régions qui se chevauchent, c'est la dernière qui gagne (`csel`) ; la table est
  construite par SPTM au boot (données fixes).

---

## 4. Routine partagée `bootstrap_retype_frames` (`0xfffffff0270d4138`)

Offset fichier 0xcd138, 0x3cc octets de code + blocs de panic jusqu'à 0xd4504. Elle est appelée
avec `(x0 = papt_start, w1 = count, w2 = old_type, w3 = new_type)`.

```c
void bootstrap_retype_frames(u64 papt_start, u32 count, u32 old_type, u32 new_type) {
    state = *(u64*)0xfffffff027106040;
    if (!(state & 0x100)) panic_after(0x100);              // 0xd4168 -> 0xd4460
    if (count == 0) panic("bootstrap_retype_frames: Called with [num_frames] of zero"); // 0xd4170
    papt_base = *(u64*)0xfffffff0270921c8;                 // fenêtre PAPT (runtime)
    papt_top  = *(u64*)0xfffffff0270921d0;
    if (papt_start < papt_base || papt_start >= papt_top) panic("Range overflow..."); // 0xd4184..0xd418c
    last = papt_start + ((u64)(count - 1) << 14);
    if (last < papt_start || last < papt_base || last >= papt_top) panic(...); // 0xd4190..0xd41a8
    start_idx = (papt_start - papt_base) >> 14;
    end_idx   = start_idx + count;                         // w23, contrôle de retenue 0xd41b4
    type_entry = 0xfffffff027092200 + new_type * 0x90;     // table des types (64 × 0x90 o)
    for (idx = start_idx; idx != end_idx; idx++) {         // 0xd41ec..0xd420c
        fte = *(u64*)0xfffffff0270904f0 + idx * 16;        // table de frames (pointeur runtime)
        if (old_type != 0x46 && fte->type /* +0x2 */ != old_type) continue; // 0xd4228..0xd4238
        fte->type = new_type;                              // strb w20,[x8,#2]  0xd423c
        pa = papt_base + (idx << 14);                      // 0xd4240..0xd4248
        pa2 = translate_via_io_ranges(pa);                 // table 0xfffffff027101a00 (0xd425c..0xd42b4)
        if (type_entry->sprr /* +0x6 */ == 0xff)
            bootstrap_unmap_page(pa2);                     // 0xd431c -> 0xfffffff0270d3e40
        else
            papt_perm_update(pa2, type_entry->sprr, 0x46); // 0xd4200 -> 0xfffffff0270d3cc4
    }
    // post-traitement : 1re page de la plage
    pa = translate(papt_base + ((papt_start - papt_base) & ~0x3fff)); // 0xd4360..0xd43d0
    if (fte(pa)->type == 8) {                              // SPTM_KERNEL_ROOT_TABLE
        dsb ishst; sptm_bootstrap_tlbi(pa, count); dsb nsh; isb; // 0xd442c..0xd443c
    }
}
```

Éléments vérifiés :

- **Nom** : bloc de panic 0xd4460–0xd4504 ; chaînes : `bootstrap_retype_frames`
  (`0xfffffff027011b0c`), « %s: Called with [num_frames] of zero » (0x11ae7), « Attempted to
  retype a non-managed frame %p %u » (0x11b24), « Range overflow while attempting to retype frames
  %p %u » (0x11b56), « Invalid new type %u » (0x11b91, utilisé par le wrapper par nom).
- **Table des types** : base `0xfffffff027092200`, 64 entrées de 0x90 o (indexée par `new_type`).
  Champs utiles : octet `+0x6` = index SPRR passé au helper de permission PAPT. Pour `new_type=3`
  (entrée 3, `0xfffffff027092200+0x1b0`) : qword 0 = `0x000b000000010000`, **octet +6 = 0x0b**.
  Pour `new_type=0x3f` : octet +6 = **0xff** (→ `bootstrap_unmap_page`). La valeur 0x0b pour le
  type 3 correspond à l'index SPRR de `SPTM_RO` dans la doc publique (arxiv 2510.09272,
  annexe 11.M) — cohérent avec l'interprétation « 3 = SPTM_RO » et « 6 = SPTM_XNU_CODE » (annexe
  11.K), qui vient de `sptm_common.h` public et non de notre binaire.
- **Table des frames** : pointeur à `0xfffffff0270904f0` (0 dans le fichier, initialisé au boot),
  entrées de 16 o par frame de 16 Kio ; octet `+0x2` = type de frame. Écriture
  `strb w20,[x8,#2]` à 0xd423c avec `w20 = w3 = 3` (le nouveau type).
- **Filtre** : `old_type == 0x46` est un joker (toutes frames) ; sinon seule une frame dont le
  type vaut exactement `old_type` est réécrite (0xd4228–0xd4238). Le handler REMAP passe
  `old_type = 6`, donc seules les frames `SPTM_XNU_CODE` deviennent `SPTM_RO`.
- **Helpers** (noms lus dans leurs chaînes de panic quand ils existent) :
  - `0xfffffff0270d3cc4` : mise à jour de permission PAPT (teste `0x20000`/`0x100`, résout
    l'adresse PAPT/PTE via un helper `bl 0xfffffff0270d3438`, prend l'index SPRR en `w1` et un
    flag `0x46` en `w2`). Pas de nom de fonction dans ses chaînes.
  - `0xfffffff0270d3e40` = **`bootstrap_unmap_page`** (« PAPT PTE could not be reached »,
    « Invalid PTE found while attempting to unmap page ») : démaple la page PAPT quand le type
    cible a SPRR=0xff.
  - `0xfffffff0270d320c` = **`sptm_bootstrap_tlbi`** (« VA 0x%llx not aligned to root table page
    size ») : TLBI, appelé si la 1re frame est de type 8 (`SPTM_KERNEL_ROOT_TABLE`).
  - `0xfffffff0270d538c` = **`bootstrap_retype_papt_range`** (chaînes 0x11f6b, « Name is NULL »,
    « Invalid new type %u », « attempt to bootstrap-retype via alias PAPT range » , « Unable to
    find requested range ») : wrapper par **nom de région** ; il résout la plage, vérifie les bits
    0x100/0x20000, et tail-calle `bootstrap_retype_frames` à 0xd546c.

---

## 5. Appelants de `bootstrap_retype_frames` (5 sites, exhaustif)

Scan `BL`/`B` immédiats sur tout le `__text` SPTM 27.3 : 5 branches, 0 pointeur brut
(`xrefs_bootstrap_retype_27.3.txt`). Tous les appels internes sont dans du code de boot SPTM.

| Site | Fonction englobante | Contexte (chaînes / preuves) | Arguments |
|---|---|---|---|
| `0xfffffff0270b2a60` (tail `b`) | handler `REMAP_REGION_RNX` 0xfffffff0270b29ec | § 3 | `papt_start`, `count`, `6`, `3` |
| `0xfffffff0270b5768` (`bl`) | `0xfffffff0270b56cc`…0xb580c | boot « Starting TXM… » : appelle `0xfffffff0270d15e8`, imprime « Starting TXM... », `0xfffffff0270bc060`, puis `0xfffffff0270b4b5c`, `0xfffffff02709adf4` | `x0 = cursor [0xfffffff027100730]`, `w1 = (x19 - cursor) >> 14` (x19 arrondi 16 Kio), `w2 = 0xb`, `w3 = 0x3f` |
| `0xfffffff0270d47e0` (`bl`) | `0xfffffff0270d4508`…0xd4888 | helper de boot pour frames/PAPT ; chaînes `bootstrap_expand_page_tables`, `bootstrap_map_region`, `INVALID_FRAME_TYPE` ; exige `w3 == 9` ou `0x14` (0xd4540–0xd4554) | `w1 = 1`, `w2 = 0x46` (joker), `w3 = 9` ou valeur de pile (`w20==2 ? 9 : [sp+0x2c]`) |
| `0xfffffff0270db054` (`bl`) | grande fonction de boot ~0xd96cc… ; chaînes `key-sptm-ctrr`, allocation de pages CTRR | alloue/convertit une frame protégée CTRR ; stocke le pointeur en `0xfffffff0271008c0` | `x0 = [x19+0x4f0]`, `w1 = 1`, `w2 = 2`, `w3 = 0x3f` |
| `0xfffffff0270d546c` (tail `b`) | `bootstrap_retype_papt_range` 0xfffffff0270d538c…0xd5518 | wrapper par nom ; appelé par `LOCKDOWN` (0xb1b20, 0xb1e1c…) avec des noms fixes : `TXM-ro` (0x2c→0x2b), `BootKC-ro` (0x23→…), `BootKC-rs` (2→3), `AuxKC-ro`, `AuxKC-rx` | `x0 = [desc+0x10]`, `w1 = [desc+0x20]`, `w2 = old`, `w3 = new` (depuis le descripteur de région nommé) |

Aucun de ces appels ne prend un argument contrôlé par XNU ou par un attaquant : les types sont
des constantes ou des champs de descripteurs de régions construits par SPTM au boot, et les
adresses proviennent soit du curseur boot, soit de la table de régions SPTM. Le seul chemin
« externe » est le handler REMAP (endpoint 51), fixé à `6 → 3`.

---

## 6. Côté XNU / TXM : qui appelle l'endpoint 51 ?

### 6.1 Stubs de gate XNU

Tous les appels SPTM de XNU passent par un petit stub qui charge `x16 = cible` puis exécute une
instruction de gate (mot `0x20142000` = octets `20 14 20 00`, non décodée par capstone ; chemin
de repli `0xd4e00000` = `00 00 e0 d4` si l'octet `[0xfffffff007c7fe68]` est non nul). Chaque stub
appelle `0xfffffff00a21f9e4` (pré-hook) avant et `0xfffffff00a21fa50` (post-hook) après.

Scan 27.3 (`xnu_gates_27.3.tsv`, 175 stubs) et 27.4b1 (`xnu_gates_27.4b1.tsv`, 175 stubs) :

- **Un seul stub charge x16 = 0x33 (endpoint 51, table 0)** :
  - 27.3 : **`0xfffffff00aa9ec40`** — `bl 0xa21f9e4 ; mov x16,#0x33 ; … gate … ; bl 0xa21fa50`
    (0xaa9ec4c–0xaa9ec78).
  - 27.4b1 : **`0xfffffff00ab56628`**.
- **Ce stub n'a aucun appelant** : 0 `BL`, 0 `ADRP+ADD`/`ADR`, 0 pointeur 64 bits dans tout le
  fichier (recherche brute), absent de `__LINKINFO __symbolsets` (aucun symbole SPTM de remap : côté sptm n'y figurent que `_sptm_retype`, `_sptm_cputrace_*`, `_sptm_gen3dart_*` ; `_mach_vm_remap` est une API Mach sans rapport).
- Pour comparaison, les stubs réellement utilisés ont des appelants `BL` : x16=0x14
  (`SLIDE_REGION`, `0xfffffff00aa9ec04`) → 5 appels dans `0xfffffff00a3dca4c` ; x16=0
  (`LOCKDOWN`, `0xfffffff00aa9e844`) → 1 appel dans `machine_lockdown` (0xa3e7cec) ; x16=1
  (`RETYPE`, `0xfffffff00aa9e880`) → 25 appels ; x16=2 (`MAP_PAGE`) → 9 ; etc.
- 53 stubs ont une valeur x16 ≤ 0x3f (table 0) ; 20 n'ont aucun appelant `BL` (dont 0x33). Le
  bloc de stubs est généré pour tous les endpoints : **la présence d'un stub ne prouve pas un
  usage**.
- 27.4b1 : même compte (175 stubs, x33 = 0 appelant).

### 6.2 TXM et SK

- `txm.macho` 27.3 (et 27.4b1) : instructions SVC = `svc #0` ×3, `svc #0x25` ×2, `svc #0x26` ×1 ;
  valeurs de x16 chargées : `0,1,2,3,4` (plus des constantes non liées) ; 3 mots de gate ;
  **aucun x16 = 0x33**. La table B (`TXM_TO_SPTM`, 4 endpoints : FIXUPS_COMPLETE,
  REGISTER_DISPATCH_TABLE, RETYPE, USER_ASID) ne contient pas REMAP.
- La table C (`SK_TO_SPTM`, 3 endpoints : REGISTER_DISPATCH_TABLE, RETYPE, PHYS_TO_TYPE) non plus.
- Aucun appel direct (BL/B) au handler `0xfffffff0270b29ec` dans SPTM : seul le dispatch
  (table A, slot 51) l'atteint.

### 6.3 Conclusion côté appelants

En 27.3 comme en 27.4b1, **XNU n'appelle jamais `REMAP_REGION_RNX`** ; le stub généré
`x16=0x33` est du code mort (aucune référence). TXM/SK n'ont pas accès à cet endpoint (tables
propres). Le handler n'est par ailleurs utilisable que dans la fenêtre de boot
`FIXUPS_COMPLETE → LOCKDOWN` (§ 2).

---

## 7. Audit validation / usage

Contrôles présents (tous vérifiés dans le désassemblage) :

- état bootstrap : handler exige `0x10000`, validateur refuse `0x20000`, routine exige `0x100` ;
- `count != 0`, `count <= 0x3ffff` (262143 frames = ~4 Go) ;
- `base` et `end-1` dans la mémoire physique gérée `[*(0xfffffff027090ff8),
  *(0xfffffff027101eb0))`, avec contrôle de débordement de `end = base + (count << 14)` ;
- alignement 16 Kio de `base` ;
- appartenance de `[base, end)` à une région enregistrée (table SPTM en `__bss`), et bit de
  capacité `0x800` sur le descripteur ;
- recalcul de `papt_start = base + desc[0x10] - desc[0x18]`, puis **re-validation** dans
  `bootstrap_retype_frames` : `papt_start` et `papt_start + (count-1)<<14` dans la fenêtre PAPT
  `[*(0xfffffff0270921c8), *(0xfffffff0270921d0))`, contrôle de retenue sur l'index de fin ;
- types passés par REMAP fixes (`old=6`, `new=3`) ; le handler ne permet pas de choisir le type.

Observations / angles morts :

1. La routine `bootstrap_retype_frames` **court-circuite la matrice de transitions** de
   `sptm_retype()` (elle écrit directement l'octet de type). C'est par conception un helper de
   boot ; ses 4 appelants internes passent des types constants ou issus de descripteurs de
   régions boot. Aucun appelant ne prend de type/plage contrôlés par XNU à l'exécution.
2. Le handler ne vérifie pas l'alignement de `desc+0x10` ; `bootstrap_retype_frames` non plus
   (il aligne vers le bas par `>>14` pour l'index). En pratique `desc+0x10` et `desc+0x18` sont
   des champs de la table de régions SPTM remplie au boot à partir de données firmware ; XNU ne
   peut pas les modifier (mémoire SPTM). Pas de chemin démontré.
3. Chevauchement de régions : le validateur garde le dernier descripteur contenant la plage
   (`csel … hi`). Là encore, la table est statique après le boot SPTM ; pas de contrôle
   attaquant.
4. Concurrence/TOCTOU : la fenêtre d'appel est le boot pré-`machine_lockdown` (mono-thread côté
   XNU, autres CPU pas encore lancés) ; la table de régions et l'état sont dans la mémoire
   protégée SPTM. Aucune course démontrée. *(Hypothèse : pas de trace dynamique.)*
5. Après `LOCKDOWN`, un appel (même depuis un noyau compromis qui sauterait au stub
   0xfffffff00aa9ec40) déclenche `panic` dans le validateur (`bootstrap_stage_enforce_before`,
   bit 0x20000) : **déni de service, pas élévation de privilèges**. Avant `LOCKDOWN` mais après
   `FIXUPS_COMPLETE`, l'effet serait `SPTM_XNU_CODE → SPTM_RO` sur une région cap 0x800 : une
   restriction d'exécution, pas un gain. Et il faudrait déjà exécuter du code noyau pendant cette
   fenêtre de boot (pas accessible depuis une app).
6. Effet de bord possible de la routine : quand `old_type == 0x46` (joker, utilisé par l'appelant
   0xd47e0 et par `bootstrap_retype_papt_range` pour certains changements de type), toutes les
   frames de la plage sont retypées ; mais ces appels sont internes au boot SPTM avec des plages
   fixes.
7. `bootstrap_retype_papt_range` (0xd538c) vérifie aussi `0x100` / `0x20000` et un alias PAPT ;
   il est appelé par `LOCKDOWN` avec des noms fixes (`TXM-ro`, `BootKC-*`, `AuxKC-*`).

**Aucune faiblesse démontrable identifiée** dans `REMAP_REGION_RNX`, le validateur ou
`bootstrap_retype_frames` : pas de chemin runtime, pas d'argument attaquant, pas de corruption
mémoire (les écritures sont bornées à une table de frames SPTM dans une plage validée).

---

## 8. Recoupement public (non utilisé comme preuve pour notre binaire)

- `AzozzALFiras/iOS-Research`, `27.3/sptm/evidence/remap-region-rnx.md` (consulté le 23/12/2026) :
  analyse de `sptm.t8140.release.im4p` (t8140, 24C5037i, SPTM-820.60.12). Leur conclusion :
  `SPTM_FUNCTIONID_REMAP_REGION_RNX` est **boot-time only** ; handler
  `sptm_prepare_region_for_remapping = FUN_0xfffffff0270d8004`, gaté par le bit 7 de
  `DAT_0xfffffff02710a140` (panic si le bit est positionné après le boot), 40 appelants dans le
  « boot region registrar » avec des noms de régions fixes ; « no runtime GL1 attack surface ».
  → Même conclusion que nous, mais **adresses, fonction et encodage du gate différents** (autre
  SoC/build ; leur binaire est `t8140`). À citer comme convergence, pas comme preuve pour
  `t8110` 24C69.
- arXiv 2510.09272, « Modern iOS Security Features — A Deep Dive into SPTM, TXM, and Exclaves » :
  convention d'appel `GENTER` avec cible dans x16 (domaine/table/endpoint), types de frames
  (`SPTM_RO`=3, `SPTM_XNU_CODE`=6), index SPRR (`SPTM_RO`=0xb), `sptm_retype()` et sa matrice de
  transitions. Sert à interpréter les constantes 6/3 et l'octet 0xb de la table de types ; notre
  binaire confirme l'octet 0xb pour l'entrée 3.
- Source XNU publique (`apple-oss-distributions/xnu`, `osfmk/arm64/sptm/start_sptm.s`,
  `arm_init_sptm.c`) : `SPTM_LOAD_DISPATCH_ID SPTM_DOMAIN, SPTM_DISPATCH_TABLE_XNU_BOOTSTRAP,
  SPTM_FUNCTIONID_FIXUPS_COMPLETE` puis `SPTM_DOMAIN_ENTER x16` — cohérent avec le gate
  `0xfffffff00aacc05c` (x16=0xf) observé dans notre `__bootcode`. `machine_lockdown` fait partie
  de la séquence d'init du noyau (notre `0xfffffff00a2aa00c`, chaîne « machine_lockdown »).

---

## 9. Faits / hypothèses / échecs

### Faits (vérifiés dans les binaires 27.3 24C69)

- 5 branches vers `0xfffffff0270d4138` (1 tail-call handler, 3 BL, 1 tail-call dans
  `bootstrap_retype_papt_range`) ; aucun pointeur brut.
- Le handler REMAP (slot 51) appelle `bootstrap_retype_frames(papt_start, count, 6, 3)` après
  validation (région + cap 0x800 + état 0x10000 / !0x20000).
- `FIXUPS_COMPLETE` annonce `0x10000` (0xb5a34) ; `LOCKDOWN` annonce `0x20000` (0xb2050).
- XNU 27.3 : stub `x16=0x33` à `0xfffffff00aa9ec40`, 0 appelant, 0 référence ; 27.4b1 :
  `0xfffffff00ab56628`, 0 appelant. TXM : aucun x16=0x33.
- Boot XNU : `FIXUPS_COMPLETE` (gate `0xaacc05c`, x16=0xf) ; `machine_lockdown`
  (`0xa3e7ca8`) appelée par `0xa2aa00c` (0xa2aa56c) → `SLIDE_REGION`×5 puis `LOCKDOWN`
  (0xa3e7cec).
- SPTM 27.3 ↔ 27.4b1 : 6 octets différents dans validateur+handler (immédiats de BL), 8 octets
  dans `bootstrap_retype_frames` (tous dans des BL vers 0xdfed4/0xdfb7c/0xf4af8), 6 octets dans
  `bootstrap_retype_papt_range` (BL) — **aucune logique modifiée** (`version_diff_27.3_27.4b1.txt`).

### Hypothèses (non démontrées dynamiquement)

- Les numéros de type 3 et 6 sont `SPTM_RO` et `SPTM_XNU_CODE` (d'après `sptm_common.h` public et
  cohérence de l'octet SPRR 0xb) ; le nom « RNX » = Read/No-eXecute reste une interprétation.
- Les bits 0x10000 et 0x20000 sont bien positionnés au boot sur un vrai appareil dans l'ordre
  décrit (déduit des handlers et des appels XNU, pas de trace).
- `machine_lockdown` est appelée sur tous les chemins de boot normal (séquence d'init non
  conditionnelle dans le code observé).

### Échecs / limites

- Aucune vulnérabilité trouvée ; l'endpoint est mort côté XNU et auto-fencé après le boot.
- Pas d'exécution dynamique SPTM ni de banc A15 ; valeurs runtime des globals PAPT inconnues
  statiquement (0 dans le fichier).
- Les noms de fonctions sont déduits des chaînes ; pas de table de symboles.
- On n'a pas audité les autres endpoints runtime de la table A (hors périmètre de cette
  mission).

---

## 10. Prochaines étapes proposées

1. **Ne pas investir davantage sur `REMAP_REGION_RNX`** pour une exploitation de 27.3 : boot-only,
   sans appelant XNU, sans effet de privilege (6→3 = restriction).
2. Pour une vraie piste SPTM, auditer les endpoints de la table A **réellement appelés à
   l'exécution** par XNU (1 RETYPE, 2 MAP_PAGE, 3 MAP_TABLE, 5 UPDATE_REGION, 6 UPDATE_DISJOINT,
   7 UNMAP_REGION, 9 CONFIGURE_SHAREDREGION, 20 SLIDE_REGION, 21 UPDATE_DISJOINT_MULTIPAGE, 16/17
   SIGN/AUTH_USER_POINTER, 33 IOFILTER_PROTECTED_WRITE, 40 BATCH_SIGN_USER_POINTER…) : chercher
   une erreur de validation dans ceux-là, ou une confusion de domaine/table dans le dispatch
   (`sub_fffffff0270e2f80`, `sub_fffffff0270e3604`, `sub_fffffff0270e3704`). Le stub x16=0x33
   inutilisé montre que le bloc XNU contient aussi des endpoints sans appelant : vérifier les
   autres endpoints sans appelant (20 stubs x16≤0x3f sans `BL`) au cas où un kext ou un chemin
   indirect les utiliserait.
3. Côté noyau, la piste N-day 27.4b1 (IOHIDFamily, AppleSEPManager, réseau) reste plus
   prometteuse ; hors périmètre de ce sous-agent.

---

## 11. Fichiers livrés (tous dans `agents/sptm-deep/`)

| Fichier | Contenu |
|---|---|
| `RAPPORT.md` | Ce rapport |
| `disass_bootstrap_retype_frames_27.3.txt` | Désassemblage annoté 0xfffffff0270d4138–0xd4508 (routine + panics) |
| `disass_remap_handler_validator_27.3.txt` | Validateur 0xb2788 + handler 0xb29ec |
| `disass_bootstrap_retype_callers_27.3.txt` | Contextes des 4 appelants internes (0xb56cc, 0xd4508, ~0xdaa00–0xdb0e0, 0xd538c) |
| `disass_lockdown_handler_27.3.txt` | Handler LOCKDOWN 0xfffffff0270b1d08 (annonce 0x20000) |
| `disass_fixups_complete_handler_27.3.txt` | Handler FIXUPS_COMPLETE 0xfffffff0270b5810 (annonce 0x10000) |
| `xrefs_bootstrap_retype_27.3.txt` | Branches directes vers 0xfffffff0270d4138 |
| `xnu_gates_27.3.tsv` / `xnu_gates_27.4b1.tsv` | 175 stubs de gate XNU : VA, x16, nb d'appelants BL, premiers appelants |
| `version_diff_27.3_27.4b1.txt` | Diff octet à octet des 3 zones SPTM (BL immédiats seulement) |
| `macho_dis.py`, `kernelcache.py`, `scan_xnu.py`, `xnu_gates.py` | Scripts d'analyse (capstone requis) |
