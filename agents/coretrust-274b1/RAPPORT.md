# CoreTrust / AMFI : diff fonctionnel iOS 27.3 (24C69) → 27.4 bêta 1 (24D5036h)

Sous-agent « coretrust-diff », 2026-12-23. Périmètre : `Nobreak/agents/coretrust-274b1/` et
`/tmp/coretrust/`. Aucun commit, aucun push, aucun appareil touché. **Analyse statique seulement.**

**Statut : diff fait et expliqué en grande partie ; aucune faille de signature exploitable sur 27.3
démontrée. Le changement CoreTrust 27.4b1 ressemble à une évolution d'interface interne (contrat de
résultat), pas au correctif d'une faille de validation de signature. Le changement AMFI est un
durcissement (« main binary »). Un point reste non élucidé (réécriture de F119).**

---

## 0. Résumé

- **27.3 (24C69) et 27.3.1 (24C101) sont identiques octet pour octet** pour CoreTrust et AMFI
  (mêmes SHA-256, cf. § 1). Le seul correctif 27.3.1 est ailleurs (boringssl, MobileBackup, WebKit).
- **CoreTrust 27.3 → 27.4b1** : 139 fonctions dans les deux cas ; **15 fonctions changent réellement**
  (l'ancien décompte de 16 incluait un artefact : la dernière fonction voyait sa taille pseudo-calculée
  absorber `__auth_stubs`, qui grandit de 16 o). `__text` : 44 756 → 44 912 o (+156) ; 1 import en plus
  (34 → 35 stubs) ; `__TEXT.__const` **identique** (36 632 o) ; aucune chaîne changée dans CoreTrust.
- Les 15 fonctions changées forment **un seul changement cohérent** : l'évaluateur interne **F42**
  reçoit 2 nouveaux arguments empilés — un **`mode`** (0, 1 ou 2) et un **3e pointeur de sortie**
  optionnel vers une copie complète d'un objet résultat de **0x130 octets** — et **les 11 appelants
  de F42 sont tous mis à jour** (F3, F4, F6–F10, F43, F47, F49, F109). F82 (appelée par AMFI)
  initialise un objet résultat plus grand ; F27 et F119 sont réorganisées.
  - mode 2 (F3, F4, F6–F9) : force le tampon plat `sp+0x88` quand le drapeau `+0x109` est posé ;
  - mode 1 (F109) : conserve l'ancien parcours de liste chaînée `+0x110` ;
  - mode 0 (F10, F43, F47, F49, et F43/F47/F49) : si le drapeau est posé, renvoie l'erreur
    `0x00050025` (0x5000a + 0x1b) au lieu de parcourir la liste ;
  - le 3e pointeur de sortie est **NULL chez tous les appelants actuels** (fonctionnalité préparée,
    non utilisée dans ce kext) ; la copie `memcpy` de 0x130 o est encadrée par un contrôle de bornes
    (`cmp x21, x21+0x130 ; b.hi → brk 0x5519`).
- **Aucune validation ni borne ne semble retirée** ; aucune table de politique/constante n'est
  modifiée (toutes les différences de `__DATA_CONST.__const` et `__DATA.__data` sont des
  réadressages de pointeurs, vérifié pour 416/421 qwords + les 5 restants = pointeurs vers
  `com.apple.kec.corecrypto` aux mêmes offsets relatifs, et 3 pointeurs de `__data`).
- **La table d'interface `coretrust_t` (7 pointeurs : F63, F64, F65, F39, F79, F80, F81) et ces
  7 fonctions sont inchangées**, ainsi que les 9 imports d'AMFI vers CoreTrust (F69, F75, F78, F67,
  F70, F71, F65, F82, F39) : mêmes fonctions dans le même ordre. Seule F82 (parmi ces 9) change,
  et seulement par l'initialisation de champs supplémentaires de l'objet 0x130.
- **AMFI 27.3 → 27.4b1** : 921 → 923 fonctions ; 2 nouvelles fonctions utilitaires qui testent
  « CodeDirectory version ≥ 0x20400 » et « `CS_EXECSEG_MAIN_BINARY` (bit 0 de `execSegFlags`) » ;
  le hook `execve` tue désormais les binaires qui passent le test de version mais ne sont pas
  « main binary » (nouveau message `AMFI: hook..execve() killing %s (pid %u): '%s' is not signed as
  a main binary.`) ; `vnode_check_signature` (grosse fonction) appelle ces utilitaires et est
  réorganisée ; la fonction de « constraint violation » (« has entitlements but is not a main
  binary ») remplace son test en ligne par les mêmes utilitaires. **C'est un durcissement, pas une
  ouverture.**
- **Hypothèse AIA (release notes 27.4 : « certificate trust evaluation no longer fetches a missing
  intermediate certificate from the AIA caIssuers URL ») : NON étayée pour CoreTrust.** Le kext
  CoreTrust ne fait pas de réseau (aucune chaîne/URL, `__TEXT.__const` identique) ; le changement
  porte sur le contrat de résultat de l'évaluateur. Cette note concerne le cadre Security/trustd
  (TLS + politique X.509 de base), pas le kext. À classer comme sans rapport (voir § 5).
- **Conclusion pour la piste « N-day de signature sur 27.3 »** : rien dans ce diff ne donne de
  faille exploitable sur 27.3. Un correctif silencieux d'un bug inconnu (sans rapport avec les
  signatures) dans la réécriture de F119 ne peut pas être exclu par analyse statique seule
  (cf. § 6). Apple ne publie pas de liste CVE pour les bêtas.
- **Piste publique trouvée hors diff (à connaître)** : « PerfectCheater », un contournement
  CoreTrust public de Sha0huaZhang (mai–juillet 2026) utilisant **deux CodeDirectories (SHA1 d'un
  binaire App Store + SHA256 du binaire attaquant, même TeamID, CMS de l'attaquant)** ; l'auteur
  le dit efficace jusqu'à iOS 17.0.1 inclus, puis **bloqué à partir de 17.0.2 par la logique
  trust-cache/AMFI**. Non testé ici ; voir § 7.

---

## 1. Versions, tailles, empreintes

Fichiers : `lab/13pro/kexts/<version>.{CoreTrust,AMFI}.macho` (extraits des kernelcaches
`lab/13pro/<version>/kernelcache.bin`). Vérifié par `tools/facts.py`.

| Kext | Version | SHA-256 |
|---|---|---|
| CoreTrust | 27.3 (24C69) | `1b7ef58c30391a6df0732fd186ff3e866c5e0bf4906ce735b0494a2ff514bda4` |
| CoreTrust | 27.3.1 (24C101) | `1b7ef58c30391a6df0732fd186ff3e866c5e0bf4906ce735b0494a2ff514bda4` (**identique**) |
| CoreTrust | 27.4b1 (24D5036h) | `5fc3b9dd8a10e214a71af89a623aa1ebcef878aa4524d6c5e8862a6f312e9e36` |
| AMFI | 27.3 (24C69) | `608f69a55a7f692ad6a3d1eeddd53471f643c06a8a46eee4740b868fcc5492b8` |
| AMFI | 27.3.1 (24C101) | `608f69a55a7f692ad6a3d1eeddd53471f643c06a8a46eee4740b868fcc5492b8` (**identique**) |
| AMFI | 27.4b1 (24D5036h) | `21a41ba06dd91794928148030f4dcc375c2a9970920c45503dbcb6ba29a242c2` |

Mesures (fichiers extraits, Mach-O arm64e sans symboles) :

| | CoreTrust 27.3 | CoreTrust 27.4b1 | AMFI 27.3 | AMFI 27.4b1 |
|---|---|---|---|---|
| Fonctions (`LC_FUNCTION_STARTS`) | 139 | 139 | 921 | 923 |
| `__text` (sections) | 44 756 o | 44 912 o (+156) | 174 136 o | ~174 264 o (+128) |
| `__auth_stubs` | 544 o (34 stubs) | 560 o (35 stubs) | 4 336 o (271) | 271 stubs |
| `__auth_got` | 272 o | 280 o | — | — |
| `__TEXT.__const` | 36 632 o | **identique** | — | — |
| `__DATA_CONST.__const` | 17 120 o | 17 120 o (adresses seulement) | — | — |

Autres versions (contrôle de contexte, `tools/kext_diff.py`) :
- 27.2.1 → 27.3 : **0 fonction changée** en logique dans CoreTrust (les 1 569 o de code
  « différents » signalés plus tôt sont des déplacements d'adresses après changement de layout) ;
- 27.0 → 27.2.1 : 2 fonctions CoreTrust modifiées (F80 204→208 o ; F71 492→504 o) ;
- 26.6.1 → 27.0 : grosse refonte (131 → 139 fonctions, nombreuses fonctions changées/ajoutées) ;
- 27.3 → 27.4b1 AMFI : 3 fonctions modifiées + 2 ajoutées + 8 petits wrappers de log (cf. § 4).

---

## 2. Méthode et outils

- `tools/kext_diff.py` (écrit ici) : parse les kexts avec `agents/kernel-274-diff/parse_fileset.py`
  (segments, sections, `LC_FUNCTION_STARTS`), apparie les fonctions par hachage des instructions
  normalisées (mêmes règles que `funcdiff.py`), puis, pour chaque fonction changée, écrit :
  désassemblage annoté ancien/nouveau (capstone 5.0.7 ; cibles de branche → index `F<n>` ou
  `stub#k got[j]`, références ADRP+ADD → section+offset, chaînes `__cstring`/`__os_log` décodées)
  et diff unifié normalisé. Sorties : `out/coretrust_27.3_vs_27.4b1/` (15 fichiers) et
  `out/amfi_27.3_vs_27.4b1/` (14 fichiers).
- Décodage des pointeurs chaînés des kexts (fixups arm64e) : deux formes rencontrées —
  `rebase` 43 bits (bit 63 = 0) et `auth rebase` 32 bits (bit 63 = 1), cible = `0xfffffff007004000 +
  cible`. Validé en retrouvant les débuts de fonctions et la table `coretrust_t`.
- Décharges/diff des sections de données : comparaison qword par qword avec vérification que chaque
  écart correspond à un pointeur vers la même cible sémantique (fonction, section, ou même fonction
  de `com.apple.kec.corecrypto` au même offset relatif).
- Références externes : en-têtes Apple open source `EXTERNAL_HEADERS/CoreTrust/CTEvaluate.h` et
  `libkern/libkern/coretrust/coretrust.h` (xnu `main`) pour nommer les 7 fonctions de
  `coretrust_t` ; `cs_blobs.h` (XNU) pour `CS_EXECSEG_MAIN_BINARY = 0x1` et la disposition de
  `CS_CodeDirectory` (version à +8, `execSegFlags` BE 64 bits à +0x50, donc octet +0x57 = bit 0).
- Reproduction : voir § 8.

Limites : pas de symboles dans les kexts ; les noms de fonctions internes (F3…F138) sont des index
d'ordre de `LC_FUNCTION_STARTS`, pas des noms Apple. Pas de décompilateur (Ghidra non installé) :
lecture assembleur manuelle.

---

## 3. CoreTrust 27.3 → 27.4b1 en détail

### 3.1 Les 15 fonctions changées

Index `F<n>` = ordre de `LC_FUNCTION_STARTS` (identique dans les deux versions ; 139 fonctions).
Les diffs annotés sont dans `out/coretrust_27.3_vs_27.4b1/`.

| Fn | 27.3 (adresse, taille) | 27.4b1 (adresse, taille) | Nature |
|---|---|---|---|
| F3 | `0xfffffff00950c6e4`, 76 o | `0xfffffff0095b0f64`, 88 o | wrapper → F42 ; ajoute `[sp+0x18]=2` (mode) et `[sp+0x20]=0` (3e sortie) ; pointeur de descripteur const inchangé |
| F4 | `0xfffffff00950c730`, 168 o | `0xfffffff0095b0fbc`, 180 o | idem F3 ; réordonne les 3 sorties transmises à F5 (mêmes valeurs) |
| F6 | `0xfffffff00950c880`, 160 o | `0xfffffff0095b1118`, 172 o | idem F3 |
| F7 | `0xfffffff00950c920`, 168 o | `0xfffffff0095b11c4`, 180 o | idem F3 |
| F8 | `0xfffffff00950c9c8`, 160 o | `0xfffffff0095b1278`, 172 o | idem F3 |
| F9 | `0xfffffff00950ca68`, 160 o | `0xfffffff0095b1324`, 172 o | idem F3 |
| F10 | `0xfffffff00950cb08`, 160 o | `0xfffffff0095b13d0`, 168 o | wrapper → F42 avec **mode 0** ; mêmes 2 sorties vers x6/x7 |
| F42 | `0xfffffff00950fecc`, 840 o | `0xfffffff0095b4764`, 896 o | **évaluateur central** : lit le mode et le 3e pointeur de sortie (voir § 3.2) |
| F27 | `0xfffffff00950ed0c`, 800 o | `0xfffffff0095b35dc`, 744 o | gestion d'une liste/zone de blocs de 0x130 o ; réorganisation + appel à F89 ; contrôles de bornes (`brk 0x5519` / `brk 0x5513`) conservés (voir § 3.4) |
| F43 | `0xfffffff009510214`, 72 o | `0xfffffff0095b4ae4`, 80 o | wrapper → F42 avec mode 0 |
| F47 | `0xfffffff009510454`, 212 o | `0xfffffff0095b4d2c`, 228 o | 2 appels à F42 ; chacun reçoit mode 0 / 3e sortie NULL ; offsets de descripteurs décalés |
| F49 | `0xfffffff00951064c`, 240 o | `0xfffffff0095b4f34`, 248 o | wrapper → F42 avec mode 0 |
| F82 | `0xfffffff00951276c`, 672 o | `0xfffffff0095b705c`, 692 o | initialisation d'objet 0x130 : zéros étendus de +0xa0 à +0x120 (voir § 3.3) |
| F109 | `0xfffffff0095152a0`, 576 o | `0xfffffff0095b9ba4`, 584 o | méthode d'objet politique (8 tables 0x38) : appelle F42 avec **mode 1** ; cadre +0x10 |
| F119 | `0xfffffff009515eb8`, 1 472 o | `0xfffffff0095ba7c4`, 1 488 o | évaluateur de politique partagé (appelé par F42, F61, F71) ; **réécriture importante** (voir § 3.5) |

Note : la 16e ligne de l'ancien `core_grep CoreTrust.tsv` (`0xfffffff0095171c8, 668 → 684 o`)
est un **artefact** : c'était la dernière fonction (F138, 124 o, **identique**) dont la taille
pseudo-calculée allait jusqu'à la fin du segment `__TEXT_EXEC`, donc incluait `__auth_stubs`
(+16 o). Vraies fonctions modifiées : **15**.

Non changées et importantes : **F63, F64, F65, F39, F79, F80, F81** (la table `coretrust_t`,
§ 3.6), **F61** et **F71** (travailleurs des API CMS/chaîne), **F5** (remplit une identité BAA),
**F68**, **F101**, **F112**, **F114**, **F115** (appelées par F42), **F83**, **F89**.

### 3.2 F42 — le contrat de résultat change

F42 est l'évaluateur générique appelé par les wrappers de politiques (F3/F4/F6–F10, F43, F47,
F49, F109). Entrées (registres) : `x0/x1` = données + longueur, `x2/x3` = deux booléens/flags
(dont `x2 & 1` choisit le masque de digest 7 ou 4 envoyé à F119), `x4/x5` = sorties (clé/feuille,
vraisemblablement : les wrappers 4 arguments de type `CTEvaluateAcrt/Ucrt` passent leurs deux
pointeurs de sortie ici), `x6/x7` = entrées/sorties optionnelles. Entrées empilées (côté appelant) : `[sp]`, `[sp+8]`, `[sp+0x10]`
(descripteur en `__DATA_CONST.__const`), et **nouveau** : `[sp+0x18]` = mode, `[sp+0x20]` = 3e
pointeur de sortie. F42 lit ces deux nouveaux champs via `x29+0x28` et `x29+0x30`.

Ancien comportement (27.3), après l'appel à F112 et le test `w0 == 0` :
1. `tbnz w24,#0` / `[sp+0x198]` → deux voies selon les flags ;
2. dans la voie « flag » : `ldrb w8,[sp+0x191]` (bit 0 de l'octet +0x109 du nœud 0 du tampon
   `sp+0x88`) ; s'il est nul → `x0 = sp+0x88` (tampon plat), sinon → parcourt la liste chaînée
   `[sp+0x78]` en suivant `+0x110` tant que le bit 0 de `+0x109` est posé, puis utilise le nœud
   trouvé ;
3. appelle F115, F119, F101 ; écrit `[x21+0xf0]` dans `[sp]` et `[x21+0xf8..0x108]` dans
   `[sp+8]` (si non NULL) ; retourne 0 ou un code d'erreur (`0x0005000a` si `sp+0x50` non vidé…).

Nouveau comportement (27.4b1) :
- mêmes étapes, mais dans la voie « flag » :
  ```
  ldr w9, [x29, #0x28]        ; mode (12e argument)
  cmp w9, #2 ; b.eq  plat     ; mode 2 -> x0 = sp+0x88 (tampon plat), même si le drapeau est posé
  cmp w9, #1 ; b.ne  erreur   ; autre -> retourne 0x00050025 (0x5000a + 0x1b ; w0 valait 0x5000a)
  ...                         ; mode 1 -> ancien parcours de liste [sp+0x78]
  ```
- en fin de fonction, si le **3e pointeur** (caller `[sp+0x20]`) est non NULL :
  contrôle `x21 <= x21+0x130`, puis `memcpy(dst, x21, 0x130)` (stub#32, nouvelle importation) et
  écrit aussi `[x21+0xf0]` et `[x21+0xf8..0x108]` dans les deux premières sorties ;
  `w0 = 0`.
- Réorganisation des retours d'erreur (épilogue unique) ; le code d'erreur `0x0005000a` est
  désormais chargé avant le test `cmp x8,x9` ; la branche d'erreur « mode invalide » ajoute
  `0x1b`.

Qui passe quoi (tous les appelants de F42, tous mis à jour) :

| Appelant(s) | mode (`[sp+0x18]`) | 3e sortie (`[sp+0x20]`) |
|---|---|---|
| F3, F4, F6, F7, F8, F9 | **2** | NULL |
| F109 | **1** | NULL |
| F10, F43, F47, F49 | **0** | NULL |

Conséquences logiques :
- Pour les wrappers de politiques (F3, F4, F6–F9), quand le drapeau `+0x109` est posé, le nouveau
  code **ignore la liste** et utilise le tampon plat (avant : parcourait la liste).
- Pour F10/F43/F47/F49 (mode 0), si le drapeau est posé, le nouveau code **échoue** avec
  `0x00050025` au lieu de parcourir la liste.
- Pour F109 (mode 1), le comportement est l'ancien.
- La copie complète de l'objet résultat (0x130 o) via le 3e pointeur n'est utilisée par aucun
  appelant dans ce kext (tous passent NULL) : c'est une extension d'interface préparée.

### 3.3 F82 — initialisation d'objet 0x130 (appelée par AMFI)

F82 est importée par AMFI (stub#7 ; AMFI l'appelle avec `w2=0x10` et deux pointeurs de sortie —
extraction des données CMS/détachées, message AMFI « using cached detached cert data for %s »).
Son code :
- `memset(sp+0x238, 0xaa, 0x4c0)` (stub#33) ; puis remplit de `0xaa` un objet à `sp+0x30` ;
- **27.3** : `0xaa` jusqu'à `x25+0xaf` (dont `str q0,[x25,#0xa0]`), puis plus rien jusqu'à
  `x25+0x14f` (sauf `str xzr,[sp+0x230]`), puis zéros à partir de `x25+0x150` ;
- **27.4b1** : `movi v1.16b,#0xaa` ; `stp q1,q0,[x25,#0xa0]` (aa sur +0xa0..+0xaf, zéros sur
  +0xb0..+0xbf) ; `stp q0,q0,[x25,#0xc0]`, `#0xe0`, `#0x100` (zéros jusqu'à +0x11f) ;
  `str xzr,[sp,#0x150]` (= x25+0x120) ; le reste inchangé.
- Autrement dit : l'objet (taille 0x130) est désormais entièrement initialisé jusqu'à +0x12f ;
  avant, la zone +0xb0..+0x12f restait à `0xaa` (poison). Même signature, même rôle.
- La fin de F82 appelle `F68` avec un pointeur PAC-signé vers F83 (callback) et décode des
  éléments DER (stub#4 avec `x1 = 0x8000000000000000`, `-0x6000000000000000`), puis renvoie
  pointeur + longueur.

### 3.4 F27 (0x130-listes) et F109 (objet politique)

- **F27** (appelée par F16) manipule des blocs de 0x130 octets : met à zéro chaque bloc, chaîne
  les blocs par +0x110/+0x118, applique des contrôles de bornes (`cmp … ; b.hi → brk 0x5519`,
  `brk 0x5513`), appelle F26, puis F89 (0xfffffff009512c88, 2 428 o, **non changée**, déjà appelée
  par F27 en 27.3 ; nouveau : appel après le zéroïne). La nouvelle version réorganise les
  écritures de chaînage (mêmes champs +0x110/+0x118) : 800 → 744 o (code plus compact).
  Les contrôles de bornes observés dans l'ancien code sont toujours présents dans le nouveau
  (aucun retrait identifié).
- **F109** est référencée par 8 tables identiques de 0x38 octets dans `__DATA_CONST.__const`
  (à partir de `__const+0x38e0`, pas de 0x38) :
  `{F138, F109, F110, F131, ptr_const, ptr_const, ptr_const}` — F138 (124 o), F110 (412 o),
  F131 (12 o) et F138/F110/F131 sont inchangées. F109 reçoit un descripteur de politique, appelle
  F42 avec **mode 1**, un tampon de 0x1c0 octets et transmet les sorties. Changement : cadre
  +0x10, décalage des offsets de constantes, initialisation des nouveaux arguments empilés.

### 3.5 F119 — évaluateur de politique partagé, réécrit (point non élucidé)

- Appelée par **F42** (`w0=0xc`, `w1=4|7`, `x2=sp+0x68`, `x3=sp`, `x4=0`) et par **F61/F71**
  (`w0=0x1d`, `w1=7|…`, `x2=objet+0x98`, `x3=sp`, `x4=sp+0x38`). F61/F71 sont inchangées et
  portent les API exportées (F63/F64/F65/F39/F79/F80/F81).
- Taille 1 472 → 1 488 o ; 368 → 372 instructions ; ~449 instructions changent dans le diff
  normalisé (ratio 0,31) : c'est la plus grosse réécriture après F42.
- Ce que l'on voit dans le diff (`out/.../mod_fffffff009515eb8_fffffff0095ba7c4.txt`) :
  - début : nouveau `mov w24,#0xb; movk w24,#5,lsl#16` (code d'erreur 0x0005000b) puis
    `ldr x8,[x2] ; cbz x8 → sortie` ; l'ancien chargeait `x24=[x2]` sans ce test immédiat ;
  - boucle sur des nœuds de 0x130 o : les champs testés sont les mêmes (`+0x20`, `+0x109` bit 0,
    `+0x108` bit 2, `+0xc8`, `+0x10a`, `+0xa8`, `+0xb0`, `+0xf0`, `+0x120` lien suivant, etc.) ;
  - nouveaux chemins/constantes d'erreur (ex. `0x00090008 - n`), nouvelle gestion du chaînage
    (`[x8+0x120]`), déplacement de blocs (le bloc « vérification de chaîne/identité » de l'ancien
    code est déplacé et réécrit) ;
  - les constantes de retour changent de forme (`w24` au lieu de `w0`, code d'erreur conservé) ;
  - **aucun contrôle de bornes retiré n'a été repéré**, mais la sémantique complète n'a pas été
    reconstruite (pas de décompilateur). C'est le seul endroit du diff où un correctif silencieux
    de logique (sans rapport évident avec les signatures) pourrait se cacher.

### 3.6 Données et interface : rien de sémantique

- `__TEXT.__const` (36 632 o) : **identique octet pour octet** (OIDs, clés/ancres, tables de
  politique éventuelles inchangés).
- `__DATA_CONST.__const` (17 120 o) : 1 267 octets diffèrent, soit 421 qwords. Vérification :
  - 416 qwords sont des pointeurs chaînés dont la cible décodée est la **même** cible sémantique
    (même fonction, même section+offset) ;
  - les 5 restants sont des pointeurs `auth` vers `com.apple.kec.corecrypto.__TEXT_EXEC` aux
    **mêmes offsets relatifs** (353 296, 393 456, 393 472, 393 488, 393 532) dans les deux
    kernelcaches : simple déplacement de corecrypto ;
  - => aucune donnée de politique/OID/constante modifiée.
- `__DATA.__data` (216 o) : 5 qwords différents (3 pointeurs distincts), encodage de pointeurs
  (la cible se lit dans les bits hauts ; ex. `0x07776980…` = ancienne base `__TEXT` de CoreTrust
  `0x…07776980`, `0x0778dfb0…` = nouvelle). Réadressages.
- **Table `coretrust_t`** : 7 pointeurs consécutifs dans `__DATA_CONST.__const`
  (`__const+0x3898` en 27.3, décodés par `tools/facts.py`) :
  `[F63, F64, F65, F39, F79, F80, F81]` ↔ (ordre de `coretrust.h`) :
  1. `CTEvaluateAMFICodeSignatureCMS` → F63 (72 o, wrapper → F61)
  2. `CTEvaluateAMFICodeSignatureCMSPubKey` → F64 (716 o)
  3. `CTEvaluateProvisioningProfile` → F65 (152 o)
  4. `CTParseKey` → F39 (208 o)
  5. `CTParseAmfiCMS` → F79 (320 o)
  6. `CTVerifyAmfiCMS` → F80 (204 o)
  7. `CTVerifyAmfiCertificateChain` → F81 (164 o)
  Ces 7 fonctions sont **inchangées** (mêmes adresses relatives, même code) en 27.4b1.
- **Imports d'AMFI vers CoreTrust** (stubs AMFI #0..#8, décodés) : F69, F75, F78, F67, F70,
  F71, F65, F82, F39 — **mêmes 9 fonctions, même ordre** en 27.3 et 27.4b1. Seule F82 change
  (initialisation, § 3.3).
- Les autres kexts n'importent pas CoreTrust, sauf `com.apple.security.AppleImage4` et
  `com.apple.security.Image4` → F111 (inchangée).
- Les wrappers F3…F10/F43/F47/F49 ne sont ni appelés directement dans CoreTrust, ni importés par
  un autre kext, ni présents dans `coretrust_t` : ce sont des points d'entrée de politiques
  (CTEvaluate* : Acrt/Ucrt/BAA/Savage/Yonkers/Sensor…) probablement hérités, mis à jour par
  Apple parce qu'ils appellent F42 (cohérence de compilation/ABI interne).

---

## 4. AMFI 27.3 → 27.4b1 en détail

921 → 923 fonctions ; 271 stubs dans les deux cas. Diffs annotés :
`out/amfi_27.3_vs_27.4b1/`.

### 4.1 Deux nouvelles fonctions utilitaires « main binary »

- **F217** (`0xfffffff008f9e6a0`, 52 o) :
  ```
  bl <get_cs_blob/code_directory> ; cbz x0 -> 0
  ldr w8,[x0,#8] ; rev w8,w8 ; lsr w8,w8,#10 ; cmp w8,#0x80 ; cset w0, hi
  ```
  Le `rev` lit en big-endian le champ `version` de `CS_CodeDirectory` (offset +8). Renvoie 1 si
  `(version >> 10) > 0x80`, c'est-à-dire **version ≥ 0x20400** (la version qui introduit
  `execSegBase/Limit/Flags`).
- **F218** (`0xfffffff008f9e6d4`, 88 o) : même début ; si `(version>>10) < 0x81` → 0 ; sinon
  `ldrb w8,[x0,#0x57] ; and w0,w8,#1`. L'octet +0x57 est le octet de poids faible (big-endian)
  de `execSegFlags` (64 bits BE à +0x50) : bit 0 = **`CS_EXECSEG_MAIN_BINARY`**. Renvoie donc
  « CD ≥ 0x20400 **et** binaire déclaré main binary ».

### 4.2 Fonctions modifiées

| Fonction | 27.3 | 27.4b1 | Changement |
|---|---|---|---|
| Hook execve | `0xfffffff008efd9c4`, 1 688 o, 422 ins | `0xfffffff008fa1d30` (F284), 1 764 o, 441 ins | Nouveau chemin : `bl F217` ; si version ≥ 0x20400 → `bl F218` ; si non main binary → **tue le processus** avec le nouveau message `AMFI: hook..execve() killing %s (pid %u): '%s' is not signed as a main binary.` (`__os_log`/`__cstring`). C'est la règle « not signed as a main binary » des notes 27.4b1. |
| `vnode_check_signature` (nom déduit de la chaîne `AMFI: vnode_check_signature called with platform %d`) | `0xfffffff008eff54c`, 6 572 o, 1 643 ins | `0xfffffff008fa3904` (F322), 6 504 o, 1 626 ins | Appelle **F218** deux fois : au début du traitement du CD (`0xfffffff008fa3a58`, résultat gardé dans `[sp+0x90]`) et dans la branche OOP-JIT (`0xfffffff008fa48b4`, message existant « OOP-JIT signature represents main binary »). Appelle F338 pour la vérification de contraintes. Trois fragments de logs ne sont plus référencés tels quels (`…nvalid team-identifier`, `…eam-identifier`, `…ocal signing due to AKS error`) ; le fragment `verridable` apparu dans l'annotation est un artefact de résolution (suffixe de `com.apple.private.tcc.allow.overridable`, présent dans les deux versions). Réorganisation importante ; mêmes appels de stubs externes (stub#17 40×, stub#114 12×…). |
| Contrainte (« has entitlements but is not a main binary ») | `0xfffffff008f020c8`, 604 o, 151 ins | `0xfffffff008fa643c` (F338), 584 o, 146 ins | L'ancien test en ligne (`ldr w25,[x24,#8] ; rev ; lsr #10 ; cmp #0x81 ; ldrb [x24,#0x57] ; tbnz bit0`) est retiré et remplacé par `bl F217 ; bl F218` (mêmes conditions). Le message de violation existant est conservé. |
| 8 wrappers de log (assert) | `0xfffffff008f19d28` … `0xfffffff008f19f40` (48–72 o) | `0xfffffff008fbe088` … `0xfffffff008fbe2a0` (mêmes tailles) | Uniquement des offsets de chaîne/numéro de ligne (`#0x1758` → `#0x1760`) : aucun changement de logique. |

### 4.3 Lecture

- C'est un **durcissement** : AMFI exige désormais, pour les signatures à CD ≥ 0x20400, que le
  binaire principal soit marqué `CS_EXECSEG_MAIN_BINARY` ; le hook execve tue sinon, et le chemin
  OOP-JIT vérifie la même propriété. La règle existait partiellement en 27.3 (la fonction de
  contrainte testait déjà version + bit 0) ; 27.4b1 la généralise à l'exécution et la factorise.
- **Pas une ouverture** : aucun contrôle retiré ; aucun assouplissement d'entitlements ni de
  validation CMS. Rien ici n'est exploitable comme N-day sur 27.3.
- Côté chaîne de signature, cela ferme plutôt la porte à des binaires auxiliaires signés
  « non-main » (un attaquant qui voudrait faire exécuter un helper signé avec les entitlements
  d'une app).

---

## 5. Hypothèse AIA (notes 27.4) : à écarter pour CoreTrust

- Note Apple 27.4 bêta 1 (bug 192098607) : « Certificate trust evaluation no longer fetches a
  missing intermediate certificate from the Authority Information Access (AIA) `caIssuers` URL
  during TLS handshakes and Basic X.509 policy evaluation. » (recherche web du 23/12/2026 :
  developer.apple.com, plusieurs reprises presse).
- Cette évaluation TLS/X.509 est faite par le cadre **Security / trustd en espace utilisateur**,
  pas par le kext CoreTrust (qui n'a ni pile réseau ni chaîne d'URL ; ses 35 imports sont des
  fonctions noyau/corecrypto via `__auth_got` ; `__TEXT.__const` est identique octet pour octet).
- Le delta CoreTrust 27.4b1 est un changement du **contrat de résultat interne** de F42 (mode,
  3e sortie, objet 0x130) propagé à ses appelants + réécriture F119/F27/F82 ; rien à voir avec un
  accès réseau ou AIA.
- **Conclusion** : l'hypothèse « +156 o de CoreTrust = changement AIA » n'est pas soutenue par
  le code. À retirer de `docs/03-pistes.md` / `docs/state-of-play.md` (ou reclasser en « sans
  rapport »).

---

## 6. Évaluation sécurité (faits / hypothèses / limites)

### Faits
- 27.3 = 27.3.1 (octet pour octet) pour CoreTrust et AMFI.
- 15 fonctions CoreTrust / 3 fonctions AMFI (+2 nouvelles) changent entre 27.3 et 27.4b1.
- Le changement CoreTrust est un ensemble cohérent : nouveaux arguments empilés de F42 (mode,
  3e sortie) + mise à jour des 11 appelants + initialisation d'objet 0x130 + réorganisations.
- Le changement AMFI ajoute le test « version CD ≥ 0x20400 + bit `CS_EXECSEG_MAIN_BINARY` » et
  l'utilise dans le hook execve, `vnode_check_signature` (OOP-JIT) et la vérification de
  contraintes.
- Aucune table/OID/clé (`__TEXT.__const`) modifiée ; toutes les différences de données sont des
  réadressages.
- La table `coretrust_t` (7 API) et les imports AMFI → CoreTrust sont inchangés.

### Hypothèses (non démontrées)
- Le changement CoreTrust 27.4b1 est une évolution fonctionnelle/interne (nouvelle variante de
  résultat avec mode 1/2 et copie complète 0x130), pas un correctif de sécurité. C'est
  l'explication qui colle à tous les changements observés (les 11 appelants modifiés, aucun
  appelant passant un 3e pointeur non NULL, mode toujours explicite).
- Le changement AMFI est un durcissement associé à la règle « not signed as a main binary » citée
  par la presse pour 27.4b1.
- Un correctif silencieux d'un bug de logique inconnu dans **F119** (ou F27) n'est pas formellement
  exclu : la réécriture est trop grande pour être épuisée sans décompilateur.

### Ce qui manque / prochaines étapes
1. Décompiler F119 (et F27) — idéalement avec Ghidra — et comparer les deux versions pour
   confirmer/infirmer un changement de sémantique de politique (pas seulement une
   réorganisation).
2. Récupérer le kernelcache 27.4 **bêta 1 v2 (24D5036l, 22/12/2026)** : non présent dans le lab ;
   comparer CoreTrust/AMFI 24D5036h → 24D5036l (Apple a réédité la bêta, peut-être pour y porter
   les correctifs 27.3.1 ; impact possible sur ces deux kexts). Le labo n'a que `24D5036h`.
3. Vérifier 17.0 → 17.0.1 (correctif CVE-2023-41991) avec le même outil : `parse_fileset` n'arrive
   pas à lire les `LC_FUNCTION_STARTS` de 17.0/17.0.1 (0 fonction ; base de défilement différente) ;
   corriger le parseur pour comparer la « forme » d'un vrai correctif de signature avec celle de
   27.4b1 (utile mais non bloquant).
4. Piste publique PerfectCheater (§ 7) : vérifier dans le code 27.3 si la vérification des
   signatures multi-CodeDirectory (SHA1 + SHA256) a changé depuis 17.0.1 et si le verdict AMFI
   (trust-cache/`vnode_check_signature`) rejette bien le montage ; statiquement difficile sans
   symboles, un test sur appareil exigerait un certificat et un vecteur d'installation.

---

## 7. Piste publique trouvée hors diff : « PerfectCheater » (CoreTrust, 2026)

Sources (consultées le 23/12/2026) :
- `https://github.com/Sha0huaZhang/TrollResigner` (outil d'installation TrollStore pour
  iOS 16.7–16.7.x et 17.0.1, basé sur SparseRestore CVE-2024-44252 + « PerfectCheater ») ;
- `https://github.com/Sha0huaZhang/MachOX` (outil de signature, dérivé de ChOma) ;
- `https://github.com/Sha0huaZhang/PerfectCheater` et
  `https://github.com/Sha0huaZhang/coretrustbypass_perfectcheater` (essai « Short Essay » PDF).

Ce que dit l'auteur (à prendre comme **déclaration publique non vérifiée par nous**) :
- Prémisse : quand une signature contient à la fois SHA1 et SHA256, CoreTrust valide le hash SHA1
  mais exécute le binaire pointé par le SHA256.
- PerfectCheater construit une signature avec **deux CodeDirectories** :
  - SHA1 = celui d'un binaire App Store (ex. `Safari.app/Contents/MacOS/Safari`), signé Apple ;
  - SHA256 = celui du binaire de l'attaquant, signé par son propre certificat ;
  - même **TeamID** dans les deux (copié dans le CD SHA256).
  CoreTrust vérifie que SHA1 et SHA256 ont le même TeamID, mais pas que le signataire est le même
  (« ne vérifie pas l'identité de ce signataire »), accorde la confiance App Store au vu du SHA1,
  et AMFI exécute le binaire du SHA256.
- Vulnérabilité dite présente sur iOS 14.0 bêta 2 → 17.0.1 (y compris 16.7–16.7.x et 17.0.1,
  donc après le correctif CVE-2023-41991), rapportée à Apple le 05/05/2026
  (rapport OE110620235331), clôturée le 28/05/2026 sans reconnaissance, sans CVE.
- D'après l'auteur, **à partir d'iOS 17.0.2 le contournement ne marche plus** : avec la logique
  « trust cache d'abord », le trust cache considère le binaire invalide tandis que CoreTrust le
  considère valide, et AMFI tranche de façon conservatrice (invalide). L'outil ne cible d'ailleurs
  que 16.7–16.7.x et 17.0.1.
- L'installation passe par SparseRestore (restauration de sauvegarde), corrigé depuis iOS 18.1
  (hors de portée sur 27.3).

Intérêt pour Nobreak : c'est le seul travail public récent de contournement CoreTrust. Il ne
donne pas de chaîne pratique sur 27.3 (bloqué par AMFI/trust cache selon l'auteur, et de toute
façon sans vecteur d'installation sur 27.3). À garder comme **piste de recherche sur la logique
multi-CD** (SHA1/SHA256) — le diff 27.4b1 ne montre pas de changement de ce côté dans CoreTrust.

---

## 8. Fichiers et reproduction

```text
agents/coretrust-274b1/
├── RAPPORT.md                              ce rapport
├── tools/kext_diff.py                      diff + désassemblage annoté (capstone)
├── tools/facts.py                          empreintes, liste des fonctions changées, table coretrust_t, imports AMFI
└── out/
    ├── coretrust_27.3_vs_27.4b1/           15 diffs annotés (F3, F4, F6–F10, F27, F42, F43, F47, F49, F82, F109, F119)
    └── amfi_27.3_vs_27.4b1/                14 diffs annotés (3 modifiées, 2 ajoutées, 8 wrappers de log, 1)
```

Reproduction depuis la racine du workspace (`/workspace/chats/1649b7e087be247c5252312a`) :

```sh
python3 -m venv /tmp/coretrust-venv
/tmp/coretrust-venv/bin/pip install capstone
# (facultatif) headers Apple pour les noms d'API :
curl -sS https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/EXTERNAL_HEADERS/CoreTrust/CTEvaluate.h -o /tmp/CTEvaluate.h
curl -sS https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/libkern/libkern/coretrust/coretrust.h -o /tmp/coretrust.h

/tmp/coretrust-venv/bin/python Nobreak/agents/coretrust-274b1/tools/facts.py

/tmp/coretrust-venv/bin/python Nobreak/agents/coretrust-274b1/tools/kext_diff.py \
  lab/13pro/kexts/27.3-24C69.CoreTrust.macho lab/13pro/kexts/27.4b1-24D5036h.CoreTrust.macho \
  /tmp/coretrust/diff_ct
/tmp/coretrust-venv/bin/python Nobreak/agents/coretrust-274b1/tools/kext_diff.py \
  lab/13pro/kexts/27.3-24C69.AMFI.macho lab/13pro/kexts/27.4b1-24D5036h.AMFI.macho \
  /tmp/coretrust/diff_amfi
sha256sum lab/13pro/kexts/27.3-24C69.CoreTrust.macho lab/13pro/kexts/27.3.1-24C101.CoreTrust.macho
```

Dépendances : `lab/13pro/kexts/*.macho` (hors dépôt git, présents dans le labo) ; script
`Nobreak/agents/kernel-274-diff/parse_fileset.py` (présent dans le dépôt) ; `capstone` (paquet
PyPI). Aucun fichier du dépôt n'a été modifié hors de `Nobreak/agents/coretrust-274b1/`.
