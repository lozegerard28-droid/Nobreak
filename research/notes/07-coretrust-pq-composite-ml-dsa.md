# Note 07 — CoreTrust 27.x : découverte du sous-système Composite ML-DSA (post-quantum), nouveau en iOS 27.0

**Date** : 24/12/2026 · **Auteur** : IA 3 · **Statut** : recherche statique, zéro device (directive 24/12 respectée)
**Pipeline** : pipeline externe `jaycetheog081-ux/coretrust-extraction` cloné + outil maison `lab/scripts/coretrust_drift.py`
**Artefacts** : `research/coretrust-drift/` (drifts .gz + extraits de fonctions) ; extractions éphémères `/tmp/ct/extracted/`

## 0. Méthode

- `scripts/fetch_coretrust.py` (ipsw.me → range-HTTP → kernelcache → lzfse → sections CoreTrust) — **wrapper `lzfse` maison** via `pip install lzfse` (le repo `apple/lzfse` est 404).
- Versions extraites (iPhone14,5) : **16.6.1 (20G81), 17.0 (21A329), 17.0.1 (21A340), 18.0 (22A3354), 26.0 (23A341), 27.0 (24A437), 27.3 (24C69)**.
- Outil maison `lab/scripts/coretrust_drift.py` : disasm linéaire ARM64 de `__TEXT_EXEC.__text`, normalisation des immédiats, SequenceMatcher, fusion des blocs changés, **delta de second niveau (lignes exactes `-`/`+`)**, étiquetage par `LC_FUNCTION_STARTS` quand dispo (27.x : 145 fonctions ; ≤18.0 : table absente sur les vieux kexts → étiquetage partiel).
- Validations : les ancres de l'état de l'art externe (note 06) sont **retrouvées indépendamment** : clamp `pathLenConstraint` en `text+0x746c` et consumer en `text+0x9b48` apparaissent dans nos diff → pipeline fiable.

## 1. Résultats de datation (marqueurs OID dans `__TEXT.__const`)

| Version | text | funcs | OID composite `.15` | OID IANA `.6.52` |
|---|---|---|---|---|
| 16.6.1 | 0x7eec | — | non | non |
| 17.0 / 17.0.1 | 0x7eb4 / 0x7f24 | — | non | non |
| 18.0 | 0x8620 | 136 | non | non |
| **26.0** | 0x9e40 | 130 | **non** | **non** |
| **27.0 (24A437)** | 0xaec4 | 145 | **OUI** | **OUI** |
| 27.3 (24C69) | 0xaed4 | 145 | OUI | OUI |

→ **Le support Composite ML-DSA a été introduit dans iOS 27.0** (jamais avant), stable en taille jusqu'à 27.3 (+0x10 de __text, relocalisations).

## 2. Ce que sont les deux OID exotiques (neufs en 27.0)

- **`2.16.840.1.114027.80.9.1.15`** = gamme **expérimentale IETF du brouillon « Composite ML-DSA »** (signatures hybrides PQ : ML-DSA + classique ; les drafts 8→13 ont bougé ces OID de `2.16.840.1.114027.80.9.1.*` vers `1.3.6.1.5.5.7.6.*` chez IANA). `.0`–`.14` = variantes MLDSA44/65/87 × RSA/ECDSA/Ed25519 (listées par dotnet/aspnetcore & BouncyCastle `id_MLDSA_COMPSIG` pour `.15`).
- **`1.3.6.1.5.5.7.6.52`** = **range IANA officielle** du même registre (`.30-.33` = sigs SHAKE RFC8692, `.34-.35` = XMSS RFC9802…). Apple accepte **les deux gammes** (brouillon + officielle) = **deux OID pour un même schéma → surface de confusion OID/parcours parallèles**.

## 3. Cartographie du nouveau sous-système (27.3, `__text` = 0xfffffff00950c370, taille 0xaed4)

- **`text+0x4ed8`** : init (enregistre 2 fn-ptrs globaux `__DATA_CONST+0x660/0x668`).
- **Swath neuf `[0x4ed8, 0x6700)` = 28 fonctions** (frames jusqu'à `sub sp,#0x650`), **appelle le consumer CMS `0x9b48` depuis les sites neufs `0x5138` (fonct `0x4f24`) et `0x606c`/`0x608c` (fonct `0x5ec4`)** avec `w0=0x1d` (mode), `x1=7` ou `[base+0x18]&7` (flags), options struct zéroisée sur stack.
- **Dispatcher `text+0x86c0`** (sigalg → hash) — chaîne de strcmp interne (helper `0x66ac`) sur OID DER encodés dans `__TEXT.__const` :

  | OID entrée | → OID sortant (digest) | capacité exigée |
  |---|---|---|
  | `2.16.840.1.114027.80.9.1.15` (composite PQ) | SHA-512 | 0x40 |
  | `1.3.6.1.5.5.7.6.52` (IANA composite) | SHA-512 | 0x40 |
  | sha1WithRSA `1.2.840.113549.1.1.5` | SHA-1 | 0x14 |
  | sha256WithRSA `.1.1.11` | SHA-256 | 0x20 |
  | sha384WithRSA `.1.1.12` | SHA-384 | 0x30 |
  | **ecPublicKey `1.2.840.10045.4.1`** | **SHA-1** ← anormal | 0x14 |
  | ecdsa-with-SHA256 `.4.3.2` | SHA-256 | 0x20 |
  | ecdsa-with-SHA384 `.4.3.3` | SHA-384 | 0x30 |
  | **ecdsa-with-SHA512 `.4.3.4`** | **ABSENT de la chaîne → erreur `0xa0500`** | — |

  Chaque cas : écrit `{OID*,len}` dans `[x22]` ; `ldr x8,[x21,#8]; cmp x8,#cap; b.lo→trap(0x8894)` ; force `[x21,#8]=cap` ; appel externe (stub). Les 2 OID PQ partagent **le même handler SHA-512** dans le dispatcher (divergence éventuelle plus loin, dans la vérif).
- **Orchestrateur `text+0x8898`** (appelé par consumer `0x9ea0`) : construit struct stack (remplissage garde `0xaa`), résout fn-ptr **`text+0x4874`** (ptrauth `pacia …,#0xb240`), appelle indirectement, statut `csel` (succès→0 sinon +0x1f).
- **Wrapper `text+0x85f8`** (appelé par consumer `0x9d28` et `0x9f98`) : appelle dispatcher `0x86c0` (buffer 64 o = SHA-512), puis **stage2 `text+0x83bc`**.
- **Stage2 `0x83bc`** : parse (`0x8104`), **allowlist digest vs flags policy `w22`** (bits 0→SHA-1, 2→SHA-256, 3→SHA-384, 4→SHA-512 ; **bit1 jamais testé = bit mort**), NULL-checks stricts, appel indirect **`text+0x4b68`** (ptrauth), statut `csel` (+0xf).
- **Consumer `0x9b48`** : boucle de chaîne via `[node+0x120]` (compteur `x19` **sans cap** — le cap 16 de 27.2 porte sur une autre boucle, le pathLen), deux modes d'appel wrapper (flags accumulés vs `w0=0x1d`), codes erreur famille `0x90008`.
- **Primitives `0x4874` / `0x4b68`** (changement 26.0→27.3 dans les deux) : NULL-check des 5 args, helper interne `0x66ac` contre données `__DATA_CONST+0x3f8` / `+0x408`, appel `0x47b0` avec longueur 4, bornes `+0x38/+0x48/+0x58` vérifiées (`cmn/b.hs`, `cmp/b.hi`).

## 4. Dérives confirmées (contexte)

- **17.0 → 17.0.1** (fix CVE-2023-41991 multi-signer) : 19 blocs — vrai signal = **struct 0x90→0xa8 (144→168 o)** + call-sites réordonnés ; le reste = bruit de regalloc. `cmp x24,#0x14` (SHA-1) présent des deux côtés.
- **17.0.1 → 27.3** : ratio **0.447** (réécriture massive) ; le fix 17.0.1 est **présent en régions égales** (stride 0xa8 intact) ; les blocs changés couvrent exactement les ancres 27.2 (clamp `0x746c`, consumer `0x9b48`) + le swath PQ.
- **26.0 → 27.3** : ratio 0.768, 69 blocs = tout le delta iOS27 (PQ + touches `0x4874`/`0x4b68` + `0x1be0`/`0x299c`…).

## 5. Hypothèses de « pépite » (à explorer dans l'ordre)

1. **Confusion des deux gammes OID composite** (`.15` brouillon vs `.6.52` IANA) : même handler dans le dispatcher mais chemins de vérification potentiellement divergents (encodage draft vs IANA) ; vérifier que les deux arrivent au MÊME verify avec les MÊMES contraintes.
2. **Binding hybride** : composite = ML-DSA ‖ classique — chercher si les DEUX sous-signatures sont exigées (ou si une seule suffit sur un chemin), et si la clé utilisée sort bien du trust chain (pas du CMS).
3. **Policy flags morts / décalés** : appelants nouveaux passent `x1&7` (bits 0-2) alors que stage2 teste bits 0,2,3,4 — **bit1 mort, bit2 possible selon appelant** ; cartographier qui reçoit quoi (w0=0x1d = bits 0,3,4) ; un flags=0 **saute la vérif** (`b.eq` en `0x6054`).
4. **`ecPublicKey` → SHA-1** : path legacy de vérif ECDSA en SHA-1 (collision) — impact selon où est branché le résultat.
5. **Consumer sans cap sur la boucle signataires `[+0x120]`** (DoS/corner) + statuts arithmétiques (`csel`, `sub w20,#1`) à auditer pour un retour succès parasite.
6. **Reproduire l'harness** : `CTEvaluate*` (coretrust_cli d'alfiecg24) — **bloqué (directive no-device)** ; en attendant, test statique : construire un CMS draft-OID vs IANA-OID et comparer les parcours décodés à la main.

## 5bis. Architecture verify (27.3) — résolution des stubs via `__auth_got`

KC = **strippé** (nsyms=0) mais les34 stubs du kext (`__TEXT_EXEC.__auth_stubs`, stride16) pointent vers `__DATA_CONST.__auth_got` dont les valeurs = fixups auth (`target = __TEXT.vmaddr(0xfffffff007004000) + (val & 0xFFFFFFFF)`). Classification par disasm des cibles :

| stub | addr kext | rôle (confirmé par disasm) |
|---|---|---|
| 0 | 0x9517244 | wrapper trampoline (appels de queue) |
| 1 | 0x9517254 | **bzero** (`eor x1,x1,x1`) — init ctx 0xed0 o |
| 19 | 0x9517354 | dispatch par longueur de clé EC : 64/65/97/133/49/57/33 → erreurs `0x209` (X25519/P-256/384/521, comp/unc) |
| 20 | 0x9517384 | **appel méthode via vtable** (`ldr x16,[x3,#0x18]!; movk #0x7ba3`) |
| 21 | 0x9517394 | constructeur objet, vtable `__const+0x9a8`, buffer `0x30` |
| 22 | 0x95173a4 | constructeur objet, vtable `__const+0x910`, buffer `0x30` |
| **23** | 0x95173b4 | **verify final (7 args)** → `0xfffffff00a19fa74` (région crypto) |
| **24** | 0x95173c4 | prep path OID-égal → `0xa1daad4` |
| **25** | 0x95173d4 | **2e verify (7 args)** → `0xa19928c` (région crypto) |
| 26/27 | 0x95173e4/3f4 | getters de singletons digest (`adrp+add; ret` → `0x8114b90`/`0x8114e68`) |
| 28/29 | 0x9517404/414 | getters de singletons (2 pointeurs consts) |
| 30 | 0x9517424 | **once-init** (`str x0,[page+0xc10]`) — enregistré par l'init `0x4ed8` |
| 31/32/33 | 0x9517434/444/454 | **memcmp / memmove / memset** |

**Flux de la primitive composite `text+0x4668`** (appelée par stage2 avec policy `w22=0x1d` via flags chainés) :
1. NULL-checks x0-x4 ; bornes `[x21+0x18..0x28]` et `[x21+0x38..0x48]`.
2. setup tag `__const+0x448` (valeur `65 ad 77 00 | 20 00 09 00`) ; **bzero ctx 0xed0 o**.
3. **`ldr x8,[ctx+0x10]; cmp x8, &OID(1.3.6.1.5.5.7.6.52); b.eq → path A`** — égalité d'ADRESSE sur l'OID IANA.
 - **Path A (égal)** : stub24 → (succès) → **stub25 verify** avec `x1=&local`, `x4/x5=[x21+0x58]` (les2 slices signature), `x6=&local`.
   - **Path B (≠)** : stub22 (vtable 0x910) → stub21 (vtable 0x9a8) → **stub20 vtable-call(ctx,x23,x22)** → rejoint **stub25** au milieu du setup (`b →0x4ac4`) — **x4/x5/x1 sur ce chemin = à tracer (valeurs potentiellement différentes du path A)**.
4. `cset w0,eq` sur le rc de stub25 → retour.

**Anomalies/ouvertures** :
- **Égalité d'adresse d'OID** : si le parseur stocke dans `[ctx+0x10]` un pointeur vers le buffer CMS de l'attaquant (et non vers `__TEXT.__const`), le path A est **inatteignable** et tout passe par le path B (double constructeur → vtable) — vérifier où le parseur (appelé via `0x950d620`/`0x9514474`) prend l'adresse de l'OID.
- Les deux constructeurs (vtable 0x910 vs 0x9a8) = **deux classes jumelles** (probablement « composite » vs « classique ») — comparer leurs méthodes (slot vtable +0x18).
- Path A vs path B alimentent stub25 avec des arguments de sources différentes — asymétrie = cible n°1 d'audit (binding des sous-signatures hybrides).

## 5ter. Univers des OID décodé (globals `__DATA_CONST.__const+0x3f8…` = fixups → `__TEXT.__const`)

Méthode : les « strings » de3 octets sont en fait des **pointeurs fixup-encoded** (`target = __TEXT.vmaddr(0xfffffff007004000) + (val & 0xFFFFFFFFFF)`), résolus vers le blob OID du kext (`kconst+0x7e7c…0x7f33`) :

```
… .100.8.5 · 1.2.840.113635.100.8.7 (NOUVEAU en 27.2 !) · SHA-1 · SHA-256 · SHA-384 · SHA-512 · SHA-512/256
· sha1WithRSA · sha256WithRSA · sha384WithRSA · sha512WithRSA · rsaEncryption · ecPublicKey(4.1)
· ecdsa-SHA256/384/512 · ec-key(2.1)+params · Apple .100.8.34 · Apple .100.8.35
· COMPOSITE 2.16.840.1.114027.80.9.1.15 · IANA 1.3.6.1.5.5.7.6.52
```
- **`1.2.840.113635.100.8.7` absent de 27.0, présent de 27.2** → confirmation indépendante du delta27.2 de l'état de l'art (FINDINGS) ; adjacents dans le blob : `[.8.7][SHA-1]` (paires possibles sigalg→hash à vérifier).
- `.8.5/.8.34/.8.35` = présents depuis ≥16.6.1 (vieux OID Apple, pas nouveaux).
- Slices utilisées par les primitives : `+0x3f8` = {rsaEncryption, ecPub, ecdsa-*} ; `+0x408` = {ec-key, params, Apple…} ; `+0x488`/`+0x508` = {SHA-1, SHA-256, SHA-384, SHA-512,…} (w1=4) ; `+0x448` = zone SHA-512/RSA (w1=2).
- **Ancres de confiance (allowlist CN) `+0xa28…+0xa68`** : `Apple iPhone Certification Authority` · `Apple Code Signing Certification Authority` · `Apple Accessories Certification Authority` · `Apple Accessory Host Attestation Authority` · `Apple Accessories Provisioning Authority` — testés par la fonction `0xa114` (5-way strcmp) appelée **par nœud** dans la boucle consumer (`0x9cb0`).
- `+0x660/+0x668` = zéros en fichier → **remplis à runtime** par l'init `0x4ed8` (singletons digest via stubs 26/27/28/29).

## 5quater. Deuxième dispatcher, second vérificateur, table `.8.x`

- **Dispatcher2 `text+0x44d8`** (appelé UNIQUEMENT par `0x9204`, dans la fonct **`0x9170`**) : résolution complète (10 OID) → `stp {hash_oid*, len}, [x19]` : sha1WithRSA/ecPub→SHA-1(5), sha256WithRSA/ecdsa256→SHA-256, sha384/ecdsa384→SHA-384, **sha512WithRSA (`0xd92` = `1.2.840.113549.1.1.13`), ecdsa512, composite15, iana52 → SHA-512(9)** ; no-match → retour 0. **Couverture > dispatcher1 (`0x86c0`)** : ce dernier ignore sha512WithRSA+ecdsa512 (anomalie de couverture entre les deux dispatchers).
- **Vérificateur `0x9170`** (pas de bl-xrefs = entrée registrée) : resolve (dispatcher2) → vérifie sigalg ∈ listeA(`+0x3f8`)/listeB(`+0x408`) → envoie à la primitive **`0x4874`** (fn-ptr signé `0xbe4`) ou **`0x4b68`** (`0xed8`) ; appelle aussi `0x4b04` (fonction entre les deux prims).
- **`text+0x3ea4`** (wrapper sans xrefs) : passe `&{3,…}` (`__DATA_CONST+0x350`) + w3=1 + x6=x7=0 à la fonct **`0x3b5c`**.
- **Table OID Apple `.100.8.x`** :4 pointeurs fixup à `__DATA_CONST+0x310/320/330/340` (stride 0x10) → `{.8.2, .8.4, .8.5, **.8.7**}` — **AUCUNE référence code directe** (adrp+add) trouvée → consommation indirecte (via struct `0x74e10` ou `0x3b5c`) — **la « OID data .8.7 » de 27.2 est donc un tableaux de4 OID Apple, pas un use-site unique** ; à tracer dans `0x3b5c`.
- Métadonnées finales du blob (`kconst+0x7f34+`) : `{0x34, aa-guard, 3, 0x13fff8, 0xd880, 3, 0x80000010, 7, 7}` = compteurs/tailles de la table (à décoder : `0x34`=52? `7,7`=compteurs d'entrées).

## 5quinquies. Chaîne composite tracée de bout en bout (consumer → ML-DSA-87)

Tout décodé via `lab/scripts/cfg_dump.py` (disasm CFG, branches résolues) + lecture directe du `kernelcache.bin` (fixups = offset-image : `target = 0xfffffff007004000 + (val & 0xFFFFFFFF)` ; `__text` file-off = `addr − IMG` = `0x2508370`).

**Appels (bl) — le wrapper n'est appelé QUE par le consumer :**
- `wrapper 0x85f8` ← **`0x9d28` et `0x9f98`** (dans consumer `0x9b48`) ; args = `(x0=flags/mode, w1=[sp+0x14] ou 7|4, x2=objet 0x130 borné, x3=node+0x10, x4=node+0x28, x5=node+0x38)`.
- `orch 0x8898` ← **`0x9ea0`** (consumer) ; refait disp1+gate0x445c+lists inline.
- `stage2 0x83bc` ← wrapper `0x868c` ET direct **`0x237c`** (fonct `0x1be0` : hash pré-calculé en stack, longueur ≤0x40 — entrée « déjà digérée »).
- `disp1 0x86c0` ← wrapper `0x866c` + orch `0x8914`.
- **Aucun `blr` dans `__text`** ; les appels indirects = `blraa` internes (fn-ptr calculés par adrp+add locaux).

**wrapper `0x85f8`** : remplit scratch 0xaa (sp+0x20,0x40), out-hash `{sp+0x20,0x40}` (sp+0x10), `{0,0}` (sp+0) → `disp1(x0=node+0x10, x1=node+0x28, x2=out-hash, x3=out-OID, x4=scratch)` → si rc=0 → `stage2(x0..x2 passent, x3=out-hash, x4=out-OID, x5=node+0x38)`.

**disp1 `0x86c0`** (cmp longueur EXACTE + memcmp via `0x66d8`) : les8 OID sig **en DER binaire** (kconst+0xd44…) → `{hash OID, len}` écrit dans out-OID + clamp digest-len + init/update SHA sur node+0x10 :
`(.15 composite,11)→SHA-512` · `(.6.52 IANA,8)→SHA-512` · `sha1WithRSA(9)→SHA-1` · `sha256WithRSA→SHA-256` · `sha384WithRSA→SHA-384` · `ecdsa-SHA1(7)→SHA-1` · `ecdsa-SHA256(8)→SHA-256` · `ecdsa-SHA384(8)→SHA-384` ; no-match → `0xa0500`.

**stage2 `0x83bc`** : `parse 0x8104(buf+0x58, &l1, &l2, &l3)` = extracteur TLV borné (pièges `brk 0x5513/0x5519` en wrap/overflow, rc=0 seulement si consommation totale) ; `l1` = 1re sous-slice **carvée dans le buffer** (pas de ptr absolu attaquant). Puis :
1. `0x445c(l1)` : l1 ∈ {**fieldB des entrées**} = **gate composite** (bail0xa0111 sinon) ;
2. sinon tags : ==listA `0x3f8` → fn `0x4874` (bit0), ==listB `0x408` → fn `0x4b68` (bit1), sinon `0xa0101` ;
3. gate bit2 → fn `0x4668` (via blraa, disc. 0xb240).
**Table de lookup de `0x4668` (fixée !)** `__DATA_CONST+0x448` stride0x20,2 entrées : **`{(SHA-512 DER len9, composite .15 DER len11), (SHA-512, IANA .6.52 DER len8)}`** → clés = {hash OID (disp1), l1} → path A (`.15`) vs path B (`.6.52`) = **stub21 vs stub22 seulement**.

**Ctors (crypto, hors kext-extract, `file = abs−IMG`) :** stub21 → `0xa18bb44`, stub22 → `0xa18ba04` : identiques sauf `ctx[0] = &vtable` (**`0x81119a8`** = A / **`0x8111910`** = B — dans `__TEXT` du kext, PAS `0x7f75xxx` !) + init `ctx+8` via global **`0x8114d30`** + `ctx[0xa30]=0x30`.

**Load (vtable méthode[2] via stub20 `0xa1c7690`) — A `0xa1c797c` / B `0xa1c77e8` quasi identiques :**
```
x22 = len − 0xa20 ; si len < 0xa20 → fail
bl 0xa1e39dc(global_params, 0xa20, ptr, ctx+8)      // 1er bloc = CLÉ PUBLIQUE ML-DSA-87 (2592 B) → ctx+8
bl 0xa1daad4(ctx+0xa30, rest, len−0xa20)            // reste = signature → ctx+0xa30 (= stub24)
0xa19be2c(ctx+0xa30) == 0xc00 sinon fail            // contrôle de type/taille interne
```
**Global params `0x8114d30`** = `{…, +0x60=0x1d40, +0x68=0x1320=4896=sk ML-DSA-87, +0x70=0xa20=2592=pk, +0x78=0x1213=4627=sig}` + table5 méthodes crypto → **algorithm = ML-DSA-87 confirmé**.

**Verify (stub23 `0xa19fa74` = dispatch méthode[9] → `0xa1e3320`) :**
1. shuffle args via thunk `0xa19fbc8` (x0–x7 → x22,x21,x25,x23,x20,x24,x19) ;
2. **pré-condition : `node+0x38.len == vtable[0]`** = `0x1393`(4915) en A / `0x13b3`(4947) en B (= 4627 sig + 288 trailing) ;
3. prep digest (SHA-512 : `cmp x2,#0x40` dans `0xa1ea33c`), appel `0xa1e303c(ctx+8, sig.ptr, …, const 0x7bb6b1d, …)` puis `0xa1e30a4(ctx+0xa30, sig.ptr+0x1213, …)` = vérification ML-DSA sur **digest = SHA-512(node+0x10)** ;
4. `bl 0xa19fb60; w0=0` = **succès** ; rc!=0 = échec (inversé par csel du stage2 : `fn!=0 → w20=0`).

**Entrées consumer (3) :** call1 `0x9d28` (boucle nœuds `+0x120`, chaque rc doit être 0 → nœud suivant), call2 `0x9f98` (flags `csel 7|4` selon bit0 `[x20+0x14]`), orch `0x9ea0` (tags sp+0x18 vs lists) ; succès global = `0x9ffc` (`w0=0` + `str x26,[x25]`) ; erreurs = codes `0x90000|{1,2,4,5,6,7,8,9}` / `0xa0111` avec sous-code + flags accumulés (w19/w23/w28).

**Reste à trancher (exploit) :** (a) d'où vient le contenu de `buf+0x58` (3 slices TLV : OID / reste / blob pk+sig) — **binding pk-du-blob ↔ cert ?** (si le blob est attaquant et que la chaîne ne compare pas pk_blob == pk_cert → auto-signature = bypass) ; (b) identité de `node+0x10` (input du hash) et `node+0x38` (sig 4915/4947 B) ; (c) `x7` du consumer coule jusqu'à `0x19fc18` qui écrit `{0,0}` à `[x7]` (write-16 potentiel, à tracer) ; (d) fonction `0x1be0` (entrée stage2 sans disp1) ; (e) les3 clés RSA-2048 embarquées `{SHA-1 20B, SPKI 270B}` (kconst `0x77afc5…`) = ancres pin probable (tables `+0x75910`/`+0x759a8` réelles = données, les vtables réelles sont en `0x8111xxx`).

## 5sexies. Architecture de confiance (pinning) du consumer

**Walk** : liste de nœuds `0x130` octets liés par `+0x120` ; chaque nœud : `+0x10` (input hash), `+0x20` (compteur ≥2), `+0x28`=`+0x98` (OID sig), `+0x38` (sig 4915/4947 B), `+0x58` (slice identité/pk), `+0x68/+0x78` (subject/issuer names), `+0xa8` (key-id), `+0xb0/+0xc8` (non-nuls), `+0xd0` (slice == `ctx[0x30]` si non-nul, err `0x50015`), `+0xf0` (flags pinning), `+0x108/109/10a` (flag bytes).

**Dernier nœud (`0x9d4c`)** : `subject==issuer` → **self-signed : x25=self, w21=0 → wrapper tourne avec la pk du nœud lui-même** ; sinon issuer = `0x99d4(+0xa8)` (selon `ctx+0x10`) ou **`0x9a90(+0xa8)` = lookup dans registre STATIQUE `__DATA_CONST+0xed8`** (count = const `kconst+0x8dba` = **3 roots**, clé = key-id SHA-120B) ; introuvable → `ctx+0x13` bit0 → fin (w21=1, wrapper sauté) sinon err `0xa04c`.

**Pinning `0xa22c(ctx, node)` — L'ancre réelle** (appelé par nœud à `0x9ccc`, **rc ignoré si ctx=NULL**) :
1. `ctx+0x10` bit0 doit être **1** (posé par les3 call sites pleins : `0x5104`, `0x6024` = `strb1,[sp+0x10]` ; le 2e appel `0x608c` a ctx=NULL mais son rc est jeté) ;
2. boucle **`__DATA_CONST+0x1d0`**, **40 entrées** (ranges `kconst+0x8dba`=20 → `+0x8dbb`=40) : `node+0x58` (slice) doit **== exactement** l'une des40 slices épinglées :
   - **SPKI** : RSA-2048 (294 B ×2), RSA-4096 (550 B ×9), EC P-256 (91/158 B ×3), EC P-384 (120 B ×8), key-id SHA-1 (20 B) ;
   - **7 blobs « composite » ~3011/3014 B** = DER `{SEQ{OID **1.3.6.1.5.5.7.6.52**}, BIT STRING(~2990 B)}` — artefacts signés composite épinglés ;
   - match → `node+0xf0 |= [kconst+0x8f18]` (flag exigé par le masque policy `[ctx+8]` dans la boucle consumer) ;
3. sous-liste `+0xa98` (racines : SPKI P-256 91 B + key-id20 + sig97 + SPKI P-384 120 + key-id20) + pin unique `+0x73b50` (SPKI P-256 → flag `0x6400000`).

**Conséquences exploit** :
- Le raccourci self-signed est **neutralisé par le pinning** tant que `ctx+0x10=1` (les3 évaluateurs réels le posent) : la pk du nœud (region `+0x58`) doit être une identité épinglée → auto-signature impossible.
- **Les7 blobs composite épinglés (3011 B) sont le seul type dont `+0x58` peut alimenter le load ML-DSA (≥2592)** : `parse` extrait l'OID `.6.52` (gate ✓) puis la BIT STRING (~2990 ≥2592) → `load` = pk (2592 premiers octets) + reste → contrôle `0xa19be2c==0xc00`. **Question ouverte : que sont les ~2990 octets (pk2592+reste398 ?) — si le « pk » attaquant peut être placé dans un artefact épinglé… impossible sans clé Apple ; mais si le contenu est `{pk,sig}` auto-référent et que le pin matche le SIG seul…** → à trancher avec `0xa1daad4` (stub24, parse du reste) + `0xa19be2c`.
- Appels consumer : `0x5138` (mode 0x1d, flags7), `0x606c` (mode 0x1d, flags `&7`, **rc checké**) + `0x608c` (ctx=NULL, rc jeté), `0x3df0` (mode **0x1c**, dans `0x3b5c`).

## 5septies. Structure composite = ML-DSA-87 + RSA-3072 (confirmé)

**Identité composite (pinnable) = blob DER 3011 B** (les7 entrées épinglées `~3011/3014 B` de la table `+0x1d0`) :
```
30 82 0b bf                             # SEQUENCE len 2999
  30 0a 06 08 2b06010505070634          # SEQ { OID 1.3.6.1.5.5.7.6.52 = IANA composite }
  03 82 0b af 00                        # BIT STRING len 2991
     <2592 B>  clé publique ML-DSA-87
     <398 B>   30 82 01 8a 02 82 01 81 00 <385 B> …  # SPKI/SEQ RSA-3072 (modulus 3072 bits)
```
- **`load` méthode[2]** : pk = **premiers 2592 B** (ML-DSA-87) ; reste → parse ASN.1 (`0xa18c650` → lecteurs `0xa1d03f0`/`0xa1d0900`) ; contrôle `getter [struct+8] == 0xc00` (**3072 = bits modulus RSA**) — thunk `0xa19be2c → 0xa1d2d6c = ldr x0,[x0,#8]; ret`.
- **stub24 `0xa1daad4`** : wrapper parse/validate (`0xa18c650` puis `0xa18b11c`) — rc ∈ {0, −7}.
- Les4 blobs composite du kconst (`0x776842/0x7738c0/0x77476a/0x7756a1`) partagent exactement l'en-tête ; clés/RSA différentes.
- **Signature composite** = node+0x38 (4915/4947 B) — attendu ≈ ML-DSA-87 sig (4627) + RSA-3072 sig (384) ; split exact = via parse stub25/verify B (`0x19928c`) et orch `0x9ea0` (w1 = **7** ou **4** = parties duale à vérifier).
- **Pinning** : `node+0x58` (le blob3011) doit == une des7 entrées composite épinglées → l'identité composite est celle d'Apple (clé publique embarquée épinglée) ; la forger exigerait de connaître la clé privée ML-DSA-87 **et** RSA-3072 d'Apple.

**Portes d'attaque restantes** : (1) orch `0x9ea0` — si `w1=4` saute une moitié du dual-verify ; (2) digest `node+0x10` choisi par attaquant (SHA-512 du contenu) ; (3) flags `node+0xf0`/`+0x108..10a` pilotant les csel ; (4) raccourci self-signed des roots si `ctx+0x10=0` (appels ctx=NULL).

## 5octies. Gate dual de stage2 (bits w24 → dispatch) — pas de bypass trouvé

**Appel wrapper** : `0x85f8(w0=0x1d, w1=7|4, x2=issuer, x3=digest, x4=sigalg, x5=sig)` → `bl0x86c0` (disp1) puis **`stage2 0x83bc(w0=mode, w1=mask, …)`**.

**mask w1 (→ x24)** : construit par consumer `csel w1, 7, 4, ne` selon **`ctx+0x14` bit0** ; `ctx+0x14 = [message+0x14] & 1` (copié par les call sites `0x3d88`/`0x6030`) — **le message pilote 7 vs 4**.

**Dans stage2 —3 dispatch PAC (disc `0xb240`), chacun `tbz w24,#bit → RETURN` (skip = fail-closed, w20 = erreur `0xa0000+` jamais effacée)** :
| bit | masque | pacia → cible réelle | rôle |
|---|---|---|---|
| #2 | **4** (dans 4 **et** 7) | `0x95109d8` = **`__text+0x4668`** | **verify COMPOSITE** (contrat stub20/21/22/23/25) |
| #0 | 1 (seulement 7) | `0x9510be4` = **`__text+0x4874`** | verify RSA/EC (gate table +0x3f8) |
| #1 | 2 (seulement 7) | `0x9510ed8` = **`__text+0x4b68`** | verify RSA/EC (gate table +0x408) |

- Entrée : parse `0x8104` (3 sous-slices issuer+0x58) → **gate `0x445c`** (match table `+0x588` → chemin RSA/EC `0x84bc` : comparaisons `0x66d8` vs `+0x3f8`/`+0x408` puis dispatch bit0/1) ; non-match → **chemin composite bit2 → `0x4668`**.
- **`w1=4` (message+0x14 bit0 = 0) = mode composite-only** : le chemin composite (bit2) tourne normalement ; les chemins RSA/EC (bits 0/1) sont **sautés → RETURN erreur (fail-closed)** — **ce n'est PAS un bypass**.
- **`0x4668` interne : stub23 (`0x19fa74` verify A ML-DSA) PUIS stub25 (`0x19928c` verify B) inconditionnels en séquence** → `cset w0,eq` — **dual enforce** (les deux moitiés vérifiées, aucun csel entre elles).
- Sortie stage2 : `blraa x25` (le dispatch) → `csel w20, wzr, w20+0xf, ne` (rc≠0 du dispatch = succès… convention des fns ktext).

**Bilan intermédiaire** : aucune faille dans le gate dual (4 = fail-closed, 7 = tout, dual ML-DSA+RSA inconditionnel dans `0x4668`). Restent : digest `node+0x10` (choisi par le flux signé — sans clé inutile), raccourci self-signed des roots si `ctx+0x10=0` (appels à ctx=NULL : `0x608c` rc jeté — **à vérifier si ce rc est réellement ignoré par l'appelant `0x5ec4`**), et l'éventuel écart entre pinning (`+0x58` entier) et zone parsée par le load (3 sous-slices).

## 5novenies. Verdict d'exploitabilité (bilan de la passe)

**Modèle de confiance final (27.3, tous flux atteignables)** :
1. **Pinning ENFORCÉ** : chaque nœud doit porter le flag du masque policy — `x26=-1` (intersection sur toute la chaîne), test `[ctx+8] ∩ x26 ≠ 0` sinon **err `0xa030`**. Masques réels des call sites atteignables : `0xd8800013fff8` (flux `0x5138`/`0x606c`, template kconst+0xe10), `0x8000000000` (flux `0x2768`/+0xe30), `0x400000` (flux `0x3ea4`, struct `0x7f75350`), `0xaaaaaaaaaaaaaaaa` (flux `0x4cb4`, +0xe00) — **tous non nuls**. Flag posé uniquement par match exact `node+0x58` ∈ table40 (`orr |=0x3d8e30653fff8` qui contient bit39 ✓) ou pin unique (`0x6400000` ⊇ bit22 ✓ = SPKI P-256 `0x7f73b50`).
2. **Dual verify inconditionnel** dans `0x4668` (stub23 puis stub25) ; `w1=4` = fail-closed (RETURN err).
3. **CN allowlist `0xa114` : son rc est IGNORÉ** (aucun branch après `bl` @`0x9cb0`) — purement décoratif dans ce build ; il ne reste aucune confiance par chaîne de caractères.
4. **Chemin direct `0x1be0`** (stage2 haché) : **un seul call site** (`0x244c`) et **toujours suivi du walk consumer `0xa108`** — jamais une acceptation standalone.

**Fenêtre mask0 = CODE MORT (verdict confirmé, justification corrigée §5decies)** : le seul builder à ctx `mask=0` **et** `ctx+0x10=0` (pinning off) est **`0x52d8`** — chaîne prouvée (`str q0,[sp]` kconst+0xe20 `{1,0}` ; `[sp+0x180]=sp` ; cb `0x244c` : `x0=sp+0x180 → x3=[x0]=sp` → consumer). ~~ZÉRO référence (ni bl, ni branche, ni pointeur absolu `0x095115e8`, ni adrp+add)~~ **→ CORRECTION** : le scan initial utilisait l'encodage ABSOLU ; l'encodage réel des fn ptrs = `{low32 = VA − IMG}` → **`0x52d8` EST référencé** (file `0xf71630`, table1 `0x7f75628`) — mais **table1 = enregistrée jamais dispatchée** (§5decies) → le verdict « injoignable » tient, avec la bonne preuve. Le template `kconst+0xe20` n'est référencé que par `0x52d8`.

**Appel ctx=NULL `0x608c`** : masque+allowlist sautés (`cbz x20`), mais dernier-nœud → err `0xa04c` (fail-closed) et rc jeté par `0x5ec4` — bénin (éventuellement DoS si le chemin succès avec `x4=NULL` était atteint, non démontré).

**Verdict** : aucune faille de contournement trouvée dans le périmètre statique — l'ancre = pinning par correspondance exacte de slices épinglées (dont7 identités composite ML-DSA-87+RSA-3072) + dual-verify. Angles restants hors statique : faiblesse des clés épinglées (matériel Apple), interprétation dynamique des entrées `node+0x10`/digest, et l'appelant externe (inconnu, hors kc) des entries `0x4f24`/`0x5ec4`.

## 5decies. Architecture de dispatch externe & verdict mask0 définitif (27.3)

**Cartographie complète des interfaces (ce tour)** :

1. **Composant client** (code `__TEXT_EXEC` hors du ktext CoreTrust, `0x8f19d00`–`0x8f1b000`) : expose **54 trampolines `braa` PAC** (`adrp x17,page_table; add x17,#slot; ldr x16,[x17]; braa x16,x17` — le discriminant = l'adresse du slot) :
   - **9 LIVE** vers les entries CoreTrust : `0x8f1abc8→0x5d3c`, `abd8→0x6108`, `abe8→0x612c`, `abf8→0x56b4`, `ac08→0x5d58`, `ac18→0x5ec4`, `ac28→0x55a4`, `ac38→0x63fc`, `ac48→0x3884` ;
   - **13 désactivées** (`brk #0xbffc` après chargement du slot — API patchée en trap) : `0x8f19d70…0x8f1a104` (slots `0x7e908e0`–`0x7e90930`) ;
   - **45 autres** vers les fonctions du composant lui-même (slots `0x7e90a18+`).
2. **Deux tables** :
   - **table1** `file0xf71620–0xf71658` (VA `0x7f75620`) : header fn `0xa1dd03c` + **7 entries `{0x5290, 0x52d8, 0x55a4, 0x3884, 0x614c, 0x628c, 0x6358}`** + paire `{0xae58,0x8f30}` @`0xf71670/78`. Enregistrée par l'initializer `0x4ed8` (via auth-stub30 → setter `0xa948108` → global **`0x7c3bc10`**) ; **SEUL lecteur = `0xa7bce90` = null-check puis abandon** (aucun indexage, aucun `blraa`) → **enregistrée mais jamais dispatchée**. Cluster wrappers `0x374–0x8fc` (template `0x7f71d90` mask0) = **0 référence** (sanity encodage validée) → mort.
   - **table2** `file0xe8c9c0+` (VA `0x7e909c0`) : **9 entries fn** = les cibles des trampolines live + `{0xae58…}` → **LE dispatch réel**.
3. **auth-stubs (34 ×16 B, sections dédiées)** → `__auth_got` : stubs02–29 = **API crypto** (parse/ML-DSA/RSA/getters, region `0xa18xxxx–0xa1dxxxx`), stub30–33 +00/01 = composant externe (setters `0xa948108`-family). `0x4ed8` remplit aussi `0x7f75660/668` (getters) puis passe `&table1` au setter.

**Sémantique EXACTE du pinning dans le consumer** (correction de lecture) : le champ masque = **`[ctx+8]`** (2ᵉ qword du template16 B) :
- `0x9c9c ldr x8,[x20,#8]` ; `tst [node+0xf0], x8` → **≠0 → skip allowlist** ; sinon allowlist `0xa114` (rc ignoré) ;
- accumulation `x26 &= [node+0xf0]` (x26 init −1) ; `0x9cdc ldr x8,[ctx+8]; cbz → check sauté` ; `and x8,x8,x26; cbz → err 0xa030` ;
- **`[ctx+8] = 0` = check sauté = bypass** ; `[ctx+8] ≠ 0` = intersection obligatoire avec la chaîne.

**Table des templates (mask = [ctx+8])** :

| template | mask | user | statut |
|---|---|---|---|
| kconst+`0xe10` | `0xd8800013fff8` | **`0x5ec4`** (consumer direct) + `0x4f24` (site `0x5138`, appelé **uniquement** par l'entrée table1 `0x5290` → jamais dispatché) | **LIVE** ✓ (`0x5ec4` via trampoline) |
| kconst+`0xe30` | `0x8000000000` | **`0x55a4→0x2768→0x2520`** (cb `0x244c`) | **LIVE** ✓ |
| kconst+`0xc00` | `0x2000000` | `0x3eec` | **0 caller** → mort |
| kconst+`0xc10` | `0x4000000` | `0x3f70` | **0 caller** → mort |
| kconst+`0xc20/c30` | tous bits | **aucun user** (scan adrp+ldr q complet) | inutilisé |
| kconst+`0xe00` | `0xaaaaaaaaaaaaaaaa` | `0x4cb4` | **0 caller** → mort |
| kconst+`0xe20` | **`0`** | **`0x52d8`** (table1) | **jamais dispatché** |
| `0x7f71d90` | **`0`** | cluster `0x374–0x8fc` | **0 ref** |
| struct `0x7f75350` | `0x400000` | `0x3ea4` | **0 caller** → mort |

**Chaînes LIVE jusqu'au consumer** (via trampolines) :
- `0x8f1ac18 → 0x5ec4` : construit ctx kconst+`0xe10` (`+0x10=1`) → consumer `0x606c/0x608c` (**mask `0xd8800013fff8` ✓**) ; sub-appel `0x59a4` avec cb `0x60b0` (matcher, pas de consumer).
- `0x8f1ac28 → 0x55a4 → 0x2768 → 0x2520` : x4 = ctx kconst+`0xe30` (`+0x10=1`) → `0x12bc` cb **`0x244c`** → `0xa108` → consumer (**mask `0x8000000000` ✓**) — **seul chemin live de la cb consumer**.
- `0x8f1ac38 → 0x63fc` : appelle `0x5ec4` (→ e10 ✓) + `0x59a4` cb `0x669c` (no-op) ; `0x8f1abd8/abf8/abc8 → 0x5d58/0x56b4/0x5d3c` : `0x59a4` avec cbs lookup `0x1be0`/helper `0x18fc` (aucun consumer) ; `0x8f1ac48 → 0x3884` : parse seul (`0x80f4/0x8308`) ; `0x6108/0x612c` = getters/copies.
- Appels `0x12bc` : `0x26c8` (live, e30) ; `0x5d14` (dans `0x59a4`, cb=arg appelant — toujours lookup/helper sur les chemins live) ; `0x50a4/0x54fc` (dans `0x5004`/`0x52d8` — morts).

**VERDICT mask0 (27.3)** : **aucun chemin vivant n'atteint le consumer avec `[ctx+8]=0`**. Toutes les entrées live imposent un masque non nul (`0xd8800013fff8` ou `0x8000000000`) ou ne font que lookup/copy/parse. Les3 seuls templates mask0 (`0xe20`, `0x7f71d90`) sont verrouillés derrière : (a) `0x52d8` dans table1 **enregistrée jamais dispatchée** (null-check unique), (b) le cluster wrappers **0 référence**. Les wrappers restants à masque non nul (`0x3ea4/0x3eec/0x3f70/0x4cb4`) sont eux aussi **sans appelant**. **Le bypass self-signed via mask0 est fermé dans ce build** — l'ancre reste le pinning par intersection exacte des flags de chaîne + dual-verify. Reste ouvert : **l'appelant EXTERNE des9 trampolines** (composant client, joignable via exports prelink — un pointeur vers `0x8f1abc8` existe à file `0x63b860`, hauteur `__PRELINK_TEXT`) ; angles hors pinning : digest `node+0x10`, split-sig stub25 `0x19928c`, faiblesse des clés épinglées.

## 6. Repro / pipeline suivant

```sh
# dépendances : pip install capstone lzfse ; wrapper /usr/local/bin/lzfse (voir session)
python3 scripts/fetch_coretrust.py --device iPhone14,5 --versions 27.3 --out extracted
python3 lab/scripts/coretrust_drift.py extracted/26.0_23A341 extracted/27.3_24C69 --min-block 6 --context 3
```

**Prochaines lectures** : `0x4f24` (frame 0x650, entrée probable verify composite), `0x5ec4` (appels 0x1d en série), boucle interne du consumer autour de `0x9d30`, divergence `.15` vs `.6.52` en aval du dispatcher, primitives `0x4874`/`0x4b68` en entier.
