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

### 5undecies. Chaîne CT complète + client AMFI (27.3, fermeture du reste §5decies)

**Callback `0x56b4` tranché** : `0x58a4 add x16, x16,#0xc6c` + `pacia x16,#0xbcad` → x5 = **PAC(`text+0xc6c`, `0xbcad`)**. `0xc6c` est le **milieu d'instruction de `0xb54`** (@`0xc70 retab`, jamais exécuté en direct) — valeur **délibérément inutilisable** : `blraa` authentifie le pointeur avant tout appel → ce callback est un **piège mort**. En pratique `bl 0x59a4` @`0x58cc` transmet x5 inchangé ; `0x59a4` le stocke `[x0+0x60]` et le descend à `0x12bc` en x2 → `blraa x8?,x17=0xbcad` @`0x15f8` **échouera par construction** (ptr non authentifiable / cible invalide). Autres sites : `0x5ec4`→PAC(`0x60b0`) vérifié par `adrp+add` @`0x5fb4` (`0xfffffff009512420`) ; `0x5d58`→PAC(`0x18f50`) @`0x5e54` ; `0x2520`(live)→PAC(`0x244c`) @`0x26b4`.

**`0x59a4`** (parse+lookup, indeg via `0x5d14`) : pose `[x0]=4`, `[x0+8]=x3`, tête liste `[x0+0x18]=0`/`[x0+0x20]=x0+0x18`, `[x0+0x60]=[x4+0x10]`, `[x1+0xa8]=0x50001` ; `0x12b0([x4],[x4+8],x0,w3=0)→0xb54` (range-check) ; chaînage entrées 0x130 via `0x80f4`, puis `bl 0x12bc(x0,x2,x5)` @`0x5d14`. **`0x12bc`** : ≤8 itérations, slices `0x6728`, gate `0x43cc`, callback `blraa x8,x17` disc `0xbcad` @`0x15f8` (x0=arg x1, x1=arg x0, x2=entry) ; rc `0x5001e`=stockage, rc≠0=erreur dérivée.

**`0x5d58`** (wrapper lookup-only) : callbacks `0x60b0`→`0x18fc` ; succès copie `{[sp+0x68]→[x0+0x88], [sp+0x70/78]→[x0+0x90/98], ldrb [sp+0x90]→[x0+0xa4]}` — ce sont les champs lus par `0x612c` (`+0x88/+0x90/+0x98`) et le flag consumer `+0xa4`.

**`0x2520` (chemin live e30) — détails** : appelle `0xb54(x26,x25,sp+0xb8,w3=0)` @`0x265c` **avant** le test gate ; construit liste `sp+0x100` `{x24,x20}` (x24=arg x2, x20=arg x3), `[sp+0x130]=x23` (ctx e30), `[sp+0x13c]=4` puis `7` si `[x23+0x14]&1` ; `bl 0x12bc(sp+0xb8, sp+0x130, PAC(0x244c))` @`0x26c8` ; si rc→`0x1b8` (retour erreur, **sauf** via chemin rc==0x50001) ; succès → `ldr w0,[sp+0xa8]` (preset `0x50001`) — si ≠0 retourne ce rc, sinon `0x1f0` (consumer callback). **Fallback `0x710`** (x22/x21 non nuls) : `0x8308([sp+0x98], x22, x21)` → parse `0x8104` (3 sous-slices SPKI) ; écriture directe `[x19]=[sp+0x100]`, `[x8∈gate]=[sp+0x108]` — **bypass du consumer** (chemin de secours si la liste est présente).

**`0x244c`** (callback consumer du chemin e30) : `bl 0x1be0(x0,x1,x2)` ; si rc≠0 retourne rc ; sinon `0xa108(w0=0x1d, w1=[x20+0xc], x2=x21+0x98, x3=[x20])` si `x21+0x98 ≤ x21+0xa8` (bornes vérifiées) ; si rc consumer≠0 **et** `[x21+0xa8]==0` → stocke `[x21+0xa8]=rc` (premier échec conservé).

**`0x1be0`** (stage2 interne, 0x86c) : gate `0x43cc(x2+0x18)` ; vtable call `blraa x8,x17=0x8550` @`0x1c50` → x22 ; copie paire `[x23+0x68/70]`→`[x19+0x80/88]` ; lecture af14 w1=6 ; OID check 9 B @`0x777ed4` ; allocation vda ; **deserialize `bl` stub `0xaf84` @`0x225c`** + **verify-prep `bl` stub `0xaf94` @`0x2270/@0x2288`** (×2) ; vtable `[x22+0x38]` `blraa` disc `0x1bda` @`0x22a8` ; **`bl 0x18fc(x22,x23,x19)` @`0x22c0`** + mapping rc `{0x80006≤→+0x738, 0x80007==, 0x80009==, 0x80008≠}` ; si rc==0x80008 → `0x83bc` @ triade `0x237c` (x2=`[x19+0x98]`, x5=`x19+0x58`, …) — **c'est le dual-verify composite**. Succès final : si `[x19+0xa8]==0x70001||0x50001` → stocke rc, retourne 0.
**`0x8308`** : parse `0x8104(node+0x58, 2×0)` → écrit 2 paires pointées `[x20]/[x19]` — utilisé par fallback `0x2520`.

**Tables épinglées décodées (27.3)** :
- `0x99d4` table ptrs @`0x7f75090` (40 entrées, compteur byte @`0x777ebfa`=40 ; sous-jeu 20 @`0x777ebf9`) : clé `node+0xb8` 20 B SHA-1 ; compare via `0x66ac` (paire) à `node+0xa8`.
- `0x9a90` roots @`0x7f75ed8` (3 entrées, compteur @`0x777fc7a`=3) : keyids `83e5a3219eb074c3f96190fd974e231076a4a3f2`, `fed1d1c2080703d5b93c34b2bbfd7c3a99251b8f`, `cb0a3085797150c555c7ce3ab021cf5d022b511e` ; **aucune entrée des tables `+0x90`/`+0x1d0` ne matche une racine** : les 3 tables sont des ensembles disjoints (les entrées `+0x1d0` sont des structs SPKI-only 0x140 B, pas des nœuds complets ; pas de flag `node+0xf0`).
- allowlist `0xa114` : 5 paires noms CA @`0x7f75a28…a68` — `Apple iPhone Certification Authority` (36), `Apple Code Signing Certification Authority` (42), `Apple Accessories Certification Authority - ` (44), `Apple Accessory Host Attestation Authority - ` (45), `Apple Accessories Provisioning Authority - ` (43) — matches via `0x66ac`/`0x66fc` (prefix-len ≤) ; bits posés dans `node+0xf0` : `{0x1000000000, 0xf00, 0x800000008, 0x400000000, 0x800000000}`.
- gate `0x43cc` table @`0x7f75588` (5 entrées stride 0x20) : codes `{1,2,4,8,16}` ; OIDs `{2b0e03021a, 608648016503040204, 608648016503040201, 608648016503040202, 608648016503040203}` ; fn VA offsets `{0xcc6fa0, 0xcd0c80, 0xcd0c90, 0xcd0ca0, 0xcd0ccc}` (autres kexts).
- `0xa22c` : table ptrs @`0x7f751d0` (40 entrées, compteur @`0x777ebf9`=20) ; entrées = SPKI complets (294 B RSA-2048, 550 B RSA-4096, 120 B EC-P256, 158 B EC-P384, **3011 B composite ML-DSA-87+RSA-3072 ×6**, 3014 B variant, 91 B Ed25519) ; compare `node+0x58` via `0x66ac` — **pinning par SPKI exact** (flags `node+0xf0` |= `0x1000000`/`0x6400000`/`0x1c00000000` selon branche).

**Client AMFI résolu (point ouvert §5decies)** : les 9 trampolines `0x8f1abc8…ac48` sont **clients directs AMFI** — chaque stub a exactement **1 appelant `bl` interne AMFI, 0 tail-`b`, 0 pointeur fichier** dans tout `__TEXT_EXEC` (scan `array('I')`). Wrappers : `0xf0b378`→`0x5ec4` (+`0x6108`+`0x5d58`), `0xf0b1b0`→`0x56b4` (+`0x5d3c` cleanup), `0xf0b0f4`→`0x612c`, `0xefcbd4`→`0x55a4`, `0xf039c0`→`0x63fc`, `0xf0b4d4`→`0x3884`. **Pas de dispatch indirect** : AMFI appelle les wrappers en `bl` direct ; l'unique pointeur fichier vers trampoline0 (@file `0x63b860`, `__PRELINK_TEXT`) est un résidu statique non utilisé par le code AMFI.

**Fn centrale AMFI `0xeff54c` (size 0x19ac) — appelants** : **0 caller `bl`/`b`/ptr dans `__TEXT_EXEC`** (scan complet) → entrée par **vtable / callback externe** (pas d'appel direct). Appelle `0xf0b1b0` ×2 (@`0xf00054`, @`0xf000c0`), `0xf039c0` @`0xf00078`, `0xf0b378` @`0xf00130`, `0xf0b5bc` @`0xf001a0`, `0xf0b4d4` @`0xf00294` (conditionné par byte `[0x7e8c03a]&1` + `0xef2c94()`), `0xefcbd4` jamais depuis ici (via vtable). `0xefd138` ← `0xf00e0c` seul (dans `0xeff54c`) ; `0xf0b5bc` ← `0xf001a0` seul ; `0xefcd1c` ← `0xefccb0` seul (dans `0xefcbd4`).
**Branche `0xf007f4`** (`0xeff54c`, chemin parse) : construit callback-table stack `sp+0x240` `{[0]=pacda([x16], sp+0x240), [0x10]=[0x764c978], [0x18]=pacia(0x8f02734, sp+0x250), [0x20]=pacda([x16@0x7e8d198], sp+0x258), [0x28]=sp+0x170, [0x30]=x22, [0x38]=[sp+0x88]}` → `0x8f05ca8(x22, &sp+0x240)` @`0xf00aa8` — **vtable callback AMFI** (implémentation côté AMFI, à décoder).

**VERDICT AMFI** : pas de `mask0` côté client non plus — AMFI passe par les wrappers qui forcent les templates e10/e30. L'ouverture restante n'est **pas** un bypass de pinning : c'est la sémantique de `0xf0b5bc` (octet1 rc `0x24/0x28` → tolérance ?), `0x8f05ca8` (vtable), et `0xefcd1c` (géant appelé par `0xefcbd4`). Prochaine lecture : `0xf0b5bc` + `0x8f05ca8`.

### 5duodecies. `0xf0b5bc` + vtable `0x8f05ca8` + `0xefcd1c` (27.3)

**`0xf0b5bc(x0=struct, x1, x2, x3=type attendu)`** : si `[x0+1]&1==0` → err `0x12253` ; NULL x1/x2 → err `0x22c53`/`0x2153`+`0x40000` ; overflow `cmn x20,x19` → err `0x42153` ; appelle **`0xf0b0f4`→`0x612c`** @`0xf0b634` (sorties `sp+0x1c` len, `sp+8` paire) ; si `tst w0,#0xff00≠0` → retour erreur ; octet1 rc ≠0 → mapping type→algo : `len==0x10→w8=5`, `len==8→w8=4`, `len==4→w8 = (x3==3)?3:2`, `len==1→w8=1`, `len≤3&&len≠1` → err `0x52853+0x10000` ; `w8≠x3` → err **`0x72953`** ; `[sp+0x10] < x19` → err `0x82353` ; sinon **`0x8f1b788(x1arg=x20, x2arg=[sp+8], x3arg=x19)` = `memcmp`** : rc==0 → retour **`0x53`** (succès), sinon `0x92953`. ⇒ **`0xf0b5bc` = comparateur d'identifiant** (digest/uuid) : tolérance `0x24→` compare seulement si `0x8f1b298(x21)==x23` dans `0xeff54c`, sinon log — pas de bypass, juste un chemin de diagnostic.

**`0x8f05ca8(x0, x1=table eff54c)`** : construit une **seconde callback-table stack** `sp+8` (même pattern : `[0]=pacda([0x7e91258], &sp+8 | 0x6ae1<<48)`, `[0x10]=[0x764c978]`, `[0x18…]=pacia(0x8f05dbc, &sp+0x18)`, `[0x20]=pacda([0x7e8d6a0], &sp+0x20 | 0xc0bb<<48)`, `[sp+0x28]=x1 table eff54c`, `[0x30]=struct-ptr`, `[0x38]=sp+0x40`) ; `bl 0x8f04868(x0,x1)` @`0xf05d4c` ; `blraa [sp+0x18]` @`0xf05d5c` → `0x8f05dbc(sp+8, ret)` ; puis `0x8f1b6c8(x19+0x18)` + `0x8f1b998(ptr+0x18, 2, 0xc954, 1)`.
- `0x8f05dbc` : `[x1+0xd0]` non nul → `0x8f0da68([x1+0xd0], sp+8)` (getter trivial `*x1=x0+8`) ; rc==0 → `0x8f0c150(x0=[sp+8], x1=pacia(0x8f060c8c,0xe4fe), x2={ [x0+0x20], 0 })` ; enfin `0x8f1b9a8([[x0+0x28]+8]+0x18, 2, 0xc954, 1)` stocké dans `[[x0+0x30]+8]+0x18`.
- `0x8f04868` : **allocateur authentifié** — `[x0+0x10]` PACDA disc `0x3423<<48`, `brk #0xc472` si mismatch d'auth, alloc `0x8f1bca8(...,0xf0)`, vérif `[x16]==x19`. Pas de défaut de parsing visible.
- `0x8f0c150` : dispatcher type — `[x0+0x10]` comparé à `0x2000_000000000011` / `0xa000_000000000010` (constantes CoreTrust-like `-0x5555…` inversées) ; si match → `0xf0bf1c(cb=pacia(0x8f0c1bc,0xe4fe))`, sinon err `0xa`.

**`0xefcd1c` (géant AMFI, appelé par seul `0xefccb0` dans `0xefcbd4`)** : parseur — log `0x7644f23` via `0x8f1acd8`, `0xf0da98(x19=x1, str 0x7644fad, sp+0xb0)`, `0xf0c984(sp+0xb0, x29-0x30)`, `0xf0d81c([0x7e8bd20], 1, sp+0x20, [x29-0x30])` — chaîne de parsing AMFI de l'entité signée, **aucun contact CoreTrust direct** en tête de fonction. La vérification CoreTrust reste `0xefcbd4→0x55a4` (e30) en amont.

**Bilan AMFI** : `0xeff54c` est l'entonnoir (0 caller direct = entrée vtable) : `0xf0b1b0` (parse lookup `0x56b4`, cb piège) ×2, `0xf039c0` (get-or-create `0x63fc`), `0xf0b378` (consumer `0x5ec4`), `0xf0b5bc` (comparateur `0x612c`+memcmp), `0xf0b4d4` (`0x3884` parse, conditionné). Aucun affaiblissement client : les masques restent `0xd8800013fff8` (e10 via `0x5ec4`) et `0x8000000000` (e30 via `0x55a4`). Angles restants : digest `node+0x10` (hash de la clé ?), split-sig stub25 `0x19928c` dans `0x4668`.

### 5terdecies. Routage verify `0x83bc→0x4668`, stub23/stub25 tranchés, digest `node+0x10` (27.3)

**`0x83bc` — routage exact** : après `0x445c` (gate OID→algo, rc≠0) : `x16=PAC(text+0x4668, 0xb240)` @`0x84a4` ; `tbz w24,#2` → **bit2 set = ML-DSA/composite** (`0x4668`) ; bit0 → `PAC(text+0x4874)` ; bit1 → `PAC(text+0x4b68)` ; les trois convergent `b 0x8518` (`mov x25,x16`) puis préparation args + checks OID via `0x66d8(seg, ptr, len)` :
- `2b0e03021a` (5 B) = **SHA-1** (1.3.14.3.2.26) ;
- `608648016503040201/02/03` (9 B) = **SHA-256/384/512** (2.16.840.1.101.3.4.2.1/2/3) ;
- paires gate @`0x7f753f8` = `2a864886f70d010101` (**rsaEncryption**, 9 B), @`0x7f75408` = `2a8648ce3d0201` (**ecPublicKey**, 7 B) — comparées via `0x66ac` à l'OID de la clé `x29-0x58`.
Appel final : **`blraa x25,x17` disc `0xb240` @`0x85dc`** (args : `x0/x1=[x29-0x78]`, `x2/x3=[x19]`, `x4=sp+8`) ; rc≠0 → succès (`csel w20,0,w8=w20+0xf,ne`).

**`0x4668` décodé (0x148 B)** : retourne un **booléen** (`cset w0,eq` après le verify final). Séquence :
1. NULL-checks x0..x4.
2. `bl 0x47b0(0x7f75448, w1=2, sp)` — ctx hash depuis table `{SHA-512(2b06010505070634→608648016503040203), 11B 6086480186fa6b50 09010f}` ; rc==0 → **retourne 0 (faux)**.
3. `bl stub1(sp+8, 0xed0)` (cible `0xaac01a0`, alloc externe) ; check `[obj+0x10] == 0x777eded` → si ≠, `bl stub22(sp+8)` (**rc ignoré**) ; `bl stub21(sp+8)` (**rc ignoré**).
4. `bl stub20(sp+8, x23=arg1, x22=arg0)` @`0x4744` — **rc≠0 → retourne 0** (fail-closed, seul gate intermédiaire).
5. `ldp x2,x1,[x21+0x58]` (paire signature ML-DSA depuis arg4 struct) ; **`bl stub23` @`0x476c`** `(sp+8, signptr, signlen, x20=arg3, x19=arg2, 0, 0)` ; retourne `rc==0`.
**Aucun appel stub25 dans `0x4668`** — l'ancien résumé (« stub23 PUIS stub25 inconditionnels ») est **réfuté** pour cette fonction.

**Stub23/Stub25 (auth_got CoreTrust décodé)** : stub23 → **`0xa19fa74`** (corecrypto wrapper : `bl 0xa1b8e98` init, puis vtable dispatch **`[obj+0x48]` via `blraa` disc `0x5262<<48`** avec les 7 args forwardés — le vrai verify ML-DSA, et le **split composite ML-DSA/RSA est DANS corecrypto**, pas dans CoreTrust) ; stub25 → `0xa19928c` mais **0 appelant `bl`/`b` dans tout le texte CoreTrust**, **0 pointeur fichier** (low32 `0x25133cc` absent du fichier aligné 8) → **stub25 = mort / jamais atteint depuis CT**. De même `0x4668` : 0 pointeur fichier (low32 `0x250c9d8` absent), routage **uniquement** par `adrp+add+pacia(0xb240)+blraa` dans `0x83bc` @`0x84a8/0x85dc`.

**Digest `node+0x10`** : aucun **store** dans les fonctions décodées (`0x97dc`, `0x9b48`, `0x18fc`, `0x12bc`, `0x56b4`, `0x8104`) — les `[x,#0x10]` y sont `[ctx+0x10]` (flag consumer) ou copies de header (`0x56b4` copie `[x1+0x10]→[x0+0x10]` w32 + `[x1+0x14]&1`). `0x80f4` = thunk 16 B → `b 0x7fd4(x2=0,x3=0)` ; `0x8104` écrit des paires sur pile seulement. Le hash 20 B @`node+0x10` est donc produit en amont (`0x7fd4`/parseur par `0x59a4`) et **jamais comparé directement** dans les chemins lus : la comparaison de clé passe par les paires `node+0xa8` (entrée) vs `node+0xb8` (épinglé), résolues par `0x66ac` (memcmp). Pas de surface de substitution du digest.

**VERDICT §5terdecies** : la chaîne verify est entièrement fail-closed — `0x83bc` (bits w24/w22 forcés par OID gate) → `0x4668` (retour bool strict, gates `0x47b0`+stub20) → stub23 corecrypto (vtable authentifiée, split composite interne). Stub25 et les pointeurs sont morts. Le pinning reste l'ancre ; aucun angle digest/split-sig exploitable côté CoreTrust dans ce build.

### 5quaterdecies. `node+0x10` tranché + thunk `0x80f4` (27.3)

- **`0x80f4`** = thunk 16 B : `mov x2,#0; mov x3,#0; b 0x7fd4` — wrapper du parseur avec flags nuls.
- **`0x7fd4(dest, range, x2, x3)`** : `af14(range, 0x2000<<48|0x10, sp)` (slice masque 0x10) ; `bl 0x6918(dest, range, x2, x3)` (rc→err base `0xb002b`) ; checks bornes stricts (`cmn`/overflow, `x10==x9` sinon err, `x8≤x9`) ; `stp x24,x8,[x19]` écrit la paire (start,end) dans *dest.
- **`0x6918` (0x97c B, parseur d'entrée)** : zéroise le nœud (0x130 @x0), lit slice #1 (af14 masque `0x2000<<48|0x10`) → **`stp x24,x10,[x21,#0x10]` : `node+0x10` = paire (début, fin) de la tranche DER complète du certificat**, bornes vérifiées avant store (`cmp x10,x11; b.ls` sinon `brk`) ; slice #2 (masque `-0x6000..`) → `af24` copie vers `node+0x20` ; puis ~10 lectures af14 + sous-parseurs `0x7294/0x7398/0x7834/0x78c0/0x746c/0x753c/0x7660/0x7728` (un par champ).
- **Correction** : l'ancien « digest/hash 20 B @node+0x10 » est **réfuté** — c'est la paire de slice DER entière. Aucune comparaison directe de `node+0x10` n'existe dans la chaîne ; les identités de clé passent par `node+0xa8`/`+0xb8` (paires résolues par `0x66ac`). L'écriture est bornée à chaque étape (overflow checks `cmn`/`adds` avant chaque `stp`). Pas de surface.

### 5quindecies. Split composite corecrypto `0xa1e3320` (27.3) — AND strict

Chaîne complète du verify composite, fermée de bout en bout :
- `0x83bc` (bit2) → `pacia(0x4668, 0xb240)` → `blraa` → `0x4668` (bool fail-closed) → **stub23** → cible **`0xa19fa74`** (corecrypto) : `bl 0xa1b8e98` (init) puis vtable dispatch **`[obj+0x48]` via `blraa` disc `0x5262`** (7 args forwardés).
- L'objet est construit par stub1=`memset` (`0xaac01a0`, zone 0xed0 ; le check `[obj+0x10]==0x777eded` est toujours faux sur buffer zéré → stub22 toujours appelé, rc ignoré), stub22 ctor (vtable `0x8111910`, rc ignoré), **stub21 ctor écrase** `[obj]=vtable 0x81119a8` ; stub20 = thunk `braa [vtable+0x18]` disc `0x7ba3` (**seul gate intermédiaire fail-closed** de `0x4668`).
- Vtable active `0x81119a8` : slot+0x48=`0xa1e3414` (dispatcher), slot+0x50=`0xa1e3320` (**verify composite**), +0x40=`0xa1e344c`, +0x38=`0xa1e34c0`, +0x30=`0xa1e34f8`, +0x28=`0xa1e350c`.
- **`0xa1e3320`** : longueur totale de signature vérifiée en tête (`0xa19fc18` → x8 attendu ; `ccmp x1,x8` mismatch → **err −7**) ; copie de 0x182 octets (extrémité RSA-3072, 384+2) via `0xa1ec270` ; puis **trois verifies en série obligatoire**, chacun `cbnz → retour erreur immédiat`, succès `mov w0,#0` seulement si les trois rc==0 :
  1. `0xa1ea33c(x20, x24, x25, x23, x20+0x83, sp+0x46)` ;
  2. `0xa1e303c(x22+8, x21, x20+0x83, sp+0x46, w4=0x22, 0x7bb6b1d, sp+0x20)` ;
  3. `0xa1e30a4(x22+0xa30, x21+0x1213, x20+0x83, sp+0x46, sp+0x30)` — 2ᵉ signature à **offset +0x1213 (4627 = 4620 ML-DSA-87 sig + 7)**.
- **VERDICT** : pas de OU, pas de court-circuit — ML-DSA **ET** RSA requis, longueur totale imposée avant tout accès. Le « split-sig stub25 » n'existe pas côté CoreTrust (stub25 mort, §5terdecies) et le split réel corecrypto est fail-closed.

**État CoreTrust 27.3** : chaîne entièrement cartographiée et fermée — pinning (§5decies), client AMFI (§5undecies/duodecies), routage verify (§5terdecies), digest/parseur (§5quaterdecies), split corecrypto (§5quindecies). Les masques live (e10/e30), les tables épinglées disjointes (40+3+5+40) et le dispatch vtable authentifié ne laissent aucun angle d'affaiblissement côté vérification. Surfaces restantes hors chaîne verify : sous-parseurs ASN.1 de `0x6918` et parseur AMFI `0xefcd1c` (confusion de types), ou autres composants (SQLite/vagues parallèles).

### 5sedecies. Triage des sous-parseurs de `0x6918` (27.3)

Les 8 sous-parseurs appelés par `0x6918` ont été dumpés et triés (script : rc des `bl af14` testé sous ≤3 instructions ? stores hors pile précédés de bornes ?) :
- `0x7294` (0x104), `0x7398` (0xd4), `0x746c` (0xd0), `0x753c` (0x124), `0x7660` (0xc8), `0x7728` (0x10c), `0x7834` (0x8c) : lectures via `af14` avec **rc systématiquement testé** (`cbz w8` après copie, ou branche directe) ; stores précédés de checks complets — vérifié en détail sur `0x7728` : `af14` → `cbz w8` rc, `cmp x9,x10; b.hi` (longueur ≤ restante), `subs/b.lo`, avance de curseur revalidée (`cmn`/`b.hs`, `cmp x8,x9; b.hi`) avant `str x8,[x19]`. Le seul « unchecked » du script était un faux positif (`mov x8,x0` + `cbz w8` à 2 instructions).
- **`0x78c0` (0x714)** : dispatcher `x2∈{9,10,11}` → cascade de `memcmp` (stub `0xb0c4`, `w2=0xb`) contre constantes `@0x777eef7…`, chaque branche terminée par `cbz/cbnz w0` ; lecture bornée par la constante, pas de copie non bornée.

**VERDICT** : parseurs ASN.1 de la chaîne bornés de manière uniforme (même discipline `cmn`/`adds`/comparaisons avant chaque store dans `0x6918`, `0x7fd4`, et les 8 sous-parseurs). Aucune confusion de types exploitable visible dans ce triage. Avec §5quindecies, **la chaîne CoreTrust 27.3 (parse → pinning → verify → split composite) est intégralement fermée** ; le parseur AMFI `0xefcd1c` reste le seul bloc non lu en entier (même famille de code, caractéristiques en §5duodecies).

### 5septdecies. Évaluateur de profil `0xefcd1c` décodé en entier (27.3)

`0xefcd1c` (0x36c B — pas « géante », l'ancien dump tronqué induisait en erreur) = **évaluateur de profil de provisioning AMFI** (log d'ouverture : `AMFI: evaluating provisioning profile: %.*s`). Appelé uniquement par `0xefcbd4` (`bl` @`0xefccb0`), **après** le verify CoreTrust `0x55a4` — la signature du profil est donc déjà authentifiée quand l'évaluation tourne. Retourne un **booléen** (`w19` : 1 = accepté, 0 = rejeté ; tous les chemins d'échec convergent sur `mov w19,#0` @`0xefcf10`, seuls les succès explicites posent `w19=1` avant `b 0xefcf14`).

Arbre de décision complet (chaînes décodées) :
1. Parse `Entitlements` (`0xf0da98`) → buffer (`0xf0c984`) → validation (`0xf0d81c`) ; tout échec → rejet (codes log `0xa2/0xa6/0xad`).
2. Si `[x20+0x30] != NULL` (entitlements revendiqués par le binaire) :
   - si l'objet ne contient **pas** `com.apple.developer.cs.allow-jit` (`0xf05804`) **et** profil sans `ProvisionsAllDevices` (`0xefd41c`) → rejet (« not allowed with universal profile ») ;
   - si profil sans `AppleInternalProfile` (booléen du profil) **et** entitlements revendiqués non provisionnés (`0xf0e890`) → rejet. `AppleInternalProfile` ne saute **que** cette vérification — ni certificats, ni UDID, ni gate final.
3. `DeveloperCertificates` doit être présent/non vide (`0xf0ce7c` sur la paire `[x20+0x20/28]`) → sinon rejet (« does not provision any developer certificates »).
4. Si enforcement UDID actif (`[0x7e8bfb0]&1`) : sans `ProvisionsAllDevices`, `ProvisionedDevices` doit contenir l'UDID courant (`0xf0cf58` → `0xf0c8c0`, type `0xc`) → sinon rejet. Avec `ProvisionsAllDevices` → log « using universal provisioning profile », contrôle UDID sauté.
5. **Gate final** — accepté si l'une des trois conditions : `ProvisionsAllDevices==true` (`0xefd41c`) ; **ou** `beta-reports-active==true` dans le dict d'entitlements validé (`0xf0da98` sur `sp+0xb0` + `0xf0caf8`) ; **ou** flag externe `0xa7bcba4()` bit0 (getter `([0x7c294b8] ? *[ptr] : 0) & 1`, kext tiers). Sinon rejet (« profile disallowed due to developer mode »).

Helpers : `0xefd41c(p)` = `checkBool(p["ProvisionsAllDevices"], true)` booléen ; `0xf0caf8(o, expected)` = lit le booléen via `0xf0c9b4`, retourne 0 ssi égal sinon err 8 — fail-closed.

**Flag UDID `[0x7e8bfb0]` — fausse alerte écartée** : l'octet est dans `__DATA_CONST.__const` (+0x1af0) à 0 dans l'image statique, ce qui laissait craindre une branche morte. **Faux** : scan corrigé de tout `__TEXT_EXEC` (le 1er scan avait un décodage `adrp` fautif — bits [31:28] au lieu de [28:24]) → **1 writer** `strb` @`0x8efcadc` (fn `0xefc774`, chemin `initUDIDEnforcement`, log `AMFI: UDID support enabled: %u`) qui copie l'UDID (buffer 0x30 @`0x7e8bfb8`, longueur stockée `[0x7e8bfe8]`) puis pose le flag à 1 ; **2 lecteurs** (`0xefcf50` ici, getter `0xefd3ec`). L'enforcement est donc **actif au runtime** dès que le provider UDID répond ; seul un échec du provider le désactive (fail-open assumé et journalisé, pas contournable par le profil).

**VERDICT** : l'évaluateur est fail-closed bout à bout. Ses trois raccourcis d'acceptation lisent du **contenu de profil signé** (`ProvisionsAllDevices`, `beta-reports-active`) ou un flag système — inforgeables sans signature valide en amont (`0x55a4`). Aucune surface nouvelle. **Front AMFI intégralement fermé** (wrappers, fn centrale, vtable, parseur, évaluateur).

### 5octdecies. Faiblesse des clés épinglées : testée, aucune (27.3)

Les 40 entrées de la table `+0x1d0` (SPKI complets) ont été parsées et testées cryptographiquement :
- **22 RSA** (2×2048, 7×3072 composites, 13×4096), tous `e=65537`, `n` impair : **aucun doublon**, **batch-GCD par paires vide** (aucun premier partagé entre les 22 modules), aucun carré parfait, aucun facteur premier < 10000 (trial division).
- **18 EC** (15×P-384, 2×P-521, 1×P-256) : tous les points **sur la courbe** (`y² ≡ x³−3x+b`), coordonnées dans `[0,p)`, aucun doublon.
- **7 composites** : layout exact `BITSTRING = pk ML-DSA-87 (2592 B) ‖ RSAPublicKey DER (398 B)` — le segment RSA est un `RSAPublicKey` nu (`SEQ{INTEGER n, INTEGER e}`), pas un SPKI imbriqué ; les 22 modules ci-dessus incluent ces 7 RSA-3072.
- SKID (SHA-1 du contenu BIT STRING) des 40 SPKI vs les 3 keyids racines `0x9a90` : **aucun match** (les trois ensembles — épinglés `+0x1d0`, `9a90`, `99d4` — restent disjoints, confirmation par la méthode SKID correcte).

**VERDICT** : aucune clé épinglée faible ou défectueuse détectable statiquement (pas de premier partagé façon ROCA/Debian, pas de point invalide, pas de petit exposant). L'angle « faiblesse des clés épinglées » est fermé pour ce build ; l'ancre de confiance reste l'intégrité du kernelcache lui-même.

### 5novemdecies. Sélection d'algorithme `0x83bc` : provenance des bits, pas de downgrade (27.3)

- **`0x445c` décodé** : scan borné de la table `@0x7f75448` (stride 0x20, **≤2 itérations** — le flag `w20` garantit la sortie après la 2ᵉ entrée) comparant la paire `@+0x10` via `0x66ac` ; retourne `1` ssi l'OID d'entrée matche. Entrées : `{hashOID@+0x00 = SHA-512 (…040203), keyOID@+0x10 = 6086480186fa6b5009010f (composite, variante .15)}` puis `{SHA-512, 2b06010505070634 (composite)}`. (L'entrée suivante `{SHA-1, sha256WithRSAEncryption}` à +0x40 n'est jamais scannée ici.) **`0x445c` = « OID de clé composite ? »**.
- **Routage `0x83bc` (OID-locked)** : OID composite → `0x4668` si `w24` bit2 ; sinon `rsaEncryption (2a864886f70d010101)` → `0x4874` si bit0 ; `ecPublicKey (2a8648ce3d0201)` → `0x4b68` si bit1 ; tout autre → erreur `w20=0xa0111` (décrémentée). Le slice #1 comparé est l'OID de la SPKI présentée — déjà épinglée octet-exact par `0xa22c` en amont : **aucun downgrade composite→RSA possible** (une SPKI composite épinglée a l'OID composite, donc route vers `0x4668` uniquement).
- **Masque hash `w22` (= arg0)** : bits `{0=SHA-1 (2b0e03021a, 5B), 2=SHA-256, 3=SHA-384, 4=SHA-512}` testés par `tbz` successifs, comparés via `0x66d8` à l'OID de l'algo de signature (`entry+0x18`, arg x4) ; match → verify immédiat (`+0x200`), aucun match → erreur (`w20-1`). **Constante `0x1d` aux trois entrées du consumer** (`0x5ec4`×2 @`0x6064/0x607c`, `0x244c→0xa108`) et au site 2 du consumer @`0x9f90`. Au site 1 du consumer, le masque = `arg0 | bit0` si un lien self-signed a été vu (`orr w23,w23,w8` @`0x9cf4`, `w23=x0` au prologue) — bit0 déjà présent dans `0x1d`, donc **aucune influence** ; un masque vide rejetterait tout (fallthrough erreur), jamais accepter sans vérification.
- **Mode `w24` (= arg1)** : bits `{0=RSA, 1=EC, 2=ML-DSA}`. Provenance : chemin e30 = `[struct+0xc] ∈ {4,7}` dérivé de `ctx+0x14&1` (toujours 1 sur le template `0x55a4` → 7) ; chemin e10 = `[struct+0x18]&7` où la struct est construite par `0x56b4` depuis l'entrée AMFI (défaut **7 si 0**, `csel` @`0x5738`) — donc **profil-influencable dans [0,7]** mais borné aux 3 bits, et le routage OID-locked ci-dessus transforme tout mismatch en erreur. Aucune confusion d'algorithme exploitable : le mode ne peut pas forcer un verify RSA sur une clé composite ni un verify absent.
- Rappel : avant le `blraa` final (@`0x85dc`), le 3ᵉ slice parsé (`x29-0x78`) doit être vide (`cbnz → erreur +0x20c`), et les paires d'entrée non nulles (bornes vérifiées).

**VERDICT** : sélection d'algorithme = OID de la clé épinglée (exact) + masque hash constant + mode borné. Pas de downgrade, pas de confusion, pas de saut de vérification par les bits — quel que soit le contenu du profil présenté.

### 5vicies. Entrée AMFI : table de policy statique + `_initializeAppleMobileFileIntegrity` (27.3)

- **`0xeff54c` n'a aucun pointeur statique** dans l'image (scan fichier aligné-8 : 0 hit pour les 4 fns parentes) et aucun `movk #0xcbd2 → blraa` dans tout `__TEXT_EXEC` : le consommateur est le code kernel `cs_*`, qui détient la table enregistrée au runtime.
- **La table est statique** : le constructeur `0xefe44c` (0x5ac B) remplit la struct **`0x7e8c050`** (`__DATA_CONST`, ≥0x988 B) avec des pointeurs PAC-valués (discriminants par slot) ; **`eff54c` = slot `+0x980`, PAC disc `0xcbd2`** (unique référence `adrp+add` @`0x8efe7c8` dans tout le texte AMFI). Autres slots notables : `+0x30/+0x58/+0x68/+0x80/+0x90/+0x3b8/+0x200/+0x3a0/+0x3a8/+0x318/+0x50/+0x158`.
- **Enregistrement** : fin du ctor — struct de nom `@0x7e8cac8` (`{"AMFI" (via x19), "Apple Mobile File Integrity", &0x7e8d130, 1, …}`) puis `stub→0xa73c70` (GOT `0x7e90f78`) appelé avec `x1=&0x7e8c03c`. Le ctor est `_initializeAppleMobileFileIntegrity` (chaîne présente), appelé depuis `0xefe390` et `0xefec14`.
- **Gates d'init** (tous kernel/physique, aucun reachable depuis userland) :
  - boot-arg **`cs_enforcement_disable`** lu via stub `0x8f1add8` (PE_parse_boot_arg) : si présent+non-zéro et que `0x8f1adc8(0)` confirme → l'init **avorte l'enregistrement** (chemin research-mode standard) ;
  - sonde research-mode `0xefec24` = **tombstone** (`mov w8,#0; and w0,#1; ret` → toujours 0 sur ce build ; le log « AMFI booted with research mode » est mort, valeur écrite `[0x7e8c044]=0`) ;
  - modèle d'appareil lu via device-tree (`"iPhone"` @`0x7645ec0`) → désactivation des services JIT Swift Playgrounds (`[x23+0x3a]`, masques `0x10000000/0x20000000` via stub `0x8f1b468`).

**VERDICT** : la chaîne d'entrée AMFI est entièrement cartographiée (init → table statique PAC → enregistrement kernel). Aucun point d'entrée contrôlable par un processus userland ; le seul contournement d'enregistrement exige le boot-arg `cs_enforcement_disable`, i.e. un contrôle physique/boot déjà acquis.

### 5unvicies. AppleImage4 (27.3) : user client borné aux 6 sélecteurs validés, `pqc-validation-flags` = property système

- **Surface userland = 6 méthodes** : dispatcher `0x8c7d258` (`cmp w19,#6; b.lo` → rejet `0xe000002e8` sinon) ; table @`0x7e34318` (entrées 24 B `{fn PAC, taille-in 0x4d, taille-out 0x4d}`) : fns `0x8c7d410/474/4d8/53c/5a0/604` (tailles `{0x4d,0x4d,9,0x69,0x21,0x15}`), **toutes identiques** : entitlement-check stub (`0xa8ef104`, = `AMFI_userClientEntitlementCheck` classique) sur l'objet courant `0xaea7f78` ; refusé → erreur `0xe000002e9` ; accordé → tail-call `0x8c7cfc8` (implémentation commune, dispatch interne par `x1`=sélecteur). Aucune méthode non gardée.
- **`pqc-validation-flags` n'est pas une propriété du manifeste** : deux lecteurs jumeaux (`0x8c7baec/0x8c863f8`, 0x134/0x148 B) lisent un champ `+0x10` ∈ `{0,1,2,3,0x13,0x17,0x27}` ∈ `{"llx","_switchable","le","Image4","eImage4","PDI_SHA2_384"}` (suffixes des identifiants de propriété **système**, tronqués) via le getter générique `0x8c73624` (`ocf4` impl.) sur le tableau `[x0+0x10]+8` — i.e. un objet système qui expose cette propriété par type. `0x27` ('pqc-validation-flags') → erreur `0x2d` ; `{0,1,2,3}` validés par `tst 0x21700000` (bits 21/24/25/29/30/32) ; le reste → erreur. **Un manifeste attaquant ne peut donc pas fixer les flags PQC** (la propriété vient d'un objet système, pas de l'image).
- **`factory-prerelease-global-trust`** : thunk `bti j` ×2 (`0x8c862a0/0x8c7b994`) → fonction commune par nom de propriété système, jamais une valeur du manifeste.
- `Img4DecodePerformTrustEvaluationWithCallbacks` (`0x8c7ff14`) est un membre du callback-table d'évaluation de confiance (relais), pas une entrée userland.

**VERDICT** : la surface Image4 userland est minimale et uniformément entitlement-gated ; les flags PQC de validation proviennent d'objets système, pas du manifeste présenté. Aucun chemin fail-open repéré (triage de surface ; l'implémentation commune `0x8c7cfc8` et l'évaluateur de confiance `0x8c80ba8` restent à lire en profondeur si ce front est rouvert).
- **Complément implémentation commune `0x8c7cfc8`** : rejette toute entrée/sortie out-of-line (`[x21+0x40]`/`[x21+0x68]` non nuls → erreurs loguées « unexpected out-of-line structure input/output », code 0xe) avant tout traitement ; copie la struct scalaire userland dans le buffer kernel (`bl 0x8c8dcf4`), appelle le handler interne (`0x8c912f8`, stub auth) avec `(x22=instance, x1=[struct+0x58], x2=&len@sp+0x18, w4=[struct+0x38])` ; si le handler réussit, la longueur retournée doit tenir sur 32 bits (`lsr #0x20; cbnz → panic-ish log`) sinon elle est re-tronquée dans la struct de sortie (`str w8,[x21+0x60]`). Pas d'aliasing pointeur userland dans le chemin de confiance.
- **Évaluateur de confiance Image4** (`0x8c80ba8`, 0x60 B) : callback `Img4DecodePerformTrustEvaluationWithCallbacks` (`0x8c7ff14`) — si `w1==0` retour immédiat ; sinon lit `[x2+0x28]` (contexte), défaut `0x50` si `==0xffffffff`, logue `(dr=[ctx+0x20], ct=w1, error=0x50|…)` et **retourne `x0` inchangé** (il ne fait que logger — la décision reste dans l'évaluateur amont `0x8c8a2e4`, stub auth). Le callback `0x8c7ff14` : si `[x0+0x210]==0` → helper `0x8c8d8e0` ; sinon appelle l'évaluateur, logue son code d'erreur si non nul, puis appelle `0x8c80ba8` et **retourne le code de l'évaluateur** (`x21`) tel quel. Aucun chemin fail-open visible à ce niveau.
- **Évaluateur Image4 `0x8c904f4` lu** (tail-call depuis `0x8c8a2e4` avec `w4=0`) : série de gates null sur les 5 callbacks (`[x2]`, `[x3]`, `[x3+8/0x10/0x18/0x20]`) → erreur 6 ; `chain_len=[x3+0x20]` borné `cmp #0x30; b.hi → erreur 7` (2 sites) ; puis **chaîne de `blraa` séquentiels tous testés** (`cbnz → erreur`, aucun OU) : parse manifeste → imposition propriétés → évaluation de confiance → activation (résultat stocké `[x20]`, `[x20+1]`) → vérification finale `0x8c8fe74` (deux fois si `w4` bit0 clair : `[x20+0x38]` puis `[x20+0x48]`). **Aucun chemin fail-open** ; l'erreur 0 n'existe qu'au bout de la chaîne complète. (Les lecteurs PQC `0x8c7baec/0x8c863f8` n'ont aucun caller `bl/b` direct — atteints via tables de callbacks internes, cohérent avec §5unvicies.)
