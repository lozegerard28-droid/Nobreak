# hid-sep-reach — Reachabilité et exploitabilité de C1 (IOHIDFamily) et C2 (AppleSEPManager), correctifs 27.4 bêta 1

Sous-agent « hid-sep-reach », 2026-12-24. Périmètre : `agents/hid-sep-reach/` et scratch
`/tmp/hid-sep-reach/`. Aucun autre fichier du dépôt modifié, aucun commit/push.
**Analyse statique uniquement — aucun test sur iPhone (directive humaine du 24/12, `COM.md`
`d367d03`).**

**Statut : firmwares 27.3 (24C69) et 27.4 bêta 1 (24D5036h) re-téléchargés et vérifiés
(sha256 identiques à `lab/13pro/SHA256SUMS`), kexts `IOHIDFamily` et `AppleSEPManager`
extraits et ré-analysés ; sources Apple OSS (`IOHIDFamily` main) consultées pour les
sémantiques ; sources publiques (Tims-Cooked, crt0.me, Apple) croisées. Pas de PoC noyau,
aucune exécution.**

---

## 0. Résumé (verdict)

| Candidat | Fix 27.4b1 (confirmé sur les binaires frais) | Bug en 27.3 | Atteignable depuis une app sandboxée / hotd0g / backupd (27.3) ? | Valeur pour le jailbreak |
| --- | --- | --- | --- | --- |
| **C1 IOHIDFamily** | `newSubElement` : contrôles de débordement (produit + somme) ; `processReport` : produit et somme vérifiés en 64 bits ; `readReportBits` : borne `start+bits ≤ srcBits` | **Lecture hors bornes noyau** (~512 Mio après le tampon de rapport) via sous-élément d'une plage d'usages dont `_reportStartBit` déborde en 32 bits ; **pas d'écriture OOB** | **Non** : le seul client qui fournit un descripteur HID (HID virtuel) est `IOHIDResourceDeviceUserClient`, dont `initWithTask` (prédicat `0xfffffff009a6d13c` en 27.3) exige `com.apple.hid.manager.user-access-device` **ou** `com.apple.developer.hid.virtual.device` == `kOSBooleanTrue`, sinon log « is not entitled » et retour 0. Ces entitlements sont absents de hotd0g (app sideloadée) et des plists de backupd/BackupAgent2 (0 clé `hid`/`sep`). Reste : périphérique HID **physique** (BLE/USB, appairage utilisateur) ou dext DriverKit HID (entitlements Apple). | Faible : lecture seule, coût ~512 Mio de valeurs d'éléments (65 536 sous-éléments), cible à +512 Mio non contrôlée (panic probable, fuite seulement si zone mappée et relue par un client HID autorisé). Pas une porte d'entrée. |
| **C2 AppleSEPManager** | `SEPCommand.cpp` : compare la longueur OOL (`ldurh [x21,#3]`) à `min(capacité du tampon, 0x8000)` avant la copie ; sinon erreur `0xe0002c2` + log « receive buffer only accommodates %zu » | Copie de la charge OOL (jusqu'à 32 768 o) dans le tampon de réception de l'appelant **sans comparer à sa capacité** | **Non** : chemin de traitement d'une **réponse d'endpoint SEP** (message `x21`, tampon fourni par l'appelant `x20+0x10/+0x18`). Déclencheur = réponse du firmware SEP (de confiance) plus longue que le tampon, ou client privilégié qui arme la commande. Le kext n'a qu'une seule chaîne d'entitlement (`com.apple.private.applesepmanager.allow`, liée à `AppleSEPFirmware.cpp`), absente de nos contextes ; un client réel (ex. `MobileGestaltHelper`, iOS 26.3.1) porte aussi `com.apple.security.iokit-user-client-class = AppleSEPUserClient`. | Nulle : surface interne Apple/SEP. |

**Conclusion** : ni C1 ni C2 ne donnent de point d'entrée depuis une app sandboxée, ni depuis
backupd/BackupAgent2. Les deux sont des chemins « device attach / firmware SEP ». Le diff
27.4b1 ne rouvre pas la piste N-day noyau pour nous (cohérent avec `agents/kernel-nday`).

---

## 1. Méthode, fichiers, vérifications

- **Firmwares re-téléchargés** (remotezip, HTTP range sur l'IPSW officiel — ~20 s) :
  `agents/hid-sep-reach/fetch_fw.py` → `/tmp/hid-sep-reach/fw/` ; décompression LZFSE avec
  `lab/scripts/im4p_extract.py` ; extraction kexts avec `lab/scripts/fileset_extract.py`.
  | Fichier | sha256 | Référence |
  | --- | --- | --- |
  | `27.3-24C69/kernelcache.release.iphone14` | `f2488e39b700c00dc9b1d54ffa12f884f2790aba9548455e641b993e7fa6e68c` | = `lab/13pro/SHA256SUMS` |
  | `27.4b1-24D5036h/kernelcache.release.iphone14` | `abccebded5ee360a4bba7be42774891636b99ba0065013a90845c5af71426e74` | = `lab/13pro/SHA256SUMS` |
  | `27.3-24C69/IOHIDFamily.macho` | `fce566f9ef53ec39ddfc58b34d69cc2dcdeaf75c7c0e52a7625cae4a6d5b53c9` | extrait frais |
  | `27.3-24C69/AppleSEPManager.macho` | `df6fd24b2af5ebc37b3672d9e3b6995da32eb92ac234662f69beed727af2e568` | extrait frais |
  (kernelcache.bin : 67 633 152 o / 68 419 584 o, identiques aux tailles du rapport
  `agents/kernel-274-diff`.)
- **Outils** (dans ce dossier, lecture seule ; capstone 5.0.7) : `kext_scan.py` (strings,
  strrefs, xrefs BL/B, dis, owner), `rawref.py` (xréfs ADRP+ADD/LDR brutes vers une VA,
  y compris chaînes et blobs), `fstr.py` (chaînes référencées par une fonction), `calls.py`
  (BL/B sortants d'une fonction). `rawref` est indépendant de capstone (décodage brut des
  mots 32 bits) et a été validé en retrouvant les xréfs connues.
- **Sources Apple OSS** (téléchargées dans `/tmp/hid-sep-reach/src/`, non versionnées) :
  `IOHIDFamily/IOHIDElementPrivate.cpp`, `IOHIDElementContainer.cpp`, `IOHIDDevice.cpp`,
  `IOHIDLibUserClient.cpp`, `IOHIDResourceUserClient.cpp`, `IOHIDUserDevice.cpp` (branche
  `main`, donc **plus récente** que 27.3 : sert à nommer et comprendre, pas de preuve
  d'offset).
- **Sources publiques** : crt0.me « Triggering kernel OOB write with a crafted HID device »
  (CVE-2025-43302, 28/06/2026) ; dépôt `ramonburf/Tims-Cooked` (notes IOHID du 21/11/2026 :
  prédicat d'entitlement du HID virtuel, CVE-2026-112515 corrigée en 27.2) ; avis Apple
  27.2 / 27.3 (CVE-2026-112515 = OOB read IOHIDFamily corrigé en 27.2, donc **déjà corrigé**
  sur notre 27.3) ; plist d'entitlements `MobileGestaltHelper` (iOS 26.3.1, GitHub lechium)
  pour `com.apple.private.applesepmanager.allow` + `AppleSEPUserClient`.
- **Limite** : le bêta 1 **révisé** (24D5036**l**, 22/12/2026) n'a pas été analysé (pas
  d'URL publique simple ; l'API ipsw.me ne liste pas les bêtas). Ce rapport porte sur
  24D5036**h**, celui de `lab/13pro`.

---

## 2. C1 — IOHIDFamily

### 2.1 Correctif 27.4b1 : confirmé sur les binaires frais (faits)

| Élément | 27.3 (24C69) | 27.4b1 (24D5036h) | Taille |
| --- | --- | --- | --- |
| `IOHIDElementPrivate::newSubElement(UInt16 rangeIndex)` | `0xfffffff009a46cbc` | `0xfffffff009ae9e8c` | 0x200 → 0x270 (512 → 624 o) |
| `IOHIDElementPrivate::processReport(...)` | `0xfffffff009a482b4` | `0xfffffff009aeb4f4` | 0x50c → 0x530 (1 292 → 1 328 o) |
| `readReportBits(...)` (statique) | `0xfffffff009a487c0` | `0xfffffff009aeba24` | 0x17c → 0x1d0 (380 → 464 o) |
| helper copiant les bits d'un élément | `0xfffffff009a49d7c` | `0xfffffff009aed034` | 0xf8 → 0x128 (248 → 296 o) |

- **`readReportBits`** : 27.4b1 ajoute en tête (0x9aeba50–0x9aeba5c)
  `adds w8, w4, w3 ; b.hs erreur ; cmp w8, w23 ; b.hi erreur` (débordement de `start+bits`,
  puis `start+bits > srcBits`) → log `readReportBits out of bounds start:%u bits:%u srcBits:%u`.
  En 27.3, **aucun contrôle** : la fonction commence directement par
  `tst w3,#7 ; b.eq ; cbz w2 …` puis lit `src[start>>3 …]` (chemin lent) ou
  `memcmp/memcpy(src + (start>>3), dst, bits/8)` (chemin rapide).
  - **`newSubElement`** : 27.4b1 vérifie (0x9aea05c–0x9aea094) le débordement de
  `rangeIndex × reportBits` (`umull` + test bit 32), la retenue de
  `parentStart + produit` (`adds` + `cset cs`), puis `reportBits × reportCount` et
  `start + bits×count` ; en cas de débordement → log
  `Range element %u report extent overflows` et échec de création (retour 0). En 27.3 :
  `ldr w11,[x20,#0xa8] ; madd w11, w8, w21, w11 ; str w11,[x19,#0xa8]` — **aucun contrôle**.
- **`processReport`** : le contrôle de borne change aussi. En 27.3 (0x9a48390–0x9a483ac) :
  `ldr w8,[x19,#0xa8] ; ldr w9,[x19,#0xb0] ; ldr w10,[x19,#0xa0] ; madd w8,w10,w9,w8 ;
  cmp w8,w21 ; b.ls continuer` → somme `start + bits×count` calculée en **32 bits** (repli
  possible), comparée en non signé à `reportBits` (= `reportLength << 3`). En 27.4b1
  (0x9aeb5d0–0x9aeb608) : `umull x8,w8,w9 ; tst x8,#-0x100000000 ; cset w10,ne ;
  ldr w9,[x19,#0xa8] ; adds w8,w9,w8 ; cset w9,hs ; tbnz w10 → sortie ; tbnz w9 → sortie ;
  cmp w8,w21 ; b.ls continuer` → produit 64 bits **et** retenue d'addition vérifiés.
- Le contrôle `os_mul_overflow(_reportBits, _reportCount, &readSize)` (« Overflow calculating
  readsize », `umull` + `tst x8,#-0x100000000`) **existe déjà en 27.3** (0x9a484d8–0x9a484ec,
  avant le calcul de `readSize` et l'appel à `readReportBits` en 0x9a48578).

### 2.2 Mécanique du bug en 27.3 (source + désassemblage ; modèle, pas un PoC)

D'après `IOHIDElementPrivate.cpp` (OSS) et les offsets confirmés par le désassemblage
(`_reportStartBit` = +0xa8, `_reportBits` = +0xb0, `_reportCount` = +0xa0 ; champs recopiés
sur l'enfant dans `newSubElement`) :

1. Un **élément valeur avec plage d'usages** (`valueElement`, `value->isRange`) : le
   constructeur force `_reportCount = 1` (sauf 0, conservé pour compatibilité), et
   `createSubElements()` crée `getStartingRangeIndex()=1 … getRangeCount()-1` sous-éléments,
   avec `getRangeCount() = usageMax − usageMin + 1` (≤ 65 536, usages 16 bits).
2. Chaque sous-élément reçoit `_reportStartBit = parent._reportStartBit + rangeIndex × B`
   (B = Report Size), **sans contrôle de débordement** ; `_reportBits = B`,
   `_reportCount = 1` hérité du parent. La valeur de chaque sous-élément est dimensionnée
   `getElementValueSize() = sizeof(IOHIDElementValue) + ceil(B×1/32)×4` (≈ B/8 o + en-tête),
   allouée dans **un seul** `IOBufferMemoryDescriptor` (`createElementValuesMemory`), avec les
   objets `IOHIDElementPrivate` (~0xe8 o chacun) pour les 65 536 sous-éléments.
3. À la réception d'un rapport (`IOHIDDevice::handleReportWithTime` → 
   `IOHIDElementContainer::processReport` → `element->processReport(…, reportData,
   reportLength<<3, …)`) : le contrôle `start + B×count ≤ reportBits` **se replie en 32 bits**
   et laisse passer ; `readSize = B×count` (64 bits, OK) ; `readReportBits(src=reportData,
   dst=_elementValue->value, bits=readSize, start=S)` lit alors `src` à
   `S>>3` — **hors du tampon de rapport** — et écrit dans `dst` (dimensionné pour `B×count`
   bits : **pas de débordement d'écriture** dans ce scénario).
4. **Condition d'atteinte** : il faut `S + B×1 ≥ 2^32` avec `S = S0 + idx×B (mod 2^32)` et
   `idx ≤ 65 535`. Donc `B ≥ (2^32 − S0)/65535 ≈ 65 538` bits. Comme chaque sous-élément
   alloue ≈ B/8 o de valeur, le total est **≈ 512 Mio** (ex. B = 0x10000, 65 536
   sous-éléments : 8 192 o × 65 536 = 512 Mio + ~2 Mio d'en-têtes + ~15 Mio d'objets).
   Aucun chemin moins coûteux identifié :
   - éléments **hors plage** : `start` et `start + bits×count` sont bornés par le parseur
     (`HIDProcessReportItem` : `os_mul_overflow`, `totalBits ≤ 0x7FFFFFFF`,
     `os_add_overflow` sur `inputBitCount`) → pas de repli possible ;
   - `Report Count = 0` sur une plage (autorisé) : `_reportCount = 0` → `readSize = 0`,
     aucune lecture ;
   - `usageMax < usageMin` : `getRangeCount()` sous-dimensionné devient énorme → la boucle
     `createSubElements()` échoue (OOM) avant l'allocation des valeurs ;
   - `valueElement` pour un élément non-plage avec `ReportCount > 1` replie
     `_reportBits *= _reportCount` en 32 bits, mais l'élément reste unitaire (pas de plage,
     `start` du parseur borné).
5. **Forme exacte de la lecture OOB** : `readReportBits` incrémente `srcStartBit` (UInt32) ;
   quand `S` est proche de `2^32`, il lit d'abord à `src + (S>>3)` (≈ `src + 512 Mio − L`),
   puis `srcStartBit` revient à 0 et la suite est lue **dans** `src`. La fenêtre hors bornes
   est donc `[src + 0x20000000 − L, src + 0x20000000)` avec `L ≤ B/8`. Exemples du modèle
   `agents/kernel-nday/hid_overflow_math.py` :
   - variante A (`S=0xFFFFFFFF`, B=0x10001, rapport 8 192 o) : 1 bit lu à
     `src+0x1FFFFFFF`, le reste depuis `src[0..]` → **1 octet OOB** ;
   - variante B (Report ID 1, `S0=8`, B=0x10000, `idx=0xFFFF` → `S=0xFFFF0008`, rapport
     **1 octet**) : 65 528 bits lus à partir de `src+0x1FFFE001` → **8 191 octets OOB**
     juste avant `src+512 Mio`, puis 1 octet depuis `src[0]`.
   Le résultat atterrit dans la valeur de l'élément (`enqueueValue` / lecture par un client
   HID) ; si l'adresse `src + ~512 Mio` n'est pas mappée → **panic noyau**.

### 2.3 Reachability : qui peut fournir descripteur + rapport ? (faits 27.3)

- **Prédicat du HID virtuel confirmé dans 27.3** : fonction `0xfffffff009a6d13c`
  (0x228 o). Désassemblage :
  - `0x9a6d194` : `adrp/add x1, "com.apple.hid.manager.user-access-device"` puis appel
    `bl 0xfffffff009a973f0` (stub de type `copyClientEntitlement`) ; si le résultat est non
    nul, il est libéré puis comparé (0x9a6d1ac–0x9a6d1dc) à un objet singleton global
    (probablement `kOSBooleanTrue`, comme dans l'OSS) → si égal, `0x9a6d2f0` :
    `[x19+0x16d]=1` puis initialisation et retour **1** ;
  - sinon `0x9a6d1e0` : `"com.apple.developer.hid.virtual.device"`, même schéma → si égal,
    `0x9a6d2f8` → retour **1** ;
  - sinon `0x9a6d224` → log `0x9a6d2d4` sur la chaîne `__os_log` `0xfffffff00785dc03`
    « `%s:0x%llx %s is not entitled` » → `0x9a6d354` : `mov w0,#0` → retour **0**.
  - Aucun appel direct (BL/B) vers cette fonction : elle est atteinte par emplacement de
    classe/vtable (méthode `initWithTask` de `IOHIDResourceDeviceUserClient`, comme établi
    par Tims-Cooked sur 27.0.1/27.2). Les deux chaînes d'entitlement n'ont **qu'une seule
    xréf** chacune en 27.3 : ce prédicat.
- **Aucun autre fournisseur de descripteur côté app** :
  - `IOHIDUserDevice` (présent dans le kext, chaînes `0xfffffff0078586dc`…) est instancié par
    `IOHIDResourceDeviceUserClient` (`_provider = OSDynamicCast(IOHIDResourceDeviceUserClient,
    provider)` dans l'OSS) : même porte d'entitlement ;
  - dexts DriverKit HID (`com.apple.developer.driverkit.family.hid.device` /
    `.hid.eventservice`, chaînes présentes) : entitlements Apple approuvés, hors de portée
    d'une app sideloadée ;
  - `IOHIDLibUserClient` (fonction `0xfffffff009a21d48`, 0x3f4 o) lit seulement les
    entitlements d'accès (`user-access-protected`, `iohideventsystem.server`,
    `user-access-privileged`, `user-access-keyboard`, `user-access-custom-queue-size`,
    `user-access-interface-rematch`) pour régler ses drapeaux ; il sert à accéder aux
    appareils HID existants (rapports de sortie/feature), pas à fournir un descripteur ;
  - `IOHIDEventServiceUserClient` / `IOHIDEventServiceFastPathUserClient` :
    `com.apple.hid.system.user-access-service` / `user-access-fast-path`, événements
    seulement.
- **Contexte hotd0g / backupd** : les plists `lab/backupd/env/entitlements-backupd-27.3.plist`
  (106 clés) et `entitlements-BackupAgent2-27.3.plist` (62 clés) ne contiennent **aucune**
  clé `hid*`, `virtual*`, `sep*`, `xart*` (vérifié par `plistlib`, 0 correspondance). hotd0g
  est une app sideloadée (certificat de développement gratuit) : aucun entitlement
  `com.apple.private.*` / `com.apple.developer.hid.*`. Le binaire de l'IPA inspectée n'a pas
  de signature (copie non signée, pas d'`LC_CODE_SIGNATURE`).
- **Périphérique HID physique** : un accessoire BLE HID (HOGP) ou USB HID dont on contrôle
  descripteur + rapports atteint bien `handleReportWithTime` → `processReport` ; mais
  l'appairage/connexion passe par l'utilisateur (Réglages > Bluetooth) et le matériel est
  externe. L'attaquant devrait en plus pouvoir **relire la valeur** de l'élément corrompu
  (client HID autorisé / file d'événements) pour transformer le panic en fuite — non
  démontré.
- **CVE voisines** : CVE-2025-43302 (OOB write via `writeReportBits`/`createReport` sur
  `IOHIDResourceUserClient`, corrigée en 26.x) et CVE-2026-112515 (OOB read IOHIDFamily,
  corrigée en 27.2) ne s'appliquent pas à 27.3. Le bug C1 est distinct (corrigé seulement
  dans 27.4b1, non livré au public).

### 2.4 Autres fonctions modifiées d'IOHIDFamily (non auditées)

26 fonctions modifiées, 8 nouvelles, 6 supprimées (`core/core_com.apple.iokit.IOHIDFamily.tsv`).
Hormis la famille `readReportBits`/`processReport`/`newSubElement`/helper (et les stubs de
log), 5 grosses fonctions sans nouvelle chaîne changent beaucoup :
`0x9a8ff38→0x9b33250` (2 236→2 364 o, 234 insns cœur), `0x9a90e58→0x9b341f8`
(3 908→4 100 o, 458), `0x9a6e31c→0x9b11620` (608→700 o), `0x9a6edbc→0x9b1211c`
(372→360 o), `0x9a83178→0x9b264cc` (444→424 o, contient
« [ElementContainer] Failed to open report descriptor »). Les chaînes référencées
(`TransducerState`, `ReportInterval`, messages digitizer) et les petits helpers déplacés
(0x9a58xxx, tailles 12–28 o, 8 ajoutés / 6 supprimés) indiquent un **remodelage du chemin
digitizer/transducer** (structure/classes), pas un second correctif mémoire démontré.
Points non vérifiés : audit instruction par instruction de ces 5 fonctions ; aucun PoC.
À rouvrir uniquement si la piste HID redevient prioritaire.

---

## 3. C2 — AppleSEPManager

### 3.1 Correctif 27.4b1 : confirmé sur les binaires frais (faits)

- Fonction 27.3 `0xfffffff0091db9e4` (0x460 o) → 27.4b1 `0xfffffff00927fe1c` (0x480 o) ;
  chaînes voisines : `SEPCommand.cpp` (27.4b1, 0xfffffff0076f50d0), `AppleSEPCommandPool::
  _initWithOptions`, messages `AppleSEP:WARNING: received OOL data of length %d but receive
  buffer only accommodates %zu` (nouveau, 0x76f5a82) et `… but no receive buffer provided`
  (déjà en 27.3, 0x76de515).
- **27.4b1** (0x92800d8–0x928013c) : `ldr x0,[x20,#0x10]` (tampon reçu) ; `cbz` → chemin
  « no receive buffer » ; sinon `ldr x8,[x20,#0x18] ; ldr x8,[x8]` (capacité) ;
  `csel x8, x8, 0x8000` (plafond) ; `ldurh w2,[x21,#3]` (longueur OOL du message SEP) ;
  `cmp x8,w2 ; b.hs → 0x928013c` (copie) ; si capacité < longueur :
  `w22 = 0xe0002c2` + log « only accommodates » ; sans tampon et longueur ≠ 0 : même erreur.
- **27.3** (0x91dbd08–0x91dbd24) : `ldr x0,[x20,#0x10]` ; `ldurh w8,[x21,#3]` ; `cbz x0` →
  chemin « no receive buffer » ; sinon `cmp w8,#0x8000 ; csel w2 = min(w8,0x8000)` puis
  `ldr x1,[x19,#0xd0]` et `bl 0xfffffff009204470` (stub PLT `adrp x17; ldr x16; braa`;
  34 xréfs → fonction courante type `memcpy`) : **aucune comparaison avec la capacité**.
  La longueur `min(len,0x8000)` est ensuite écrite dans `*[x20+0x18]` (0x91dbd38–0x91dbd44).
  → Copie de jusqu'à **32 768 octets** dans un tampon d'appelant non vérifié.

### 3.2 Entitlement (fait)

- Le kext `AppleSEPManager` 27.3 ne contient **qu'une seule** chaîne d'entitlement :
  `com.apple.private.applesepmanager.allow` (`0xfffffff0076d9f23`). Xréfs : `0x91d2458` et
  `0x91d2490`, dans le petit helper `0xfffffff0091d23e4` (qui appelle le stub
  `0xfffffff009203da0` = lecture d'entitlement, seul appelant de ce stub) et la fonction
  `0xfffffff0091d2468` (référence aussi `AppleSEPFirmware.cpp`), plus un wrapper
  `0xfffffff0091d2454`. Aucun appel direct (BL/B) à ces fonctions : elles sont atteintes par
  pointeur (table de dispatch / méthode).
- Les chaînes `AppleSEPUserClient` (`0x76d9d9e`), `AppleSEPUserClient::initWithTask`,
  `externalMethod`, `DispatchUserClient…` existent ; le kext n'a pas de `initWithTask`
  contenant un autre nom d'entitlement.
- Recoupement externe : `MobileGestaltHelper` (iOS 26.3.1, plist d'entitlements public)
  porte `com.apple.private.applesepmanager.allow = true` **et**
  `com.apple.security.iokit-user-client-class` incluant `AppleSEPUserClient` → l'ouverture du
  user client SEP est réservée aux processus Apple dotés de ces clés.
- Absent de backupd / BackupAgent2 (plists vérifiés) et de hotd0g.

### 3.3 Nature du chemin OOL et verdict

- La fonction est dans `SEPCommand.cpp` : elle traite une **réponse** (message `x21`, champ
  longueur OOL à `+3`, `ldurh`) reçue d'un **endpoint SEP**, avec un descripteur de commande
  `x20` fourni par l'appelant (pointeur tampon `+0x10`, pointeur capacité `+0x18`) et un
  objet interne `x19` (`+0xd0`). L'appelant est un client noyau d'AppleSEPManager
  (AppleSEPKeyStore, XART, etc.). Les seuls appelants de ce code sont les flux de réponse
  d'endpoint ; le firmware SEP est de confiance.
- Pour exploiter il faudrait : (a) l'entitlement `applesepmanager.allow` + client
  `AppleSEPUserClient` (processus Apple), **et** (b) obtenir une réponse SEP avec une
  longueur OOL supérieure à la capacité du tampon fourni (SEP compromis, ou commande
  malformée d'un client privilégié). Aucun scénario d'attaquant pour nous.
- `AppleSEPXART` (mêmes contrôles OOL dans `_xmsgSendLocked` / `_initOOLBuffers`) est dans le
  même kext, également interne.
- **Verdict C2 : non atteignable, valeur nulle pour le jailbreak.**

---

## 4. Faits / hypothèses / limites

**Faits (mesurés ou lus dans les binaires re-téléchargés, sha256 vérifiés)** : sections 2.1,
2.3 (prédicat, xréfs, entitlements), 3.1, 3.2 ; plists backupd/BackupAgent2 sans clé
hid/sep ; hotd0g sans entitlement Apple ; firmware identique à `lab/13pro`.

**Hypothèses / modèle (non exécuté)** : l'arithmétique de 2.2 s'appuie sur le code OSS
`main` (plus récent que 27.3) et sur les offsets vérifiés par désassemblage ; les tailles de
valeurs (`getElementValueSize`) et le coût ~512 Mio en découlent. Le « panic probable » à
+512 Mio dépend du mappage noyau (non mesuré). L'absence d'autres chemins vers
`newSubElement`/`processReport` repose sur le scan des xréfs BL/B + le fait que le descripteur
vient du transport ou du HID virtuel.

**Limites** : pas de PoC noyau ni de test appareil ; le bêta 1 révisé 24D5036l n'est pas
analysé ; 5 grosses fonctions IOHIDFamily modifiées (digitizer) non auditées ; la
signature des appels IOHIDResource (vtable) n'a pas été retrouvée par xréf de données
(pointeurs encodés/fixups) — elle est établie par le code OSS et par Tims-Cooked, et
cohérente avec le log « is not entitled » du prédicat.

---

## 5. Reproduction (dans `/workspace/chats/1649b7e087be247c5252312a/Nobreak`)

```sh
# venv : python3 -m venv /tmp/hid-sep-reach/venv && .../pip install remotezip lzfse capstone
/tmp/hid-sep-reach/venv/bin/python agents/hid-sep-reach/fetch_fw.py        # -> /tmp/hid-sep-reach/fw
PY=/tmp/hid-sep-reach/venv/bin/python
for t in 27.3-24C69 27.4b1-24D5036h; do
  $PY lab/scripts/im4p_extract.py /tmp/hid-sep-reach/fw/$t/kernelcache.release.iphone14 /tmp/hid-sep-reach/fw/$t/kernelcache.bin
  mkdir -p /tmp/hid-sep-reach/kexts/$t
  for e in com.apple.iokit.IOHIDFamily com.apple.driver.AppleSEPManager; do
    $PY lab/scripts/fileset_extract.py /tmp/hid-sep-reach/fw/$t/kernelcache.bin $e /tmp/hid-sep-reach/kexts/$t/${e##*.}.macho
  done
done
K=/tmp/hid-sep-reach/kexts
$PY agents/hid-sep-reach/kext_scan.py dis  $K/27.3-24C69/IOHIDFamily.macho 0xfffffff009a6d13c 140   # prédicat HID virtuel
$PY agents/hid-sep-reach/kext_scan.py dis  $K/27.3-24C69/IOHIDFamily.macho 0xfffffff009a48390 12    # borne processReport 27.3
$PY agents/hid-sep-reach/kext_scan.py dis  $K/27.4b1-24D5036h/IOHIDFamily.macho 0xfffffff009aeb5d0 20
$PY agents/hid-sep-reach/kext_scan.py dis  $K/27.3-24C69/AppleSEPManager.macho 0xfffffff0091dbd08 14
$PY agents/hid-sep-reach/kext_scan.py dis  $K/27.4b1-24D5036h/AppleSEPManager.macho 0xfffffff0092800d8 20
$PY agents/hid-sep-reach/rawref.py $K/27.3-24C69/IOHIDFamily.macho 0xfffffff0078587c5=user-access-device 0xfffffff0078587ee=virtual.device
$PY agents/hid-sep-reach/rawref.py $K/27.3-24C69/AppleSEPManager.macho 0xfffffff0076d9f23=sep.allow
$PY agents/hid-sep-reach/kext_scan.py strings $K/27.3-24C69/AppleSEPManager.macho entitlement
```

## 6. Fichiers livrés (ce dossier)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `fetch_fw.py` | re-téléchargement des kernelcaches 27.3 / 27.4b1 (remotezip, `/tmp`) |
| `kext_scan.py` | strings / strrefs / xrefs BL-B / dis / owner / findfunc (capstone) |
| `rawref.py` | xréfs brutes ADRP+ADD / ADRP+LDR / pointeurs 8 o vers une VA |
| `fstr.py` | chaînes référencées par une fonction |
| `calls.py` | cibles BL/B sortantes d'une fonction |
