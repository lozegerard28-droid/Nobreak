# iohid-digitizer — Audit des fonctions « digitizer » modifiées d'IOHIDFamily (27.3 → 27.4 bêta 1) et reachabilité HID depuis une app

Sous-agent « iohid-digitizer », 2026-12-24. Périmètre : `agents/iohid-digitizer/` et scratch
`/tmp/iohid-digitizer/`. Aucun autre fichier du dépôt modifié, aucun commit/push.
**Analyse statique uniquement — aucun test sur iPhone (directive humaine du 24/12, `COM.md`
`d367d03`).**

**Statut** : kexts `com.apple.iokit.IOHIDFamily` 27.3 (24C69) et 27.4 bêta 1 (24D5036h)
analysés (sources : kernelcaches re-téléchargés par `agents/hid-sep-reach`, sha256 vérifiés
contre `lab/13pro/SHA256SUMS` ; kexts extraits identiques à `agents/hid-sep-reach`,
sha256 `fce566f9…` / `1d39f02c…`). Sources Apple OSS `main` et documentation Apple consultées
pour nommer les fonctions et vérifier la disponibilité des API. Pas de PoC, aucune exécution.

---

## 0. Résumé (verdict)

| Question | Réponse | Statut |
| --- | --- | --- |
| Les 5 grosses fonctions « digitizer » modifiées en 27.4b1 sont-elles un 2e correctif mémoire ? | **Non démontré.** 3 sont identifiées : `IOHIDElementContainer::init` (nettoyage : `parseData` initialisé à NULL + `HIDCloseReportDescriptor` appelé aussi sur les chemins d'erreur), `IOHIDEventDriver::handleDigitizerCollectionReport` (adaptation mineure), `IOHIDEventDriver::createDigitizerTransducerEventForReport` (**ajout d'un 3e événement `vendorDefined` AppleVendorMultitouch, usage `0x2003`**, à côté de UnfilteredX `0x2005` et UnfilteredY `0x2006`). 2 restent non identifiées avec certitude (`0x9a6e31c`, `0x9a6edbc` : constructions d'objets + dispatch virtuel, zone digitizer probable). Aucun nouveau contrôle de borne, aucune nouvelle chaîne d'erreur, aucune écriture/lecture hors bornes identifiée dans ces diffs. | Faits de désassemblage ; pas de correctif mémoire |
| `IOHIDElementDriver::parseDigitizerElement` (`0x9a862c0`, chaîne `ReportInterval`) | Changement de type/feature : `_digitizer.relativeScanTime` (`_reserved+0x88`) devient un objet alloué et initialisé avec l'élément au lieu de stocker directement l'`IOHIDElement*` retenu. | Fait ; pas un correctif mémoire |
| Une app sandboxée sans entitlement peut-elle fournir un descripteur HID + des rapports (chemin C1 `newSubElement`/`processReport`/`readReportBits`) ? | **Non par une API publique iOS.** CoreHID (`HIDVirtualDevice`) = **macOS 15.0+ seulement** ; l'entitlement `com.apple.developer.hid.virtual.device` (recherche d'accès via formulaire DriverKit, approbation Apple) est contrôlé par le prédicat noyau 27.3 (`com.apple.hid.manager.user-access-device` ou `com.apple.developer.hid.virtual.device`). `GCVirtualController` = manette à l'écran côté GameController, pas un périphérique HID noyau à descripteur arbitraire. Seule voie restante : **périphérique HID physique contrôlé** (BLE HOGP / USB) appairé par l'utilisateur. | Faits (binaire 27.3 + docs Apple) |
| Un des 4 autres changements IOHIDFamily (26 fonctions modifiées au total) est-il un candidat N-day ? | **Non.** Seules `newSubElement` et `readReportBits` portent des chaînes nouvelles (correctif C1 déjà analysé par `agents/hid-sep-reach`). Les autres diffs sont 1–6 instructions (adaptation d'appels/fragments de compilation). | Faits |

**Conclusion** : la piste IOHIDFamily 27.3 reste ce qu'elle était après `agents/hid-sep-reach` :
le seul bug mémoire établi (C1) est une **lecture hors bornes noyau (~512 Mio après le tampon de
rapport)** exigeant un descripteur HID forgé **et** un volume de valeurs d'éléments d'environ
512 Mio ; il n'est **pas atteignable depuis une app sandboxée** (entitlements HID virtuels) et ne
donne **ni écriture contrôlée ni fuite exploitable** en l'état. Les changements « digitizer » de
27.4b1 sont des **features/adaptations** (nouvel usage vendor, stockage du scan time, nettoyage
du parseur en erreur), pas un second point d'entrée.

---

## 1. Méthode et provenance

- **Firmwares** : `/tmp/hid-sep-reach/fw/` (téléchargés le 24/12 par `agents/hid-sep-reach` via
  remotezip sur l'IPSW officiel). Vérifié ici :
  - `27.3-24C69/kernelcache.release.iphone14` sha256
    `f2488e39b700c00dc9b1d54ffa12f884f2790aba9548455e641b993e7fa6e68c` = `lab/13pro/SHA256SUMS` ;
  - `27.4b1-24D5036h/kernelcache.release.iphone14` sha256
    `abccebded5ee360a4bba7be42774891636b99ba0065013a90845c5af71426e74` = `lab/13pro/SHA256SUMS`.
- **Kexts** : copiés dans `/tmp/iohid-digitizer/kexts/` :
  `IOHIDFamily.macho` 27.3 sha256 `fce566f9ef53ec39ddfc58b34d69cc2dcdeaf75c7c0e52a7625cae4a6d5b53c9`,
  27.4b1 sha256 `1d39f02c7815257f9ec0dbf0a277aa5a3f1a92e88c445d0a1157939c9f954493`
  (identiques aux extraits de `agents/hid-sep-reach`).
- **Cartographie des fonctions modifiées** : `agents/kernel-274-diff/core/core_com.apple.iokit.IOHIDFamily.tsv`
  (26 `modified`, 8 `new`, 6 `removed`), croisée avec `agents/kernel-274-diff/disdiff/`.
- **Sources Apple OSS** (téléchargées dans `/tmp/iohid-digitizer/src/`, branche `main`, donc
  **plus récente** que 27.3/27.4b1 : sert à nommer et comprendre le C, pas à prouver un offset) :
  `IOHIDEventDriver.cpp/.h`, `IOHIDElementContainer.cpp`, `IOHIDElementPrivate.cpp/.h`,
  `IOHIDEvent.h/.cpp`, `IOHIDUsageTables.h`, `tools/HidUsageTables.json`. Les chaînes et
  constantes du binaire (ex. `createDigitizerTransducerEventForReport generates null event`,
  `TransducerState overload`, `[ElementContainer] Failed to open report descriptor`) matchent
  ces sources → noms des fonctions établis par recoupement.
- **Documentation Apple** : pages CoreHID (`HIDVirtualDevice`, `creatingvirtualdevices`),
  entitlement `com.apple.developer.hid.virtual.device`, `GCVirtualController`, forum Apple
  (réponse DTS : l'entitlement « controls access to the CoreHID virtual device API »).
  Disponibilité lue dans les JSON `developer.apple.com/tutorials/data/documentation/…`.
- **Outils livrés** (`agents/iohid-digitizer/tools/`, capstone 5.0.7 via venv
  `/tmp/hid-sep-reach/venv/bin/python`, `MachO` de `agents/kernel-nday/kexttool.py`) :
  `hid_scan.py` (`info` / `diff`), `seqdiff.py` (diff des appels/chaînes/données),
  `disrange.py`, `funcrefs.py`, `findstrref_raw.py`, `findstrref.py`, `fnmap.py`, `hid_diff.py`.
  Les diffs complets sont dans `agents/iohid-digitizer/logs/`.

---

## 2. Les 5 grosses fonctions « digitizer » modifiées

| Ancien (27.3) | Nouveau (27.4b1) | Taille | Identité (recoupement OSS + chaînes) | Nature du changement |
| --- | --- | --- | --- | --- |
| `0x9a83178` | `0x9b264cc` | 444 → 424 | **`IOHIDElementContainer::init(void*, IOByteCount)`** (`Failed to open report descriptor` / `Failed to create element hierarchy`) | `parseData` initialisé à NULL (`str xzr,[sp,#8]`) ; `HIDCloseReportDescriptor` déplacé au chemin de sortie (fermeture aussi en cas d'échec) — **nettoyage**, pas de contrôle mémoire |
| `0x9a8ff38` | `0x9b33250` | 2 236 → 2 364 | **`IOHIDEventDriver::handleDigitizerCollectionReport`** (appelle `createDigitizerTransducerEventForReport`) | Adaptation mineure : mêmes appelés (hors stubs), 1 appel de stub en plus ; surtout du bruit de registres/fragments |
| `0x9a90e58` | `0x9b341f8` | 3 908 → 4 100 | **`IOHIDEventDriver::createDigitizerTransducerEventForReport`** (chaînes `… generates null event: …`, `TransducerState overload`) | **Feature** : 3e événement `vendorDefined` (page `0xff60`, usage `0x2003`) ; cas d'usage neuf lisant `getValue(kIOHIDValueOptions…)` + `getDataValue(0)` sur un même élément ; `w3` (version) = valeur `inRange` |
| `0x9a862c0` | `0x9b295f0` | 1 592 → 1 584 | **`IOHIDEventDriver::parseDigitizerElement`** (probable : `ReportInterval`, `NoiseMetric`, `TouchCancel`, `RelativeScanTime`) | `_digitizer.relativeScanTime` (`_reserved+0x88`) devient un **objet alloué** (init avec l'élément via méthode vtable `+0xe8`) au lieu de stocker directement l'`IOHIDElement*` |
| `0x9a6e31c` | `0x9b11620` | 608 → 700 | **Non identifiée** (vtable override : thunk `0x9a6d07c` `mov x1,x2; b …` ; constructions d'objets avec pointeurs PAC (`pacda`/`pacia`), dispatch virtuel, zone `IOHIDEventDriver`/digitizer probable) | Recompilation + davantage de constructions d'objets (constantes/données `__DATA_CONST`) ; aucune chaîne, aucun contrôle de borne visible |
| `0x9a6edbc` | `0x9b1211c` | 372 → 360 | **Non identifiée** (aucun appelant direct, aucun accès chaîne : méthode vtable probable ; libérations/refcounts `[x+0x118]`, `[x+0x168]`, `str xzr,[x,#8]`) | Réordonnancement des libérations/refcounts (release virtuelle `+0x108` déplacée) ; pas de chaîne nouvelle |

### 2.1 `IOHIDElementContainer::init` — nettoyage du parseur en erreur (fait)

Désassemblages complets : `logs/old_init.txt` / `logs/new_init.txt`. Ancien ordre :
`super::init` → `IOMallocType(ExpansionData)` → `HIDOpenReportDescriptor(descriptor,length,&parseData,0)`
→ erreur : log `Failed to open report descriptor: 0x%x` + `printDescriptor(descriptor,length)` →
`createElementHierarchy(parseData)` → erreur : log `Failed to create element hierarchy: 0x%x` →
`getReportCountAndSizes` → `HIDCloseReportDescriptor(parseData)` → `createFlattenedElements` →
`createFlattenedCollections` → retour.

Nouveau : `str xzr,[sp,#8]` (pointeur `parseData` initialisé à NULL) ; `HIDCloseReportDescriptor`
n'est plus appelé après `getReportCountAndSizes` mais **en sortie** (`ldr x0,[sp,#8] ; cbz ;
bl HIDCloseReportDescriptor`), donc aussi sur les chemins d'erreur des deux hiérarchies. Les
appels `bl 0x9ae90e8` (2×) sont des **fragments de compilation** (5 instructions
`ldr x0,[x8]; ldr x16,[x0]; mov x17,x0; ret` = extraction du chargement de vtable) et non de
nouveaux appels. Les adresses de données globales changent (`0x8031af8` → `0x804a680`), les
stubs `__auth_stubs` changent d'adresse (relinkage).

**Lecture** : correction d'une fuite de `parseData` sur erreur (et initialisation d'une variable
qui pouvait être journalisée non initialisée dans le message d'erreur). Pas de corruption
mémoire, pas exploitable depuis un attaquant (un descripteur malformé fait échouer
proprement).

### 2.2 `createDigitizerTransducerEventForReport` — nouvel usage vendor `0x2003` (fait)

Comparaison des sites `vendorDefinedEvent` (fonction `0x9a5ab74`/`0x9afde78`, 0x11c o,
signature OSS `(timeStamp, usagePage, usage, version, data, length, options)`) :

| | 27.3 (`0x9a90e58`) | 27.4b1 (`0x9b341f8`) |
| --- | --- | --- |
| usages émis | `0x2005` (UnfilteredX), `0x2006` (UnfilteredY) | `0x2005`, `0x2006`, **`0x2003` (nouveau)** |
| source | 2 éléments `[sp+0x58]`, `[sp+0x60]` (`getDataValue(0)`) | 3 pointeurs `[sp+0x58]`, `[sp+0x60]`, `[sp+0x68]` ; le cas neuf lit `getValue(w1=1)` **et** `getDataValue(0)` sur le même élément |
| arguments du 3e appel | — | `w2=0x2003`, `w3=[sp+0x54]` (valeur `inRange`), `x4` = données, `x5` = longueur |

Les deux autres usages gardent le même schéma (`w1=0xff60` page AppleVendorMultitouch, `w3=0`).
Les 48 instructions en plus (~0x2bc − 0x260) correspondent à ce bloc + la gestion du 3e
pointeur. **Aucun contrôle de borne ni changement de bornes** dans ce diff (les contrôles C1
sont dans `newSubElement`/`processReport`/`readReportBits`, cf. `agents/hid-sep-reach`).

### 2.3 `handleDigitizerCollectionReport` — adaptation (fait)

Appelés réels identiques : `0x9a90cf8` (même fonction des deux côtés) et
`createDigitizerTransducerEventForReport` (MOD) ; un appel de stub en plus
(`0x9b3a9e4`, ex `0x9a97580` — OSDynamicCast/OSMetaClass-like, non résolu). Le reste des 232
lignes changées est du brassage de registres/fragments déplacés. Pas de nouveau contrôle.

### 2.4 `parseDigitizerElement` (`0x9a862c0`) — `relativeScanTime` change de type (fait)

Diff : `logs/diff_0xfffffff009a862c0.txt`. 27.3 : `_digitizer.relativeScanTime = NULL`
(release) puis `retain(); … = element;` (stocke l'`IOHIDElement*`). 27.4b1 : allocation d'un
objet (`mov w0,#4` + stub), stockage dans `[_reserved+0x88]`, puis appel virtuel
`[objet vtable +0xe8]` avec `x1 = élément`. OSS `main` montre encore l'ancien code
(`_digitizer.relativeScanTime = element; element->retain();`) : le changement est
**postérieur** à `main` (feature 27.4b1). Rien d'exploitable identifié.
(Offset `+0x88` : calcul depuis `struct ExpansionData` de `IOHIDEventDriver.h` — `digitizer`
commence à +0x58, `relativeScanTime` est le 7e champ pointeur à +0x88.)

### 2.5 `0x9a6e31c` / `0x9a6edbc` — non identifiées (hypothèses)

- `0x9a6e31c` : ~700 o, appelé uniquement par le thunk `0x9a6d07c` (`mov x1,x2; b 0x9a6e31c`),
  construit plusieurs objets sur pile avec pointeurs PAC (`pacda`/`pacia`), appelle
  `0x9a6d5e0` et des stubs ; 27.4b1 ajoute des constructions d'objets et 4 sauts de queue
  supplémentaires. `0x9a6edbc` : 360 o, pas d'appelant direct ; libère des objets/refcounts
  (`[+0x118]` virtuel `+0x108`, `[+0x168]`), ordre des libérations modifié en 27.4b1.
- Ce sont des changements **structurels** (pas de chaîne nouvelle, pas de constante de taille
  ou de borne ajoutée) ; l'hypothèse la plus cohérente est le remaniement digitizer/transducer
  (mêmes objets que `createDigitizerTransducerEventForReport` : `TransducerState`,
  `DigitizerTransducer`).

---

## 3. Autres fonctions modifiées d'IOHIDFamily (27.4b1)

- Total `core` : **26 modifiées, 8 nouvelles, 6 supprimées** (`core_com.apple.iokit.IOHIDFamily.tsv`).
- Hors C1 (`newSubElement`, `processReport`, `readReportBits`, helper `0x9a49d7c`) et les 5
  « grosses » ci-dessus, les fonctions modifiées le sont de **1 à 6 instructions** :
  `0x9a83334` (createElementHierarchy, 2), `0x9a84204` (2), `0x9a885f0` (1), `0x9a8aec8` (4),
  `0x9a8bdc4` (4), `0x9a8c354` (6), `0x9a8c698` (2), `0x9a907f4` (1), `0x9a90cf8` (1),
  `0x9a925c4` (1).
- Les 6 supprimées / 8 nouvelles et une douzaine de toutes petites fonctions (12–28 o) sont
  des **fragments de compilation** (`bti j` / landings pads / queues froides) déplacés par la
  recompilation : `udf` au désassemblage linéaire = fin de fragment, pas du code.
- **Seules** `newSubElement` et `readReportBits` portent des chaînes nouvelles
  (`Range element %u report extent overflows`, `readReportBits out of bounds start:%u bits:%u
  srcBits:%u`) → cohérent avec un unique correctif C1 + des adaptations.

---

## 4. Reachabilité HID depuis une app (état au 24/12/2026)

### 4.1 Entitlements côté noyau 27.3 (rappel `agents/hid-sep-reach`, revérifié)

- `IOHIDResourceDeviceUserClient::initWithTask` (prédicat `0xfffffff009a6d13c`) exige
  `com.apple.hid.manager.user-access-device` **ou** `com.apple.developer.hid.virtual.device`
  == `kOSBooleanTrue`, sinon log « is not entitled » et retour 0. C'est **la seule porte**
  vers la création d'un HID virtuel (`IOHIDUserDevice`), donc vers un descripteur HID forgé.
- `IOHIDLibUserClient` lit des entitlements d'accès (`…user-access-protected`, `…privileged`,
  `…keyboard`…) pour régler ses drapeaux ; il ne fournit pas de descripteur.
- `hotd0g` (app sideloadée) et `backupd`/`BackupAgent2` n'ont aucune clé `hid*`/`virtual*`/
  `driverkit*` (plists vérifiés dans `agents/hid-sep-reach`).

### 4.2 API publiques / frameworks (vérifié dans les docs Apple)

| API | Disponibilité lue | Peut fournir un descripteur HID + rapports ? |
| --- | --- | --- |
| **CoreHID** (`HIDVirtualDevice`, `HIDDeviceClient`, `HIDDeviceManager`) | JSON docs Apple : **macOS 15.0+** uniquement (`HIDVirtualDevice` plateformes = `[macOS 15.0]` ; `CoreHID` = `[macOS 15.0]`) | **Non sur iOS** (pas d'API publique). Sur macOS, `HIDVirtualDevice` exige `com.apple.developer.hid.virtual.device` (forum Apple/DTS : « controls access to the CoreHID virtual device API », demande via formulaire d'entitlement DriverKit). |
| Entitlement `com.apple.developer.hid.virtual.device` | doc : macOS 10.15+ ; page DriverKit : « An entitlement that lets an app create and manage virtual HID devices » ; formulaire d'approbation Apple | Réservé aux processus approuvés ; absent de nos contextes. |
| **GameController** (`GCVirtualController`) | iOS 15+ (public) | **Non** : manette logicielle affichée à l'écran (« receives screen tap events from your players and injects them into the same callbacks… ») ; pas de descripteur HID, pas de rapport HID arbitraire vers `IOHIDEventDriver`. |
| **HIDDriverKit** (dext HID) | `com.apple.developer.driverkit.family.hid.device` / `.hid.eventservice` (approbation Apple) | Non : entitlements Apple, hors app sideloadée. |
| IOHIDLib / IOHIDUserDevice (privés) | non publics | Non : gate d'entitlement ci-dessus (4.1). |
| Périphérique HID physique (BLE HOGP / USB) | appairage/connexion par l'utilisateur | **Oui** (seule voie) : un accessoire contrôlé peut fournir descripteur + rapports et atteindre `handleReportWithTime → processReport` (C1), mais c'est un vecteur **externe, assisté par l'utilisateur**, et il faut en plus relire la valeur de l'élément corrompu (client HID autorisé) pour transformer un panic en fuite. |

**Verdict reachabilité** : à la date du 24/12/2026, aucune API publique iOS ne permet à une
app tierce de créer un HID virtuel ou d'envoyer un descripteur HID arbitraire. La voie
« app → HID virtuel » est fermée par les entitlements Apple (et CoreHID n'existe que sur
macOS). Le scénario restant pour C1 est un **périphérique HID physique** (ou une app Apple
autorisée), hors de portée de hotd0g/backupd et sans scénario automatisable depuis le
sandbox.

---

## 5. Rappel C1 (inchangé) et portée pour le jailbreak

- Bug 27.3 (corrigé en 27.4b1) : `newSubElement` calcule
  `_reportStartBit = parent + rangeIndex × B` en 32 bits sans contrôle ; `processReport`
  compare `start + B×count ≤ reportBits` en 32 bits (repli possible) ; `readReportBits` lit
  `reportData[start>>3 …]` sans borne. Coût pour provoquer le repli : ~65 536 sous-éléments ×
  B/8 o ≈ **512 Mio** de valeurs + ~15 Mio d'objets (`agents/kernel-nday/hid_overflow_math.py`).
- Effet : **lecture hors bornes noyau** (~8 Kio à ~512 Mio après le tampon de rapport) écrite
  dans la valeur de l'élément ; pas d'écriture hors bornes ; panic si la zone n'est pas mappée.
- **Aucune valeur pour le jailbreak en l'état** : pas de point d'entrée app, coût mémoire
  énorme, lecture seule, cible à +512 Mio non contrôlée. Les changements digitizer de 27.4b1
  ne créent pas de second bug.

---

## 6. Faits / hypothèses / limites

**Faits (mesurés ou lus dans les binaires/docs)** : provenance et sha256 ; identité des 3
fonctions via chaînes + source OSS ; contenu des diffs (§2) ; absence de nouvelle chaîne hors
C1 ; comptages 26/8/6 ; disponibilité CoreHID = macOS 15+ (JSON docs) ; GCVirtualController =
manette à l'écran ; entitlement CoreHID contrôlé par Apple ; prédicat noyau 27.3.

**Hypothèses** : identité de `0x9a6e31c`/`0x9a6edbc` (non prouvée) ; `0x9a862c0` =
`parseDigitizerElement` (fortement étayé par les chaînes `ReportInterval`, `NoiseMetric`/
`TouchCancel`/`RelativeScanTime`/`SurfaceSwitch`/`ReportRate` du même flot) ; sémantique exacte
de l'usage `0x2003` (nom inconnu : constantes `kHIDUsage_AppleVendorMultitouch_*` non
publiques dans l'OSS ; seules les valeurs 0x2003/0x2005/0x2006 sont lues dans le binaire).

**Limites** : pas de PoC noyau, pas d'exécution, pas d'émulateur arm64e ; le bêta 1 révisé
`24D5036l` (22/12) n'est pas analysé ; les kexts sont strippés (noms déduits) ; l'OSS `main`
est plus récent que 27.4b1 donc les diffs « main vs binaire » ne datent pas précisément ;
`GCVirtualController` n'a pas été observé côté noyau (verdict fondé sur la doc et l'absence de
descripteur HID dans l'API) ; la signature des appels de vtable IOHIDResource n'est pas
retrouvée dans le kext extrait (comme dans `agents/hid-sep-reach`).

---

## 7. Reproduction

```sh
PY=/tmp/hid-sep-reach/venv/bin/python
O=/tmp/iohid-digitizer/kexts/27.3-24C69/IOHIDFamily.macho
N=/tmp/iohid-digitizer/kexts/27.4b1-24D5036h/IOHIDFamily.macho
# chaînes / identité
$PY agents/iohid-digitizer/tools/hid_scan.py info $O 0xfffffff009a83178 | head
$PY agents/iohid-digitizer/tools/findstrref_raw.py $O 0xfffffff00785d948 0xfffffff00785d8ea
# diffs
$PY agents/iohid-digitizer/tools/hid_scan.py diff $O $N 0xfffffff009a83178
$PY agents/iohid-digitizer/tools/hid_scan.py diff $O $N 0xfffffff009a90e58
$PY agents/iohid-digitizer/tools/disrange.py  $O 0xfffffff009a91b40 120     # tail 27.3
$PY agents/iohid-digitizer/tools/disrange.py  $N 0xfffffff009b34f80 120     # tail 27.4b1 (0x2003)
$PY agents/iohid-digitizer/tools/seqdiff.py   $O $N 0xfffffff009a8ff38
# docs Apple (disponibilité)
curl -sL https://developer.apple.com/tutorials/data/documentation/corehid/hidvirtualdevice.json | \
  python3 -c "import sys,json; print(json.load(sys.stdin)['metadata']['platforms'])"
```

---

## 8. Fichiers livrés (`agents/iohid-digitizer/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `tools/hid_scan.py` | `info` (chaînes/données/appelés d'une fonction), `diff` (diff normalisé old→new), `strings` |
| `tools/seqdiff.py` | diff sémantique (séquence appels/chaînes/données alignée, fragments filtrés) |
| `tools/disrange.py` | désassemblage annoté d'une plage |
| `tools/funcrefs.py` | cibles ADRP+ADD/LDR (chaîne lisible ou qword) d'une fonction |
| `tools/findstrref_raw.py`, `findstrref.py` | xréfs vers une VA (scan brut / capstone linéaire) |
| `tools/fnmap.py`, `tools/hid_diff.py` | correspondance des fonctions entre versions ; premier outil de diff |
| `logs/` | diffs et désassemblages cités (`diff_*`, `old_init.txt`, `new_init.txt`, `old_tail.txt`, `new_tail.txt`) |

Scratch non versionné : `/tmp/iohid-digitizer/` (kexts copiés, sources OSS, diffs bruts).
