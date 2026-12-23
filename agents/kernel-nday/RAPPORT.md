# N-day noyau 27.3 → 27.4 bêta 1 : atteignabilité réelle et exploitabilité

**Agent** : sous-agent « kernel-nday » (vague du 2026-12-23, IA 1)
**Objet** : reprendre les candidats du diff noyau 27.3 (24C69) → 27.4 bêta 1 (24D5036h)
(`Nobreak/agents/kernel-274-diff/RAPPORT.md`), vérifier le contrôle ajouté, la condition
d'atteinte et **qui peut réellement déclencher le chemin sur 27.3** (app sandboxée uid 501,
hotd0g, backupd/BackupAgent2 root, ou seulement un périphérique réseau/HID externe).

**Périmètre** : analyse statique locale et sources publiques. **Aucun test sur iPhone, aucun
PoC arm64e, aucune exploitation.** Les faits mesurés, les hypothèses et les échecs sont séparés.

**Fichiers modifiés** : uniquement `Nobreak/agents/kernel-nday/` (ce rapport, `kexttool.py`,
`hid_overflow_math.py`). Scratch : `/tmp/kernel-nday/` (extractions de kexts, sources Apple/XNU).

---

## 0. Résumé (verdict par candidat)

| Candidat | Fix 27.4b1 (fait) | Atteignable depuis une app uid 501 ? | Atteignable depuis backupd/BackupAgent2 root (27.3) ? | Exploitabilité | Verdict |
| --- | --- | --- | --- | --- | --- |
| **C1 IOHIDFamily** (`readReportBits` + `newSubElement`) | 2 contrôles : bornes `start+bits ≤ srcBits` ; débordement d'extension de plage | **Non** : la création d'un HID virtuel (`IOHIDResourceDeviceUserClient`) exige `com.apple.hid.manager.user-access-device` ou `com.apple.developer.hid.virtual.device` (crédit source + Tims-Cooked). hotd0g ne les a pas. | **Non** : aucune des deux clés dans `entitlements-backupd-27.3.plist` / `entitlements-BackupAgent2-27.3.plist`. | **Faible / hypothétique** : OOB read à ~512 Mio du tampon de rapport, ou panic ; pas d'écriture contrôlée ; déclenchement exige un descripteur HID forgé **et** ~512 Mio de valeurs d'éléments. | **Chemin « device attach » seulement** (BLE/USB HID externe). Pas une piste d'entrée pour nous. |
| **C2 AppleSEPManager** (OOL) | comparaison `longueur OOL ≤ capacité du tampon de réception` | **Non** : `AppleSEPUserClient` ; entitlement `com.apple.private.applesepmanager.allow` référencé dans le kext, absent de nos contextes. | **Non** : entitlement absent de backupd/BackupAgent2. | Inconnue : il faudrait que le SEP renvoie des données OOL plus longues que le tampon fourni ; pas de PoC. | **Non atteignable** depuis nos accès ; surface Apple interne / firmware SEP. |
| **C3 if_bridge MAC-NAT** (3 fonctions : DHCP, IPv4/IPv6, ICMPv6) | contrôles de longueur (`UDP length < 244`, `IP total length < header length`) | **Non** : codes de `if_bridge` MAC-NAT, pas la pile ND6/DHCP générique (correction du rapport précédent). | Idem (root dans backupd ne configure pas un bridge). | Faible : OOB read / panic sur trame courte d'un client ponté ; pas de PoC. | **Seulement avec un bridge MAC-NAT actif** (partage de connexion) et un client du côté ponté. |
| **C4 PF_KEY** | entitlement `com.apple.private.network.pfkey` ajouté dans le chemin de contrôle PF_KEY | Incertain (dépend du sandbox app pour `socket(PF_KEY)` ; non testé). | **Oui probablement** : `(allow default)` + root ; aucune clé PF_KEY requise en 27.3. | Aucune faille mémoire identifiée ici ; c'est une **surface** ouverte en 27.3 et fermée en 27.4b1. | **Surface post-root** (si on obtient root dans BackupAgent2) : auditer PF_KEY sur 27.3. |
| **C7 VFS** (`VA_DP_RAWUNENCRYPTED`) | entitlement `com.apple.private.security.file-unencrypt-access` ajouté dans `vn_open_auth_retry` | Non sans accès au fichier concerné (permissions/sandbox). | **Oui probablement** pour les fichiers accessibles à backupd (root). | Ce n'est pas un bug mémoire : c'est un contrôle d'accès (I/O « raw unencrypted ») rétabli en 27.4b1. Impact exact à établir. | **Contournement de protection potentiel en 27.3** (root), pas un N-day mémoire. |
| **C6 APFS** | refactorisation : l'ancienne fonction de 2 116 o est scindée en un helper de 100 o (`btree_level_count`) + une fonction de 2 116 o | Non (il faut un arbre/volume APFS corrompu). | Non. | Signal sécurité faible. | **Faible** (probable refactor, pas correctif démontré). |
| **C10 sandbox** | `__TEXT.__const` +8 208 o, `__cstring` identique | — | — | Non décodé (bytecode de règles compilées). | **Non conclu** ; outil d'analyse des règles à écrire. |
| C5/C9/C8/coredump | (déjà traités : AMFI, CoreTrust, NVMe, KDP) | — | — | — | Hors priorité (C9 couvert par un autre agent). |

**Conclusion** : aucun candidat n'est atteignable depuis une app sandboxée ou depuis le contexte
backupd/BackupAgent2 par un chemin simple. Les deux plus « correctifs » (C1, C2) sont des chemins
de périphérique/SEP gatés par des entitlements Apple. **La piste N-day noyau de ce diff ne donne
pas de point d'entrée utilisable pour le jailbreak à ce stade.** Deux points restent utiles
pour la suite : (a) C4/C7 rouvrent/ferment des surfaces pour un attaquant **root dans
BackupAgent2** (27.3 plus permissif que 27.4b1) ; (b) C10 (sandbox) n'est pas analysé.

---

## 1. Méthode et outils

- Extraction des kexts depuis les kernelcaches 27.3 et 27.4b1 avec
  `Nobreak/lab/scripts/fileset_extract.py` :
  `com.apple.iokit.IOHIDFamily` (1,1 Mo), `com.apple.driver.AppleSEPManager` (929 Ko),
  `com.apple.security.sandbox` (2,8 Mo) → `/tmp/kernel-nday/kexts/<build>/`.
- Désassemblage AArch64 avec **capstone 5.0.7** (venv `/tmp/kernel-nday-venv`), outil
  `kexttool.py` (sections Mach-O, `LC_FUNCTION_STARTS`, balayage des `BL/B` pour les xréfs
  directes, résolution ADRP+ADD de chaînes).
- Les xréfs directes sont trouvées par balayage brut des encodages 32 bits `BL/B`
  (`kexttool.py xrefs <va>`), ce qui évite que le désassemblage linéaire capstone s'arrête sur
  des données ou des tables de saut.
- Sources publiques utilisées pour **nommer** les fonctions (les kexts sont strippés) :
  - Apple OSS `IOHIDFamily` (`IOHIDElementPrivate.cpp`, `IOHIDElementPrivate.h`,
    `IOHIDElementContainer.cpp`, `IOHIDResourceUserClient.cpp`,
    `IOHIDSystem/IOHIDDescriptorParser/*`) ;
  - Apple OSS `xnu` (`bsd/net/if_bridge.c`, `bsd/vfs/vfs_vnops.c`, `bsd/netkey/keysock.c`) ;
  - note publique crt0.me du 2026-06-28 « Triggering kernel OOB write with a crafted HID device »
    (CVE-2025-43302, correctif iOS 26, `writeReportBits`/`createReport`, `IOHIDResourceUserClient`,
    `IOHIDLibUserClient::postElementValues`) ;
  - dépôt `ramonburf/Tims-Cooked`, notes IOHID du 2026-11-21 (entitlement du HID virtuel,
    reachability 27.0.1/27.2, CVE-2026-112515).
- Limites : pas de symboles dans les kexts ; noms déduits par le code source et les chaînes ;
  l'alignement source ↔ binaire est vérifié sur les fonctions réécrites en détail (C1, C2) mais
  les offsets de structure sont ceux de la source publique (27.3 peut différer marginalement) ;
  aucune exécution noyau.

---

## 2. C1 — IOHIDFamily : contrôle des rapports HID (le plus intéressant du lot)

### 2.1 Les fonctions derrière les adresses du diff (fait)

En 27.3 (`IOHIDFamily.macho` extrait, `__TEXT_EXEC.__text`) :

| Rôle (déduit) | 27.3 | 27.4b1 | Taille 27.3 → 27.4b1 |
| --- | --- | --- | --- |
| `IOHIDElementPrivate::newSubElement(UInt16 rangeIndex)` | `0xfffffff009a46cbc` | `0xfffffff009ae9e8c` | 512 → 624 o |
| `IOHIDElementPrivate::processReport(...)` | `0xfffffff009a482b4` | `0xfffffff009aeb4f4` | 1 292 → 1 328 o |
| `readReportBits(...)` (statique) | `0xfffffff009a487c0` | `0xfffffff009aeba24` | 380 → 464 o |
| helper copiant les bits d'un élément vers un tampon (`getReportBits`‑like) | `0xfffffff009a49d7c` | `0xfffffff009aed034` | 248 → 296 o |

Xréfs directes vers `readReportBits` en 27.3 (balayage brut) :
- `0xfffffff009a48578` (`bl`) dans `processReport` → confirme que **le chemin d'entrée est le
  traitement d'un rapport d'entrée** (`IOHIDElementContainer::processReport` →
  `element->processReport(reportID, reportData, reportLength << 3, …)`).
- `0xfffffff009a49e60` (tail-call `b`) dans le helper `0x9a49d7c` (copie `reportSize × reportCount`
  bits de `reportData` vers le tampon de l'élément).
- `newSubElement` n'a aucun appelant direct : méthode virtuelle, appelée par
  `createSubElements()` (source Apple).

### 2.2 Ce que 27.4b1 ajoute (fait, désassemblage)

1. **`readReportBits`** (nouvelle signature : `src`, `srcBits`, `dst`, `bits`, `start`, `sign`,
   `&changed`) : en tête,
   `adds w8, w4, w3 ; b.hs erreur` puis `cmp w8, w23 ; b.hi erreur` → si
   `start + bits` déborde ou dépasse `srcBits`, log
   `readReportBits out of bounds start:%u bits:%u srcBits:%u` et retour 0.
   En 27.3, **aucun contrôle** : la boucle lit `src[start >> 3]` puis avance, et écrit dans
   `dst` sans borne.
2. **`newSubElement`** : avant de calculer `_reportStartBit = _reportStartBit + rangeIndex × _reportBits`
   (ancien : `madd w11, w8, w21, w11`, 32 bits, sans contrôle), 27.4b1 ajoute :
   `umull` + test du bit 32 pour `rangeIndex × reportBits`, retenue de
   `_reportStartBit + produit`, puis `umull` + retenue pour `reportBits × reportCount` et
   `_reportStartBit + extent`. En cas de débordement : log
   `Range element %u report extent overflows` et échec de création.
3. `processReport` (et le helper) sont adaptés à la nouvelle signature : en 27.4b1,
   `processReport` passe `x1 = reportBits` (argument `w3` = nombre de bits du rapport reçu) et
   `x3 = readSize`, `x4 = _reportStartBit`.

### 2.3 Le bug en 27.3 (analyse, hypothèse étayée par le code)

Dans `processReport` 27.3, avant lecture (désassemblage `0xfffffff009a48390`) :

```
ldr  w8,  [x19, #0xa8]      ; _reportStartBit
ldr  w9,  [x19, #0xb0]      ; _reportBits
ldr  w10, [x19, #0xa0]      ; _reportCount
madd w8, w10, w9, w8        ; w8 = start + reportCount*reportBits  (32 bits, wrap possible)
cmp  w8, w21                ; w21 = reportBits du rapport reçu
b.ls continuer              ; passe si w8 <= reportBits
```

- Le débordement de la **multiplication** est rattrapé plus loin par `umull` + test du bit 32
  (`Overflow calculating readsize` → sortie), donc `_reportBits × _reportCount` est sûr.
- Le débordement de l'**addition** `_reportStartBit + (_reportBits × _reportCount)` ne l'est
  pas : si la somme dépasse 2³², elle est petite et le test passe.
- Les sous-éléments créés par `newSubElement` (éléments d'une plage d'usages, `_reportCount = 1`
  par défaut après `init`) peuvent avoir un `_reportStartBit` arbitraire (mod 2³²) si
  `_reportStartBit + rangeIndex × _reportBits` déborde — c'est exactement ce que 27.4b1 interdit.
- `readReportBits(src = reportData, dst = _elementValue->value, bits = readSize,
  start = _reportStartBit)` est alors appelé avec un `start` hors du rapport.
  `_elementValue` est dimensionné pour `_reportBits × _reportCount` bits (`getElementValueSize`),
  donc `dst` n'est pas débordé dans ce scénario : **la lecture hors bornes porte sur `src`**
  (`reportData + (start >> 3)`), pas d'écriture hors bornes démontrée.

**Chiffres (modèle `hid_overflow_math.py`, pas un PoC)** — descripteur : Usage Page + Usage
Minimum 0 / Usage Maximum 0xFFFF (plage de 65 536 usages), Report Size `B`, Report Count 1
(ou 0), un rapport d'entrée :

| Variante | B | S0 | idx | start S (mod 2³²) | S + B (mod 2³²) | rapport reçu | offset source lu | capacité valeurs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A (sans Report ID) | 0x10001 | 0 | 0xFFFF | 0xFFFFFFFF | 0x10000 | 8 192 o (0x10000 bits) | **+511 Mio** | ~514 Mio |
| B (Report ID 1, rapport court) | 0x10000 | 8 | 0xFFFF | 0xFFFF0008 | 8 | 1 o (8 bits) | **+511,99 Mio** | ~514 Mio |
| C | 0x20001 | 0 | 0x7FFF | 0xFFFE7FFF | 0x8000 | ≥ 4 096 o | **+511 Mio** | ~513 Mio |

- Dans les 3 cas, le contrôle de `processReport` passe (somme repliée ≤ `reportBits`) et
  `readReportBits` lit `B/8` octets (~8–16 Kio) à ~512 Mio après `reportData`.
- **Contrainte dure** : pour que `rangeIndex × B` atteigne 2³², il faut créer `idx` sous-éléments
  dont la valeur pèse `B/8` octets chacun → **~512 Mio de capacité** dans
  `IOHIDElementContainer::createElementValuesMemory()` (un seul `IOBufferMemoryDescriptor`
  + ~65 536 objets élément). Sur un iPhone 13 Pro (6 Go), c'est peut-être possible mais très
  lourd ; si l'allocation échoue, la construction échoue proprement (pas de bug).
- **Conséquence** : lecture noyau hors bornes à un offset très éloigné (~512 Mio) du tampon de
  rapport, soit un **panic** (adresse non mappée), soit — si la zone tombe dans un mapping
  valide — une **fuite** des 8–16 Kio lus dans la valeur de l'élément (relue par un client HID).
  Ce n'est **pas** une écriture contrôlée ; aucun primitif rw/contrôle de flux n'est démontré.
  C'est cohérent avec un correctif de type « hardening / crash » plutôt qu'avec un bug
  immédiatement exploitable.
- À noter : la variante B montre qu'un **rapport court** (1 octet) suffit si `B` et `S0` sont
  choisis pair ; la variante A exige un rapport de la taille max (8 Kio), ce qui est normal.

### 2.4 Qui peut déclencher le chemin ?

- **HID virtuel** : le seul client utilisateur qui crée un HID virtuel est
  `IOHIDResourceDeviceUserClient` (`IOHIDResource.cpp`). Sa méthode `initWithTask` (source
  `IOHIDResourceUserClient.cpp`, lignes 120–160) appelle `copyClientEntitlement` pour
  `com.apple.hid.manager.user-access-device` puis `com.apple.developer.hid.virtual.device` ;
  sans l'un des deux, `HIDServiceLogError("%s is not entitled")` et `initWithTask` renvoie
  **false** (le service ne s'ouvre pas). Le dépôt Tims-Cooked (27.0.1/27.2) confirme la
  prédicat et des ouvertures refusées sur appareil sans entitlement.
  - hotd0g (app sideloadée) n'a aucun de ces entitlements ;
  - `entitlements-backupd-27.3.plist` ni `entitlements-BackupAgent2-27.3.plist` ne contiennent
    `hid` ni `virtual` (grep, 0 occurrence) ; le sandbox `MobileBackup` est `(allow default)`
    mais l'entitlement est vérifié côté `initWithTask`.
- **HID physique** : un périphérique Bluetooth (BLE HID) ou USB HID dont on contrôle le
  descripteur et les rapports. Il faut l'appairage/la connexion par l'utilisateur (Réglages >
  Bluetooth) ou un accessoire USB physique. C'est un vecteur **externe, assisté par
  l'utilisateur**, pas un point d'entrée depuis une app.
- Les événements tactiles/claviers internes ne passent pas par un descripteur HID fourni par
  un tiers : pas de chemin depuis le sandbox.

### 2.5 Autres fonctions modifiées d'IOHIDFamily

26 fonctions modifiées, 2 nouvelles chaînes seulement (`readReportBits out of bounds…` et
`Range element…`). Les autres gros diffs (`0x9a8ff38`, `0x9a90e58`, etc.) n'ont pas de
nouvelle chaîne et n'ont pas été audités instruction par instruction ; ils sont probablement
liés au même correctif (inlining/attentes de structure, `_elementValue`/champs). Rien
n'indique un second bug indépendant. Le grand ménage `IOAccessoryManager` (−6 Ko de texte)
n'est pas lié.

---

## 3. C2 — AppleSEPManager : OOL (out-of-line) trop long pour le tampon

- Fonction 27.3 `0xfffffff0091db9e4` → 27.4b1 `0xfffffff00927fe1c` (1 120 → 1 152 o), pas
  d'appelant direct trouvé (rappel/virtuel). Chaînes : `AppleSEP:WARNING: timeout/error waiting
  for reply to lo…`, `received OOL data of length %d but receive buffer only accommodates %zu`,
  `…but no receive buffer provided` (cette dernière existait déjà en 27.3).
- En 27.3 : si la réponse contient des données OOL (`ldurh w8, [x21, #3]`, longueur plafonnée
  à `min(longueur, 0x8000)`), le code copie dans le tampon de réception `[x19+0xd0]` sans
  comparer la longueur OOL à la capacité du tampon. 27.4b1 ajoute la comparaison
  (`cmp` longueur vs capacité, chemins d'erreur `0xe0002c2`) ; `AppleSEPXART` reçoit aussi des
  contrôles voisins (mêmes fonctions `_initOOLBuffers`/`_xmsgSendLocked` modifiées).
- **Atteignabilité** : le kext contient `AppleSEPUserClient` (~25 méthodes `Dispatch…`,
  `initWithTask(externalMethod…)`) et l'entitlement `com.apple.private.applesepmanager.allow`
  est présent dans les chaînes du kext (vraisemblablement requis à l'ouverture du user client ;
  le xref exact n'a pas été résolu). Aucun des deux plists d'entitlements de backupd /
  BackupAgent2 ne contient `sep`/`xart` (grep, 0). Donc ni une app, ni backupd/BackupAgent2 ne
  peuvent ouvrir ce user client.
- Même avec l'entitlement, il faudrait obtenir que le SEP renvoie des données OOL plus longues
  que le tampon fourni par le client (réponse SEP ou requête forgée). Aucun PoC, aucun
  scénario d'attaquant concret. **Classé non atteignable / faible.**

---

## 4. C3 — « ND6 / DHCP / bridge » : en réalité `if_bridge` MAC-NAT (correction)

Le rapport précédent présentait ces 3 fonctions comme la pile réseau générique (ND6, DHCP
client). Les chaînes ajoutées et la source XNU `bsd/net/if_bridge.c` montrent qu'il s'agit du
**MAC-NAT du pont (`if_bridge`)** : adresses `0xfffffff00a4a03a0`, `0xfffffff00a4a4000`,
`0xfffffff00a4a8758` ; les blocs de log 27.4b1 référencent `bridge_mac_nat_ip_output`,
`bridge_mac_nat_icmpv6_output` et `dhcp_context_init` (fonctions `bridge_mac_nat_*`).

- **`0xfffffff00a4a03a0` → `0xa5527c0`** (4 360 → 4 500 o) : ajout de
  `subs w3, w8, w23 ; b.hs …` (longueur totale IP ≥ longueur d'en-tête) et log
  `%s: IP total length %u < header length %u` dans les chemins MAC-NAT IPv4/IPv6/ICMPv6
  (`bridge_mac_nat_ip_output` / `bridge_mac_nat_icmpv6_output`).
- **`0xfffffff00a4a4000` → `0xa5564ac`** (624 → 732 o) : dans `dhcp_context_init`, ajout
  `udp_len > 0xf3` sinon log `%s: truncated DHCP packet, UDP length %u < %zu` (244 o = taille
  minimale d'un message DHCP/BOOTP avec options) avant de lire les options.
- **`0xfffffff00a4a8758` → `0xa55ac70`** (3 168 o) : autre fonction MAC-NAT (entrée/sortie) avec
  le même contrôle de longueur IP total < en-tête.
- **Atteignabilité** : ces chemins ne s'exécutent que sur un pont `if_bridge` avec MAC-NAT actif
  (interface Wi-Fi infra / partage de connexion ; `bridge_mac_nat_enable` dans XNU). L'attaquant
  doit être un client du côté ponté (ou envoyer des trames L2 traitées par le pont). Ce n'est
  pas la pile ND6 générique, et une app sandboxée sur l'iPhone ne configure ni n'alimente ce
  pont. **Pas atteignable depuis l'app ni depuis backupd** (sauf à activer le partage de
  connexion et avoir un client malveillant côté partage). Intérêt jailbreak : nul à court
  terme. (Confiance sur le rattachement à `if_bridge` : élevée pour les chaînes et la source ;
  le détail exact des trames malformées n'est pas testé.)

---

## 5. C4 — PF_KEY : entitlement `com.apple.private.network.pfkey` ajouté

- `0xfffffff00a729358` (284 o) → `0xa7db95c` (336 o). En 27.4b1 : si
  `ldrh w8, [x0, #0x16]; tbnz w8, #7` n'est pas vrai (cas général), le noyau récupère la tâche
  courante (kernel_task autorisée), puis appelle le vérificateur d'entitlement avec
  `com.apple.private.network.pfkey` ; sans lui → retour `1` (erreur). En 27.3, pas de
  contrôle : la fonction poursuit et alloue son objet (`kalloc_type` 0x8004 o).
- Le nom exact de la fonction n'est pas établi (probablement un chemin de contrôle/`ctloutput`
  PF_KEY, pas `key_attach`). Dans la source XNU publique (`bsd/netkey/keysock.c`),
  `key_attach` n'a **pas** de contrôle de privilège : `socket(PF_KEY, SOCK_RAW, PF_KEY_V2)` est
  ouvert à tout processus que le sandbox laisse faire ; le filtrage se fait par entitlement en
  27.4b1.
- **Atteignabilité** : pour une app sandboxée, dépend des règles sandbox sur `PF_KEY` (non
  vérifié ici). Pour **backupd/BackupAgent2 root** : sandbox `MobileBackup` = `(allow default)`,
  aucune interdiction PF_KEY → **probablement accessible en 27.3**, bloqué en 27.4b1.
- **Valeur** : ce n'est pas un bug mémoire ; c'est une surface d'attaque (parsing SADB/PF_KEY)
  disponible en 27.3 pour un code exécuté en root dans backupd, et fermée en 27.4b1. À
  auditer **seulement si** on obtient un jour un primitif d'exécution dans backupd. Aucun bug
  PF_KEY identifié dans ce diff.

---

## 6. C7 — VFS : `com.apple.private.security.file-unencrypt-access`

- `0xfffffff00a469d44` (3 032 o) → `0xa51c0d4` (3 108 o), `vn_open_auth_retry` / `vfs_vnops.c`.
- Source XNU publique (`bsd/vfs/vfs_vnops.c` lignes 674–687) : quand `va_dataprotect_flags`
  contient `VA_DP_RAWUNENCRYPTED`, le code exige
  `IOCurrentTaskHasEntitlement("com.apple.private.security.file-unencrypt-access")`, sinon
  `EPERM` ; s'il est autorisé, il pose `FUNENCRYPTED` (I/O « raw unencrypted »).
- En 27.4b1 (iPhone) le contrôle est présent dans le binaire (bloc `mrs tpidr_el1` → tâche
  courante → kernel_task/`bl` → chargement du pointeur d'entitlement → chaîne
  `com.apple.private.security.file-unencrypt-access` → `blraa` → `cbz` vers le chemin
  d'erreur/autorisation). En 27.3, **pas de contrôle** dans cette fonction.
- **Analyse** : ce n'est pas une faille mémoire mais une **restriction d'accès** ajoutée en
  27.4b1. En 27.3, un processus qui peut ouvrir un vnode marqué `VA_DP_RAWUNENCRYPTED` peut
  demander l'I/O brut sans entitlement ; en 27.4b1, non. Les fichiers concernés et l'impact
  exact (lecture de données protégées ? clés ?) ne sont pas connus — la sémantique
  « dataprotect flags » est dans le FS (APFS) et n'est pas documentée ici.
- **Atteignabilité** : nécessite un accès en lecture/ouverture au fichier concerné (permissions
  + sandbox). backupd/BackupAgent2 (root, `security.storage.*`, `vfs.*`, chemin `/var/`) sont
  les candidats les plus plausibles. Pour une app sandboxée, très improbable sans faille
  d'accès fichier. **À garder comme piste « contournement de protection » pour un contexte
  root, pas comme N-day d'élévation.**

---

## 7. C6 — APFS : refactorisation plutôt que correctif

`core_com.apple.filesystems.apfs.tsv` : 6 fonctions modifiées. Le « nouveau helper »
`btree_level_count` (`0xfffffff00a1b1f08`, 100 o) n'est pas un ajout : l'ancienne fonction
`0xfffffff00a10dfbc` (2 116 o) est scindée en ce helper + une nouvelle fonction
`0xfffffff00a1b1f6c` (2 116 o, même taille) ; les chaînes `bt_merge_nodes`,
`btree_node_key_update failed`, `failed to move all entries` sont identiques avant/après.
Les autres changements (32 à 172 instructions) sont dans des fonctions de parcours B-tree
(`0x9ffe4a0`, `0xa0fc480`, `0xa103f84`, `0xa10d868`, `0xa110540`) sans nouvelle chaîne.
Signal sécurité faible ; de toute façon il faut un volume/arbre APFS malformé (pas une app).
**Faible, non prioritaire.**

---

## 8. C10 — `com.apple.security.sandbox` : `__TEXT.__const` +8 208 o

- `__cstring` strictement identique (28 478 o, 0 chaîne nouvelle/supprimée).
- `__TEXT.__const` : 2 054 537 → 2 062 745 o ; les deux sections divergent dès l'offset
  149 954 (données compilées, pas des chaînes lisibles ; les « chaînes » extraites sont du
  bruit d'octets). Le contenu est le bytecode/structures des règles SBPL compilées.
  Impossible de dire sans l'écrire si des règles ont été ajoutées ou retirées (le +8 Ko est
  cohérent avec de nouvelles règles, sans preuve). **Non conclu** : nécessiterait un
  parseur/diff de la représentation compilée (ou un dump des règles via l'outil Apple si
  disponible). À garder pour un autre agent.

---

## 9. Classement révisé et prochaines étapes

| Rang | Candidat | Verdict | Prochaine action utile |
| --- | --- | --- | --- |
| 1 | **C4 PF_KEY** + **C7 VFS** (surfaces root 27.3) | Surface ouverte en 27.3, fermée en 27.4b1 ; pas de bug mémoire | Si root dans BackupAgent2 : auditer PF_KEY 27.3 (`key_output`/`key_parse`) et les fichiers `VA_DP_RAWUNENCRYPTED` ; sinon rien |
| 2 | **C1 IOHIDFamily** | Chemin device-attach ; OOB read/panic hypothétique, ~512 Mio requis | PoC descripteur HID sur banc Linux (parseur) ou appareil avec HID externe impossible à automatiser ; hors portée |
| 3 | **C10 sandbox** | Non décodé | Écrire un diffeur de bytecode sandbox (hors périmètre) |
| 4 | **C2 AppleSEPManager** | Entitlement Apple interne, SEP requis | Aucune |
| 5 | **C3 if_bridge** | Partage de connexion + client ponté | Aucune |
| 6 | **C6 APFS / C8 NVMe** | Refactor / debug | Aucune |

**Ce que ce diff n'apporte pas** : aucun candidat exploitable depuis une app sandboxée ou
depuis backupd/BackupAgent2. La priorité du projet reste le **primitif mémoire SQLite**
(CVE-2026-154740 dans BackupAgent2) et le diff **27.4 bêta 1 → suivants** (surveiller) ; les
fonctions 27.4b1 utiles à un futur contexte root (PF_KEY, VFS raw unencrypted) sont notées.

---

## 10. Fichiers livrés (dans `Nobreak/agents/kernel-nday/`)

| Fichier | Contenu |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `kexttool.py` | parseur Mach-O minimal + désassemblage capstone + xréfs directes (`secs`, `dis`, `disn`, `xrefs`, `funcs`, `strrefs`) |
| `hid_overflow_math.py` | modèle arithmétique C1 (variantes A/B/C), à lancer avec `python3` |

Reproduction rapide (dans `/workspace/chats/1649b7e087be247c5252312a`) :

```sh
python3 Nobreak/lab/scripts/fileset_extract.py lab/13pro/27.3-24C69/kernelcache.bin \
    com.apple.iokit.IOHIDFamily /tmp/kernel-nday/kexts/27.3-24C69/IOHIDFamily.macho
python3 Nobreak/lab/scripts/fileset_extract.py lab/13pro/27.3-24C69/kernelcache.bin \
    com.apple.driver.AppleSEPManager /tmp/kernel-nday/kexts/27.3-24C69/AppleSEPManager.macho
# disassemblages : voir Commands / kexttool.py (capstone dans /tmp/kernel-nday-venv)
python3 Nobreak/agents/kernel-nday/hid_overflow_math.py
```

## Références publiques

- crt0.me, « Triggering kernel OOB write with a crafted HID device » (2026-06-28), CVE-2025-43302,
  `IOHIDResourceUserClient` / `writeReportBits` :
  <https://crt0.me/notes/triggering-kernel-oob-with-hid>
- Apple OSS IOHIDFamily (sources utilisées pour les noms et les bornes) :
  <https://github.com/apple-oss-distributions/IOHIDFamily>
  (`IOHIDFamily/IOHIDElementPrivate.cpp`, `IOHIDFamily/IOHIDResourceUserClient.cpp`,
  `IOHIDSystem/IOHIDDescriptorParser/`).
- `ramonburf/Tims-Cooked`, notes du 2026-11-21 (entitlement HID virtuel, reachability 27.0.1→27.2,
  CVE-2026-112515) :
  <https://github.com/ramonburf/Tims-Cooked/tree/main/research-updates>
- Apple OSS xnu : <https://github.com/apple-oss-distributions/xnu> (`bsd/net/if_bridge.c`,
  `bsd/vfs/vfs_vnops.c`, `bsd/netkey/keysock.c`).
