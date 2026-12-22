# Diff noyau iOS 27.3 (24C69) → 27.4 bêta 1 (24D5036h) — iPhone 13 Pro (iPhone14,2) / A15

**Agent** : sous-agent « kernel-274-diff » (IA 1) — 2026-12-22
**Objet** : trouver dans 27.4 bêta 1 (première version postérieure à 27.3) les correctifs probables
qui révèlent des bugs encore ouverts sur **notre cible 27.3**. Objectif principal du projet :
jailbreak le plus complet possible ; ce diff est une piste N-day pour le noyau, pas une preuve
d'exploit.

**Fichiers analysés** (non versionnés, dans `lab/13pro/`) :
- `27.3-24C69/kernelcache.bin` — 67 633 152 o, Mach-O fileset, 251 entrées, UUID `E35E6A9A-BFFA-87C7-5769-95D574E71612`
- `27.4b1-24D5036h/kernelcache.bin` — 68 419 584 o, Mach-O fileset, 252 entrées, UUID `CCC410A3-129B-098A-39E1-C86700232B55`
- Outils : `ipsw` 3.x (`/tmp/ipsw/ipsw`), Python 3, scripts de ce dossier.

> **Statut** : analyse statique locale uniquement. Aucun test sur appareil, aucun PoC. Les noms de
> fonctions sont **déduits des chaînes référencées** (noyau strippé, pas de symboles).

---

## 1. Vue d'ensemble du fileset (FAITS)

- 251 entrées en 27.3, 252 en 27.4b1 ; toutes les entrées 27.3 existent encore.
- **1 nouvelle entrée** : `com.apple.kec.AppleEncryptedArchive` (22 fonctions, ~7,4 Ko de
  segments hors `__LINKEDIT` ; chaînes `AEA panic triage`, `AEA_AMK`) — liée au nouveau
  mécanisme de coredump chiffré (voir § 5).
- Toutes les entrées ont un hash brut différent (relinkage, fixups chaînés, décalage des
  adresses) : **un hash brut ne prouve rien**. Les comparaisons utiles sont :
  1. tailles de sections (`sections_diff.py`, `sections_diff.json`) ;
  2. chaînes C (`__TEXT.__cstring` uniquement — `cstring_diff.json`) ;
  3. fonctions normalisées (`funcdiff.py`, `core_diff.py`).
- **33 kexts** ont une taille de `__TEXT_EXEC.__text` ou un nombre de fonctions qui change
  (`kexts_text_or_funcs_changed.txt`). Beaucoup de kexts « changent » uniquement par décalage
  d'offsets de données ou de chemins de build (bruit).
- Principales variations de taille de code (hors baseband) :

| Entrée | Fonctions 27.3 → 27.4b1 | `__text` (o) | Δ texte | Cstrings |
| --- | --- | --- | --- | --- |
| `com.apple.kernel` | 20 965 → 21 174 | 9 053 068 → 9 133 532 | **+80 464** | +516 / −209 (brut) |
| `com.apple.iokit.IOAccessoryManager` | 5 019 → 4 958 | 951 428 → 945 364 | −6 064 | +21 / −28 |
| `com.apple.driver.AppleAVE2` | 2 998 → 3 008 | 1 918 712 → 1 924 360 | +5 648 | +26 / −3 |
| `com.apple.iokit.IOHIDFamily` | 2 809 → 2 811 | 509 872 → 510 548 | +676 | 0 / 0 |
| `com.apple.filesystems.apfs` | 2 402 → 2 403 | 1 393 068 → 1 393 168 | +100 | +8 / −7 |
| `com.apple.kext.CoreTrust` | 139 → 139 | 44 756 → 44 912 | +156 | 0 / 0 |
| `com.apple.driver.AppleMobileFileIntegrity` | 921 → 923 | 174 136 → 174 264 | +128 | +6 / −5 |
| `com.apple.driver.AppleSEPManager` | 2 550 → 2 551 | 282 512 → 282 608 | +96 | +32 / −30 |
| `com.apple.driver.AppleUSBDeviceNCM` | 222 → 224 | 36 984 → 37 292 | +308 | +2 / 0 |
| `com.apple.iokit.IOSCSIBlockCommandsDevice` | 303 → 306 | 54 604 → 54 492 | −112 | 0 / 0 |
| `com.apple.security.sandbox` | 661 → 661 | inchangé | 0 | 0 / 0 (mais `__TEXT.__const` **+8 208 o**) |
| `com.apple.driver.AppleBasebandPCI` | 2 233 → 2 408 | 286 884 → 561 420 | +274 536 | +959 / −5 |
| `com.apple.driver.AppleBasebandPCIMAVControl` | 1 077 → 1 098 | 163 744 → 340 400 | +176 656 | +560 / −1 |
| `com.apple.driver.AppleBasebandPCIMAVPDP` | 391 → 399 | 50 592 → 156 928 | +106 336 | +321 / −5 |

- `com.apple.kernel` gagne aussi une section **`__KDP.__text` de 1 176 o** (nouveau segment
  `__KDP`), `__BOOTDATA.__init` 80 048 → 96 432 o, `__TEXT.__cstring` +14 793 o.
- Les trois kexts baseband (AppleBasebandPCI/MAVControl/MAVPDP) doublent presque leur code
  (+275 fonctions, +457 Ko de `__text`, ~1 840 cstrings) : gros changement de protocole/charge
  baseband, hors cible prioritaire (pas de lien évident avec une évasion A15).

---

## 2. Méthode de diff fonction par fonction (reproductible)

1. **Fonctions** : `LC_FUNCTION_STARTS` de chaque entrée fileset. Point important vérifié : les
   deltas ULEB128 sont relatifs à l'adresse de `__TEXT` de l'entrée (et non `__TEXT_EXEC`) ;
   validé contre `ipsw macho info -t com.apple.kernel -f` (premier start = vmaddr de
   `__TEXT_EXEC`). 20 965 fonctions pour le noyau en 27.3.
2. **Normalisation des instructions** (AArch64, 32 bits) :
   - *stricte* : neutralise les immediats PC-relatifs (B/BL, B.cond, CBZ/CBNZ, TBZ/TBNZ,
     ADR/ADRP, LDR littéral) ;
   - *lâche* : + neutralise les offsets de données liés à la mise en page (LDR/STR imm12,
     LDUR/STUR imm9, ADD/SUB imm12) → 20 215 / 20 965 fonctions du noyau identiques ;
   - *cœur* (`core_diff.py`) : + neutralise MOVZ/MOVK/MOVN imm16 → élimine les changements de
     numéros de ligne d'assert qui touchaient 654 fonctions « 1 à 5 instructions ».
3. **Alignement** : `difflib.SequenceMatcher` sur les hashes de fonctions normalisées.
   Résultat pour le noyau : **20 215 inchangées, 108 fonctions existantes modifiées logiquement,
   210 nouvelles, 1 supprimée** (total 21 174).
4. **Chaînes référencées** : décodage ADRP+ADD/ADR → adresses des sections `__cstring` /
   `__os_log`, pour l'ancienne et la nouvelle version de chaque fonction, puis différence.
5. **Désassemblage ciblé** : `ipsw macho disass <kernelcache> -t <entrée> --vaddr <a> --count N`
   via `disdiff.py` (fichiers `disdiff/`).

**Limites** : (a) les noms de fonctions sont devinés par les chaînes ; (b) la normalisation peut
masquer un changement de constante isolé (ex. une borne modifiée dans un CMP, déjà masqué en
« lâche ») ; (c) l'alignement par blocs peut décaler les paires quand une fonction est insérée
au milieu d'un bloc (cas APFS corrigé à la main) ; (d) aucune preuve de déclenchement.

Tableau par entrée : `core_summary.tsv`. Résultats bruts : `funcdiff/`, `triage/`, `core/`.

| Entrée | Fonctions | Inchangées (lâche) | Modifiées (cœur) | Nouvelles | Supprimées |
| --- | --- | --- | --- | --- | --- |
| `com.apple.kernel` | 20 965 → 21 174 | 20 215 | **108** | 210 | 1 |
| `com.apple.iokit.IOAccessoryManager` | 5 019 → 4 958 | 4 851 | 45 | 17 | 78 |
| `com.apple.iokit.IOHIDFamily` | 2 809 → 2 811 | 2 777 | **26** | 8 | 6 |
| `com.apple.iokit.IONVMeFamily` | 3 556 → 3 560 | 3 539 | 13 | 5 | 1 |
| `com.apple.driver.AppleSEPManager` | 2 550 → 2 551 | 2 485 | 10 | 6 | 5 |
| `com.apple.kext.CoreTrust` | 139 → 139 | 123 | **16** | 0 | 0 |
| `com.apple.filesystems.apfs` | 2 402 → 2 403 | 2 375 | 6 | 1 | 0 |
| `com.apple.driver.AppleMobileFileIntegrity` | 921 → 923 | 909 | 3 | 2 | 0 |
| `com.apple.driver.ApplePearlSEPDriver` | 755 → 756 | 594 | 4 | 1 | 0 |
| `com.apple.security.sandbox` | 661 → 661 | 658 | **0** | 0 | 0 |
| `com.apple.driver.RTBuddy` | 2 457 → 2 460 | 2 455 | 2 | 3 | 0 |
| `com.apple.driver.AppleUSBDeviceNCM` | 222 → 224 | 215 | 2 | 6 | 4 |
| `com.apple.iokit.IOSCSIBlockCommandsDevice` | 303 → 306 | 298 | 3 | 5 | 2 |

---

## 3. Candidats classés (correctifs probables après 27.3)

### C1 — IOHIDFamily : deux contrôles de bornes dans le parsing des rapports HID — **confiance ÉLEVÉE**

| | 27.3 | 27.4b1 | Δ |
| --- | --- | --- | --- |
| Fonction A | `0xfffffff009a487c0` (380 o) | `0xfffffff009aeba24` (464 o) | +84 o, 65 insns (cœur) |
| Fonction B | `0xfffffff009a46cbc` (512 o) | `0xfffffff009ae9e8c` (624 o) | +112 o, 66 insns (cœur) |

- **A** : nouvelles chaînes `readReportBits out of bounds start:%u bits:%u srcBits:%u`. Le
  désassemblage (`disdiff/iohid_readreport.*`) montre, en tête de fonction, un contrôle ajouté :
  `adds w8, w4, w3 ; b.hs erreur` (débordement de `start + bits`) puis `cmp w8, w23 ; b.hi erreur`
  (`start + bits > srcBits`), avant d'exécuter le corps d'origine. En 27.3, aucun de ces contrôles
  n'existe.
- **B** : nouvelle chaîne `Range element %u report extent overflows` ; le chemin d'erreur est
  ajouté (`disdiff/iohid_range.*`), à l'endroit où sont calculées les extents d'éléments de
  rapport.
- **Hypothèse d'exploitabilité** : lecture/écriture hors bornes lors du parsing d'un rapport HID
  (descripteur ou rapport) en 27.3. Déclencheur à confirmer : périphérique HID externe
  (Bluetooth/USB) ou HID virtuel accessible depuis le bac à sable ? À vérifier. IOHIDFamily est
  aussi utilisé par les événements tactiles/claviers virtuels ; une app sandboxée a-t-elle accès
  à un chemin `IOHIDLib` user client ? **Non démontré ici.**

### C2 — AppleSEPManager : contrôle de taille des données OOL (out-of-line) — **confiance ÉLEVÉE**

- `0xfffffff0091db9e4` (1 120 o) → `0xfffffff00927fe1c` (1 152 o), 65 insns (cœur).
- Ajout de deux chemins d'erreur (`disdiff/sep_ool.diff.txt`) :
  - si des données OOL sont annoncées (`ldurh w2, [x21, #0x3]`) alors que la taille du tampon de
    réception (plafonnée à `min(taille, 0x8000)`) est **inférieure** à la longueur annoncée :
    erreur `0xe0002c2` + `AppleSEP:WARNING: received OOL data of length %d but receive buffer only accommodates %zu` ;
  - si des données OOL sont annoncées sans tampon de réception :
    `... but no receive buffer provided` + même code d'erreur.
- En 27.3, le code lisait/écrivait directement selon la longueur OOL sans cette comparaison
  (`disdiff/sep_ool.old.txt`).
- **Hypothèse** : écriture hors bornes dans le tampon fourni par l'appelant, lors de la réception
  d'une réponse SEP avec données OOL. Déclencheur : client utilisateur d'AppleSEPManager (quels
  entitlements ? à vérifier) ou réponse SEP malformée. Connexe : `AppleSEPXART` (5 fonctions
  modifiées, vérifications de buffers OOL dans `_initOOLBuffers`/`_xmsgSendLocked`).

### C3 — Noyau : contrôles de longueur IP / UDP / DHCP / ND6 dans la pile réseau — **confiance ÉLEVÉE sur le code, MOYENNE sur l'atteignabilité**

- **Noyau, DHCP** : `0xfffffff00a4a4000` (624 o) → `0xfffffff00a5564ac` (732 o), 31 insns (cœur).
  Chaîne référencée : `dhcp_context_init`. Nouvelle chaîne :
  `%s: truncated DHCP packet, UDP length %u < %zu` ; nouveau test
  `cmp w9, #0xf3 ; b.hi ...` (cf. `disdiff/kernel_dhcp.diff.txt`). En 27.3 : pas de contrôle
  `longueur UDP < en-tête` (le code lisait l'option DHCP directement).
  *Hypothèse* : lecture hors bornes en analysant une réponse DHCP tronquée (serveur DHCP
  malveillant / réseau local). Atteignable depuis une app ? Pas directement (réponse DHCP reçue
  par la pile noyau) ; peut être utile pour un scénario réseau local.
- **Noyau, IPv6 ND6** : `0xfffffff00a4a03a0` (4 360 o) → `0xfffffff00a5527c0` (4 500 o), 79 insns.
  Chaînes 27.3 : `valid ND6 NS/NA option`, `failed to pullup icmp6...` (traitement ICMPv6/ND6).
  Ajout de `%s: IP total length %u < header length %u` avec `subs w3, w8, w23 ; b.hs ...`
  (`disdiff/kernel_nd6.diff.txt`). *Hypothèse* : paquet IPv6/ICMPv6 malformé avec longueur totale
  < longueur d'en-tête → lecture hors bornes. Déclencheur réseau local (paquet ICMPv6/ND6) ;
  atteignable depuis le bac à sable si l'app peut envoyer de l'ICMPv6 brut (à vérifier).
- **Noyau, bridge MAC-NAT** : `0xfffffff00a4a8758` (3 168 o) → `0xfffffff00a55ac70` (3 168 o),
  326 insns. Chaînes : `bridge_mac_nat_ip_input`, `bridge_mac_nat_ip_output`, `MAC-NAT DHCP XID`.
  Même contrôle `IP total length < header length` ajouté aux deux chemins
  (`disdiff/kernel_bridge.diff.txt`). *Hypothèse* : même bug dans `if_bridge` (interface pont, par
  ex. partage de connexion) ; atteignabilité via une app à confirmer.

### C4 — Noyau : PF_KEY restreint par entitlement `com.apple.private.network.pfkey` — **confiance ÉLEVÉE (code), exploitation inconnue**

- `0xfffffff00a729358` (284 o) → `0xfffffff00a7db95c` (336 o), 34 insns (cœur).
- Nouveau chemin (`disdiff/kernel_pfkey.diff.txt`) : test d'un flag (`ldrh w8, [x0, #0x16] ;
  tbnz w8, #7`), puis récupération du processus courant et appel via `blraa` du pointeur
  `__DATA_CONST.__const +0x1c8` avec la chaîne `com.apple.private.network.pfkey` ; si le contrôle
  échoue, la fonction renvoie 1 (erreur).
- **Lecture** : en 27.4b1, l'accès PF_KEY (sockets de gestion de clés IPsec) exige l'entitlement
  `com.apple.private.network.pfkey` ; en 27.3, ce contrôle n'existe pas dans cette fonction.
  Ce n'est pas un correctif mémoire, mais **une surface auparavant accessible (sous réserve du
  bac à sable) qui est restreinte**. Piste : auditer le code PF_KEY de 27.3 (domaine de sockets
  `PF_KEY`, `SPDADD`/`SADB_*`) si une app sandboxée peut ouvrir ce domaine.

### C5 — AMFI : nouvelle mise à mort `execve` des binaires « not signed as a main binary » — **confiance ÉLEVÉE, pas un N-day utile**

- `0xfffffff008efd9c4` (1 688 o) → `0xfffffff008fa1d30` (1 764 o), 49 insns (cœur) ; nouvelle
  chaîne `AMFI: hook..execve() killing %s (pid %u): '%s' is not signed as a main binary.`
  (`disdiff/amfi_execve.diff.txt` : nouveaux appels à 3 stubs puis branche vers le log).
- 2 nouvelles petites fonctions : `0xfffffff008f9e6a0` (52 o) et `0xfffffff008f9e6d4` (88 o) —
  lisent un blob de signature (`bl __stub_fffffff00a7f8258`), un champ 32 bits à `+0x8`
  (byte-swap, `>> 10`), comparent à `0x80` / `0x81` et testent `byte[+0x57] & 1`.
- 1 autre fonction modifiée (`0xfffffff008f020c8`, 604 → 584 o) contient déjà en 27.3 la chaîne
  `AMFI: constraint violation %s has entitlements but is not a main binary`.
- **Lecture** : 27.4b1 **renforce** l'exigence « main binary » (probablement `CS_EXECSEG_MAIN_BINARY`,
  cf. notes de version 27.4b1). C'est une fermeture, pas une faille exploitable. Pour la piste
  bonus « TrollStore 27 » : le contrôle existait déjà partiellement en 27.3 ; **aucun contournement
  ici**.

### C6 — APFS : nouveau helper B-tree de 100 o (`btree_level_count`) + 6 fonctions modifiées — **confiance MOYENNE**

- Nouvelle fonction `0xfffffff00a1b1f08` (100 o) : chaînes référencées `btree_level_count` et
  `index` (chaîne 27.3 `btree_level_count` absente de `__cstring`, ajoutée en 27.4b1).
- 6 fonctions modifiées, dont :
  `0xfffffff00a0fc480` (1 568 → 1 548 o, 172 insns), `0xfffffff00a103f84` (2 088 → 2 108 o,
  32 insns), `0xfffffff00a110540` (1 620 → 1 608 o, 158 insns) ; contextes : parcours de nœuds
  B-tree, « BT node sanity check failed », « more levels than expected », « error getting index ».
- **Hypothèse** : durcissement du parcours B-tree (niveau/index, comptage de niveaux) face à un
  système de fichiers corrompu. Atteignable depuis une app ? Faible (il faut un volume/arbre
  malformé ; une app ne contrôle pas les nœuds APFS).

### C7 — Noyau VFS : entitlement `com.apple.private.security.file-unencrypt-access` ajouté dans `vn_open_auth_retry` — **confiance ÉLEVÉE (code), sémantique à confirmer**

- `0xfffffff00a469d44` (3 032 o) → `0xfffffff00a51c0d4` (3 108 o), 384 insns (cœur).
  Chaînes 27.3 : `vfs_vnops.c`, `vn_open_auth_retry`, `VNOP_OPEN`, `com.apple.ResourceFork`.
- Nouveau chemin (`disdiff/kernel_vfs.diff.txt`) : si le processus courant n'est pas autorisé,
  appel `blraa` avec `com.apple.private.security.file-unencrypt-access` ; retourne une erreur
  (`w27 = 0x16` / `w25 = 1`) selon le résultat.
- **Lecture** : 27.4b1 restreint un chemin d'ouverture de fichiers (déchiffrement à la volée ?
  accès aux fichiers protégés ?) aux processus portant cet entitlement. Pas un bug mémoire
  identifié ; possible contournement de protection en 27.3 à étudier (accès à des fichiers
  chiffrés sans entitlement ?). **Hypothèse à vérifier.**

### C8 — IONVMeFamily : interface debug `CORE_DEBUG_EXPORT_STATS` et compteurs de sanitisation — **confiance MOYENNE**

- `0xfffffff009b20a20` (660 → 872 o, 87 insns) : ajout de `CORE_DEBUG_EXPORT_STATS invalid size %u`
  et `virtual IOReturn AppleANS2NVMeController::GetSanitizeCounters()`.
- `0xfffffff009b20cb4` (532 → 580 o, 16 insns) : `ParseSanitizeCounters(uint8_t *, uint32_t)`
  (signature changée : ajout d'une taille) + `ParseSanitizeCounters: no sanitize counters found`.
- Plusieurs petites fonctions autour de `CORE_DEBUG_EXPORT_STATS` modifiées. C'est une interface
  de debug NVMe (accès utilisateur probablement privilégié/entitlement) ; contrôle de taille
  ajouté → correctif possible mais pertinence jailbreak faible.

### C9 — CoreTrust : 16 fonctions modifiées, aucune chaîne changée — **confiance FAIBLE pour un correctif de sécurité**

- 16 fonctions sur 139 modifiées (123 inchangées) ; aucune chaîne C ajoutée/supprimée.
- Motif (`disdiff/coretrust_a.*`) : une petite fonction (76 → 88 o) initialise un cadre plus grand
  et ajoute `str xzr, [sp, #0x20]`, `mov w8, #2`, `str w8, [sp, #0x18]` avant un `bl` (probable
  nouveau champ de structure = 2 / variante d'appel). D'autres fonctions grandissent de +8 à
  +20 o ; `disdiff/coretrust_b.*` montre surtout des changements de stubs/GOT (adresses).
- **Lecture** : changement de comportement limité (quelques champs/options), pas de trace de
  correctif mémoire. L'hypothèse « changement lié à AIA / caIssuers (notes 27.4b1) » n'est ni
  confirmée ni infirmée ici. **Ne pas compter dessus comme N-day sans analyse Ghidra.**

### C10 — `com.apple.security.sandbox` : profils modifiés (+8 208 o dans `__TEXT.__const`), 0 fonction modifiée

- 661 fonctions, 658 inchangées (3 seulement changent par constantes/offsets), `__text` identique.
- `__TEXT.__const` : 2 054 537 → 2 062 745 o (+8 208). Aucune chaîne `__cstring` changée.
  Le bloc contient très probablement les règles compilées du bac à sable (opérations, filtres).
- **À faire** : extraire et differ les chaînes/règles de cette section (hors périmètre de ce
  diff) pour voir si des règles ont été **ajoutées** (nouvelles restrictions) ou **retirées**
  (assouplissements) ; un retrait pourrait être une piste pour le contournement du bac à sable.

---

## 4. Autres fonctions modifiées à examiner (plus basse priorité)

- **RTBuddy** : `0xfffffff009fb3834` (1 448 → 1 884 o, 243 insns) — nouvelles chaînes
  `RTBuddy: metric dimension dropped: source %u label_offset 0x%x dimension %u: invalid code value 0x%x`,
  `count < kMaxDimensions`, `index` → contrôle de bornes dans un parseur de métriques (télémétrie).
- **AppleUSBDeviceNCM** : `0xfffffff0094b1254` (1 428 → 1 716 o, 310 insns) —
  `kIOUSBDeviceInterfaceMessageTypeWasSuspended`, `ncm-down-usb-suspend` (gestion de suspension
  USB NCM) ; 6 nouvelles fonctions, 4 supprimées.
- **Noyau, divers** (fonctions modifiées sans nouvelle chaîne, nom déduit des chaînes 27.3) :
  - `0xfffffff00a46f0c8` (944 → 980 o, 69 insns) — `com.apple.ResourceFork` : un appel passe
    `w2` de `0` à `4` (`disdiff/kernel_resourcefork.diff.txt`) ; sémantique à déterminer.
  - `0xfffffff00a391dfc` (4 380 → 4 376 o, 43 insns) — `fixupCachePageAuth64` / `fixup_page`
    (`unknown pointer_format`, `Range not found for offset`) : fixups de pages noyau.
  - `0xfffffff00a795130` (1 160 → 1 136 o, 36 insns) — `proc_signstart` / `kern_sig.c`.
  - `0xfffffff00a732f24` (3 664 → 3 744 o, 20 insns) — `set_bsdtask_info` / `proc_set_task`.
  - `0xfffffff00a4f19d4` (2 948 → 2 968 o, 9 insns) — `sin_get_ifscope` / `rt_setgate` /
    `bad sockaddr_in` (routing sockets).
  - `0xfffffff00a79e9b0` (1 416 → 1 392 o, 9 insns) — `com.apple.private.write-kr-experiment-factors`.
  - Sous-système VM : `vm_fault_copy`, `vm_object_copy_slowly`, `vm_object_update`,
    `vm_object_iopl_request`, `vm_map`… (4 à 58 insns modifiées) — une partie est liée au nouveau
    coredump (`vm_map_traverse`), le reste à vérifier.
  - 12 fonctions avec un seul ajout de 4 o (ex. `0xfffffff00a4aecb0`, `0xfffffff00a516f1c`) :
    décalages de variables globales / argument `mov w1, #1` ajouté ; pas de signal fort.
- **IOAccessoryManager** : 45 fonctions modifiées, 17 nouvelles, **78 supprimées**, −6 064 o de
  texte, cstrings +21/−28 (surtout chemins de build) → refonte/retrait de code (gestion
  accessoires USB/Lightning) ; à diffuser seulement si une piste accessoire est retenue.
- **ApplePearlSEPDriver** (4 modifiées, 1 nouvelle : « Replay configuration mask »),
  **AppleImage4** (0 fonction modifiée, seules chaînes de version),
  **AppleLockdownMode** (0 fonction modifiée), **IOSCSIBlockCommandsDevice** (3 modifiées,
  contexte SCSI), **AppleAVE2** (+10 fonctions, encodeur vidéo), **AppleHapticsSupportLEAP**,
  **IOMobileGraphicsFamily-DCP** (affichage), **AppleM2ScalerCSCDriver** : faible priorité sauf
  preuve contraire.
- Les cstrings baseband (`AppleBasebandPCI*`, +~1 840 chaînes) n'ont pas été dépouillées.

---

## 5. Le gros ajout de 27.4b1 : coredump noyau / KDP (nouvelle surface, pas un N-day)

- `com.apple.kernel` : **210 nouvelles fonctions**, dont ~199 fonctions dans des blocs « insert »
  (le plus gros : 107 fonctions d'un coup) ; `__KDP.__text` (1 176 o) nouveau ; +80 Ko de code ;
  `__TEXT.__cstring` : +305 chaînes significatives, dont la grande majorité concerne
  `coredump`, `kdp`, `panic`, `IOPolledFile*`, `apple_encrypted_archive`, `handshake`, etc.
- Nouveau kext `com.apple.kec.AppleEncryptedArchive` (22 fonctions) : écriture de coredumps
  chiffrés (`AEA panic triage`, `AEA_AMK`).
- Nouvelles chaînes d'entitlements dans le noyau : `com.apple.private.enable-coredump-on-panic-seed-privacy-approved`
  (fonction `0xfffffff00a7644b4`, 4 260 → 4 300 o, 12 insns), `hwm_user_cores` (task_init,
  `0xfffffff00a2b06e0`), `com.apple.private.network.pfkey` (C4),
  `com.apple.private.security.file-unencrypt-access` (C7).
- **Lecture** : 27.4b1 introduit une fonctionnalité de coredump noyau (probablement liée aux
  crashs chiffrés / `panicd`). C'est une surface d'attaque **nouvelle en 27.4b1**, donc inutile
  pour attaquer 27.3 ; à surveiller si l'on veut comprendre les protections futures. La fonction
  `0xfffffff00a25fffc` (panic) mentionne aussi `skipping local kernel core because the SPTM is in
  INTERRUPTED state`.

---

## 6. Classement final (pour la suite)

| Rang | Candidat | Type | Confiance que le code a changé | Intérêt N-day 27.3 | Priorité d'analyse |
| --- | --- | --- | --- | --- | --- |
| 1 | **C1 IOHIDFamily** (2 contrôles de bornes rapports HID) | correctif OOB probable | ÉLEVÉE | ÉLEVÉ si atteignable depuis le sandbox | **1** |
| 2 | **C2 AppleSEPManager** (taille OOL vs tampon) | correctif OOB probable | ÉLEVÉE | ÉLEVÉ si client SEP accessible | **2** |
| 3 | **C3 Noyau réseau** (DHCP, ND6, bridge) | contrôles de longueur ajoutés | ÉLEVÉE | MOYEN (réseau local / bridge) | 3 |
| 4 | **C4 PF_KEY** (entitlement ajouté) | restriction d'accès | ÉLEVÉE | À évaluer (surface PF_KEY en 27.3) | 4 |
| 5 | **C7 VFS file-unencrypt-access** | restriction d'accès | ÉLEVÉE | À évaluer | 5 |
| 6 | **C6 APFS B-tree** | durcissement probable | MOYENNE | FAIBLE (volume malformé) | 6 |
| 7 | **C8 IONVMeFamily** | contrôle de taille (debug) | MOYENNE | FAIBLE | 7 |
| 8 | **C10 sandbox** (profils `__const`) | données de règles | ÉLEVÉE (données) | À déterminer (règles ajoutées/retirées) | 8 |
| 9 | **C9 CoreTrust** | changement mineur | FAIBLE (pour un correctif) | FAIBLE | 9 |
| 10 | **C5 AMFI** (main binary) | durcissement | ÉLEVÉE | NUL pour l'exploit ; info pour TrollStore 27 | — |
| — | Coredump/KDP + `AppleEncryptedArchive` | nouvelle fonctionnalité | ÉLEVÉE | NUL sur 27.3 (absent) | — |

---

## 7. Prochaines étapes concrètes

1. **C1/IOHIDFamily** : identifier l'appelant de `readReportBits` et de la fonction « Range
   element » en 27.3 (xréfs depuis les fonctions voisines), vérifier si un user client
   `IOHIDFamily`/`IOHIDLib` est accessible dans le bac à sable, puis chercher un chemin
   (clavier/tactile virtuel, accessoire Bluetooth) pour fournir un rapport/extent malformé.
2. **C2/AppleSEPManager** : identifier le user client (entitlements requis), vérifier la
   structure `xart_buffer_config` / OOL ; comparer avec `AppleSEPXART`.
3. **C3** : déterminer depuis le sandbox si une app peut envoyer de l'ICMPv6 ND6 ou rejoindre un
   bridge ; sinon classer comme bug réseau (utile pour un scénario avec l'aide de l'utilisateur
   ou une app réseau privilégiée).
4. **C10** : extraire la section `__TEXT.__const` de `com.apple.security.sandbox` 27.3 et 27.4b1
   et differ les règles (chaînes, structures) — peut concerner directement l'évasion de bac à
   sable.
5. **C9 CoreTrust** : diff Ghidra des 16 fonctions (ou au moins des fonctions non-stub) pour
   confirmer/infirmer l'hypothèse AIA ; pas prioritaire.
6. **27.4 bêta 2** : dès sa sortie, relancer `parse_fileset.py` + `sections_diff.py` +
   `core_diff.py` pour voir si ces correctifs sont raffinés ou complétés (et repérer d'autres
   N-days).
7. Aucun test sur iPhone n'est proposé dans ce rapport : les candidats C1/C2 nécessitent d'abord
   une analyse de reachability depuis une app sandboxée.

---

## 8. Fichiers produits dans ce dossier

| Fichier | Contenu |
| --- | --- |
| `parse_fileset.py` | parseur fileset (entrées, segments, sections, `LC_FUNCTION_STARTS`, hashes, cstrings) |
| `entries_diff.tsv`, `entries_old.json`, `entries_new.json`, `strings_diff.json`, `parse_fileset.log` | première passe (brute, bruitée : offsets/fixups) |
| `sections_diff.py`, `sections_diff.json`, `sections_diff.log`, `cstring_diff.json`, `cstring_diff_filtered.txt` | diff par section et chaînes `__cstring` propres (bruit de build filtré) |
| `kexts_text_or_funcs_changed.txt` | 33 kexts avec changement de taille de `__text` ou de nombre de fonctions |
| `kexts_data_changes.txt` | variations notables de `__const`/`__cstring`/`__os_log`/`__KDP` |
| `funcdiff.py`, `funcdiff/` | diff fonction par fonction (normalisation stricte + lâche) pour 13 entrées + noyau |
| `triage.py`, `triage/` | fonctions modifiées/nouvelles + chaînes référencées (ADRP+ADD/ADR) |
| `core_diff.py`, `core/` | passe finale « cœur » (ignore les constantes de ligne d'assert) ; `core_summary.tsv` |
| `disdiff.py`, `disdiff/` | désassemblages/diffs ciblés (`ipsw macho disass`), p. ex. `kernel_dhcp`, `kernel_nd6`, `kernel_bridge`, `kernel_pfkey`, `kernel_vfs`, `iohid_readreport`, `iohid_range`, `amfi_execve`, `sep_ool`, `coretrust_a/b` |

**Commande de reproduction** (depuis `Nobreak/agents/kernel-274-diff/`) :

```sh
O=../../../lab/13pro/27.3-24C69/kernelcache.bin
N=../../../lab/13pro/27.4b1-24D5036h/kernelcache.bin
python3 parse_fileset.py "$O" "$N" .
python3 sections_diff.py "$O" "$N" .
python3 funcdiff.py "$O" "$N" com.apple.kernel funcdiff
python3 triage.py   "$O" "$N" com.apple.kernel funcdiff triage
python3 core_diff.py "$O" "$N" com.apple.kernel funcdiff triage core
python3 disdiff.py com.apple.kernel 0xfffffff00a4a03a0 4360 0xfffffff00a5527c0 4500 disdiff/kernel_nd6
```
