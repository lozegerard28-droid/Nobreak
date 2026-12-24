# beta1v2-diff — iOS 27.4 bêta 1 v2 (24D5036l) vs 24D5036h et 27.3 : aucun changement de code

Sous-agent « beta1v2-diff », 2026-12-24. Périmètre : `Nobreak/agents/beta1v2-diff/` + scratch
`/tmp/beta1v2-diff/`. Aucun autre fichier du dépôt modifié, aucun commit/push, aucun test
appareil (directive humaine COM.md `d367d03` : statique seulement).

**Statut : statique (fichiers officiels Apple lus par HTTP range).**

---

## 0. Résumé

| Question | Réponse | Statut |
| --- | --- | --- |
| `24D5036l` (bêta 1 v2, 22/12) diffère-t-elle de `24D5036h` (bêta 1 v1, 15/12) côté noyau/kexts ? | **Non pour le code** : kernelcache de même taille (68 419 584 o), 252 entrées identiques ; **seuls 882 octets diffèrent** : 16 o d'UUID Mach-O + 866 o dans `KERNEL:__PRELINK_INFO` (jeton `BuildRoots` + 22 hashes base64 de build). **0 entrée avec section changée, 0 octet de `__TEXT` changé.** | **Fait** |
| SPTM / TXM / CoreTrust / AMFI / IOHIDFamily / sandbox / SEPManager changés ? | **Non** : im4p et macho SPTM/TXM **identiques** à `24D5036h` (sha256 égaux) ; hashes texte des entrées identiques à `24D5036h` (et différents de 27.3, comme déjà établi par `agents/kernel-274-diff`). | **Fait** |
| La v2 contient-elle les correctifs 27.3.1 (MobileBackup / CVE-2026-145459, boringssl, WebKit) ? | **Non vérifiable depuis l'IPSW par range HTTP** : `backupd`/`BackupAgent2`/WebKit ne sont pas dans le kernelcache ; ils sont dans les DMG (dont rootfs 8,59 Go `.dmg.aea` et un `.dmg.aea` de 2,48 Go) non téléchargés. Côté noyau/SPTM/TXM/CoreTrust/AMFI/sandbox : 27.3.1 n'apportait de toute façon aucun changement (27.3.1 = 27.3 pour ces composants), donc **aucun correctif 27.3.1 à trouver là**. | **Limite** |
| La v2 révèle-t-elle un N-day pour 27.3 ? | **Non** : elle est identique à `24D5036h` pour tout le code ; les candidats N-day de 27.3 restent ceux du diff `27.3 → 24D5036h` (`agents/kernel-274-diff/RAPPORT.md`), applicables à l'identique à la v2. | **Fait** |

**Conclusion** : la révision `24D5036l` est une reconstruction de `24D5036h` sans changement de
code (UUID + informations de build seulement). Elle n'apporte **aucun N-day ni correctif
exploitable** pour notre cible ; la source N-day noyau reste le diff 27.3 → 27.4 bêta 1
(`24D5036h` = `24D5036l`). Prochaine échéance : 27.4 bêta 2 (attendue en janvier 2027).

---

## 1. Ce qui a été téléchargé (IPSW officiel iPhone14,2, 24D5036l)

- URL (via ipsw.dev, page build `24D5036l`) :
  `https://updates.cdn-apple.com/2026WinterSeed/262ccad9-7c06-416e-8d7f-89c2501b9a4e/iPhone14,2_27.4_24D5036l_Restore.ipsw`
  (11,68 Go ; SHA-256 de l'IPSW annoncé par ipsw.dev : `28ecd2f8…de6a41`, non revérifié —
  seul un accès par range HTTP a été fait).
- Membres lus à distance (`fetch_v2.py`, `RemoteZip`) :
  `Firmware/sptm.t8110.release.im4p`, `Firmware/txm.iphoneos.release.im4p`,
  `kernelcache.release.iphone14` (~21,5 Mo) ; `SystemVersion.plist` (492 o) ; liste des membres.

| Fichier extrait (scratch) | Taille | SHA-256 |
| --- | ---: | --- |
| `kernelcache.release.iphone14` | 21 549 409 o | `25827733be45a8aae0fd8e987192a164cf305a76a4d6525cd9b5b62d029901c8` |
| `sptm.t8110.release.im4p` | 203 264 o | `3666365bfb68a68b9cebff5838bdc6ab43fa4b254d992a20a6ea1535033f0996` |
| `txm.iphoneos.release.im4p` | 224 456 o | `5fda7a317cca20f4ca7da184c6779ce39215c0c61d05663ae0979b12f76d1deb` |
| `kernelcache.bin` (décompressé LZFSE) | 68 419 584 o | `4df520a9d0f32a378d5747c8329c11273b899f8ee0b3b29eccf25dcb9a335831` |
| `sptm.macho` | 1 212 448 o | `9c8f7af5b6094545117733eda4b025e1cf3a5b92d7afbf38662365f5e3eadaf9` |
| `txm.macho` | 557 088 o | `6f5d512c777e347d39a0bfe9d1d19cd377358f0db86ec4e7b286602a72c53866` |

`SystemVersion.plist` : `ProductVersion=27.4`, `ProductBuildVersion=24D5036l`,
`BuildID=83966D94-FA9B-11F1-9EFA-13B35D5A4302`. `RestoreVersion.plist` : `IsSeed=true`,
`RestoreLongVersion=24.4.36.5.12` (`RestoreVersion=24.4.36.5.12`).

Référence `24D5036h` (comparée, déjà dans `/tmp/hid-sep-reach/fw/` de la vague précédente) :
kernelcache.release.iphone14 `abccebded5ee360a4bba7be42774891636b99ba0065013a90845c5af71426e74`
(21 549 406 o), kernelcache.bin `022b8ad343327cedd5a068e751aa848af4f372be6c80bd9ba02bae8a47728d78`
(68 419 584 o). Référence 27.3 : `/tmp/hid-sep-reach/fw/27.3-24C69/kernelcache.bin`
(`e0572d25…d3f428`, 67 633 152 o).

---

## 2. Diff `24D5036h → 24D5036l` : métadonnées seulement

`python3 agents/beta1v2-diff/map_diff.py <h>/kernelcache.bin <l>/kernelcache.bin`
(sortie : `out_map_h_vs_l.txt`) :

```text
tailles fichier : old=68419584 new=68419584
runs=47 octets=882
UUID top old=ccc410a3129b098a39e1c86700232b55 new=030fc8078c2b80dda7df99f00edc2c03
entrées old=252 new=252
only old: []
only new: []
Runs par région :
  KERNEL:__TEXT          octets=16   runs_zone=0x28..0x37
  KERNEL:__PRELINK_INFO  octets=866  runs_zone=0x3d1b028..0x3dc38cf
Entrées avec section changée : 0
TEXT changé : aucune
```

- Les 16 o de `KERNEL:__TEXT` sont l'`LC_UUID` du Mach-O racine (0x28..0x37).
- Les 866 o restants sont dans `KERNEL:__PRELINK_INFO` (plist de prelink, 690 344 o) :
  - le jeton de build racine `/AppleInternal/Library/BuildRoots/4~CfBPugAh1zlz_…` (h) devient
    `4~CfWnugD8sHgHO9dFFvctTEDSZOVubeGQgUdrEMM` (l) — même longueur, 11 occurrences ;
  - 22 chaînes base64 de 44 caractères (hashes de build roots, ex.
    `YMTvf/qvsbSz2ZG6bZr40469OIzbjhTviyyiIwsVq40=` → `QlqKajGv6TECX5fW0P836EBesv1WCyWlnWHFiVNPPC0=`)
    remplacées par des chaînes de même longueur ;
  - diff de chaînes de la région : 23 seulement dans h, 23 seulement dans l, toutes de cette
    forme (aucune clé/chaîne fonctionnelle).
- **Toutes les 252 entrées du fileset sont identiques** (aucune section changée, UUID d'entrée
  identiques, aucune section `__TEXT*.__text` modifiée) ; les tailles globales sont égales.

---

## 3. Hashes des composants (`hashes.py` → `out_hashes.txt`)

SHA-256 des sections exécutables (`initprot & 4`), tronqué à 16 hex, + taille + nb de fonctions
(`LC_FUNCTION_STARTS`) :

| Entrée | 27.3 (24C69) | 24D5036h | 24D5036l (v2) |
| --- | --- | --- | --- |
| `com.apple.kernel` | `3254f7674dac2af9` · 9 094 096 o · 20 965 f | `05eb345d1bac13a5` · 9 175 720 o · 21 174 f | **identique à h** |
| `com.apple.kext.CoreTrust` | `d8321907373c9347` · 45 300 o · 139 f | `ed68281a2d72ce7d` · 45 472 o · 139 f | **identique à h** |
| `com.apple.driver.AppleMobileFileIntegrity` | `d0b3b4ca8ece3f6c` · 178 472 o · 921 f | `4b77901bed9e6739` · 178 600 o · 923 f | **identique à h** |
| `com.apple.iokit.IOHIDFamily` | `1288c3072a185cca` · 512 640 o · 2 809 f | `5b6dfe054831ada1` · 513 316 o · 2 811 f | **identique à h** |
| `com.apple.security.sandbox` | `4657697722e6126e` · 241 816 o · 661 f | `8ffe4ba4ed71c0ea` · 241 816 o · 661 f | **identique à h** |
| `com.apple.driver.AppleSEPManager` | `7d257bb07ed1ca9d` · 285 360 o · 2 550 f | `2e5bb6085ab277c4` · 285 456 o · 2 551 f | **identique à h** |

SPTM / TXM :

| Composant | 27.3 = 27.3.1 (im4p) | 24D5036h (= 24D5036l) (im4p) | 24D5036l macho décompressé |
| --- | --- | --- | --- |
| SPTM | `8e5b5c45…` (macho `758c2731…`) | `3666365b…` (macho `9c8f7af5…`) | `9c8f7af5…` = h |
| TXM | `aca53981…` (macho `73b6f966…`) | `5fda7a31…` (macho `6f5d512c…`) | `6f5d512c…` = h |

(Tables 27.3/24D5036h : `lab/13pro/SHA256SUMS` et `lab/13pro/README.md`.)

**Conséquence** : `24D5036l` n'apporte aucun changement par rapport à `24D5036h` ; le diff
`27.3 → 27.4b1` de `agents/kernel-274-diff/RAPPORT.md` (noyau : 20 215 inchangées, 108 fonctions
modifiées, 210 nouvelles, 1 supprimée ; IOHIDFamily/SEP/sandbox/CoreTrust/AMFI ; coredump/KDP)
s'applique mot pour mot à la v2. Aucun N-day nouveau.

---

## 4. backupd / MobileBackup / boringssl / WebKit : non vérifié (limite)

- Le kernelcache ne contient que le noyau et les kexts (fileset) ; `backupd`,
  `BackupAgent2`, `MobileBackup`, WebKit sont du userland, hors de portée d'une lecture par
  range HTTP de l'IPSW.
- Membres DMG de l'IPSW 24D5036l (tailles dans le ZIP) :

  | Membre | Taille |
  | --- | ---: |
  | `141-16715-021.dmg.aea` | 8 589 934 592 o (8,59 Go) — image système probable |
  | `141-16335-022.dmg.aea` | 2 483 027 968 o (2,48 Go) |
  | `141-15972-023.dmg` | 245 366 811 o |
  | `141-16790-023.dmg` | 241 172 507 o |
  | `141-15958-023.dmg` | 16 777 216 o |

  Ces images (dont les `.aea` chiffrées) n'ont **pas** été téléchargées/déchiffrées ici.
- Donc : **la présence de `_MBShouldCompactFileAtRelativePath` (correctif MobileBackup 27.3.1)
  dans `24D5036l` n'est pas vérifiée**. L'hypothèse de la presse (« 27.3.1 inclus dans la v2 »)
  reste non confirmée pour MobileBackup/WebKit. Pour le noyau, SPTM, TXM, CoreTrust, AMFI et le
  sandbox, il n'y a rien à vérifier : 27.3.1 = 27.3 et v2 = v1.
- Pour le faire quand même (hors périmètre ici) : télécharger les DMG de l'IPSW 24D5036l,
  extraire `System/Library/PrivateFrameworks/MobileBackup.framework/backupd` (et
  `usr/libexec/BackupAgent2`), comparer à `lab/backupd/backupd-27.3.1-24C101` (sha256
  `52333716…`, cf. `lab/backupd/SHA256SUMS`) et rechercher le symbole/le motif
  `_MBShouldCompactFileAtRelativePath` (helper `0x1001677f4` en 27.3.1, cf.
  `lab/backupd/dis/b31_1677f4.txt`).

---

## 5. Limites / non fait

- Pas de diff fonction par fonction `27.3 vs 24D5036l` refait : inutile, les 252 entrées de
  `24D5036l` sont identiques à `24D5036h` (vérifié section par section) et le diff
  `27.3 vs 24D5036h` existe déjà (`agents/kernel-274-diff/`).
- Les fichiers téléchargés restent dans `/tmp/beta1v2-diff/fw/27.4b1v2-24D5036l/` (non
  versionnés ; hashes dans `out_sha256.txt`).
- L'IPSW complet n'a pas été téléchargé (11,68 Go) ; le SHA-256 de l'IPSW (ipsw.dev) n'a pas été
  revérifié localement (seuls les 3 membres lus ont été hachés).
- Aucun test appareil (directive 24/12).

---

## 6. Repro

```sh
# 1. télécharger les 3 composants 24D5036l (≈22 Mo par range HTTP ; venv avec remotezip+lzfse)
/tmp/sandbox-diff/venv/bin/python agents/beta1v2-diff/fetch_v2.py      # -> /tmp/beta1v2-diff/fw/27.4b1v2-24D5036l/
# 2. décompresser (LZFSE dans IM4P)
V=/tmp/sandbox-diff/venv/bin/python; D=/tmp/beta1v2-diff/fw/27.4b1v2-24D5036l
$V lab/scripts/im4p_extract.py $D/kernelcache.release.iphone14 $D/kernelcache.bin
$V lab/scripts/im4p_extract.py $D/sptm.t8110.release.im4p $D/sptm.macho
$V lab/scripts/im4p_extract.py $D/txm.iphoneos.release.im4p $D/txm.macho
# 3. diff h -> l (mapping des octets vers entrées/sections) et table de hashes 27.3/h/l
python3 agents/beta1v2-diff/map_diff.py /tmp/hid-sep-reach/fw/27.4b1-24D5036h/kernelcache.bin $D/kernelcache.bin
python3 agents/beta1v2-diff/hashes.py /tmp/hid-sep-reach/fw/27.3-24C69/kernelcache.bin \
  /tmp/hid-sep-reach/fw/27.4b1-24D5036h/kernelcache.bin $D/kernelcache.bin
```

---

## 7. Fichiers livrés (`agents/beta1v2-diff/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `fetch_v2.py` | télécharge SPTM/TXM/kernelcache de 24D5036l via RemoteZip (URL IPSW, hashes) |
| `map_diff.py` | mappe les octets différents entre deux kernelcaches vers entrées/segments/sections ; liste les entrées dont une section change (TEXT ou data) |
| `hashes.py` | table sha256 des sections exécutables (kernel, CoreTrust, AMFI, IOHIDFamily, sandbox, SEPManager) pour 27.3 / h / l |
| `out_map_h_vs_l.txt` | sortie de `map_diff.py` h → l (882 octets, 47 runs, 0 entrée changée) |
| `out_hashes.txt` | sortie de `hashes.py` (h = l ≠ 27.3) |
| `out_sha256.txt` | sha256 des fichiers téléchargés/décompressés 24D5036l |
