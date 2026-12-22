# 02 — Lecture des notes de sécurité Apple : iOS 27.3 (14/12/2026)

Source : « About the security content of iOS 27.3 and iPadOS 27.3 »,
support.apple.com/en-us/150141, consultée le 21/12/2026. Apple liste 137
corrections (chiffre repris par la presse). Les entrées « Kernel » et
« Secure Exclaves » ci-dessous sont « Available for: iPhone 11 and later »,
donc elles concernent nos iPhone 11 et 13 Pro.

## 1. Noyau (XNU)

| CVE | Impact | Type de bug | Crédit |
| --- | --- | --- | --- |
| CVE-2026-132537 | Une app peut corrompre la mémoire du noyau | use-after-free | Nik Tsytsarkin (Meta Red Team X) |
| CVE-2026-145403 | idem | use-after-free | Tucker Willenborg, Eddy Tsalolikhin |
| CVE-2026-132463 | Attaquant distant : corruption mémoire du noyau | double free | agenticensor, Tim Michaud, STAR Labs SG, Aditya Kumar, foxllb |
| CVE-2026-132534 | Attaquant distant : arrêt inattendu | course | Tim Michaud |
| CVE-2026-132460 | Attaquant distant : corruption mémoire du noyau | underflow d'entier | STAR Labs SG |
| **CVE-2026-113926** | **Avec lecture/écriture noyau : contourner Pointer Authentication (PAC)** | gestion mémoire | Team PAC (BoB 15th), Adrien Sacco, xia0o0o0o (Nebula Security) |
| CVE-2026-132439 | Une app peut corrompre la mémoire du noyau | course (verrouillage) | Abhijeet Singh |
| CVE-2026-132416 | Une app peut découvrir la disposition de la mémoire noyau (KASLR) | logique (fuite) | Pasquale Scola |
| CVE-2026-132409 | Une app peut obtenir les privilèges root | use-after-free | Paweł Płatek (Trail of Bits) |

## 2. Secure Exclaves : protections mémoire du noyau

| CVE | Impact | Crédit |
| --- | --- | --- |
| CVE-2026-145421 | Élévation de privilèges | Apple |
| **CVE-2026-145402** | **Avec exécution de code noyau : contourner les protections mémoire du noyau** | Apple |
| **CVE-2026-145396** | **idem** (overflow d'entier) | Stefan Esser (Calif) |

CVE-2026-145402 est aussi corrigée dans iPadOS 26.7.4, macOS 27.3, macOS
Tahoe 26.7.4, macOS Sequoia 15.8.4, tvOS 27.3, watchOS 27.3, visionOS 27.3
(source cve.org). Ces deux failles sont donc présentes dans les versions
antérieures, dont 27.2.1 et 27.0.

## 3. Autres correctifs utiles à la chaîne

| Composant | CVE | Impact |
| --- | --- | --- |
| AppleMobileFileIntegrity | CVE-2026-132369 | Une app peut obtenir des privilèges élevés (Kun Peeks) |
| FaceTime | CVE-2026-132466 | Une app peut sortir de son bac à sable (débordement, Hcamael & 章鱼哥, Narendra Singh) |
| APFS | CVE-2026-113928 | Corrompre la mémoire du noyau (écriture hors bornes, Jacob Hazak / Zero-Defense Labs) |
| IOSurfaceAccelerator | CVE-2026-132377, CVE-2026-145423 | Corrompre la mémoire du noyau |
| Apple Neural Engine | CVE-2026-113923 | Corrompre la mémoire du noyau |
| AVEVideoEncoder | CVE-2026-132490, CVE-2026-145426 | Écrire dans la mémoire du noyau (145426 : Anna Groza / Calif.io) |
| Compression | CVE-2026-132470, CVE-2026-112411 | Divulgation de mémoire noyau |
| IOHIDFamily | CVE-2026-113927 | Fuite d'état noyau |
| SMB | CVE-2026-145387, CVE-2026-132557 | UAF noyau / lecture mémoire noyau |
| Logging | CVE-2026-132508 | Lire la mémoire noyau (Stefan Esser / Calif) |
| CoreIO | CVE-2026-132539 | Clé USB malveillante : lire la mémoire noyau |
| Software Update | CVE-2026-132430 | Une app peut modifier des parties protégées du système de fichiers |
| TCC | CVE-2026-132413 | Course ; crédits dont forcequitOS, 0xjohnny, Huy Nguyen (Calif.io) |
| Siri | CVE-2026-132382 | Une app peut modifier des parties protégées du système de fichiers |

## 4. Ce que ça veut dire pour nous

1. **Sur 27.3**, ces failles sont corrigées. Un jailbreak 27.3 ne peut pas
   s'appuyer dessus. Il faut une faille encore ouverte (0-day) ou un bug
   présent dans le code actuel.
2. **Sur 27.2.1 et 27.0**, elles sont encore là (iPhone 11 en 27.0 ;
   l'option de downgrade du 13 Pro a été écartée le 21/12 : il reste en
   27.3). Notamment :
   - des UAF et courses dans le noyau qui touchent une app (base pour un
     accès lecture/écriture noyau), dont une UAF qui donne root
     (CVE-2026-132409) ;
   - une fuite de disposition mémoire du noyau (KASLR, CVE-2026-132416) ;
   - un contournement PAC avec lecture/écriture noyau (CVE-2026-113926) ;
   - deux contournements des protections mémoire du noyau (« Secure
     Exclaves », CVE-2026-145402 / 145396) : c'est la piste SPTM sur A15.
3. Le correctif de CVE-2026-145402 / 145396 est crédité à Apple et Calif.
   Calif a montré en octobre un jailbreak persistant sur iPhone 18 Pro
   27.0.1 sans publier les failles. Les correctifs de 27.3 (et de 27.2 selon
   la presse) semblent fermer la porte à cette chaîne.
4. **Hotd0g n'apparaît pas** dans les notes 27.3. iOS 27.4 bêta 1
   (24D5036h) est sorti le 15/12 ; 27.3.1 est sorti le 21/12 (section 5 :
   trois correctifs hors noyau, hotd0g non listé). Rester en 27.3 et tester
   Hotd0g sur notre iPhone 13 Pro.
5. **Analyse tierce du diff 27.2 → 27.3** (`[non vérifié]`, dépôt
   `Ping-2o/duper-cves`) : 86 CVE sur 137 touchées ; CVE-2026-145402/145396
   rattachées à une validation `phystokv_reason` côté noyau
   (`arm_init_sptm.c`) et au retypage des pages SK ; les UAF, courses et le
   contournement PAC ne sont pas localisés. Point de départ, pas preuve.
6. **Vérifié dans nos binaires (labo)** : SPTM iPhone 13 Pro
   27.2.1 = `SPTM-820.40.24`, 27.3 = `SPTM-820.60.12` (même taille Mach-O,
   1 212 448 octets). Les deux contiennent déjà les chaînes des
   durcissements SPTM de 27.2 bêta 3 (Dekker UAT, vérification TLBI GMMU,
   exclusion `relaxed_rw_protections` / `allow_pte_remap`, `handoffPageCount`).
   27.3 ajoute `REMAP_REGION_RNX` / `sptm_prepare_region_for_remapping`.
7. **27.4 bêta 1 (24D5036h), labo** : SPTM `820.80.2` (2026-12-02), TXM et
   noyau `xnu-13432.80.42~40` (68,4 Mo). Côté SPTM et TXM, seules les
   chaînes de version changent ; le noyau gagne 4 505 chaînes (surtout des
   journaux de pilotes). À trier par diff de fonctions (voir 03-pistes.md).

## 5. iOS 27.3.1 (21/12/2026, build 24C101)

- Apple liste seulement 3 correctifs, aucun dans le noyau, SPTM ou TXM :
  - **boringssl** — CVE-2026-114015 : validation de certificat (interception
    de trafic par un attaquant bien placé sur le réseau).
  - **MobileBackup** — CVE-2026-145459 : une base SQLite malveillante peut
    mener à l'exécution de code arbitraire ; « peut avoir été exploité dans
    une attaque très sophistiquée contre des personnes ciblées sur des
    versions antérieures à iOS 27.3 ».
  - **WebKit** — CVE-2026-145443 : un site peut connaître l'IP réelle avec
    Private Relay activé.
- **hotd0g n'apparaît pas** dans les notes 27.3.1.
- Labo (iPhone 14,2, 22/12/2026) : SPTM et TXM 27.3.1 sont identiques octet
  pour octet à ceux de 27.3. Le kernelcache garde la même taille
  (67 633 152 o) ; 934 octets changent, en 27 zones de métadonnées seulement
  (UUID Mach-O, build interne `24C63` → `24C70`, chemin `BuildRoots` de
  Xcode, hachages, `KCID`). **Aucun octet de code ne change.** 27.3.1
  n'apporte donc aucune piste N-day pour le noyau.
- 27.2.1 n'est plus signé par Apple (api.ipsw.me, 22/12).

## 6. Sources

- Apple, « About the security content of iOS 27.3 and iPadOS 27.3 » :
  https://support.apple.com/en-us/150141
- Apple, « About the security content of iOS 27.3.1 and iPadOS 27.3.1 » :
  https://support.apple.com/en-us/150281
- cve.org, CVE-2026-145402 : https://www.cve.org/CVERecord?id=CVE-2026-145402
- cve.org, CVE-2026-145396 : https://www.cve.org/CVERecord?id=CVE-2026-145396
- Ping-2o/duper-cves (diff 27.2 → 27.3) :
  https://github.com/Ping-2o/duper-cves
- Next Jailbreak, statut 27.3 et hotd0g :
  https://nextjailbreak.com/ios-27-jailbreak-status-security-fixes-usbliter8/
  et https://nextjailbreak.com/hotd0g-ios-27-3-sandbox-escape-facet-tools/
- MacRumors, test de 27.3.1 :
  https://www.macrumors.com/2026/12/17/apple-testing-ios-27-3-1/
- Radixical, correctifs 27.3 (dont CVE-2026-132409) :
  https://radixical.com/apple-ios-27-3-security-fixes-keystroke-logging-root
