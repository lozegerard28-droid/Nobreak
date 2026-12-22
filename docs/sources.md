# Sources

*Dernière mise à jour : 2026-12-22 (IA 3). Privilégier les sources primaires.
Chaque fait cité dans docs/ ou research/ doit pouvoir remonter à ici.*

## Advisories Apple (primaires)

| Source | Contenu |
|---|---|
| [iOS 27.3.1 security content — support.apple.com/en-us/150281](https://support.apple.com/en-us/150281) | **CVE-2026-145459** (MobileBackup, SQLite → RCE, corrigé par restriction des dossiers ; crédit Maddie Stone/OpenAI + Bill Marczak/Citizen Lab ; « may have been exploited … versions before iOS 27.3 »), CVE-2026-114015 (boringssl), CVE-2026-145443 (WebKit Private Relay — régression depuis 26.6.1). Publié 21/12/2026. |
| [iOS & iPadOS 27.4 beta release notes — developer.apple.com](https://developer.apple.com/documentation/ios-ipados-release-notes/ios-ipados-27_4-release-notes) | Changement **AIA caIssuers** (plus de fetch d'intermédiaire manquant) → hypothèse sur le delta CoreTrust +156 o. |
| Notes de sécurité 26.6.1 → 27.3 (sessions précédentes) | Aucun CVE CoreTrust. |
| Apple Security Bounty | https://developer.apple.com/security-bounty/ — divulgation des failles trouvées. |

## Presse / analyses (secondaires, vérifiées le 2026-12-22)

- [BleepingComputer — Apple patches MobileBackup zero-day](https://www.bleepingcomputer.com/news/security/apple-patches-mobilebackup-zero-day-flaw-exploited-in-attacks/) : injection SQL, 3e zero-day Apple 2026 (après CVE-2026-20700 dyld, CVE-2026-86950 CoreGraphics).
- [BreachNews — CVE-2026-145459](https://breachnews.com/cyber-attacks/apple-patches-exploited-mobilebackup-zero-day-cve-2026-145459-in-ios-27-3-1-and-ipados-27-3-1/) : 27.3 sorti 14/12/2026, 27.3.1 le 21/12/2026.
- [DEV Community — Apple Fixes an Exploited iPhone Bug in iOS 27.3.1](https://dev.to/fixstandards/apple-fixes-an-exploited-iphone-bug-in-ios-2731-5hh8) : iOS 18.7.13 **ne liste pas** le bug MobileBackup.
- [IBTimes UK](https://www.ibtimes.co.uk/apple-ios-27-3-1-update-mobilebackup-flaw-1840381) : WebKit Private Relay corrigé en août, réintroduit en 27.3.
- [onejailbreak — iOS 27.4 beta 1 deep look](https://onejailbreak.com/blog/ios-27-4-beta-1-deep-look/) : build 24D5036h (15/12/2026), AMFI « not signed as a main binary », xnu-13432.80.42, +41 NFC, dumps kernel chiffrés (kext AppleEncryptedArchive).
- [itechify — iOS 27.4 beta 1](https://itechify.com/2026/12/21/ios-27-4-beta-whats-new-should-you-install/) : confirmation changement cert trust evaluation.

## Architecture signature / CoreTrust

- [sigreturn.com — iOS code signing: AMFI, amfid, trust cache and CoreTrust](https://sigreturn.com/blog/ios-code-signing-pipeline/) : chaîne complète (trust cache → CoreTrust → amfid+profile), CVE-2022-26766, CVE-2023-41991, rôle SPTM/TXM.
- [Yousef-Dev921/Coretrust-IOS-History](https://github.com/Yousef-Dev921/Coretrust-IOS-History/blob/main/CoreTrust-History-EN.md) : historique des vulns CoreTrust ; CVE-2024-44252 (MobileBackup, précédent) ; SPTM/TXM depuis iOS 17 sur A15+.
- alfiecg24, slides POC 2025 (via sessions précédentes) : « CoreTrust ignore complètement les autres signataires » depuis le correctif 2023.

## Projets et outils

| Projet | Lien | Usage / note |
|---|---|---|
| TrollStore | https://github.com/opa334/TrollStore | Référence architecture (clone local : research/upstream/TrollStore, v2.1.1 + ChOma) |
| TrollStore27 (fork) | https://github.com/embabyty/TrollStore27 | Étudié, écarté — § 7 de 03-pistes.md |
| hotd0g | repo clone (sessions précédentes) | Primitive containers testée sur 27.3 |
| SideStore | https://github.com/SideStore/SideStore | Solution provisoire (fork local du compte humain) |
| LiveContainer | https://github.com/LiveContainer/LiveContainer | Apps illimitées, limite 7 jours conservée |
| ipsw (blacktop) | https://github.com/blacktop/ipsw — [docs AEA](https://blacktop.github.io/ipsw/docs/guides/aea/) | **Déchiffrement `.aea` sur Linux** (débloque diff MobileBackup) |
| @chrispeoples/aea | https://github.com/cpeoples/signet | Alternative Node.js de déchiffrement `.aea` |
| img4tool | https://github.com/xerub/img4tool | Images img4 |
| xtool | https://github.com/xtool-x | Build/sign/install depuis Linux |
| Ghidra | https://ghidra-sre.org/ | Reverse noyau/CoreTrust/backupd |

## CVE notables pour nos pistes

| CVE | Composant | Versions | Lien avec Nobreak |
|---|---|---|---|
| CVE-2022-26766 | CoreTrust (racine non vérifiée) | ≤15.4.1 | TrollStore 1 |
| CVE-2023-41991 | CoreTrust (signataires multiples) | ≤17.0 (fix 17.0.1) | TrollStore 2 ; **corrigé, vérifié** |
| CVE-2024-44252 | MobileBackup (chemin backup/restore) | ≤18.0 (fix 17.7.1/18.1) | Précedent de la surface MobileBackup |
| CVE-2026-132409 | Kernel XNU (root) | ≤27.2.1 (fix 27.3) | **Corrigé sur notre cible** |
| **CVE-2026-145459** | **MobileBackup (SQLi → RCE)** | **≤27.3 (fix 27.3.1)** | **Piste n°1 — présent sur notre 27.3** |
| CVE-2026-114015 | boringssl (validation cert) | ≤27.3 (fix 27.3.1) | Réseau, pas prioritaire |
| CVE-2026-145443 | WebKit (fuite IP Private Relay) | réintroduit en 27.3 | Privacy, pas prioritaire |
| CVE-2026-20700 | dyld (RCE) | fix févr. 2026 | Historique |
| CVE-2026-86950 | CoreGraphics (OOB write) | fix sept. 2026 | Historique |

## Outils / références BootROM (appareils secondaires)

- usbliter8 (Paradigm Shift) : A12/A13 SecureROM, tethered, RP2350.
- checkm8 (Axi0mX) : A5–A11.
- Revendications Calif.io (jailbreaks 27.0.1 / Lockdown Mode) : non publiées, spéculation.
