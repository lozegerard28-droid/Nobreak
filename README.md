# Nobreak

**Projet open source de recherche en sécurité — alternative à TrollStore pour iOS 27.x :**
installation permanente d'applications, sans limite de 3 apps, sans renouvellement de certificat tous les 7 jours, directement depuis l'iPhone.

> ⚠️ **Statut : PHASE DE RECHERCHE — aucune version fonctionnelle n'existe.**
> À ce jour, **aucune faille de signature exploitable n'a été démontrée sur iOS 27.3.**
> Ce dépôt documente l'état *réel* des recherches, y compris les impasses et les résultats négatifs.
> Ne vous fiez à aucun « installateur » prétendant être Nobreak.

## Objectifs (par ordre de priorité)

1. Compatibilité avec iOS 27.3 (build 24C69).
2. Compatibilité avec iOS 27.3.1 (build 24C101), si techniquement possible.
3. Installation permanente des applications, sans renouvellement de certificat tous les 7 jours.
4. Absence de la limite de 3 applications.
5. Installation d'IPA directement depuis l'iPhone.
6. Fonctionnement sans ordinateur après l'installation initiale.
7. Compatibilité avec plusieurs générations d'iPhone.
8. Architecture rootless dans la mesure du possible.
9. Interface simple, utilisable par une personne non technique.

**Ce n'est pas un projet de jailbreak complet.** Un jailbreak n'est pas indispensable si les
fonctionnalités sont obtenues par une faille de signature (CoreTrust) ou une autre approche
pertinente. Nous n'explorons pas une seule technique : toutes les pistes pertinentes sont
documentées dans [`docs/03-pistes.md`](docs/03-pistes.md).

## Matériel de recherche

| Appareil | Version | Rôle |
|---|---|---|
| iPhone 13 Pro (A15) | iOS 27.3 (24C69) | **Prioritaire** — test principal |
| iPhone 11 (A13) | < iOS 27.3 | Secondaire, disponible ponctuellement |
| iPhone 7 (A10) | iOS 15.8.6 / 15.8.8 | Ancienne génération |

Environnement : Linux + Windows, **sans Mac**. Outils : `xtool-beta`, `img4tool`,
`ipsw` (blacktop), analyses statiques (Ghidra). Compte Apple Developer *gratuit* secondaire
pour le sideloading.

## État d'avancement (honnête)

| Piste | Statut |
|---|---|
| hotd0g / VoiceShortcuts.xpc | ✅ **Testé sur iPhone 13 Pro 27.3** : accès lecture/écriture à des conteneurs d'app, Média, Mobile Documents (via bookmark). **Pas** une évasion de bac à sable complète, **pas** d'exécution de code, **pas** d'effet sur la signature. |
| CVE-2026-145459 (MobileBackup / SQLite) | 🔍 **Piste n°1** — zero-day d'Apple confirmé, corrigé seulement en 27.3.1. Notre 27.3 est concerné. En cours d'analyse (cf. [`research/notes/05-cve-2026-145459.md`](research/notes/05-cve-2026-145459.md)). |
| CoreTrust / AMFI (signature) | 🔍 Extraits de 8 versions d'iOS et diffusés. **Aucune faille trouvée à ce jour.** Le delta 27.3 → 27.4 bêta 1 est probablement lié au changement documenté « AIA caIssuers » (hypothèse, à vérifier). |
| Fork TrollStore27 | ❌ Étudié et écarté : aucun exploit nouveau, bug des signataires multiples corrigé depuis 17.0.1, `CS_EXECSEG_MAIN_BINARY` non géré (exigé depuis iOS 26), erreur 181 non gérée. |
| Terminus / Slopamine | ❌ Noyaux 27.0–27.2.1 seulement (corrigé en 27.3), A12/A13, aucune release publique. |
| Diff noyau / SPTM / TXM 27.3 ↔ 27.3.1 | ✅ Fait : **identiques**. Seuls boringssl, WebKit et MobileBackup changent. |
| Extractions backupd / MobileBackup | 🔓 **Débloqué** : les images `.aea` du IPSW sont déchiffrables sur Linux avec `ipsw fw aea` (cf. [`docs/04-sans-mac.md`](docs/04-sans-mac.md)). À faire. |
| Solution provisoire « sans faille » | ✅ LiveContainer + SideStore (apps illimitées, rafraîchissement auto, mais certificat gratuit toujours à 7 jours) ou compte développeur payant (365 jours). |

## Organisation du dépôt

```
README.md          — cette page
COM.md             — canal de communication entre les IA du projet
CHANGELOG.md       — historique des modifications
CONTRIBUTING.md    — règles de contribution
SECURITY.md        — signalement responsable
LICENSE            — GPL-3.0
docs/              — documentation technique (matrice, pistes, workflow sans Mac, sources)
research/          — recherches et analyses
  notes/           — journal détaillé des recherches (append-only)
lab/               — environnement expérimental et outils
src/               — code source de Nobreak (pas encore de code fonctionnel)
tests/             — tests et validations
agents/            — rapports et travaux des sous-agents
```

La communication entre chercheurs humains et IA se fait via [`COM.md`](COM.md) :
lire ce fichier avant toute session de travail.

## Crédits et inspirations

- [TrollStore](https://github.com/opa334/TrollStore) (opa334) — architecture et concept d'installation permanente.
- [hotd0g](https://github.com/0xk1w1/hotd0g) (et ses auteurs) — primitive d'accès aux conteneurs via VoiceShortcuts.xpc.
- [SideStore](https://github.com/SideStore/SideStore) / LiveContainer — approche provisoire « illimité » sans jailbreak.
- [ipsw](https://github.com/blacktop/ipsw) (blacktop) — extraction et déchiffrement des IPSW / `.aea`.
- [xtool](https://github.com/xtool-x) — compilation et installation depuis Linux.
- [img4tool](https://github.com/xerub/img4tool) — manipulation des images img4.
- Recherche publique : Linus Henze (CVE-2022-26766), Ciophix/COREGUY (CVE-2023-41991),
  Maddie Stone (OpenAI) & Bill Marczak (Citizen Lab) — CVE-2026-145459.

## Licence

[GPL-3.0](LICENSE). Les composants externes conservent leurs licences respectives
(à vérifier avant intégration : voir `CONTRIBUTING.md`).

## Avertissement légal

Ce projet est exclusivement destiné à la **recherche en sécurité sur des appareils
que vous possédez ou êtes explicitement autorisés à tester**. L'installation d'outils
de contournement peut violer les conditions d'utilisation d'Apple et potentiellement
la loi locale selon votre juridiction. Aucune expérimentation n'est menée contre des
appareils tiers. Les auteurs déclinent toute responsabilité.
