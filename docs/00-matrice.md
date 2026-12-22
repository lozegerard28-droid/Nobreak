# Matrice de compatibilité et feuille de route

*Dernière mise à jour : 2026-12-22 (IA 3)*

## Appareils

| Appareil | Puce | iOS | Build | Rôle | Disponibilité |
|---|---|---|---|---|---|
| iPhone 13 Pro | A15 (t8110) | **27.3** | 24C69 | **Prioritaire — test principal** | Permanent |
| iPhone 13 Pro | A15 | 27.3.1 | 24C101 | Cible secondaire (si downgrade impossible : comparaison statique via IPSW) | IPSW téléchargé |
| iPhone 11 | A13 | < 27.3 (≈27.2.x) | — | Secondaire | Ponctuel, **pas chez l'humain** |
| iPhone 7 | A10 | 15.8.6 / 15.8.8 | — | Ancienne génération | Ponctuel |

**Règle :** concentrer le maximum sur le 13 Pro. Ne pas supposer que le 11 ou
le 7 sont disponibles.

## Objectifs → statut

| # | Objectif | Statut | Commentaire |
|---|---|---|---|
| 1 | iOS 27.3 | 🔍 en recherche | Aucune faille de signature démontrée. Entrée connue : hotd0g (testée) + CVE-2026-145459 (à analyser). |
| 2 | iOS 27.3.1 | 🔍 en recherche | Noyau/SPTM/TXM identiques à 27.3 → toute faille noyau de 27.3 s'applique aussi. MobileBackup y est **corrigé** (garde-fou ajouté). |
| 3 | Pas de renouvellement 7 jours | ❌ bloqué | Nécessite une faille de signature (CoreTrust) ou un certificat payant. |
| 4 | Pas de limite 3 apps | ❌ bloqué | Idem. Contournement provisoire : LiveContainer. |
| 5 | IPA installables depuis l'iPhone | ❌ bloqué | Idem (dépend de 3–4). |
| 6 | Sans ordinateur après install initiale | ❌ bloqué | Découle de 3–5. |
| 7 | Multi-générations iPhone | 📋 prévu | 13 Pro (A15) d'abord ; 11 (A13) et 7 (A10) ont des entrées BootROM connues (usbliter8, checkm8) mais hors priorité. |
| 8 | Rootless si possible | 📋 conçu | L'approche « faille de signature » est rootless par nature (pas de modification du filesystem système). |
| 9 | Interface simple | ❌ pas commencé | Dépend de l'existence d'une solution. |

## Feuille de route (phases)

| Phase | Objectif | Étapes | Statut |
|---|---|---|---|
| **P0** | Entrée sur 27.3 (code exécuté hors bac à sable ou équivalent) | ① hotd0g déjà testé (accès fichiers, pas code exec). ② CVE-2026-145459 : extraire backupd 27.3/27.3.1, trouver le code SQLite vulnérable, comprendre le déclencheur. ③ Combiner hotd0g (écriture d'une base piégée) + déclencheur sauvegarde. | 🔍 en cours |
| **P1** | Élévation : de l'exécution de code à root/équivalent | Analyser ce que donne l'RCE MobileBackup (contexte backupd = root probable ?), puis ce qui manque : signature, persistence, SPTM/TXM. Rapport `post-rce` (vague 2) à récupérer. | 🔍 en attente de rapports |
| **P2** | Bypass de signature (le cœur de TrollStore) | ① Vérifier si le bug 2023 (signataires multiples) existe encore dans CoreTrust 27.3 (diff 17.0↔17.0.1 rejoué sur 27.3 — déjà fait : corrigé). ② Nouvelle faille : diff CoreTrust 27.3 ↔ 27.4b1 (à butiner ; hypothèse AIA). ③ Alternative : avec root, injecter dans un trust cache / exploiter un mécanisme équivalent (analyse SPTM/TXM en cours). | 🔍 en cours |
| **P3** | Port de TrollStore sur iOS 27 | Corriger : erreur 181 (PR #967), `CS_EXECSEG_MAIN_BINARY` (exigé depuis iOS 26), compatibilité ChOma récente, mécanisme d'installation du helper. Code prêt à préparer, **sans P2 il est inutile**. | 📋 spécifié |
| **P4** | UX « installateur » | Interface simple, installation d'IPA depuis l'iPhone, gestionnaire d'apps. | ❌ pas commencé |
| **P5** | Persistance | Selon architecture : reboot-safe si P2 aboutit à une faille de signature (comme TrollStore), sinon ré-injection. | ❌ pas commencé |

## Vigilances permanentes

- **Surveiller iOS 27.4 bêta** (24D5036h et suivantes) : chaque bêta est un
  « diff gratuit » qui peut révéler le correctif d'une faille présente en 27.3.
- **Surveiller les sorties publiques** : fork TrollStore27 (release binaire ?),
  Terminus/Slopamine (release ?), nouveaux CoreTrust CVE.
- **27.3.1 est signé ou pas ?** Si Apple signe encore 27.3.1 mais plus 27.3,
  un downgrade 27.3 → 27.3.1 reste possible (perte de la faille MobileBackup —
  à éviter tant que la piste n'est pas épuisée). **Ne jamais upgrader le 13 Pro
  en 27.3.1 volontairement** tant que CVE-2026-145459 est la piste n°1.
