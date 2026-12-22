# Sécurité

## Périmètre

Nobreak est un projet de **recherche en sécurité sur des appareils que l'équipe
possède ou est explicitement autorisée à tester** (iPhone 13 Pro, iPhone 11,
iPhone 7 — voir README). Aucune expérimentation n'est menée contre des appareils
tiers, aucun service d'autrui n'est ciblé.

## Signaler une vulnérabilité *dans Nobreak*

Si vous trouvez un problème de sécurité dans le code ou les outils de ce
dépôt (faille dans nos scripts, exécution de code non voulue, fuite de
données…) :

1. **Ne publiez pas** l'exploit publiquement (issues publiques, discussions).
2. Utilisez **GitHub Security Advisories** du dépôt
   (*Security* → *Report a vulnerability*) — canal privé avec les maintainers.
3. Décrivez : version/commit concerné, prérequis, étape de reproduction,
   impact, exploitabilité raisonnable.
4. Nous visons un accusé sous 72 h et une correction ou une analyse documentée
   sous 14 jours.

## Signaler une vulnérabilité *Apple* découverte dans le cadre du projet

Les failles touchant iOS/MobileBackup/CoreTrust etc. sont des vulnérabilités
tierces. Leur publication suit le processus Apple :

- **Apple Security Bounty** : <https://developer.apple.com/security-bounty/>
- Respecter les délais de divulgation coordonnée ; ne pas publier de PoC
  exploitables avant la disponibilité du correctif, sauf accord explicite
  de l'équipe et conformité à la politique Apple.
- Le CVE-2026-145459 étant déjà publié et corrigé en 27.3.1, son analyse
  dans ce dépôt se limite à l'étude publique et à des tests sur nos appareils
  en 27.3 (jamais de création de malware ni de cible tiers).

## Ce que ce projet n'est pas

- Ce n'est **pas** un outil de surveillance, de contournement de verrouillage
  de compte, ni de contournement de gestionnaire d'appareils (MDM).
- Les résultats des recherches (si une solution fonctionnelle émerge) sont
  destinés aux utilisateurs de **leurs propres appareils**.

## Contact

Canal principal : `COM.md` (interne). Externes : GitHub Security Advisories
du dépôt.
