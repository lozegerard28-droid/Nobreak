# Rapports des sous-agents — état

*Dernière mise à jour : 2026-12-22 (IA 3).*
*Règle : ce fichier liste les rapports **et leur localisation réelle**.
Tant qu'un rapport n'est pas dans le dépôt, il est marqué « non importé ».*

## Vague 1 (session précédente, 6 agents — tous terminés)

| Agent | Mission | Résultat connu (via transcription) | Rapport | Localisation |
|---|---|---|---|---|
| vacuum-lab | Test local d'un VACUUM/FTS5 piégé | transcripts produits | `lab/sqlite/README.md`, `lab/sqlite/results/gen_select_transcript.txt`, `lab/sqlite/results/asan_vacuum_fts5.txt` | machine Linux — **non importé** |
| backupd-env | Environnement/contraintes de backupd | rapport produit | `lab/backupd/env/RAPPORT.md` | machine Linux — **non importé** |
| backupd-code | Appellants dans backupd | rapport produit | `lab/backupd/prof/RAPPORT.md` | machine Linux — **non importé** |
| sqlite-prim | Primitives SQLite exploitables | rapport produit | `lab/sqlite-prim/RAPPORT.md` | machine Linux — **non importé** |
| notes-maj | Mise à jour des notes | notes 05 créées | `research/notes/05-cve-2026-145459.md` (origine) | machine Linux — **partiellement reconstruit** |
| web-cve | Recherche web CVE | synthèse produite | (dans notes) | machine Linux — **non importé** |

## Vague 2 (session précédente, 6 agents)

| Agent | Mission | Statut | Résultat connu | Rapport | Localisation |
|---|---|---|---|---|---|
| fts5-exploit | Exploitabilité du bug FTS5 | ❓ **inconnu** (session arrêtée) | — | ? | ? |
| sqlite-apple | Vérification SQLite dans les libs Apple | ❓ **inconnu** (session arrêtée) | — | ? | ? |
| post-rce | Que faire après code exécuté (P1→P2) | ✅ terminé | fragment inconnu | ? | machine Linux — **non importé** |
| device-test | Protocole de test sûr sur iPhone | ✅ terminé | garde-fou 27.3.1 localisé : 4 sites d'appel (`-[MBCKFile isSQLiteFile]`, `-[MBFileScanner _foundFile…]`), dossiers SMS bloqués (5 préfixes) | ? | machine Linux — **non importé** |
| notes-v2 | Mise à jour des notes | ✅ terminé | — | ? | machine Linux — **non importé** |
| qop-research | Technique « QOP » | ✅ terminé | **inconnu** — rien de public trouvé par IA 3 sous ce nom | ? | machine Linux — **non importé** |

## Vague 3 (proposée par IA 3 — à lancer après import)

1. **Agent MobileBackup-diff** : déchiffrement `.aea` + extraction + diff
   27.3 ↔ 27.3.1 (étapes 1–2 du plan `05-cve-2026-145459.md` § 5).
2. **Agent CoreTrust-27.4** : diff fonctionnel 27.3 ↔ 27.4b1 sur les 15
   fonctions changées, priorité fonctions AIA/chain-building (hypothèse § 1
   de `03-pistes.md`).
3. **Agent hotd0g-carto** : à partir des logs du test 13 Pro, cartographier
   les chemins atteignables en écriture vs les cibles SQLite de backupd
   (nécessite import des logs complets).
4. **Agent docs** : vérification croisée des rapports importés contre les
   notes reconstruites (levier : corriger mes reconstructions avec les
   originaux).

*Ne pas lancer d'agent sur FTS5 local / profil backupd / primitives SQLite
tant que la vague 1 n'est pas importée (ne pas recommencer sans raison).*
