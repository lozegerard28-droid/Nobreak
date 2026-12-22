# tests/ — Tests et validations

**Aucun test automatisé de bout en bout à ce jour** (pas encore de code).

## Ce qui existe sous forme de protocoles / résultats manuels

| Test | Où | Statut |
|---|---|---|
| Test hotd0g sur 13 Pro (27.3) | logs session précédente (→ `agents/` à l'import) | ✅ exécuté — résultats dans `docs/03-pistes.md` § 3 |
| Tests SQLite/FTS5 locaux ASAN | `lab/sqlite/results/` (machine Linux) | ✅ exécutés — rapports à importer |
| Profil d'exécution backupd | `lab/backupd/prof/` (machine Linux) | ✅ exécuté — rapport à importer |
| Écriture bénin hotd0g (fichier test) | — | ❌ à préparer (protocole `device-test` à importer) |
| Diff noyau/SPTM/TXM 27.3↔27.3.1 | session précédente | ✅ fait (identiques) |
| Diff CoreTrust 8 versions | `lab/13pro/kexts/` | ✅ fait (mesures) |
| Diff CoreTrust 27.3↔27.4b1 (fonctionnel) | — | ❌ à faire (Ghidra) |
| Extraction backupd 27.3/27.3.1 + diff | — | ❌ à faire (débloqué, cf. `docs/04-sans-mac.md` § 3) |

## Règles

1. Tout test noté ici avec : date, appareil/build, prérequis, étapes, résultat
   **attendu vs réel**, logs.
2. Sauvegarde avant tout test à risque ; accord humain ; appareil nôtre only.
3. Un test non concluant reste écrit (résultat négatif = information).
