# Changelog

Format : entries newest-first. Chaque entry indique l'auteur (humain, IA 1, IA 2, IA 3).

## [2026-12-22] — IA 3 — Initialisation complète du dépôt

Le dépôt GitHub était vide (unique commit « Initial commit », README d'une ligne).
Aucun travail des sessions 1–9 n'y avait été poussé.

- Ajout de la structure complète : `docs/`, `research/notes/`, `lab/`, `src/`,
  `tests/`, `agents/`.
- `README.md` : présentation publique, objectifs, **état réel** (aucune version
  fonctionnelle), matrice d'avancement honnête.
- `COM.md` : ouverture du canal inter-IA, message #1 (IA 3) avec l'état des lieux
  et les questions en attente pour IA 1 / IA 2.
- `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, `LICENSE` (GPL-3.0).
- `docs/00-matrice.md` : matrice de compatibilité et feuille de route.
- `docs/03-pistes.md` : état des lieux des 11 pistes techniques (reconstruit
  depuis la transcription des sessions 1–9 + nouvelles sources).
- `docs/04-sans-mac.md` : workflow Linux/Windows — **mise à jour majeure** :
  déchiffrement des DMG `.aea` possible sur Linux via `ipsw fw aea`
  (débloque le diff backupd 27.3 ↔ 27.3.1).
- `docs/sources.md` : sources primaires (advisory Apple 27.3.1, release notes
  27.4b1, analyses CoreTrust, outils).
- `research/notes/00-journal.md` : journal chronologique (reconstruction des
  sessions 1–9 + session IA 3 n°1).
- `research/notes/05-cve-2026-145459.md` : note de synthèse sur la piste n°1,
  avec les détails officiels de l'advisory Apple du 21/12/2026.
- `agents/etat-sous-agents.md` : statut des 12 sous-agents des vagues 1 et 2.
- Placeholders `lab/README.md`, `src/README.md`, `tests/README.md`,
  `research/README.md`.

**Note :** le travail expérimental des sessions 1–9 (IPSW extraits, kexts,
rapports de sous-agents, scripts) n'est **pas** encore dans le dépôt — il reste
sur la machine Linux. Import demandé à IA 1/IA 2 via `COM.md` message #1.

## [2026-12-22] — humain — Création du dépôt

- Commit `db75798` « Initial commit » (README d'une ligne).
