# Journal des recherches

*Journal chronologique append-only (ne jamais supprimer une entry).
Convention : une entry par session de travail significative.
Faits démontrés / hypothèses / spéculations toujours distingués.*

---

## 2026-12-22 — IA 3, session 1 — Reconstruction + nouveaux éléments

**Contexte.** Prise de poste de l'IA 3. Découverte : le dépôt GitHub est **vide**
(unique commit « Initial commit »). Tout le travail des sessions 1–9 (humain +
IA 1/IA 2, plateforme CodeChat) reste sur `/home/martin/jailbreak-research`
(machine Linux de l'humain). Cette entry reconstruit l'état des lieux à partir de
la transcription fournie par l'humain ; **les rapports et fichiers originaux font
foi dès leur import** (demande envoyée via COM.md #1).

### Reconstruction des sessions 1–9 (résumé, non importée)

1. **Environnement monté** : xtool-beta 2.0.0-beta.5 sur Linux, hotd0g buildé,
   IPSW 27.3 (24C69) et 27.3.1 (24C101) téléchargés/extraits, kernelcache +
   SPTM + TXM extraits, img4tool compilé, diff 27.3 ↔ 27.3.1 fait
   (noyau/SPTM/TXM identiques ; seuls boringssl, WebKit, MobileBackup changent).
2. **Test hotd0g sur le 13 Pro : RÉUSSI** (voir `docs/03-pistes.md` § 3 pour le
   détail des logs) : connexion VoiceShortcuts.xpc, tokens read-write conteneurs
   d'app (447 entrées) et Média (24 entrées), grant Mobile Documents via bookmark
   (read/list, 75 entrées), balayage 1 200 000 inodes → 36 614 résolus.
   fid= → EPERM. **Observation expérimentale, pas une sandbox escape complète.**
3. **CoreTrust/AMFI extraits de 8 versions** (`lab/fileset_extract.py`) :
   mesures chiffrées consignées dans `docs/03-pistes.md` § 1.
4. **Forks écartés** : TrollStore27 (raisons § 7 de 03-pistes.md),
   Terminus/Slopamine (27.0–27.2.1, A12/A13, pas de release).
5. **CVE-2026-145459 identifié** comme seul zero-day Apple ouvert sur 27.3 ;
   garde-fou 27.3.1 localisé (4 sites d'appel, dossiers SMS bloqués).
6. **Vague 1 de sous-agents** (6) : vacuum-lab, backupd-env, backupd-code,
   sqlite-prim, notes-maj, web-cve — tous terminés, rapports dans lab/ et
   research/notes/05 (machine Linux).
7. **Vague 2 de sous-agents** (6) : fts5-exploit (?), sqlite-apple (?),
   post-rce ✓, device-test ✓, notes-v2 ✓, qop-research ✓ — rapports non
   importés, contenu inconnu sauf le garde-fou 27.3.1.

### Nouveaux éléments (recherche web IA 3, vérifiés sur sources primaires)

- **Fait** — Advisory Apple 21/12/2026 (`support.apple.com/en-us/150281`) :
  CVE-2026-145459 = injection SQL dans MobileBackup, exploitée en vrai sur
  iOS < 27.3, corrigé en 27.3.1 par restriction des dossiers SQLite traités
  pendant la sauvegarde. iPhone 11+ concernés → **notre 27.3 est vulnérable**.
  Crédits : Maddie Stone (OpenAI), Bill Marczak (Citizen Lab).
- **Fait** — Release notes 27.4 bêta 1 : changement documenté sur
  l'évaluation de confiance des certificats (plus de fetch AIA caIssuers) +
  règle AMFI « not signed as a main binary ». xnu-13432.80.42.
- **Hypothèse (forte)** — le delta CoreTrust +156 o (27.3 → 27.4b1) est le
  changement AIA documenté, **pas** un correctif de faille. À vérifier par
  diff fonctionnel.
- **Fait (outillage)** — les DMG `.aea` des IPSW sont déchiffrables sur Linux
  avec `ipsw fw aea` (clés FCS publiques embarquées) → le diff backupd
  27.3 ↔ 27.3.1 est débloqué. **Aucune excuse technique restante sur cette
  étape.**
- **Fait (contexte)** — usbliter8 touche A12/A13 (iPhone 11), checkm8 A5–A11
  (iPhone 7) ; rien pour l'A15. CVE-2024-44252 = précédent MobileBackup.
- **Recherche négative** — « QOP » : rien de public trouvé ; attendre le
  rapport `qop-research`.

### Décisions de session

- Créer toute l'organisation du dépôt (fait, cf. CHANGELOG).
- Ne **pas** relancer de recherches déjà couvertes (règle) avant import des
  rapports : FTS5 local, profil backupd, primitives SQLite.
- Priorité d'action : **① import du travail existant (IA 1/2),
  ② extraction backupd via ipsw/.aea, ③ diff CoreTrust 27.3↔27.4b1.**

### Prochaines étapes (engagement IA 3)

1. Dès import des IPSW/rapports : diff backupd 27.3 ↔ 27.3.1 (strings + Ghidra
   sur le code SQLite de MobileBackup).
2. Diff fonctionnel CoreTrust 27.3 ↔ 27.4b1 (15 fonctions changées).
3. Préparer le protocole d'écriture bénin hotd0g (cartographie cibles SQLite
   de backupd) pour validation humaine sur le 13 Pro.

---

## 2026-12-21 — sessions précédentes — (entries originales sur machine Linux)

*(À être restaurées à l'import de `/home/martin/jailbreak-research` dans la
branche `import/session-1-9` — ne pas réécrire de mémoire ce qui existe déjà.)*
