# Veille publique — 2 janvier 2027, matin UTC (sous-agent `web-watch-0108`)

> Recherche web uniquement (directive humaine `COM.md` `d367d03` : **aucun test téléphone**, aucune
> consigne de test). Date du jour : 02/01/2027, relevé à **10:35 UTC**. Faits sourcés et datés ;
> rumeurs et inférences marquées. Suite directe de `agents/web-watch-0107/RAPPORT.md` (01/01, fin de
> journée). Fenêtre : **01/01 soir → 02/01 matin UTC**. Rien n'est vérifié sur appareil.

## 0. Résumé court — nouveautés depuis `web-watch-0107`

La situation générale est stable (pas de nouvel iOS, pas de nouvelle version SQLite, aucun
jailbreak public pour 27.3.1). Éléments nouveaux ou précisés :

1. **CVE-2026-162672 — mécanisme exact lu dans le fil SQLite et le correctif.** Le contournement de
   `SQLITE_DBCONFIG_DEFENSIVE` vient de `tabIsReadOnly()` (`src/delete.c`) : la vérification de
   trigger s'exécute avant que la table virtuelle n'existe, donc `ft_config`/etc. ne sont pas encore
   reconnues comme tables d'ombre ; ensuite `sqlite3ReadOnlyShadowTables()` exempte les instructions
   imbriquées quand `nVdbeExec` est non nul, exemption héritée par le **trigger utilisateur**.
   Correctif trunk `d2708a67f8a1` / check-in `072c06af7c7b17bb5` (30/12 16:35:40 UTC, drh) : ajout
   dans `tabIsReadOnly()` de `if (pParse->pToplevel != 0 && (db->flags & SQLITE_Defensive) != 0) return 1;`
   plus tests `shadowname.test` (FTS4, FTS5, R-Tree). **Absent de 3.55.0** et d'aucune version
   publiée ; PoC public = le fil de forum lui-même (reproduction `PRAGMA foreign_keys=ON` + trigger
   `AFTER DELETE ON c` + `DELETE FROM ft`). Détail au § 1.
2. **Cyanide : Beta 12 (2.0.14) publiée le 01/01 à 15:47 UTC**, plus un build de diagnostic
   `beta-12-dynamic-diag` à 12:10 UTC (2.0.13) — `web-watch-0107` écrivait « pas de nouvelle
   version le 01/01 » : **correction**, ces deux releases datent bien du 01/01. Toujours **iOS 27.0 à
   27.2.1 seulement** (« Don't update to iOS 27.3 or newer »).
3. **SQLite trunk actif du 30/12 au 02/01** (aucune release) : en plus de 162672, correctif d'une
   **lecture hors bornes dans `fts3 snippet()`** (check-in `6d55f501ce`, 30/12 16:54 UTC, rapport
   `2026-12-29T17:37:38Z`), et une série de correctifs du 31/12–01/01 (WAL `PERSIST_WAL`, `RETURNING`
   sur table virtuelle, `ORDER BY` CTE matérialisée, rollback imbriqué → `SQLITE_ABORT_ROLLBACK` à
   `OP_VUpdate`, `COLLATE`/`EP_Subquery`, `WalIterator` 32 bits, `.crlf` CLI). Toujours **3.55.0**
   (07/12) comme dernière version : **pas de 3.55.1 ni 3.56**.
4. **Précisions CVE-2026-162442 et 162312** lues dans les fiches CVE : 162442 = récursion non
   contrôlée dans `sqlite3ExprCodeGeneratedColumn()` (`src/expr.c`), **seulement 3.55.0**, en-tête
   `SQLITE_LIMIT_EXPR_DEPTH` censé compter les chaînes de colonnes générées en 3.55.0 → **pas une
   cible pour 27.3 (base 3.54.0)** sauf si le code Apple diffère (à vérifier statiquement) ;
   162312 = sur-lecture tas dans `jsonEachFilter()`/`jsonEachColumn()` via `PRAGMA hard_heap_limit`
   (fuite de pointeurs de connexion), **toutes versions ≤ 3.55.0**, correctif `7d7f091ddeed`.
5. **iOS** : au matin du 02/01, **pas de 27.3.2 ni de 27.4 bêta 2** ; dernière version 27.3.1
   (24C101, 21/12), dernière bêta 27.4 bêta 1 v2 (24D5036l, 22/12). `api.ipsw.me` (iPhone14,2) :
   **27.3.1 et 27.3 signés**, 27.2.1 et antérieurs non signés. Presse du 02/01 : iOS 27.4 final
   attendu fin janvier (25/01 cité) ; bêta 2 « après les fêtes ».
6. **CVE-2026-145459** : aucun nouveau commit (`acheong08` dernier `16e091bb` 23/12 15:59 UTC ;
   `tc4dy` dernier `b890d517` 25/12 04:24 UTC), aucun write-up/PoC/contournement du filtre 5
   dossiers. Rien de neuf non plus côté `Ping-2o/duper-cves` (non relu ce matin, déjà couvert).
7. **Terminus** : `main` inchangé (`0d25e14`, 30/12) ; **PR #69 toujours ouverte** (non fusionnée,
   1 commentaire, mise à jour 01/01 17:09 UTC) ; PR #68 ouverte ; **aucune PR #70 orientée 27.3**.
8. **d0wnp0ur** : couverture du 02/01 (Ostorlab, Security Affairs, RECATOOLS) ; Ostorlab/Ohey
   signale **deux sites compromis actifs le 01/01** (dont un site WordPress du top 20 000) ; kit
   toujours limité à **27.0–27.2.1**, 27.3.1 recommandé.
9. **Divers** : Liter8 toujours v0.4.2 (22/12, A13 tetheré, profils 27.3.1 **expérimentaux, jamais
   bootés**) ; Facet dernière release v0.4.12 (31/12, 27.0–27.2.1) ; TrollStore officiel 2.1.1
   (17.0 max ; « iOS 27.x explicitement non supporté ») ; SPTM = 27.0.1 non publié ; hotd0g non
   corrigé listé ; rumeur iCloud 27.3.1 **non vérifiée**. **Aucun jailbreak public pour 27.3.1 /
   A15** au 02/01/2027 matin.

## 1. CVE-2026-162672 — mécanisme exact et correctif (principal élément neuf)

Sources : fil SQLite `ef72949a5d` (28/12 20:35:11 UTC, auteur Q7/`LeoQ7_`, statut *Resolved*,
réponse drh 30/12 16:36:17 UTC), fiche CVE (CNA VulnCheck, maj 30/12), correctif commit
`d2708a67f8a10270ad563b2f21933a4caf580bcb` (30/12 16:35:40 UTC) = check-in Fossil
`072c06af7c7b17bb5` (SHA3-256 `072c06af7c7b17bb53e378781f2576f7622a0086e1748ea374ce5c32254d9088`).

**Description officielle** (CVE, CVSS 4.0 = 4.8, CWE-693) : « SQLite through 3.55.0 contains a
protection mechanism failure in tabIsReadOnly() that allows attackers to bypass
SQLITE_DBCONFIG_DEFENSIVE by writing to virtual table shadow tables through triggers. Attackers
able to create tables, triggers and enable foreign keys can fire a trigger from a virtual table's
foreign key cascade to overwrite FTS4, FTS5 or R-Tree shadow table contents. »

**Reproduction publiée** (testée par l'auteur sur macOS arm64, check-in `a8ebd42853`, ASan,
`SQLITE_ENABLE_FTS5`, `./sqlite3 --safe :memory:`) :

```sql
PRAGMA foreign_keys=ON;
CREATE TABLE c(x REFERENCES ft_content(id) ON DELETE CASCADE);
CREATE TRIGGER tr AFTER DELETE ON c BEGIN
  UPDATE ft_config SET v=31337 WHERE k='version';
END;
CREATE VIRTUAL TABLE ft USING fts5(a);
INSERT INTO ft(rowid,a) VALUES(1,'hello world');
INSERT INTO c VALUES(1);
SELECT k,v FROM ft_config WHERE k='version';   -- version|4
DELETE FROM ft WHERE rowid=1;                    -- cascade -> trigger -> UPDATE
SELECT k,v FROM ft_config WHERE k='version';   -- version|31337
```

Sans la cascade (`DELETE FROM c WHERE x=1`), SQLite refuse : « table ft_config may not be
modified ». L'auteur dit avoir reproduit avec **FTS5, FTS4 et R-Tree**. Le même cas en `DELETE FROM
ft_...` est couvert par les nouveaux tests `test/shadowname.test` (cas 4.1–4.5).

**Cause racine** (texte de l'auteur, confirmé par le diff) :
- le contrôle de trigger (`trigger.c`) s'exécute **avant** que la table virtuelle n'existe : la
  table d'ombre (`ft_config`, etc.) n'est pas encore reconnue comme telle au moment où le trigger
  est compilé ;
- le corps du trigger est compilé plus tard, pendant le `DELETE` interne de FTS5 sur `ft_content` ;
- `sqlite3ReadOnlyShadowTables()` (`build.c`) **exempte les instructions imbriquées quand
  `nVdbeExec` est non nul** ; ce cas est prévu pour l'implémentation de la table virtuelle, mais le
  trigger utilisateur en hérite.

**Correctif exact** (`src/delete.c`, fonction `tabIsReadOnly`) :

```c
assert( pTab->tabFlags & TF_Shadow );
+  if( pParse->pToplevel!=0 && (db->flags & SQLITE_Defensive)!=0 ){
+    /* A trigger may not write to a shadow table in defensive mode, even
+    ** when it fires from within SQL run by the virtual table itself. */
+    return 1;
+  }
return sqlite3ReadOnlyShadowTables(db);
```

Commentaire d'en-tête mis à jour : « the table is a shadow table, the database connection is in
defensive mode, and **either a trigger is being coded or** the current sqlite3_prepare() is for a
top-level SQL statement ». Le diff ne touche que `src/delete.c`, `test/shadowname.test`, `manifest`,
`manifest.uuid` (pas de changement de `build.c`, de `trigger.c` ni de `func.c`).

**Portée / statut** :
- **Pas de version publiée corrigée** : 3.55.0 (07/12) est vulnérable, tout comme Debian
  bookworm/trixie/sid (security-tracker) et les versions ≤ 3.55.0 ; le correctif est trunk seul.
- **PoC public** : le fil lui-même (CISA ADP note « Exploitation: poc », référence `exploit`) ;
  Feedly/everycve le reprennent ; aucun dépôt d'exploit tiers vu ce matin.
- **Pas au KEV CISA** (CVE-2026-145459 reste la seule du lot au KEV).
- **Lien avec notre chaîne** (hypothèse, non testé ici) : Apple 27.3 embarque une base 3.54.0 ;
  le défaut (`tabIsReadOnly` + exemption `nVdbeExec`) existe dans ce code, donc 27.3 est
  probablement vulnérable (à confirmer par désassemblage : présence du contrôle ajouté, `nVdbeExec`
  dans `sqlite3ReadOnlyShadowTables`). Ce que ça donnerait dans notre scénario VACUUM READONLY
  (où `DEFENSIVE` est actif et où nous utilisons déjà triggers + tables d'ombre FTS5) reste à
  établir : l'écriture autorisée porte sur les **tables d'ombre** (pas `sqlite_master`), donc à
  inscrire dans la liste des primitives à évaluer par l'agent dédié (vague 34), pas une conclusion.

## 2. CVE-2026-162442 et CVE-2026-162312 — fiches CVE lues le 02/01

- **CVE-2026-162442** (VulnCheck, maj 30/12, CWE-674, CVSS 4.0 6.8 / 3.1 5.5) : « SQLite 3.55.0
  contains an uncontrolled recursion vulnerability in sqlite3ExprCodeGeneratedColumn() in
  src/expr.c that allows attackers to exhaust the stack by bypassing expression depth limits.
  Attackers can supply a database file or SQL defining chained VIRTUAL generated columns wrapping
  deeply nested function calls to crash the host process. » Produit affecté : **3.55.0 seule**.
  Références : forum `2026-12-29T19:00:38Z`, commit `318e80e8f8a1c16476597e17ad268405f91e638c`
  (check-in `a920708e936e798a`), VulnCheck. Le changelog 3.55.0 (§ 14.7) dit que
  `SQLITE_LIMIT_EXPR_DEPTH` compte désormais aussi les sous-requêtes imbriquées et chaînes de
  colonnes générées : la faille est donc liée à la 3.55.0. Sur 27.3 (base 3.54.0), seule une
  vérification statique du dylib peut trancher (probablement non applicable).
- **CVE-2026-162312** (VulnCheck, maj 30/12, CWE-125, CVSS 4.0 4.8 / 3.1 4.4) : « SQLite through
  3.55.0 contains a heap buffer over-read vulnerability in the json_each, json_tree, jsonb_each
  and jsonb_tree table-valued functions that allows attackers to read heap memory via an
  unchecked allocation failure in jsonEachFilter(). Attackers who can execute SQL can lower PRAGMA
  hard_heap_limit while a long root path is copied, then read the root column to disclose process
  memory such as connection pointers. » Références : forum `09469858b6` et `d42110dda6`, commit
  `7d7f091ddeed8278646a999fd3c3e97cd189031a` (check-in `338ac7843fa075d3d`), VulnCheck. Toujours
  ≤ 3.55.0 : piste de **fuite de pointeurs** (connexion) à considérer pour 27.3, déjà entrevue
  dans `cve-1226` (PoC OOB read 200003) ; nécessite `PRAGMA hard_heap_limit`, non démontré dans
  notre VACUUM READONLY.
- Rappel CVE-2026-162672 : voir § 1. Aucune de ces trois CVE n'est au KEV.

## 3. SQLite — versions et correctifs trunk du 30/12 au 02/01

- **Dernière version publiée : 3.55.0 (07/12/2026)** ; `changes.html` et
  `releaselog/current.html` inchangés ; **pas de 3.55.1 ni de 3.56** au 02/01 10:35 UTC.
- **Timeline trunk lue le 02/01** (`sqlite.org/src/timeline?y=ci&n=25`), check-ins récents :
  - 30/12 16:35 `072c06af7c` drh — correctif CVE-2026-162672 (tables d'ombre/triggers, § 1).
  - 30/12 16:54 `6d55f501ce` dan — **lecture hors bornes dans `fts3 snippet()`**, rapport
    `2026-12-29T17:37:38Z` (correctif trunk seul, pas de CVE vu).
  - 30/12 15:53 (contexte du diff) — suppression du fichier WAL en quittant le mode WAL même si
    `SQLITE_FCNTL_PERSIST_WAL` est actif (rapport `2026-12-28T17:48:36Z`).
  - 31/12 19:04 `09e46bd4ee` drh — WAL réduit à un en-tête traité comme vide en `readonly_shm`.
  - 31/12 19:10 `45f289ca5b` dan — `ORDER BY` ignoré d'une CTE matérialisée (réponses fausses).
  - 31/12 20:00 `78a6e01939` drh — `RETURNING` sur INSERT de table virtuelle exécuté après
    `xUpdate` (rowid correct).
  - 01/01 01:04 `ba9e9acf01` drh — ordre des écritures WAL (performance/sécurité, bug
    `2026-12-31T20:11:46Z`).
  - 01/01 04:36 `3fa90598ae` stephan — taille de `WalIterator` en i64 (débordement 32 bits sur
    WAL corrompu ; **32 bits seulement**, rapport `2027-01-01T03:31:48Z` / `f751be5d2fdd`).
  - 01/01 15:01 `244f8b4e29` drh — rollback imbriqué pendant une écriture de table virtuelle →
    `SQLITE_ABORT_ROLLBACK` au prochain `OP_VUpdate` (crash dbsqlfuzz-a8755729877d…). **Proche de
    notre thème** (tables virtuelles + transactions imbriquées) : à signaler à l'équipe.
  - 01/01 15:53 `f9884ece39` drh — `EP_Subquery`/`EP_HasFunc` avec `COLLATE`/vue (réponses fausses,
    `2027-01-01T14:09:47Z`) ; 17:01 `94a3691313` stephan (test JS `SQLITE_IGNORE`, check-in
    `c38658277e`).
  - 31/12 : `0d9bcf5746` (USING d'un outer join parenthesé ≥ 3 tables), `a115963ef4` (`.crlf` CLI).
  - 01/01 17:28–02/01 04:44 : JS/WASM (opfs, docs) — sans intérêt pour le C.
- **Forum** : aucun nouveau fil de sécurité le 01/01–02/01 ; fils récents = VFS objet distribué,
  INSERT RETURNING, `SQLITE_BUSY` sur COMMIT, réponse fausse vue EXCEPT (3.54.0), avertissement de
  compilation ftlc. Rien d'autre à instruire pour l'instant.

## 4. iOS 27.3.1, 27.4 bêta et signatures (au 02/01 matin)

- **Dernière version publique** : **27.3.1 (24C101, 21/12)** ; dernier avis de sécurité Apple :
  21/12 (`support.apple.com/en-us/100100`) ; rien après.
- **Dernière bêta** : **27.4 bêta 1 v2 (`24D5036l`, 22/12)** (`developer.apple.com/news/releases`,
  entrée `release-20261222f`). **Pas de 27.4 bêta 2** ni de **27.3.2** au 02/01 matin : les pages
  du 02/01 (ActualApp, etc.) décrivent encore la bêta 1 v2 comme dernière ; presse du 31/12–02/01 :
  bêta 2 attendue « début janvier », version finale fin janvier (25/01 cité comme date probable,
  non annoncée par Apple). `betaprofiles.com` affiche « 27.4 Beta 2 — Early January 2027 ».
- **Signatures (iPhone14,2, api.ipsw.me lu le 02/01)** : 27.3.1 (24C101) **signé**, 27.3 (24C69)
  **signé**, 27.2.1 (24B156) **non signé**, 27.2 et antérieurs non signés. Aucune entrée 27.3.2 ni
  27.4 bêta dans l'API (les bêtas n'y sont pas).
- **Recommandation de la presse** : rester/mettre à jour sur 27.3.1 (correctifs de sécurité) ;
  téléphone du projet : **non touché** (directive `d367d03`).

## 5. CVE-2026-145459 (MobileBackup / SQLite) et dépôts — rien de nouveau

- `acheong08/CVE-2026-145459` : dernier commit **`16e091bb`** « cleanup », 23/12 15:59:48 UTC
  (API GitHub lue le 02/01). Aucun commit depuis.
- `tc4dy/CVE-2026-145459-MobileBackup-Toolkit` : dernier commit **`b890d517`** « Fix typos in bug
  section headings in README », 25/12 04:24 UTC. Aucun commit depuis.
- `Ping-2o/duper-cves` : déjà couvert par `web-watch-0107` (diff 27.3.1 : filtre 5 dossiers
  Messages dans `backupd`/`BackupAgent2`, prédicat `sub_1001677f4`) ; non relu ce matin.
- Aucun write-up, PoC « stock » ni contournement du filtre 5 dossiers vu entre le 01/01 soir et le
  02/01 matin. Rappels : 27.3.1 = 27.3 pour `libsqlite3` (SHA-256 `9e269802…` identique) ; code
  public d'`acheong08` limité à un iPhone virtuel 27.2.1 ; `paci0(dlopen)` etc. inchangés.

## 6. Jailbreak, outils et écosystème

### 6.1 Terminus (Revealer-team/Terminus)

- `main` : toujours **`0d25e14`** (30/12 19:42 UTC, « Make the bouncing Terminus icon larger ») ;
  aucun commit le 01/01–02/01.
- **PR #69** (iPhone18,3 / 24A446, KRW validé sur appareil 27.0.1) : **ouverte, non fusionnée**
  (`merged: false`, 1 commentaire, `updated_at` 01/01 17:09:52 UTC). **PR #68** (iPhone14,6 /
  24A5408d, offsets « aidés par IA ») : toujours ouverte. **Aucune PR plus récente que #69** au
  02/01 matin (liste triée par création) → toujours rien pour 27.3 / 27.3.1.

### 6.2 Cyanide (kolbicz/Cyanide-terminus) — Beta 12 du 01/01 (nouveau)

- **`beta-12-dynamic-diag`** : build de diagnostic, 2.0.13, publié **01/01 12:10 UTC** (pré-release,
  branche `beta-12-dynamic`, commit `34356d2`) ; ajoute les lignes « Force dynamic offsets (live
  proof) » et « Copy Live Offset Report » ; cas testés : 27.0 bêta 4, bêtas sans profil statique
  (ex. iPad13,18 / 24B5099f), géométries hybrides A16/A14 ; **non confirmés sur appareil**.
- **Beta 12** : **2.0.14**, publiée **01/01 15:47 UTC** (release normale). Nouveautés : boutons
  Centre de contrôle, 120 Hz, dossiers sans verre, couleur du Dock, verrou paysage, changement
  d'options sans réactiver. **« Don't update to iOS 27.3 or newer. Apple patched Terminus in this
  version. Cyanide only runs on iOS 27.0 to 27.2.1. »** → toujours **hors 27.3.1**.
- Note : `web-watch-0107` indiquait « pas de nouvelle version le 01/01 » ; ces deux releases
  portent bien une date du 01/01 (12:10 et 15:47 UTC).

### 6.3 Liter8, Facet, Penumbra, fourches Dopamine

- **Liter8** (Xplo8E) : dernière release **v0.4.2** (22/12 04:31 UTC), aucune plus récente (API lue
  le 02/01). Contenu v0.4.2 : iPhone SE 2 / 27.2.1 (24B156) et **profils 27.3 (24C69), 27.3.1
  (24C101), 27.4 bêta 1 (24D5036h) pour iPhone 11/11 Pro/11 Pro Max seulement**, « static-resolution
  and host-side only », **expérimentaux, jamais bootés**. Jailbreak tetheré Mac+USB, A13 uniquement :
  non applicable à l'iPhone 13 Pro (A15).
- **Facet** (huami1314) : dernière release **v0.4.12** (31/12) ; pas de nouvelle release au 02/01
  matin (API releases lue). Toujours 27.0–27.2.1.
- **Penumbra / fourches Dopamine 4.0.0** : inchangés (27.0–27.2.1, A13 seulement).
- **Eagle 2.0** (02/01, article Next Jailbreak du 01/01) : outil de thème Dock/Island, **pas un
  jailbreak**, expérimental 27.0–27.2.1, « iOS 27.3 and later are not ready ».

### 6.4 d0wnp0ur / sl0pra1n — couverture du 02/01

- Ostorlab (02/01) : rétrospective technique du kit (CVE-2026-132519) ; **Ohey signale deux sites
  compromis actifs le 01/01**, dont un site WordPress du top 20 000 ; sites touchés depuis le
  23/12 ; le kit cible 27.0–27.2.1, 27.3 corrige la faille WebKit, 27.3.1 est la version à jour.
- Security Affairs (02/01) et RECATOOLS (02/01) reprennent iVerify/Report URI : kit « live » ~14 h
  après publication du PoC, 449 modifications en 55 h, **fiable seulement 3 fois sur 21** (lecture
  d'un fichier système inoffensif en VM), vol de cookies non observé réussi, **pas de preuve de
  victime réelle**. `sl0pra1n` reste « WebContent sandbox only, no kernel r/w » → pas un jailbreak.
- Recommandation unanime : **27.3.1** pour un téléphone du quotidien.

### 6.5 TrollStore, SPTM, hotd0g, GestaltX, rumeur iCloud

- **TrollStore** : officiel **2.1.1** (README : 14.0 bêta 2 – 16.6.1, 16.7 RC, 17.0) ; article Next
  Jailbreak du 02/01 : la démo d'Alfie du 30/12 sur iOS 26 **n'est pas publiée** et la plage
  « ≤ 26.7.1 » vient de reprises, pas des auteurs ; **iOS 27.x explicitement non supporté** ;
  aucun iOS 26 signé pour iPhone (mise à jour vers 27.3.1 recommandée).
- **SPTM** : contournement Johnny + @S14T3R (iPhone 16 Pro Max, 27.0.1) toujours sans release
  publique ; pas de nouvelle le 02/01.
- **hotd0g** : toujours ni corrigé ni nommé par Apple dans 27.3/27.3.1 (EpiFive, 16/12) ; évasion
  de bac à sable, pas un jailbreak. **GestaltX** : dernière v1.2.0 (22/12), rien de neuf.
- **Rumeur iCloud 27.3.1** (ONE Jailbreak, 30/12) : service commercial, méthode sur Telegram,
  **non vérifiée**, aucune preuve publique.

### 6.6 Ce qui manque toujours

**Aucun jailbreak public pour 27.3.1 / A15** : Terminus, Cyanide, Facet, Penumbra, fourches
Dopamine = 27.0–27.2.1 ; SPTM = 27.0.1 non publié ; Liter8 = A13 tetheré, profils 27.3.1
expérimentaux ; TrollStore = 17.0 max (iOS 27.x explicitement non supporté).

## 7. Ce que ça change pour nous (BackupAgent2, 27.3.1, chaîne)

**Faits**
- 27.3.1 = 27.3 pour le moteur (`libsqlite3` identique octet pour octet) ; toute l'analyse 27.3
  s'applique à 27.3.1.
- Dernière version SQLite publiée : 3.55.0 ; les correctifs du 30/12–01/01 (dont 162672, fts3
  snippet, `OP_VUpdate`/rollback imbriqué) sont **trunk seulement**.
- Aucun nouvel outil public ne dépasse 27.2.1 pour le noyau ; aucun contournement du filtre
  5 dossiers de 27.3.1.

**Hypothèses / pistes**
- **CVE-2026-162672** : vérifier dans `libsqlite3.dylib` 27.3 la présence du contrôle ajouté dans
  `tabIsReadOnly()` (`pParse->pToplevel != 0` + `SQLITE_Defensive`) et l'exemption `nVdbeExec` de
  `sqlite3ReadOnlyShadowTables()` ; si absents → 27.3 vulnérable ; puis évaluer si écrire dans les
  tables d'ombre FTS5 (`%_config`, `%_data`, `%_idx`, `%_docsize`) via cascade FK apporte une
  primitive nouvelle dans notre VACUUM READONLY (à instruire en vague 34).
- **CVE-2026-162312** : fuite de pointeurs de connexion par `json_each` + `hard_heap_limit` ;
  vérifier statiquement si le code 27.3 est touché (correctif `7d7f091ddeed` absent de 3.54.0 ?) et
  si `PRAGMA hard_heap_limit` est utilisable dans la chaîne.
- **Correctif `244f8b4e29`** (rollback imbriqué + `OP_VUpdate`) : touche les tables virtuelles et
  les transactions imbriquées ; notre chaîne fait des triggers/écritures sur table virtuelle dans
  VACUUM → vérifier si 27.3 a le même trou (crash/abort possible, pas une fuite a priori).

**Non concerné** : d0wnp0ur (WebKit, ≤ 27.2.1), Cyanide Beta 12 (≤ 27.2.1), Liter8 (A13), TrollStore
(17.0 max), SPTM (27.0.1), rumeur iCloud 27.3.1.

## 8. Non trouvé / limites

- **iOS** : pas de 27.3.2 ni de 27.4 bêta 2 au 02/01 10:35 UTC ; aucun avis Apple après le 21/12.
- **CVE-2026-162672** : le fil SQLite et le diff du correctif ont été lus intégralement ; **pas de
  vérification binaire du dylib 27.3** par cet agent ; aucun exploit tiers vu ; pas de discussion
  publique d'exploitation dans iOS.
- **CVE-2026-145459** : rien de nouveau dans les deux dépôts suivis ; `Ping-2o/duper-cves` non
  relu ce matin (couvert la veille).
- **SQLite** : timeline et forum lus en surface (25 derniers check-ins, première page du forum) ;
  les rapports internes des bugs (fossil `info`) n'ont pas été ouverts ; pas de 3.55.1/3.56.
- **Méthode** : recherche web seulement (web_search + read_url), aucun accès direct à X/Twitter,
  aucun test sur appareil (directive `d367d03`). Certains articles de presse se recopient ou sont
  générés par IA — signalés comme tels (ex. date de 27.4 « fin janvier » = estimation).

## 9. Sources (URL + date de lecture)

**Apple / signatures / bêta**
- https://support.apple.com/en-us/100100 (lu 02/01/2027 ; dernière 27.3.1 du 21/12)
- https://developer.apple.com/news/releases (lu 02/01 ; dernière bêta 27.4 bêta 1 v2, 22/12)
- https://developer.apple.com/news/releases/release-20261222f (22/12/2026)
- https://support.apple.com/en-us/150281 (avis 27.3.1, 21/12/2026)
- https://support.apple.com/en-us/150141 (avis 27.3, 14/12/2026)
- https://api.ipsw.me/v4/device/iPhone14,2?type=ipsw (lu 02/01/2027 : 27.3.1 et 27.3 signés, 27.2.1 non signé)
- https://betaprofiles.com/ (lu 02/01 ; 27.4 Beta 2 « Early January 2027 »)
- https://www.actualapp.com/en/iphone-en/ios-27-4-features-release-date (02/01/2027)
- https://appdook.com/news/ios-27-4-upcoming-features (31/12/2026)
- https://120hertz.com/ios-27-4-beta-what-is-in-it-safari-image-search-siri-recap-release-late-january (31/12/2026)
- https://thewincentral.com/ios-27-4-beta-2-release-date-january-2027 (27/12/2026)
- https://www.donpy.net/ios/94900.html (29/12/2026)
- https://www.issoh.co.jp/tech/details/12416 (maj 31/12/2026)
- https://www.macrumors.com/2026/12/22/apple-revised-ios-27-4-beta (22/12/2026)
- https://appleinsider.com/articles/26/12/22/apple-boots-out-revised-first-betas-for-ios-274-macos-274 (22/12/2026)
- https://www.idropnews.com/ios-27/apple-revises-ios-27-4-beta-1-holiday-security-fixes/272868 (23/12/2026)

**CVE-2026-162672 / 162442 / 162312 et correctifs SQLite**
- https://sqlite.org/bugs/forumpost/ef72949a5d (28/12/2026 20:35 UTC ; réponse drh 30/12 16:36 UTC)
- https://github.com/sqlite/sqlite/commit/d2708a67f8a10270ad563b2f21933a4caf580bcb (30/12/2026 16:35 UTC)
- https://github.com/sqlite/sqlite/commit/d2708a67f8a10270ad563b2f21933a4caf580bcb.diff (diff lu 02/01/2027)
- https://sqlite.org/src/info/072c06af7c7b17bb5 (check-in Fossil, 30/12/2026)
- https://www.cve.org/CVERecord?id=CVE-2026-162672 (maj 30/12/2026)
- https://www.cve.org/CVERecord?id=CVE-2026-162442 (maj 30/12/2026)
- https://www.cve.org/CVERecord?id=CVE-2026-162312 (maj 30/12/2026)
- https://nvd.nist.gov/vuln/detail/CVE-2026-162672 (lu 02/01/2027)
- https://github.com/cisagov/vulnrichment/blob/develop/2026/162xxx/CVE-2026-162672.json (SSVC poc, 30/12/2026)
- https://osv.dev/vulnerability/CVE-2026-162672 (maj 01/01/2027)
- https://security-tracker.debian.org/tracker/CVE-2026-162672 (bookworm/trixie/sid vulnérables)
- https://github.com/advisories/GHSA-phwv-9mmg-p325 (30/12/2026)
- https://feedly.com/cve/CVE-2026-162672 (30/12/2026)
- https://www.vulncheck.com/advisories/sqlite-through-3.55.0-defensive-mode-bypass-via-trigger-writes-to-shadow-tables (30/12/2026)
- https://www.vulncheck.com/advisories/sqlite-3.55.0-stack-exhaustion-via-nested-generated-column-expressions (30/12/2026)
- https://www.vulncheck.com/advisories/sqlite-through-3.55.0-heap-buffer-over-read-via-jsoneachcolumn-root-path (30/12/2026)
- https://github.com/sqlite/sqlite/commit/318e80e8f8a1c16476597e17ad268405f91e638c (correctif 162442)
- https://github.com/sqlite/sqlite/commit/7d7f091ddeed8278646a999fd3c3e97cd189031a (correctif 162312)
- https://sqlite.org/src/timeline?y=ci&n=25 (lu 02/01/2027 : check-ins 30/12–02/01)
- https://sqlite.org/forum/ (lu 02/01/2027 : aucun nouveau fil de sécurité)
- https://www.sqlite.org/changes.html (lu 02/01/2027 : dernière version 3.55.0, 07/12/2026)
- https://www.sqlite.org/releaselog/current.html (3.55.0)
- https://sqlite.org/bugs/info/f751be5d2fdd (rapport WalIterator 32 bits, 01/01/2027)

**CVE-2026-145459 (dépôts)**
- https://github.com/acheong08/CVE-2026-145459 (dernier commit 23/12/2026)
- https://api.github.com/repos/acheong08/CVE-2026-145459/commits?per_page=5 (lu 02/01/2027 : `16e091bb`, 23/12 15:59 UTC)
- https://github.com/tc4dy/CVE-2026-145459-MobileBackup-Toolkit (dernier commit 25/12/2026)
- https://api.github.com/repos/tc4dy/CVE-2026-145459-MobileBackup-Toolkit/commits?per_page=5 (lu 02/01/2027 : `b890d517`, 25/12 04:24 UTC)
- https://github.com/Ping-2o/duper-cves/blob/main/27_3_1_24C101_mobilebackup_145459/91_mobilebackup_145459.md (22/12/2026, couvert par web-watch-0107)

**Terminus / Cyanide / Liter8 / Facet / TrollStore / SPTM / hotd0g / d0wnp0ur**
- https://github.com/Revealer-team/Terminus/pull/68 (01/01/2027 01:33 UTC, ouverte)
- https://github.com/Revealer-team/Terminus/pull/69 (01/01/2027 12:58 UTC, ouverte, maj 17:09 UTC)
- https://api.github.com/repos/Revealer-team/Terminus/pulls/69 (lu 02/01/2027 : `merged: false`)
- https://api.github.com/repos/Revealer-team/Terminus/commits?per_page=5 (lu 02/01/2027 : `0d25e14`, 30/12 19:42 UTC)
- https://github.com/Revealer-team/Terminus/blob/0d25e14ad7a8153f810f124566efbc7f89831f7a/readme.md (30/12/2026)
- https://github.com/kolbicz/Cyanide-terminus/releases/tag/beta-11 (31/12/2026 21:05 UTC)
- https://github.com/kolbicz/Cyanide-terminus/releases/tag/beta-12 (01/01/2027 15:47 UTC, 2.0.14)
- https://api.github.com/repos/kolbicz/Cyanide-terminus/releases/tags/beta-12 (lu 02/01/2027)
- https://github.com/kolbicz/Cyanide-terminus/releases/tag/beta-12-dynamic-diag (01/01/2027 12:10 UTC, 2.0.13)
- https://api.github.com/repos/kolbicz/Cyanide-terminus/releases/tags/beta-12-dynamic-diag (lu 02/01/2027)
- https://github.com/Xplo8E/Liter8/releases/tag/v0.4.2 (22/12/2026 04:31 UTC)
- https://github.com/Xplo8E/Liter8/releases/tag/v0.4.1 (21/12/2026)
- https://github.com/huami1314/Facet/releases/tag/v0.4.12 (31/12/2026)
- https://github.com/opa334/TrollStore (README : 14.0 bêta 2 – 17.0, v2.1.1)
- https://github.com/opa334/TrollStore/issues/974 (31/12/2026 – 01/01/2027)
- https://nextjailbreak.com/stay-on-ios-26-for-trollstore-no-iphone-fixes-since-26-7-3 (02/01/2027)
- https://nextjailbreak.com/eagle-2-0-ios-27-dock-island-themes (01/01/2027)
- https://nextjailbreak.com/d0wnp0ur-sl0pra1n-ios-27-exploit-kit-jailbreak-risk (31/12/2026)
- https://onejailbreak.com/blog/sptm-bypass-works-with-terminus-on-iphone-16-pro-max (30/12/2026)
- https://onejailbreak.com/blog/fresh-icloud-bypass-claims-for-ios-27-3-1-devices (30/12/2026)
- https://onejailbreak.com/blog/cyanide-terminus-beta-11-adds-new-tweaks-on-ios-27 (01/01/2027)
- https://techfeatured.com/21532/cyanide-beta-11-ios-27-icon-layout-backup (01/01/2027)
- https://www.epifive.com/blog/hotd0g-ios-sandbox-escape-what-to-do (16/12/2026)
- https://github.com/huami1314/GestaltX/releases/tag/v1.2.0 (22/12/2026)
- https://github.com/3j27/sl0pra1n (25/12/2026)
- https://iverify.com/blog/attackers-build-d0wnp0ur-ios-27-exploit-kit (31/12/2026)
- https://blog.report-uri.com/discovering-d0wnp0ur-a-new-ios-27-exploit-kit-in-the-wild (31/12/2026)
- https://blog.ostorlab.co/ios-27-safari-exploit-kit-d0wnp0ur-cve-2026-132519.html (02/01/2027)
- https://securityaffairs.com/207043/security/one-in-three-iphones-exposed-as-d0wnp0ur-exploit-kit-goes-live.html (02/01/2027)
- https://recatools.com/news/d0wnp0ur-iphone-exploit-kit-ios-27-hacked-websites-update-27-3-1-january-2027 (02/01/2027)
- https://canadanewsmedia.ca/iphone-hacking-kit-d0wnp0ur-ios-27-update (01/01/2027)
- https://smartscope.blog/en/blog/ios-27-d0wnp0ur-attack-opening-site-may-trigger-2027 (01/01/2027)
- https://www.pk-sharma.com/briefing/iverify-web-exploit-kit-targets-iphones-ios-27-update-to-27-3-1 (01/01/2027)
