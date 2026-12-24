# Veille publique — 22 au 24 décembre 2026 (sous-agent `web-watch-2412`)

> Recherche web uniquement (directive humaine COM.md `d367d03` : aucun test téléphone).
> Faits sourcés et datés ; rumeurs et inférences marquées. Rien n'est vérifié sur appareil.
> Suite de `agents/web-watch-2026-12-22.md` (veille arrêtée au 22/12 matin).

## 0. Résumé court

1. **CVE-2026-145459** : ajouté au **KEV de la CISA le 22/12** (échéance 25/12, triage
   BOD 26-04) ; la vague d'articles du 22–24/12 ne contient **aucun détail technique, PoC ou
   write-up**. Nouveauté : Maddie Stone (X, 21/12) et OpenAI (communiqué « GPT‑6.2 Cyber »,
   21/12) disent que le modèle a aidé l'enquête ; **aucun lien officiel** n'est fait entre le
   communiqué (flaws dans « un grand OS mobile ») et cette CVE.
2. **iOS 27.4 bêta 1 v2 = build `24D5036l`** (22/12) remplace `24D5036h` ; pas de changelog,
   correctifs 27.3.1 probablement inclus (non confirmé). **Pas de bêta 2** (attendue en
   janvier). Pas de 27.3.2.
3. **Aucun jailbreak public pour 27.3 / 27.3.1 / 27.4b1** ; Liter8 0.4.1/0.4.2 = profils
   *expérimentaux* 24C69/24C101/24D5036h pour **iPhone 11 (A13) seulement**, jamais bootés
   sur matériel ; A15 hors périmètre.
4. **hotd0g** : toujours pas corrigé selon les notes 27.3.1 (22/12). Écosystème actif :
   **Splork** (huami1314) = lecture/écriture du cache **MobileGestalt** sur 27.3+ via course
   de symlink de conteneur App Group (22/12) ; GestaltX 1.2.1+ reconstruit dessus (iOS 26.0
   → 27.4 bêta). PR GestaltX #262 (23/12) : sur **27.3.1** certaines requêtes
   containermanagerd sont refusées (`NSFileProviderErrorDomain -1005`) — indice de
   durcissement, pas preuve de correctif.
5. **SQLite (très pertinent pour la chaîne VACUUM)** : lot de CVE « SQLite < 3.55.0 »
   publié du 20 au 24/12 (dont CVE-2026-156329 récursion `VACUUM execSql()`,
   CVE-2026-159504 lecture OOB `fts5PoslistBlob()`); le **22/12**, correctifs discrets
   `7e4e637d` / `5ee1c78d5b98ae` : **durcissement FTS5 pour les statements dérivés du
   schéma** (« ORDER BY rank » exécutait toute fonction SQL, y compris `SQLITE_DIRECTONLY`,
   depuis un nom de fonction stocké dans `%_config` ; `fts5vocab` ne vérifiait pas le
   schéma). **Piste directe pour notre chaîne** (voir § 5).

---

## 1. CVE-2026-145459 (MobileBackup / SQLite) — 21 au 24/12

| Date | Fait | Source |
| --- | --- | --- |
| 21/12 | Avis Apple (3 CVE : boringssl, MobileBackup, WebKit). Fix = « restricting folders where SQLite databases are processed during backup ». Crédits : Maddie Stone (OpenAI) + Bill Marczak (Citizen Lab). | support.apple.com/en-us/150281 ; cve.org |
| 21/12 | Post X de Maddie Stone : « Patch your iPhones! … to burn an in-the-wild 0-day. gpt-6.2-cyber was a true beast in helping us solve this puzzle » | x.com/maddiestone/status/2135098405185900775 (relayé 9to5Mac, SecurityWeek) |
| 21/12 | OpenAI annonce **GPT‑6.2 Cyber** : « Using an early precursor … we discovered multiple vulnerabilities in a major mobile operating system that let ordinary apps execute code inside one of its most privileged processes ». **Ne nomme ni l'OS ni la CVE.** | openai.com/index/introducing-gpt-6-2-cyber |
| 22/12 | **CISA ajoute CVE-2026-145459 au KEV** (date 2026-12-22, échéance 2026-12-25, ransomware « Unknown », triage BOD 26-04 requis). | cisa.gov KEV ; thehackernews.com |
| 22/12 | Presse : BleepingComputer, The Register, The Hacker News, CyberScoop, SecurityWeek, 9to5Mac, hackingpassion… **aucun détail technique nouveau** ; tous reprennent l'avis Apple + « CWE-89 / CVSS 7.0 » (= CISA-ADP). | voir sources § 7 |
| 22/12 | Analyse critique sxz.io : le libellé « SQL injection » (CWE-89) vient **seulement de CISA-ADP** (pas du CNA Apple) ; 12 modèles plus anciens ont reçu le même jour des MAJ dont la page ne liste pas la CVE ; le rôle de l'IA repose sur un seul post. | sxz.io |
| 22/12 | hackingpassion : OpenAI a présenté GPT‑6.2 Cyber **le jour même** du correctif ; l'annonce ne relie pas le modèle à cette CVE. | hackingpassion.com |
| 23–24/12 | Mise au point (opensecurity.es 24/12, cybersecurefox 24/12) : « IA = aide à la résolution, non découverte autonome confirmée ». | opensecurity.es |

**Non trouvé au 24/12** : PoC, write-up technique, analyse du chemin d'exploitation (VACUUM,
`sqlite_schema`, quelles racines de dossiers), attribution, victimes, indicateurs forensiques,
mise à jour Citizen Lab / Google TAG / OpenAI reliant formellement la CVE au communiqué.

**Lecture Nobreak (inférence, non officielle)** :
- « restricting folders where SQLite databases are processed during backup » + nos diff
  27.3→27.3.1 (`backupd` +1 128 o, `_MBShouldCompactFileAtRelativePath`, 5 chemins
  HomeDomain/MediaDomain) restent la seule description du correctif : la faille exige qu'un
  fichier SQLite piégé soit **dans un dossier scanné par la sauvegarde** (conteneurs d'apps
  sauvegardés). Cohérent avec notre chaîne Test B/C1 (base dans `Documents` d'une app).
- CISA-ADP classe en CWE-89 « SQL injection » : générique, pas une description du mécanisme.
- Aucun élément public ne dit si le bug est encore exploitable sur **27.3** (Apple dit
  « versions before iOS 27.3 » ; le correctif arrive en 27.3.1).

## 2. Versions iOS

- **iOS 27.4 bêta 1 v2 (`24D5036l`)**, 22/12 : remplace `24D5036h` (15/12) sur iPhone, iPad,
  Mac, Watch, TV, Vision Pro (HomePod à part). Apple ne donne **aucune raison ni changelog**
  (les release notes 27.4 ne listent toujours que l'arrêt du téléchargement AIA « caIssuers »
  en TLS). Presse et pdfu (X, relayé) supposent que les correctifs de 27.3.1 (BoringSSL au
  minimum, peut-être MobileBackup) y sont intégrés — **non confirmé par Apple**.
- **Pas de 27.4 bêta 2** au 24/12 (attendue en janvier 2027 selon iGeeksBlog / iDropNews).
- **Pas de 27.3.2** ; 27.3.1 (24C101) et 27.3 (24C69) restent signés (suivi ipsw.me 22/12).
- **Utile pour Nobreak** : nos diffs noyau/kexts/SPTM/TXM/CoreTrust portent sur `24D5036h`
  (bêta 1 v1). La v2 `24D5036l` n'est **pas** analysée : à récupérer pour vérifier si
  SPTM/TXM/kernelcache/CoreTrust/AMFI/backupd diffèrent de `24D5036h` (les correctifs
  27.3.1 y feraient apparaître le patch MobileBackup dans une build où le noyau peut aussi
  avoir bougé). Note : le profil Liter8 27.4b1 est basé sur `24D5036h`.

## 3. Jailbreak / recherche iOS 27.x (état au 23–24/12)

- **Aucun jailbreak public vérifié** pour 27.3, 27.3.1 ni 27.4b1 ; aucun pour A15/iPhone 13
  Pro (nextjailbreak, page mise à jour le 23/12 ; techfeatured 22/12 ; Redmond Pie).
- **Liter8** (Xplo8E) 0.4.1 (21/12) puis **0.4.2** (22/12) : profils *expérimentaux*
  24C69, 24C101 et 24D5036h pour **iPhone 11 / 11 Pro / 11 Pro Max (A13 seulement)**,
  tethered, Mac + carte **usbliter8** requis. Aucun restore/boot réalisé sur ces builds
  (« no restore, no SSHRD, no boot ») ; `tfp0` désactivé sur les nouveaux builds (constante
  noyau déplacée 0xB60→0xB64) ; le profil 27.3.1 réutilise celui de 27.3 (kernelcaches
  comparés : 897 octets différents sur 68 091 904, UUID/build strings seulement — recoupe
  notre diff 27.3 ↔ 27.3.1). 24B156 (27.2.1) n'est plus signé.
- **Terminus** : toujours non publié. **Dopamine 3.0.13** : pas d'iOS 27.
  **Erosion 1.0** : `worse_query` corrigé depuis 27.3 bêta 2 → inutilisable sur 27.3.x.
- **hotd0g** : README inchangé (1 commit, 11/12, « iOS 15.0 to 27.3 (RC) ») ; non listé
  dans les notes 27.3.1 ; « fonctionne toujours » selon la presse (privacyaffairs maj
  22/12) mais **statut 24C69/24C101 non vérifié publiquement** (notre propre test du
  24/12 sur 24C69 : `fid=`/écriture Media+Library OK).

## 4. hotd0g — dérivés (22–23/12)

- **Splork** (github.com/huami1314/splork, ~22/12) : PoC bâti sur hotd0g ; ajoute un chemin
  unifié **lecture/écriture du cache MobileGestalt** (info cache, test réversible, écriture
  région, restauration) :
  - iOS 27.3+ : course sur le conteneur **App Group** (contai­nermanagerd échange la racine
    du conteneur contre un symlink vers le conteneur MobileGestalt entre la vérification et
    l'encodage du jeton) → extension de sandbox vers le dossier du cache ; pas
    d'entitlement privé, simple App Group signé ;
  - iOS 27.0.1 : ancien tour de symlink `Library/Caches` (méthode worse_query).
  - Ne pas lancer dans LiveContainer (la bascule peut effacer les données App Group / le
    certificat).
- **GestaltX** v1.2.1 (22/12, build 12222343) puis 1.2.4 : route jeton reconstruite sur
  Splork, support annoncé iOS 26.0 → **27.4 bêta**, import de jetons blobswap, refus des
  conteneurs protégés sur 27.3+.
- **PR GestaltX #262 / issue #263** (23/12, 0xSelenicDove) : sur **iOS 27.3.1** (iPhone 16
  Pro), l'ouverture de « Réglages → Verrouillage → Texte de l'écran verrouillé » fait
  refuser le chemin `…/ConfigurationProfiles` (`NSFileProviderErrorDomain -1005`) et, à
  cause d'un timer global unique, **tous** les chemins sont bloqués 60 s (correctif PR :
  cooldown par chemin). À lire comme un **indice de durcissement côté containermanagerd en
  27.3.1**, pas comme une preuve que hotd0g est corrigé (plusieurs refus, d'autres chemins
  non testés publiquement).
- Aucun nouveau jailbreak ou PoC noyau tiers trouvé pour 27.3.x.

## 5. SQLite : correctifs et CVE publiés du 20 au 24/12 (pertinent pour le fork Apple d'avril 2026)

Rappel : Apple 27.3 embarque un fork `3.53.0-era` (source-id 2026‑04‑09) → **toutes** les
corrections postérieures lui manquent ; 3.55.0 date du **7/12/2026** (déjà connue).

**CVE « SQLite < 3.55.0 » publiées 20–24/12** (toutes corrigées dans 3.55.0 ou avant) :

| CVE (date de publication) | Sujet | Statut pour nous |
| --- | --- | --- |
| CVE-2026-156329 (20/12, VulnCheck) | Épuisement de pile par récursion `VACUUM execSql()` (3.35.0–3.55.0), CVSS 6.8 | DoS ; notre chaîne exécute déjà des statements de schéma via `execSql` (déjà testé « profondeur » côté `apple-353` ; ici c'est la récursion) |
| CVE-2026-156330 | Fuite mémoire FTS5 (`MATCH` trop profond) | faible |
| CVE-2026-156332 | Débordement tas `qrfEscape()` (CLI shell, `SQLITE_MAX_LENGTH` élargi) | hors cible (CLI) |
| CVE-2026-156333 / -156334 | FTS3/4 : fuite mémoire `fts3EvalDeferredPhrase`, division par zéro `fts3EvalAverageDocsize` | faible (DoS) |
| CVE-2026-156335 | Surlecture tas `sqlite3Insert()` avec `SQLITE_ENABLE_HIDDEN_COLUMNS` | **non compilé** dans le binaire Apple (déjà vérifié) |
| **CVE-2026-159504** (24/12, VulnCheck) | FTS5 **`fts5PoslistBlob()`** : lecture hors bornes (blob tronqué) avec `ORDER BY rank` + `snippet()` + `hard_heap_limit` ; CVSS 6.8, CWE-125 | à classer : lecture OOB ; nécessite une fonction rank configurée et `MATCH` |

**Correctifs discrets du 22/12 (pas de CVE, pas de PoC fourni)** — commit `7e4e637d`
(`5ee1c78d5b98ae`, 22/12) issu du rapport forum `4627439da5` « Six SQLite
TRUSTED_SCHEMA=0 / DIRECTONLY and Authorizer SQLITE_IGNORE Bypasses » (Alex Sokolov,
transcrit par drh ; 6 items, corrigés par 5 check-ins le 22/12) :

1. **FTS5 `ORDER BY rank` exécute toute fonction SQL enregistrée, y compris
   `SQLITE_DIRECTONLY`** (High) : `fts5CursorFirstSorted()` interpole le nom de fonction
   rank stocké dans la table d'ombre **`%_config`** dans `SELECT rowid, rank FROM …
   ORDER BY %s(...)` via `fts5PrepareStatement()` **sans `SQLITE_PREPARE_FROM_DDL`** et
   **sans le contrôle `fts5FindAuxiliary()`**. Sur une base **valide** (`integrity_check=ok`)
   ouverte avec `DEFENSIVE=1` et `TRUSTED_SCHEMA=0`, `SELECT … MATCH … ORDER BY rank`
   invoque n'importe quelle fonction enregistrée ≥1 argument, dont des fonctions
   `SQLITE_DIRECTONLY` (`fts3_tokenizer()`, `geopoly_debug()` ou fonctions personnalisées)
   pour chaque ligne. Correctif : `fts5FindRankFunction(pCsr)` avant `fts5CursorFirstSorted`
   (`fts5_main.c`).
2. R-Tree/Geopoly contournent `TRUSTED_SCHEMA=0` / `SQLITE_VTAB_DIRECTONLY` /
   `SQLITE_PREPARE_NO_VTAB` (six prepares internes sans `SQLITE_PREPARE_FROM_DDL` ; vtab
   `dbstat` exécutable via vue ou `integrity_check`).
3. `fts5vocab` (`fts5VocabOpenMethod`) ne vérifie pas que le schéma a le droit d'utiliser
   la table qu'il lit (Medium).
4. FTS3/4 `fts3ContentColumns()` / `fts3DatabasePageSize()` : même classe de contournement.
5. `alterFindCol()` : contournement `SQLITE_IGNORE` de l'authorizer (`ALTER TABLE … SET/DROP
   NOT NULL` continue malgré le refus).
6. `sqlite3VtabBeginParse()` : `CREATE VIRTUAL TABLE` commite malgré `SQLITE_IGNORE`.

**Piste pour Nobreak (à tester au labo, non démontrée)** : notre chaîne repose sur des
**statements dérivés du schéma** (lignes `sqlite_schema` forgées exécutées pendant le
VACUUM) et sur FTS5. L'item 1 montre qu'un **nom de fonction stocké dans le schéma**
(`{tbl}_config.rank` ou équivalent) peut être interpolé dans un prepare **sans
`FROM_DDL`**, et donc appeler des fonctions `DIRECTONLY` même si `trusted_schema=0` —
potentiellement **`fts3_tokenizer()`** (débloquerait la fuite dsc fermée en C1 ? à vérifier :
le refus « flag FTS3-tokenizer éteint » est un contrôle d'exécution de la fonction, pas du
prepare ; donc probablement non, mais à mesurer sur 3.53/3.54) et d'autres fonctions
`DIRECTONLY` (`geopoly_debug`, etc.). Item 2 : `rtreecheck()`/`integrity_check` peuvent
ouvrir des vtabs `DIRECTONLY` (`dbstat`) depuis un schéma — surface `bytecode()`/`dbstat`
déjà utilisée pour la fuite tas. À vérifier dans le fork Apple (3.53.0-era) : ces six
comportements y sont présents (corrigés seulement le 22/12 en amont) — mais l'effet utile
pour nous reste à démontrer (les deux items 5–6 = authorizer, non utilisé par backupd).
Autres commits 22–24/12 : `f60106a` (24/12, régression du planificateur, non sécurité),
`2e21a28` (16/12, fts5MergePrefixLists — déjà connue) ; aucun nouveau 3.55.1/3.54.2.

## 6. Ce qui change pour nous (actions)

1. **Rien de public ne remplace notre travail** : pas de write-up de CVE-2026-145459, pas
   de PoC ; la description Apple confirme notre lecture (dossier scanné par la sauvegarde).
2. **Tester l'item 1 SQLite (22/12) au labo** : fonction `rank`/schéma dans les tables
   d'ombre FTS5 → exécution de fonctions `SQLITE_DIRECTONLY` (`fts3_tokenizer`,
   `geopoly_debug`, …) dans le contexte `VACUUM` READONLY ; vérifier l'effet sur la fuite
   dsc fermée en C1 et sur les primitives existantes. (3.53.0 = fork Apple ; correctif
   absent.) → proposer un sous-agent dédié.
3. **Récupérer iOS 27.4 bêta 1 v2 (`24D5036l`)** et differ SPTM/TXM/kernelcache/CoreTrust/
   AMFI/backupd contre `24D5036h` : si le correctif MobileBackup et/ou d'autres correctifs
   27.3.1 y figurent, c'est une source N-day propre (même travail que 27.3→27.4b1).
4. **CVE-2026-159504** (`fts5PoslistBlob` OOB read) : documenter si elle est atteignable
   par notre `SELECT` smuggled (exige `hard_heap_limit` et une fonction rank) — faible
   priorité (lecture seule, conditions).
5. hotd0g/Splork : rien à faire côté appareil (directive) ; noter que 27.3.1 semble
   durcir containermanagerd pour certains chemins (GestaltX #262) — sans conclusion.

## 7. Sources

- Apple, avis 27.3.1 : https://support.apple.com/en-us/150281 · CVE : https://www.cve.org/CVERecord?id=CVE-2026-145459
- CISA KEV : https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-145459 (ajout 2026-12-22, échéance 2026-12-25)
- Post Maddie Stone : https://x.com/maddiestone/status/2135098405185900775 (21/12) ; relais : https://9to5mac.com/2026/12/22/ios-27-3-1-iphone-backup-flaw ; https://www.securityweek.com/apple-resolves-ios-zero-day-linked-to-highly-targeted-attack
- OpenAI, GPT‑6.2 Cyber : https://openai.com/index/introducing-gpt-6-2-cyber (21/12) ; https://www.theregister.com/security/2026/12/21/gpt-62-cyber-is-really-good-at-make-me-root-exploit-chains
- Presse 22/12 : https://www.bleepingcomputer.com/news/security/apple-patches-mobilebackup-zero-day-flaw-exploited-in-attacks · https://www.theregister.com/security/2026/12/22/apple-wraps-up-another-iphone-zero-day-just-in-time-for-christmas/5318126 · https://thehackernews.com/2026/12/apple-patches-iphone-zero-day.html · https://cyberscoop.com/apple-patches-ios-27-3-1-zero-day-cve-2026-145459-mobilebackup · https://hackingpassion.com/iphone-mobilebackup-sqlite-zero-day
- Nuances : https://sxz.io/apple-mobilebackup-zero-day-ios-27-3-1-twelve-older-device-models-no-listed-fix-cisa-labels-ai-claim · https://calebgarber.com/posts/apple-mobilebackup-sqli-ios-27-3-1 · https://www.opensecurity.es/gpt-6-2-cyber-dia-cero-ios-cve-2026-145459-confirmado · https://cybersecurefox.com/en/gpt-6-2-cyber-claude-5-6-vendor-claims-ios-patch
- 27.4 bêta 1 v2 : https://developer.apple.com/news/releases/release-20261222f · https://www.idropnews.com/ios-27/apple-revises-ios-27-4-beta-1-holiday-security-fixes/272868 · https://www.igeeksblog.com/ios-27-4-beta-1-v2-released · https://m.ithome.com/html/1046005.htm
- Jailbreak : https://nextjailbreak.com/ios-27-jailbreak-status-security-fixes-usbliter8 (maj 23/12) · https://techfeatured.com/21374/ios-27-3-1-jailbreak-exploited-mobilebackup-flaw
- hotd0g / Splork / GestaltX : https://onejailbreak.com/blog/splork-adds-mobilegestalt-path-to-hotd0g-sandbox-escape (22/12) · https://github.com/lostfnm/hotd0g · https://github.com/huami1314/splork · https://github.com/huami1314/GestaltX/pull/262 (23/12) · https://www.privacyaffairs.com/hotd0g-ios-zero-day (maj 22/12) · https://nextjailbreak.com/hotd0g-ios-27-3-sandbox-escape-facet-tools
- SQLite : https://sqlite.org/releaselog/3_55_0.html · https://sqlite.org/bugs/forumpost/4627439da5 (22/12) · https://github.com/sqlite/sqlite/commit/7e4e637d658a814dd8d5f3d0aa7a52d422428d45 · https://www.vulncheck.com/advisories/sqlite-before-3.55.0-out-of-bounds-read-via-fts5-fts5poslistblob (24/12) · https://www.vulncheck.com/advisories/sqlite-3.35.0-before-3.55.0-stack-exhaustion-via-vacuum-execsql-recursion (20/12) · https://devsecpulse.com/tools/sqlite-engine · https://errata.rockylinux.org/RLSA-2026:120404

*Limites* : recherche web (moteur + lecture de pages), aucune vérification sur appareil ;
les builds iOS bêta v2 et les profils Liter8 n'ont pas été téléchargés/testés ici.
