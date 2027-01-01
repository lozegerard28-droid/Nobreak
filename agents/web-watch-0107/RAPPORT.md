# Veille publique — 1er janvier 2027, fin de journée (sous-agent `web-watch-0107`)

> Recherche web uniquement (directive humaine `COM.md` `d367d03` : **aucun test téléphone**, aucune
> consigne de test). Date du jour : 01/01/2027 (soir UTC). Faits sourcés et datés ; rumeurs et
> inférences marquées. Suite directe de `agents/web-watch-0101/RAPPORT.md` (même jour, 16:50 UTC).
> Fenêtre : **01/01/2027** ; les faits antérieurs au 01/01 16:50 UTC déjà couverts par la veille
> précédente ne sont rappelés que pour mémoire. Rien n'est vérifié sur appareil.

## 0. Résumé court — quoi de nouveau depuis la veille du 01/01 (16:50 UTC)

La situation est stable : **aucun nouvel iOS, aucun nouveau jailbreak, aucun nouveau PoC**.
Éléments nouveaux ou précisés le 1er janvier :

1. **iOS** : dernière version publique **27.3.1 (24C101, 21/12)** ; dernière bêta **27.4 bêta 1 v2
   (`24D5036l`, 22/12)**. **Pas de 27.3.2, pas de 27.4 bêta 2** au soir du 01/01 (pages Apple
   Developer / Apple Security Releases, et articles japonais du 31/12–01/01). Aucun avis de sécurité
   Apple après le 21/12. La mise à jour 27.3.1 reste la bonne pour un téléphone du quotidien.
2. **`d0wnp0ur`** : pas de nouvelle cible ni de nouveau correctif le 01/01. Les reprises de presse
   (Times Indian, iPhone Mania, Creava, Next Jailbreak, 01/01) confirment : cibles **iOS 27.0 à
   27.2.1**, **27.3 et 27.3.1 protégés** (CVE-2026-132519 corrigée en 27.3 ; CVE-2026-113897
   retirée en 27.2). Aucun vol réel confirmé ; le kit reste « instable ». `sl0pra1n` reste limité
   au bac à sable WebContent. Rien pour notre chaîne BackupAgent2.
3. **CVE-2026-145459** : **aucun nouveau commit** dans `acheong08/CVE-2026-145459` (dernier 23/12
   15:59 UTC) ni dans `tc4dy/CVE-2026-145459-MobileBackup-Toolkit` (dernier 25/12). Toujours aucun
   write-up, PoC « stock » ni contournement du filtre 5 dossiers de 27.3.1. Confirmation
   indépendante (`Ping-2o/duper-cves`, 22/12) : seuls `backupd` et `BackupAgent2` changent en
   27.3.1 (prédicat `sub_1001677f4`, 5 dossiers Messages, drapeau `CompactMediaAttachments`) ;
   pas de changement noyau ni `libsqlite3` (SHA-256 `9e269802…` identique 27.3/27.3.1).
4. **Terminus** : deux PR ouvertes le **01/01** — **#68** (ligne d'offsets iPhone14,6 / 24A5408d,
   créée 01:33 UTC, par un contributeur, « offsets trouvés avec l'aide d'une IA », non validée) et
   **#69** (iPhone18,3 / 24A446, créée 12:58 UTC, **KRW validé sur appareil** sur iOS 27.0.1,
   kernelcache identique octet pour octet à iPhone18,1/24A446). Le `main` reste au commit `0d25e14`
   du 30/12 (45 profils exacts de 27.0 à **27.2.1**). **Toujours rien pour 27.3 / 27.3.1** : le
   bug ANE (HWX) est fermé en 27.3 bêta 1 et la fuite KASLR LZFSE en 27.3.
5. **Liter8** (déjà dans le paysage, absent de la veille précédente) : **v0.4.2** (22/12, aucune
   version plus récente au 01/01). Jailbreak **attaché (tethered)** par Mac + carte USB, **iPhone
   11 / 11 Pro / 11 Pro Max / SE 2** seulement (A13, pas A15). Profils **27.3 (24C69), 27.3.1
   (24C101) et 27.4 bêta 1 (24D5036h)** ajoutés le 21–22/12 mais **expérimentaux, jamais bootés
   sur un téléphone** (commits : « no restore, no SSHRD, no boot has happened »). Dernier build
   réellement booté : 27.3 bêta 1 / 27.2.1. Ne concerne **pas** l'iPhone 13 Pro (A15) ni un usage
   quotidien.
6. **Facet** : versions 0.4.0 à **0.4.12** publiées du 29 au 31/12 ; **toutes** limitées à
   **iOS 27.0–27.2.1** (outils RemoteCall/fonte via Terminus ; outils hotd0g à part). Pas 27.3.1.
7. **SQLite — deux CVE supplémentaires du 30/12**, non listés dans la veille précédente :
   - **CVE-2026-162672** : contournement de `SQLITE_DBCONFIG_DEFENSIVE` par `tabIsReadOnly()` —
     un trigger déclenché par une cascade de clés étrangères d'une table virtuelle peut écrire
     dans les **tables d'ombre** FTS4 / FTS5 / R-Tree. Correctif commit `d2708a67f8a1`
     (forum `ef72949a5d`), absent de 3.55.0. CVSS 4.0 4.8. **Piste à vérifier statiquement
     dans le dylib 27.3** (cf. § 6).
   - **CVE-2026-162442** : récursion non contrôlée dans `sqlite3ExprCodeGeneratedColumn()`
     (colonnes générées virtuelles chaînées) → épuisement de pile (DoS), signalé sur **3.55.0**
     seule (pas « through »). Pas de PoC public.
   Toujours **pas de 3.55.1 ni de 3.56** au 01/01 (dernière version : **3.55.0**, 07/12) ; les
   correctifs des 7 CVE du 15–30/12 et des deux ci-dessus restent sur **trunk seulement**.
   Aucun de ces CVE n'est au KEV CISA.
8. **TrollStore / SPTM / hotd0g** : inchangés. README officiel TrollStore = **14.0 bêta 2 → 17.0** ;
   l'issue #974 (31/12–01/01) n'est qu'une question d'utilisateur (« TrollStore lite » sur 27.2.1,
   un fork qui plante) — **iOS 27.x explicitement non supporté**. Contournement SPTM du 30/12
   toujours non publié (27.0.1, A16/A18). **hotd0g** toujours non corrigé (évasion de bac à sable,
   pas un jailbreak). La revendication iCloud pour 27.3.1 du 30/12 reste **non vérifiée**.
9. **Ce que ça change pour nous** : rien de bloquant ni de nouveau côté public. 27.3.1 reste
   identique à 27.3 pour le moteur (`libsqlite3` inchangé), donc toute l'analyse 27.3 reste
   valable. Le seul élément neuf à instruire est **CVE-2026-162672** (écriture dans les tables
   d'ombre malgré `DEFENSIVE`), à comparer au code du dylib 27.3 — sans garantie qu'il soit
   atteignable dans notre scénario VACUUM (où `DEFENSIVE` et les triggers sont déjà au cœur de la
   chaîne). **Aucun jailbreak public pour 27.3.1 / A15** au 01/01/2027.

## 1. CVE-2026-145459 (MobileBackup / SQLite) — état au soir du 01/01

| Date | Fait | Source |
| --- | --- | --- |
| 21/12 | Avis Apple 27.3.1 : CVE-2026-145459 (MobileBackup, « restricting folders where SQLite databases are processed during backup »), CVE-2026-114015 (boringssl), CVE-2026-145443 (WebKit, Private Relay). Crédits Maddie Stone (OpenAI) + Bill Marczak (Citizen Lab). Exploitée « against specific targeted individuals on versions of iOS before iOS 27.3 ». | support.apple.com/en-us/150281 ; cve.org |
| 22/12 | CISA ajoute CVE-2026-145459 au KEV (échéance 25/12, triage BOD 26-04). `Ping-2o/duper-cves` publie un diff binaire détaillé de 27.3.1 : seuls `backupd` et `BackupAgent2` changent (nouveau prédicat `sub_1001677f4` = 0 « sauter » si domaine `HomeDomain`/`MediaDomain` et chemin sous 5 dossiers Messages, ou drapeau `CompactMediaAttachments` actif ; 4 points d'appel dans `backupd`). | cisa.gov KEV ; github.com/Ping-2o/duper-cves |
| 23/12 | `acheong08/CVE-2026-145459` : 13 commits, dernier 15:59 UTC. `tc4dy/...-MobileBackup-Toolkit` (outil d'analyse). `iCrazeiOS/MobileBackupFix` (rétroportage). | api.github.com |
| 25/12 | `tc4dy` : dernier commit = correction de fautes dans le README (04:24 UTC). | api.github.com |
| 29–31/12 | Aucune mise à jour d'`acheong08` (lu à nouveau le 01/01 : dernier = `16e091bb…` « cleanup », 23/12 15:59:48Z). Reprises presse sans détail technique (XT.PT, ThreatFrontier, 31/12). | api.github.com ; xt.pt ; threatfrontier.com |
| 01/01 | **Aucun changement** : pas de write-up, pas de PoC stock, pas de contournement du filtre 5 dossiers publié. `searchandshield.com` (21/12) et `theOnlyErroX-404` rappellent que le code public ne vise qu'un iPhone virtuel 27.2.1 et combine 145459 avec le débordement FTS5 `17ca6256` ; « aucune exploitation vérifiée contre un iPhone stock ». | searchandshield.com ; github.com/theOnlyErroX-404 |

Rappels utiles (inchangés depuis `web-watch-0101`) : `WEAPONIZATION.md` d'`acheong08` — adresses
propres à l'iPhone14,6 / 27.2.1, `paci0(dlopen) = 0x69600001804602ac` calculée dans la VM, dylib
ad-hoc refusée par l'AMFI stock, pas d'oracle PAC stock, « Root in BackupAgent2 is not a
jailbreak ». **Sur 27.3.1**, le filtre `MBShouldCompactFileAtRelativePath` saute les 5 dossiers
Messages ; les conteneurs d'app et `Media/Downloads` restent traités (statique, `mobilebackup-fix`).
Aucune publication ne décrit de contournement de ce filtre.

## 2. iOS 27.3.1, 27.4 bêta et signatures

- **Dernière version publique** : **27.3.1 (24C101, 21/12)** — Apple Security Releases
  (`support.apple.com/en-us/100100`) et Apple Developer News (`developer.apple.com/news/releases`).
- **Dernière bêta** : **27.4 bêta 1 v2 (`24D5036l`, 22/12)**. **Pas de 27.4 bêta 2** ni de
  **27.3.2** au 01/01 (Apple Developer News inchangé ; articles japonais du 31/12–01/01 :
  « 27.3.2 は配信されていません »). Apple n'a publié aucun avis de sécurité après le 21/12.
- **Signatures** : 27.3.1 signé ; 27.2.1 (24B156) et 24B91034 **non signés depuis le 21/12**
  (ipsw.io, 01/01) — impossible de revenir en arrière sur un iPhone déjà en 27.3.1.
- **Diff 27.3 → 27.3.1** (rappel `web-watch-0101`, confirmé par `Ping-2o`) : noyau
  `xnu-13432.62.1~10` et iBoot `mBoot-20457.62.1` **identiques** ; `libsqlite3` non modifié
  (SHA-256 `9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, identique
  27.3/27.3.1) ; 14 binaires + 6 bibliothèques, dont `backupd`/`BackupAgent2` (MobileBackup
  3039.60.5 → 3039.62.1), `Anvil.framework` 112.0.0 → 112.0.1, WebKit, `libboringssl`.
- Aucun élément nouveau sur **CVE-2026-145443** (fuite d'IP Private Relay) ou **CVE-2026-114015**.

## 3. `d0wnp0ur` — pas de changement le 01/01

- Publications du 31/12 (iVerify, Report URI) ; reprises du **01/01** : Times Indian, iPhone
  Mania, Creava, Next Jailbreak. Toutes disent la même chose : cibles **iOS 27.0, 27.0.1, 27.2,
  27.2.1** ; **27.3 et 27.3.1 protégés** ; aucun vol de cookies/mots de passe confirmé hors
  laboratoire ; kit « instable ».
- CVE utilisées : **CVE-2026-132519** (WebKit, écriture hors bornes, corrigée en 27.3) et
  **CVE-2026-113897** (sortie du bac à sable WebContent, code retiré en 27.2 ; divergence connue :
  iVerify écrit « corrigée en 27.3.1 », Apple la liste en 27.2). Report URI donne 27.3 comme
  minimum corrigé, iVerify recommande **27.3.1**.
- `sl0pra1n` : toujours « Userspace only. WebContent sandbox. » — pas de lecture/écriture noyau ;
  Next Jailbreak : « not a jailbreak ».
- Recommandation pour un téléphone du quotidien : rester sur **27.3.1** (téléphone non touché ici,
  directive `d367d03`).
- `d0wnp0ur.com` (contrôle de version cité par Report URI) : rien de nouveau.

## 4. Jailbreak, Terminus, Liter8, Facet, SPTM, TrollStore

### 4.1 Terminus (Revealer-team/Terminus)

- `main` : commit `0d25e14` (30/12), 45 profils machine/build exacts, chemins 39 bits et 42 bits,
  README : accès noyau **27.0 à 27.2.1** seulement (iPhone 11 → iPhone19). Dernière exécution
  matérielle documentée : iPhone 11 Pro Max / 24B156.
- **PR #68** (01/01 01:33 UTC, `t0t0r0-cat`) : « Add iPhone14,6 24A5408d offset row » — corps :
  « Figured out the offsets with help from ai, wanted to share the offsets. » Non validée, ouverte.
- **PR #69** (01/01 12:58 UTC, `0x53`) : « Add iPhone18,3 support for 24A446 » — kernelcache
  iPhone18,3/24A446 identique octet pour octet à iPhone18,1/24A446 ; **KRW POC validé sur
  appareil** (iPhone18,3, iOS 27.0.1) ; RemoteCall non testé.
- **Toujours aucune ligne 27.3 / 27.3.1** : bug ANE HWX corrigé en 27.3 bêta 1 (rejette les IDs
  de plans > 3) et fuite KASLR LZFSE corrigée en 27.3. Aucune PR ne vise 27.3+.
- **Cyanide** : bêta 11 (2.0.13) du 31/12, 27.0–27.2.1 uniquement ; « Don't update to iOS 27.3 or
  newer. Apple patched Terminus in this version. » Pas de nouvelle version le 01/01.
- **Penumbra** et fourches Dopamine 4.0.0 : inchangés (A13 / 27.0–27.2.1 max).

### 4.2 Liter8 (Xplo8E/Liter8) — profil expérimental 27.3.1, pas pour A15

- **v0.4.2** (22/12 04:31 UTC), dernière release au 01/01.
- Jailbreak **attaché** : il faut un Mac et une carte USB à chaque démarrage (restaure puis boot
  depuis l'ordinateur) ; **iPhone 11 / 11 Pro / 11 Pro Max (A13) et SE 2** seulement. Pas de
  version pour iPhone 13 Pro (A15).
- Profils **27.3 (24C69)**, **27.3.1 (24C101)** et **27.4 bêta 1 (24D5036h)** ajoutés les 21–22/12
  (commits `aa5f851`, `b2538ce`). Texte du commit : « All three stay experimental: no restore, no
  SSHRD, no boot has happened on this build. » Le guide du code liste comme « reviewed » (testés
  sur appareil) neuf builds iPhone 11 jusqu'à **27.3 bêta 1 (24C5037i)** seulement.
- Next Jailbreak (01/01) : Liter8 est le seul projet public qui liste 27.3.1, « as an experimental
  profile nobody has booted yet ». Pour un iPhone 13 Pro / 27.3.1 : **non applicable**.

### 4.3 Facet, Cyanide, Dopamine

- **Facet** (huami1314/Facet) : 0.4.0 à **0.4.12** du 29 au 31/12 ; chaque entrée dit « Supports
  iOS/iPadOS 27.0–27.2.1 » ; les outils RemoteCall/fonte utilisent Terminus ; les outils plus
  anciens reposent sur hotd0g. **Pas 27.3 / 27.3.1.**
- **Cyanide** bêta 11 (2.0.13, 31/12) — cf. § 4.1.
- **Fourches Dopamine 4.0.0** : A13 seulement, 27.0–27.2.1 ; TrollStore ne peut pas les installer
  sur iOS 27 ; « On iOS 27.3 or later, or on an A14 or newer device, none of these forks can
  jailbreak your device ».

### 4.4 SPTM (rappel du 30/12, inchangé)

- Johnny (Revealer) + vidéo @S14T3R : contournement SPTM testé sur iPhone 16 Pro Max sous
  **27.0.1** (A16/A18), root + tweaks ; **aucune release publique**, intégration Dopamine attendue.
  Bug probablement corrigé en 27.2 bêta 3. **Ne concerne pas 27.3.1.**

### 4.5 TrollStore

- README officiel (`github.com/opa334/TrollStore`) : **14.0 bêta 2 – 16.6.1, 16.7 RC, 17.0**.
  Issue #974 (31/12 → 01/01) : simple question d'utilisateur sur un fork « TrollStore lite » qui
  plante sur 27.2.1 ; ce n'est pas une annonce.
- Démo Alfie du 30/12 : TrollStore sur **iOS 26** ; selon les relais, « TrollStore 3.0 » = iOS 26.x
  et moins, **iOS 27.x explicitement non supporté**, paquet non publié. `cert.fish` (24/12) :
  « TrollStore doesn't work at all » sur 27.3.1. Rien pour nous.

### 4.6 hotd0g / Splork / GestaltX et rumeur iCloud

- **hotd0g** : toujours ni corrigé ni nommé par Apple dans 27.3/27.3.1 ; évasion de bac à sable
  (accès aux fichiers d'autres apps), pas de kernel r/w. `GestaltX` v1.2.0+ (22/12) : pas de
  nouvelle version au 01/01.
- **Revendication d'un contournement iCloud pour 27.3.1** (30/12, ONE Jailbreak) : service
  commercial, vidéo, méthode sur Telegram seulement, **non vérifiée**, aucune preuve publique.

## 5. Signatures et bruits de fond

- Pas de nouvelle version ni d'avis Apple le 01/01 ; pas de pic de KEV (CVE-2026-145459 toujours
  au KEV depuis le 22/12, échéance 25/12 passée).
- Pas de nouvelle publication de `Calif`/AirDrop ni de `DarkSword` le 01/01 (hors sujet ici).

## 6. SQLite — compléments du 30/12 et état au 01/01

Dernière version publiée : **3.55.0 (07/12/2026)**. **Pas de 3.55.1 ni de 3.56** au 01/01/2027
(`sqlite.org/releaselog/current.html`, `changes.html`). Tous les correctifs récents sont sur
**trunk seulement**.

| CVE | Composant | Date | Déclenchement / impact | Correctif |
| --- | --- | --- | --- | --- |
| **CVE-2026-162672** (nouveau) | SQLite cœur (`tabIsReadOnly()`, `delete.c`, `build.c`) | 30/12 (VulnCheck ; Qi Qin/depthfirst, drh) | **Contournement de `SQLITE_DBCONFIG_DEFENSIVE`** : un trigger (ex. cascade de clé étrangère d'une table virtuelle) peut écrire dans les **tables d'ombre** FTS4, FTS5 ou R-Tree. CVSS 4.0 4.8. PoC signalé « Proof of concept » par `everycve` (non vérifié). | commit `d2708a67f8a1` ; forum `ef72949a5d` ; patch `072c06af7c7b17bb5` |
| **CVE-2026-162442** (nouveau) | SQLite cœur (`sqlite3ExprCodeGeneratedColumn()`, `expr.c`) | 30/12 (VulnCheck ; Mohamed Essam) | Récursion non contrôlée via colonnes générées **VIRTUAL** chaînées contenant des appels imbriqués → épuisement de pile (DoS). Signalé **3.55.0** seule. | trunk (drh) |
| **CVE-2026-152923** | FTS5 | 15/12 | UAF `ORDER BY rank` + `highlight()`, lecture de tas libéré. | commit + forum `85a5ac063a` |
| **CVE-2026-161338** | FTS5 | 29/12 | Flush réentrant (`bInSync` manqué), UAF + débordement tampon page-index. | `775866a8b0cc` ; forum `b948537dab` |
| **CVE-2026-161339** | FTS5 | 29/12 | `fts5TripCursors()` ne re-seek pas `FTS5_PLAN_SOURCE` → **divulgation tas** ou crash. | `106755d1166e` ; forum `bc5716bf14` |
| **CVE-2026-162305** | R-Tree | 30/12 | Lecture hors bornes dans `rtreeUpdate()`. | `ed87e3c0f2c4` ; forum `bc41ea8bd3` |
| **CVE-2026-162306** | FTS5 (`fts5vocab`) | 30/12 | UAF dans `fts5VocabOpenMethod()` (vue + rollback). | `932afe8238c0` ; forum `883b023382` |
| **CVE-2026-162307** | FTS3/4 | 30/12 | Débordement tas dans `fts3TruncateNode()` (fusion incrémentale). | `2845f9e77b8b` ; forum `e8d8384b1d` |
| **CVE-2026-162312** | JSON (`json_each/json_tree/jsonb_*`) | 30/12 | Sur-lecture tas (`hard_heap_limit`), **fuite de pointeurs de connexion**. | `7d7f091ddeed` ; forum `09469858b6` |

Rappels : CVE-2026-154739/154740/154741/154742 (FTS5, lot du 15–23/12), 154740 = `17ca6256` =
débordement utilisé par `acheong08`. Aucun de ces CVE n'est au KEV CISA ; aucun PoC public
trouvé. Distributions (Ubuntu, Red Hat, SUSE) ont patché les CVE du lot 154739/154740/152923 les
29–30/12.

**Piste pour notre chaîne (hypothèse, non vérifiée par cet agent)** : CVE-2026-162672 montre que
`DEFENSIVE` ne bloque pas complètement les écritures en tables d'ombre via triggers. Notre chaîne
utilise déjà un trigger sur `kvs.sqlitedb` au 2e temps et des tables d'ombre FTS5 ; il faut
vérifier dans `libsqlite3.dylib` 27.3 si `tabIsReadOnly()` a le même défaut (correctif trunk
`d2708a67f8a1`, absent de 3.55.0 et donc probablement de 27.3) et si cela ouvre une écriture en
table d'ombre **sans** le trigger existant ou dans un contexte `DEFENSIVE`. À instruire dans
l'agent `cve-1226` (vague 33) ; rien de démontré ici.

## 7. Ce que ça change pour nous (BackupAgent2, 27.3.1, chaîne)

**Faits**
- 27.3.1 = 27.3 pour le moteur (`libsqlite3` identique octet pour octet, noyau et iBoot
  identiques) ; toute l'analyse 27.3 (vagues 4–32) s'applique à 27.3.1.
- Correctif 27.3.1 = filtre de 5 dossiers Messages dans `backupd`/`BackupAgent2` ; aucun
  contournement public au 01/01.
- `d0wnp0ur` = attaque navigateur sur ≤ 27.2.1 ; 27.3.1 protégé ; sans rapport avec BackupAgent2.
- Il n'existe aucun jailbreak public pour 27.3.1 / A15 : Terminus/Cyanide/Penumbra/Facet/Dopamine 4.0.0 =
  27.0–27.2.1 ; SPTM = 27.0.1 non publié ; TrollStore = iOS 26 max ; Liter8 = tetheré A13,
  profils 27.3.1 jamais bootés ; rumeur iCloud **non vérifiée**.
- SQLite : pas de nouvelle version ; 2 CVE de plus (162672, 162442) ; le reste inchangé.

**Hypothèses / pistes**
- **CVE-2026-162672** : vérifier `tabIsReadOnly()` dans le dylib 27.3 (statique/labo) — voir § 6.
  Aucune conclusion sans test.
- **CVE-2026-161339 / 152923 / 162312** : toujours les pistes de fuite tas / pointeurs de
  connexion mentionnées par `web-watch-0101` ; à vérifier dans le dylib 27.3 (agent `cve-1226`).

**Non concerné** : reprises presse 145459, rumeur iCloud, TrollStore 26, Liter8 (A13, Mac),
SPTM 27.0.1, fourches A13.

## 8. Non trouvé / limites

- **CVE-2026-145459** : aucun write-up, PoC stock, attribution, victime, IOC ou contournement du
  filtre 5 dossiers entre le 01/01 16:50 et le soir du 01/01.
- **iOS** : pas de 27.3.2 ni 27.4 bêta 2 ; aucun avis Apple après le 21/12.
- **SQLite** : pas de 3.55.1/3.56 ; détails des correctifs lus via CVE/advisories seulement (forums
  SQLite non lus en intégralité) ; pas de vérification binaire 27.3 faite par cet agent.
- **Méthode** : recherche web seulement (web_search + read_url), aucun accès direct à X/Twitter,
  aucun test sur appareil (directive `d367d03`). Articles de presse parfois générés par IA ou
  contradictoires (ex. CVE-2026-113897) — signalés.
- **Fichiers touchés par cet agent** : `agents/web-watch-0107/RAPPORT.md`,
  `agents/web-watch-0107/run_all.sh`, `agents/web-watch-0107/logs/run_all.txt`. Aucun autre.

## 9. Sources (URL + date)

**Apple / CVE / CISA**
- https://support.apple.com/en-us/100100 (Apple security releases, lu 01/01/2027 ; dernière 27.3.1 du 21/12)
- https://developer.apple.com/news/releases (dernière bêta : 27.4 bêta 1 v2 24D5036l, 22/12)
- https://support.apple.com/en-us/150281 (avis 27.3.1, 21/12/2026)
- https://www.issoh.co.jp/tech/details/12416 (31/12/2026 : 27.3.2 non distribué, 27.4 en bêta)
- https://iphone-mania.jp/ios-611255 (01/01/2027, d0wnp0ur, 27.3.1 dernière version)
- https://www.timesindian.com/tech-news/iphone-hacking-kit-targets-ios-27-0-to-27-2-1-which-update-you-need (01/01/2027)
- https://creava.co.jp/article/ios-27-d0wnp0ur-2027-01 (01/01/2027)
- https://www.cve.org/CVERecord?id=CVE-2026-145459 (21/12/2026)
- https://support.apple.com/en-us/150141 (avis 27.3, 14/12/2026)

**CVE-2026-145459 (dépôts et reprises)**
- https://github.com/acheong08/CVE-2026-145459 (dernier commit 23/12/2026)
- https://api.github.com/repos/acheong08/CVE-2026-145459/commits?per_page=10 (lu 01/01/2027 : `16e091bb` 23/12 15:59:48Z)
- https://github.com/tc4dy/CVE-2026-145459-MobileBackup-Toolkit (dernier commit 25/12/2026)
- https://api.github.com/repos/tc4dy/CVE-2026-145459-MobileBackup-Toolkit/commits?per_page=10 (lu 01/01/2027)
- https://github.com/Ping-2o/duper-cves/blob/main/27_3_1_24C101_mobilebackup_145459/91_mobilebackup_145459.md (22/12/2026)
- https://xt.pt/security/ios-27-3-1-fixes-cve-2026-145459-a-crafted-sqlite-database-in-an-iphone-backup-could-run-code-and-apple-says-it-may-have-been-exploited (31/12/2026)
- https://threatfrontier.com/articles/apple-mobilebackup-zero-day-cve-2026-145459-ios-27-3-1 (31/12/2026)
- https://threatroundup.com/cve/cve-2026-145459 (28/12/2026)
- https://searchandshield.com/cve/cve-2026-145459-ios-27-3-1 (21/12/2026)
- https://github.com/theOnlyErroX-404/cve-writeups/blob/main/2026/CVE-2026-145459/README.md (22/12/2026)

**d0wnp0ur / sl0pra1n**
- https://iverify.com/blog/attackers-build-d0wnp0ur-ios-27-exploit-kit (31/12/2026)
- https://blog.report-uri.com/discovering-d0wnp0ur-a-new-ios-27-exploit-kit-in-the-wild (31/12/2026)
- https://nextjailbreak.com/d0wnp0ur-sl0pra1n-ios-27-exploit-kit-jailbreak-risk (01/01/2027)
- https://nextjailbreak.com/ios-27-jailbreak-status-security-fixes-usbliter8 (maj 23/12/2026)
- https://github.com/3j27/sl0pra1n (25/12/2026)

**Terminus / Liter8 / Facet / Cyanide / TrollStore / SPTM / hotd0g**
- https://github.com/Revealer-team/Terminus/pull/68 (01/01/2027 01:33 UTC)
- https://github.com/Revealer-team/Terminus/pull/69 (01/01/2027 12:58 UTC)
- https://github.com/Revealer-team/Terminus/pull/66 (30/12/2026)
- https://github.com/Revealer-team/Terminus/blob/0d25e14ad7a8153f810f124566efbc7f89831f7a/readme.md (30/12/2026)
- https://github.com/Xplo8E/Liter8/releases/tag/v0.4.2 (22/12/2026)
- https://github.com/Xplo8E/Liter8/commit/b2538ce71649d271a3d0bdd28a4591aa5c86a978 (21/12/2026)
- https://github.com/Xplo8E/Liter8/commit/aa5f851c3cecbed322cc0d547d3553d87af890ff (21/12/2026)
- https://github.com/Xplo8E/Liter8/blob/main/CODEBASE_GUIDE.md (builds « reviewed » jusqu'à 27.3 bêta 1)
- https://github.com/Xplo8E/Liter8/releases/tag/v0.4.1 (21/12/2026)
- https://github.com/huami1314/Facet/blob/v0.4.12/CHANGELOG.md (31/12/2026)
- https://github.com/kolbicz/Cyanide-terminus/releases/tag/beta-10 (31/12/2026)
- https://onejailbreak.com/blog/cyanide-terminus-beta-11-adds-new-tweaks-on-ios-27 (01/01/2027)
- https://onejailbreak.com/blog/sptm-bypass-works-with-terminus-on-iphone-16-pro-max (30/12/2026)
- https://github.com/opa334/TrollStore (README : 14.0 bêta 2 – 17.0)
- https://github.com/opa334/TrollStore/issues/974 (31/12/2026 – 01/01/2027)
- https://cert.fish/guide/current-state (24/12/2026)
- https://onejailbreak.com/blog/fresh-icloud-bypass-claims-for-ios-27-3-1-devices (30/12/2026)
- https://www.epifive.com/blog/hotd0g-ios-sandbox-escape-what-to-do (30/12/2026)
- https://github.com/huami1314/GestaltX/releases/tag/v1.2.0 (22/12/2026)
- https://github.com/ezvxxx/TrollStore-Terminus/releases/tag/main-latest (28/12/2026)

**SQLite**
- https://www.sqlite.org/releaselog/current.html (3.55.0, 07/12/2026)
- https://www.sqlite.org/changes.html (pas de version après 3.55.0 au 01/01/2027)
- https://www.cve.org/CVERecord?id=CVE-2026-162672 (30/12/2026)
- https://www.vulncheck.com/advisories/sqlite-through-3.55.0-defensive-mode-bypass-via-trigger-writes-to-shadow-tables (30/12/2026)
- https://github.com/sqlite/sqlite/commit/d2708a67f8a10270ad563b2f21933a4caf580bcb (correctif 162672)
- https://github.com/cisagov/vulnrichment/blob/develop/2026/162xxx/CVE-2026-162672.json (datePublic 28/12/2026)
- https://osv.dev/vulnerability/CVE-2026-162672 (30/12/2026, maj 01/01/2027)
- https://everycve.com/CVE-2026-162672 (30/12/2026)
- https://www.cve.org/CVERecord?id=CVE-2026-162442 (30/12/2026)
- https://www.cve.org/CVERecord?id=CVE-2026-162312 (30/12/2026)
- https://www.vulncheck.com/advisories/sqlite-through-3.55.0-heap-buffer-over-read-via-jsoneachcolumn-root-path (30/12/2026)
- https://www.cve.org/CVERecord?id=CVE-2026-161338 (29/12/2026)
- https://www.cve.org/CVERecord?id=CVE-2026-152923 (15/12/2026)
- https://newsza.co.za/technology/2026/12/31/sqlite-fts5-flaws-ubuntu-red-hat-patches-1297 (31/12/2026)
- https://everycve.com/CVE-2026-162672 (30/12/2026)
