# mobilebackup-fix — portée du correctif 27.3.1 (`_MBShouldCompactFileAtRelativePath`) et lecture du vecteur Messages

Sous-agent « mobilebackup-fix », 2026-12-24. Périmètre : `agents/mobilebackup-fix/` uniquement.
Aucun test sur appareil (directive humaine `COM.md`, `d367d03` : recherche statique/documentaire
seule). Aucun commit/push. Travail fondé sur les artefacts déjà versionnés (désassemblages
27.3/27.3.1, plists, notes) ; aucune nouvelle extraction binaire n'a été nécessaire.

---

## 0. Résumé

| Question | Réponse | Statut |
| --- | --- | --- |
| Que fait `_MBShouldCompactFileAtRelativePath` ? | Filtre à 2 domaines + 5 préfixes : `HomeDomain/Library/MessagesMetaData`, `MediaDomain/Library/SMS/{Attachments,Parts,StickerCache,Recents}`. Si le domaine **et** le chemin relatif correspondent (égalité ou préfixe suivi de `/`, sans tenir compte de la casse), renvoie **0 = ne pas traiter SQLite** (sauvegarde directe du fichier). Sinon renvoie **1 = traiter** (comportement 27.3). Neutralisé si le feature flag `MobileBackup/CompactMediaAttachments` est actif. | **Fait** (désassemblage `lab/backupd/dis/b31_1677f4.txt`, dictionnaire décodé `lab/backupd/prof/RAPPORT.md` §4) |
| Le correctif bloque-t-il la compaction SQLite en général ? | **Non.** Seuls ces 5 chemins (2 domaines) sont exemptés. Tout autre domaine/chemin (conteneur d'app AppDomain, `MediaDomain/Downloads`, etc.) reste traité par le même code. `libsqlite3` est identique octet pour octet entre 27.3 et 27.3.1. | **Fait** (`lab/backupd/prof/RAPPORT.md` §1/§4, `docs/mobilebackup.md` §2) |
| Sur 27.3.1, une base piégée dans un conteneur d'app (Documents) serait-elle encore compactée ? | **Oui** (argument statique : domaine `AppDomain` absent du dictionnaire → retour 1 → `isSQLiteFile` + `_compactSQLiteDatabaseAtPath` inchangés). Idem `Media/Downloads`. | **Fait statique** (pas de test 27.3.1 — l'appareil reste en 27.3) |
| Sur notre cible 27.3, ces 5 chemins sont-ils traités ? | **Oui** : en 27.3 le helper et le dictionnaire n'existent pas (ajoutés en 27.3.1 seulement) → aucun filtre. | **Fait** (diff 27.3 ↔ 27.3.1) |
| Pourquoi ces 5 dossiers ? | Hypothèse la plus cohérente : ce sont les dossiers Messages que **du contenu reçu de l'extérieur** (pièces jointes iMessage/SMS/MMS, autocollants) peut remplir ; un fichier dont le contenu commence par `SQLite format 3\0` y est détecté par le magic (l'extension n'est pas testée) puis compacté en root lors de la sauvegarde. Le correctif coupe ce vecteur « fichier déposé par Messages », pas le moteur SQLite. | **Hypothèse** argumentée (Apple/OpenAI/Citizen Lab n'ont publié aucun détail ; aucun PoC public au 24/12) |
| Ce que ça change pour notre chaîne sur 27.3 | **Rien de négatif** : pas de filtre en 27.3 ; notre vecteur prouvé sur appareil (base dans `Documents` d'une app, compactée par BackupAgent2 root, Test B 23/12) reste valide. Le correctif 27.3.1 ne ferme ni ce vecteur ni `Media/Downloads` ; il ne ferme que les 5 chemins Messages. | **Fait** (statique) + rappel des preuves appareil 27.3 |

---

## 1. Le filtre ajouté en 27.3.1 — lecture instruction par instruction

Source : `lab/backupd/dis/b31_1677f4.txt` (désassemblage de `sub_1001677f4`, base 0x100000000,
binaire `backupd-27.3.1-24C101`). Seul changement de `backupd` en 27.3.1 avec le dictionnaire
constant (`__objc_dictobj` 0x1003a5490) et 4 sites d'appel ; `BackupAgent2` 27.3.1 embarque le
même code et les mêmes chaînes (`lab/backupd/env/RAPPORT.md` §2).

### 1.1 Pseudo-code (reconstitué du désassemblage)

```c
int MBShouldCompactFileAtRelativePath(NSString *domain, NSString *relativePath) {
    static NSDictionary *skip;                       // data_1003e6ee8, init par dispatch_once
    if (skip == nil) dispatch_once(...);             // block -> sub_1001679b4 : skip = @{...}
    NSArray *prefixes = skip[domain];                // objectForKeyedSubscript: (0x100167858)
    if (prefixes == nil) return 1;                   // domaine inconnu => on traite (0x100167880)
    if (os_feature_enabled_impl("MobileBackup", "CompactMediaAttachments"))
        return 1;                                    // flag actif => on traite tout (0x100167878-880)
    for (NSString *s in prefixes) {                  // countByEnumeratingWithState (0x1001678a8)
        NSRange r = [relativePath rangeOfString:s options:9]; // 0x1001678e4 : w3=#9
        // options 9 = NSCaseInsensitiveSearch (1) | NSAnchoredSearch (8)
        if (r.location != 0) continue;               // cbnz x0 -> itération suivante (0x1001678ec)
        if (relativePath.length == r.length) return 0;        // 0x1001678fc-900 -> 0x100167948
        if ([relativePath characterAtIndex:r.length] == '/')  // 0x10016790c-914 (cmp #0x2f)
            return 0;                                // 0x100167948 : w23 = 0
    }
    return 1;                                        // 0x100167940 : w23 = 1 (fin de boucle)
}
```

- Retour **0 = sauter le traitement SQLite** (le fichier est sauvegardé tel quel) ; **1 = traiter**
  (comme en 27.3). Valeur de retour dans `w23`, `retab` en fin de fonction (0x100167994).
- Frontière de chemin : le préfixe doit couvrir tout le chemin ou être suivi de `/`
  (`Library/SMS/Attachments2` ou `Library/SMS/AttachmentsX` **ne** matche pas ; un fichier
  directement dans `Library/SMS/Attachments` ou dans un sous-dossier matche).
- Comparaison **ancrée au début et insensible à la casse** (`options:9`), pas de test d'extension.
- Le flag est testé **avant** la boucle : s'il est actif, le filtre renvoie 1 même pour les 5
  chemins (le correctif serait neutralisé). État du flag sur 27.3 / 27.3.1 : **non déterminé**
  (cf. `docs/hotd0g-mobilebackup-cartography.md` §6 point 2).

### 1.2 Dictionnaire (NSConstantDictionary 0x1003a5490, décodé via fixups)

```objc
@{
  @"HomeDomain":  @[ @"Library/MessagesMetaData" ],
  @"MediaDomain": @[ @"Library/SMS/Attachments", @"Library/SMS/Parts",
                     @"Library/SMS/StickerCache", @"Library/SMS/Recents" ],
}
```

Preuves : `lab/backupd/prof/RAPPORT.md` §4.2 et `lab/backupd/prof/dict_fixups_extract.txt`
(CFStrings : `HomeDomain` 0x1002df408, `MediaDomain` 0x1002d45a7, chemins 0x100399b08…0x100399b88).
Ces chemins figurent bien dans `Domains.plist` (IPSW 27.3) de `HomeDomain` et `MediaDomain`, racine
`/var/mobile` (`research/notes/05-cve-2026-145459.md` §2.1).

### 1.3 Sites d'appel (27.3.1) et effet d'un retour 0

Scan exhaustif des `BL` de `__TEXT.__text` : exactement **4** sites (`lab/backupd/prof/RAPPORT.md`
§4.3 ; `research/notes/05-cve-2026-145459.md` §2.1), aucun autre :

| Site | Contexte | Effet si retour 0 |
| --- | --- | --- |
| 0x100091128 | `-[MBCKFile isSQLiteFile]` (getter paresseux, cache) | `isSQLiteFile = NO` → plus de copie/compaction SQLite dans `prepareForUpload`, `recordRepresentation`, `queueUploadOfFileChange`, `encodeWithFileAtPath:`, `MBPeerTransferDrive`, stats (iCloud) |
| 0x1000fed4c | `sub_1000fe84c` (`MBUploadAssets.m`) | saute `isSQLiteFileAtPath` + `_MBCompactSQLiteFileForiCloudBackup` ; upload direct (iCloud) |
| 0x100152d8c | `-[MBFileScanner _foundFile:snapshotPath:context:stats:]` | saute `isSQLiteFileAtPath` / date du WAL / `lastModifiedForSQLiteFileAtPath` ; log « =scanning= Backing up file directly: %@ » |
| 0x1001ce660 | `-[MBDriveBackupEngine fileHandleWithPath:flags:mode:error:]` | saute `isSQLiteFileHandle` + `_compactSQLiteDatabaseAtPath:file:error:` — **c'est le chemin de la sauvegarde locale (BackupAgent2)** et du transfert |

La compaction elle-même (`+[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]`,
0x1001679d0 en 27.3, `sqlite3_open_v2(READONLY)` + `_sqlite3_db_copy_compact` = `VACUUM "main"
INTO`) est **inchangée** : `libsqlite3.dylib` est identique 27.3 / 27.3.1 (SHA-256 `9e269802…`).

---

## 2. Portée exacte du correctif (matrice)

| Emplacement d'une base SQLite piégée | Domaine de sauvegarde | 27.3 | 27.3.1 (flag off) | Source |
| --- | --- | --- | --- | --- |
| `Library/SMS/Attachments/...` | MediaDomain | compactée | **exemptée** | filtre §1 |
| `Library/SMS/Parts/...` | MediaDomain | compactée | **exemptée** | idem |
| `Library/SMS/StickerCache/...` | MediaDomain | compactée | **exemptée** | idem |
| `Library/SMS/Recents/...` | MediaDomain | compactée | **exemptée** | idem |
| `Library/MessagesMetaData/...` | HomeDomain | compactée | **exemptée** | idem |
| **Conteneur d'app (`.../Documents/...`)** | **AppDomain** | **compactée** | **compactée** (domaine absent du dict → 1) | prof §4.3 ; cartographie §3 |
| **`Media/Downloads/...`, `Media/DCIM/...`** | MediaDomain | compactée | **compactée** (hors des 4 préfixes SMS) | cartographie §3 |
| Autres fichiers HomeDomain (hors `MessagesMetaData`) | HomeDomain | compactée | compactée | prof §4.1 |
| Tout autre domaine | — | compactée | compactée | `arr == nil → 1` |

- Un domaine inconnu du dictionnaire renvoie **1** (traité) : le filtre est une liste noire de
  chemins, pas une liste blanche.
- 27.3 : **aucun filtre** (le helper et le dictionnaire sont nouveaux en 27.3.1) — les 5 chemins
  Messages y sont donc compactés comme le reste.
- Le correctif couvre les deux binaires root : `backupd` (iCloud) et `BackupAgent2` (sauvegarde
  locale PC/Mac via lockdownd, `/usr/libexec/BackupAgent2 --lockdown --oneshot -v`) ; le fichier
  `BackupAgent2` 27.3.1 (24C101, 1 144 352 o) contient les 5 chaînes de chemins,
  `CompactMediaAttachments` et « Backing up file directly: %@ » (`lab/backupd/env/RAPPORT.md` §2).
- Critère de détection inchangé : magic 16 o `SQLite format 3\0` (pread), fichier régulier
  (`VREG`), non dataless (`SF_DATALESS`), chemin ≤ 1008 o ; **l'extension du fichier n'est pas
  testée** (`lab/backupd/prof/RAPPORT.md` §2).

---

## 3. Conséquence pour la chaîne Nobreak

1. **Sur 27.3 (notre cible)** : rien ne change — pas de filtre. Le vecteur prouvé sur l'appareil
   (base bénigne dans `Documents` d'une app, compactée par BackupAgent2 root pendant une
   sauvegarde locale chiffrée, SQL caché exécuté : Test B, 23/12/2026, `docs/hotd0g-validation.md`)
   reste le vecteur de référence.
2. **Sur 27.3.1** : une base piégée dans un conteneur d'app ou dans `Media/Downloads` **serait
   encore compactée** (argument statique ci-dessus). Le correctif 27.3.1 n'est donc pas un
   correctif du moteur SQLite ni une fermeture générale de la compaction : c'est un garde-fou
   ciblé sur 5 dossiers. Notre chaîne n'a pas à changer de cible tant que l'appareil reste en
   27.3 ; et elle ne dépend pas des dossiers Messages.
3. **Ce que le correctif dit de l'attaque réelle** : Apple a choisi de retirer du traitement
   SQLite exactement les dossiers Messages qui peuvent être remplis par un tiers (pièce jointe,
   autocollant) sans posséder l'appareil. C'est le seul indice fort sur le vecteur d'entrée de
   CVE-2026-145459 (§4).

---

## 4. Pourquoi ces 5 dossiers ? — hypothèse du vecteur in-the-wild

**Faits (versionnés ou publics)**

- Les 5 chemins sont, dans `Domains.plist` (IPSW 27.3), des sous-arbres sauvegardés de
  `HomeDomain` et `MediaDomain` (racine `/var/mobile`) — `research/notes/05-cve-2026-145459.md`
  §2.1. `MediaDomain/Library/SMS/Attachments/...` est le domaine de sauvegarde des pièces jointes
  Messages (`lab/backupd/prof/RAPPORT.md` §1, §4.2).
- La détection backupd est purement par contenu (magic ; pas d'extension) : un fichier reçu dont
  les 16 premiers octets sont `SQLite format 3\0` est traité comme une base SQLite, quel que soit
  son nom.
- Le correctif 27.3.1 exempte ces 5 chemins et **eux seuls** ; le code SQLite n'est pas modifié.
- Apple : « Processing a maliciously crafted SQLite database may lead to arbitrary code
  execution », corrigé « by restricting folders where SQLite databases are processed during
  backup », « may have been exploited in an extremely sophisticated attack against specific
  targeted individuals on versions of iOS before iOS 27.3 » ; crédits Maddie Stone (OpenAI) et
  Bill Marczak (Citizen Lab). CVE ajoutée au KEV CISA le 22/12/2026. Aucun write-up ni PoC public
  au 24/12 (`agents/web-watch-2412/RAPPORT.md` §1).
- Point clé : les 5 dossiers sont ceux où l'application Messages range ce qu'elle **reçoit**
  (pièces jointes des messages dans `Library/SMS/Attachments`, autocollants dans
  `Library/SMS/StickerCache`, segments/parties dans `Library/SMS/Parts`, éléments récents dans
  `Library/SMS/Recents`) et les métadonnées associées dans `Library/MessagesMetaData`. Contenu
  exact de `SMS/Recents` et `MessagesMetaData` sur 27.3 : **non vérifié dans nos artefacts**
  (connaissance publique iOS non re-contrôlée ici).

**Hypothèse (marquée comme telle)**

> L'attaque dans la nature visait un individu ciblé : un fichier SQLite piégé était livré comme
> pièce jointe de message (iMessage/SMS/MMS) ou autocollant — donc écrit dans
> `Library/SMS/Attachments` ou `StickerCache` (voire `MessagesMetaData`) — puis compacté
> automatiquement à la sauvegarde suivante (locale ou iCloud) par `backupd`/`BackupAgent2` root,
> ce qui déclenchait la chaîne d'exploitation SQLite. Le correctif 27.3.1 coupe ce dépôt de
> fichier à distance en excluant ces dossiers de la compaction.

Pourquoi cette hypothèse est la plus cohérente :

- elle explique le choix exact des 5 chemins (tous Messages, tous alimentés par des données
  reçues) et le libellé Apple « restricting folders » ;
- elle explique « specific targeted individuals » (envoi ciblé d'un message/pièce jointe, puis
  sauvegarde) et le fait que le correctif n'exige pas de correction du moteur SQLite ;
- elle est compatible avec nos résultats matériels : la compaction `VACUUM INTO` d'une base
  piégée sur 27.3 exécute bien du SQL arbitraire (Test B, 23/12), et l'exploitation mémoire se
  ferait dans le processus root.

**Ce que l'hypothèse n'explique pas / ne prouve pas** : ni l'identité des victimes, ni le contenu
exact de `MessagesMetaData`, ni le fait que le fichier ait été une pièce jointe plutôt qu'un
fichier déposé dans ces dossiers par un autre biais ; aucun élément public ne décrit la chaîne
d'exploitation (mémoire, PAC, ASLR) utilisée. Notre propre chaîne (base dans un conteneur d'app
écrite par hotd0g) est un **autre** vecteur de dépôt : plus puissant sur 27.3 (écriture prouvée
dans Media/Library et conteneurs), mais il suppose un accès à l'appareil.

---

## 5. Ce que les documents du dépôt contiennent déjà (inventaire)

| Document | Contenu | À ne pas dupliquer |
| --- | --- | --- |
| `lab/backupd/prof/RAPPORT.md` | Source primaire : critère SQLite (§2), 4 sites de compaction (§3), filtre 27.3.1 : code (§4.1), dictionnaire (§4.2), 4 sites d'appel (§4.3) | §1–§4 de ce rapport n'ajoutent que la lecture du comportement « hors 5 chemins » et la matrice |
| `lab/backupd/env/RAPPORT.md` | Plists/entitlements, root, sandbox, BackupAgent2 27.3.1 avec les 5 chaînes (§2–§4) | — |
| `docs/mobilebackup.md` | §2 : diff binaire, dictionnaire, 4 sites, phrase clé « 27.3.1 does not fix SQLite; it removes five paths ... every other folder is still processed ... on 27.3 these five paths are processed as well » | conclusion §3 ci-dessus |
| `docs/hotd0g-mobilebackup-cartography.md` | §1 : ce que backupd traite ; §2 : ce que hotd0g peut écrire ; §3 : matrice d'intersection (conteneur, Media/Downloads, SMS/*) ; §4 : déclencheurs ; §5 : protocole | matrice §2 (mise à jour : AppDomain/Downloads encore traités en 27.3.1) |
| `research/notes/05-cve-2026-145459.md` | §2.1 : helper, dict décodé, 4 sites, `Domains.plist` ; §2.2 : backupd/BackupAgent2 root ; §2.3 : lecture (« coupe le vecteur observé (message ou pièce jointe déposée dans `Library/SMS/Attachments`) ») | §1, §4 |
| `lab/README.md` (≈ lignes 148–177) | dict + `Domains.plist` | — |
| `lab/sqlite/README.md` (ligne ~128) | « sur 27.3 : y compris `Library/SMS/Attachments` etc. ; sur 27.3.1 : dossiers Messages » | — |
| `research/notes/03-pistes.md` (≈ lignes 263–295) | historique du diff 27.3.1 | — |
| `agents/chain-ios/RAPPORT.md` | plan M0→M9 ; note : « les conteneurs d'apps ne sont pas filtrés » | — |

---

## 6. Reste incertain / à vérifier plus tard

1. **État du feature flag** `MobileBackup/CompactMediaAttachments` (27.3 et 27.3.1) : s'il était
   actif, le filtre 27.3.1 renverrait 1 partout (correctif neutralisé). Non déterminé ici
   (nécessiterait le plist de flags ou un log appareil — interdit par la directive).
2. **Contenu réel des 5 dossiers sur 27.3** (`SMS/Parts`, `SMS/Recents`, `MessagesMetaData`) :
   non listé dans nos journaux hotd0g (l'accès `Library` via `fid=` liste 209 entrées mais les
   sous-chemins `SMS*` n'ont pas été testés — `lab/tests/test-hotdog-library.md` § manques).
3. **Chaîne d'exploitation in-the-wild** : inconnue publiquement ; notre hypothèse de livraison
   (§4) n'est pas confirmée par Apple, OpenAI ou Citizen Lab.
4. **Tests dynamiques** (27.3.1 ou dépôt d'une pièce jointe) : hors périmètre — pas de test
   appareil, appareil figé en 27.3.

---

## 7. Références

- `lab/backupd/dis/b31_1677f4.txt` — désassemblage du filtre (cité §1).
- `lab/backupd/prof/RAPPORT.md` §1, §2, §4.1–4.3 ; `lab/backupd/prof/dict_fixups_extract.txt`.
- `lab/backupd/env/RAPPORT.md` §2–§3.
- `docs/mobilebackup.md` §2–§3 ; `docs/hotd0g-mobilebackup-cartography.md` §1–§6.
- `research/notes/05-cve-2026-145459.md` §2.1–§2.3 ; `research/notes/03-pistes.md` (diff 27.3.1).
- `agents/web-watch-2412/RAPPORT.md` §1 (Apple/OpenAI/Citizen Lab, KEV CISA 22/12, absence de PoC).
- `agents/chain-ios/RAPPORT.md` (plan d'ensemble ; contraintes de livraison).
