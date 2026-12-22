> Intégration Nobreak (22/12/2026) : les gros binaires et les clones upstream ne sont pas versionnés (voir `.gitignore` et `lab/13pro/README.md`). Le harnais `sim.c` vit désormais dans `src/probe/vacuum_probe.c` ; `lab/sqlite/run_tests.sh` le compile depuis cet emplacement.

# lab — parties d'IPSW pour l'iPhone 13 Pro

`13pro/` contient seulement les fichiers utiles des IPSW iPhone 13 Pro
(`iPhone14,2`), lus à distance dans les archives ZIP officielles Apple
(l'IPSW complet fait environ 11 Go et n'est pas téléchargé) :

| Dossier | Version | Fichiers |
| --- | --- | --- |
| `27.4b1-24D5036h` | iOS 27.4 bêta 1 | sptm, txm, kernelcache (im4p + binaires extraits) |
| `27.3.1-24C101` | iOS 27.3.1 | idem |
| `27.3-24C69` | iOS 27.3 | idem |
| `27.2.1-24B156` | iOS 27.2.1 | idem |

Pour chaque dossier : `*.im4p` / `kernelcache.release.iphone14` = fichiers
téléchargés ; `sptm.macho`, `txm.macho`, `kernelcache.bin` = binaires
décompressés (LZFSE). `SHA256SUMS` liste les empreintes des fichiers
téléchargés.

Outils :

```
PYTHONPATH=research/.pylib python3 lab/fetch_13pro_parts.py
PYTHONPATH=research/.pylib python3 lab/im4p_extract.py <source> <sortie>
python3 lab/fileset_extract.py <kernelcache.bin> --list
python3 lab/fileset_extract.py <kernelcache.bin> com.apple.kext.CoreTrust <sortie.macho>
```

Constats (21–22/12/2026) :

- **27.3.1 (24C101) vs 27.3 (24C69)** : SPTM et TXM sont **identiques octet
  pour octet** (mêmes empreintes SHA-256). Le kernelcache garde la même
  taille (67 633 152 o) ; 934 octets diffèrent, en 27 zones de métadonnées
  seulement : UUID Mach-O, build interne (`24C63` → `24C70`), chemin
  `BuildRoots` de Xcode, hachages de signature et `KCID`. Aucun octet de
  code ne change.
- Notes Apple 27.3.1 (21/12/2026) : 3 CVE seulement (boringssl, MobileBackup,
  WebKit), aucun noyau / SPTM / TXM ; hotd0g non listé.

| | 27.2.1 (24B156) | 27.3 (24C69) | 27.4 bêta 1 (24D5036h) |
| --- | --- | --- | --- |
| SPTM | `820.40.24` (03/10) | `820.60.12` (14/11) | `820.80.2` (02/12) |
| TXM | `txm-374~8637` | `~9389` + code « QA automation » | `~9523` (version seule) |
| Noyau | `xnu-13432.42.3~28` | `xnu-13432.62.1~10` | `xnu-13432.80.42~40` |
| Kernelcache | 67 371 008 o | 67 633 152 o | 68 419 584 o |

- SPTM 27.3 vs 27.2.1 : 347 673 octets différents ; 27.4 bêta 1 vs 27.3 :
  86 278 octets différents, mais aucune nouvelle chaîne de contrôle (version,
  date, chemins seulement).
- SPTM 27.2.1 et 27.3 contiennent les chaînes des durcissements de 27.2 bêta 3
  (Dekker UAT, vérification TLBI GMMU, exclusion `relaxed_rw_protections` /
  `allow_pte_remap`, `handoffPageCount`).
- 27.3 ajoute `SPTM_FUNCTIONID_REMAP_REGION_RNX`,
  `sptm_prepare_region_for_remapping`, `sptm_remap_region_rnx`.
- TXM 27.3 (vs 27.2.1) : chaînes « developer mode enabled due to QA
  automation », « invalid length for QA automation property », « unable to
  find /chosen/manifest-properties in device tree ».
- Noyau 27.4 bêta 1 vs 27.3 : 4 505 chaînes nouvelles, 2 641 disparues
  (surtout des journaux de pilotes). Diff fonction par fonction à faire.

## Kexts CoreTrust / AMFI (22/12/2026)

`13pro/kexts/` : `CoreTrust.macho` et `AMFI.macho` extraits des kernelcaches
(Mach-O fileset, 251 entrées) avec `fileset_extract.py`. Sources des
kernelcaches : dossiers `13pro/*` ci-dessus pour 27.2.1 à 27.4 bêta 1 ;
kernelcaches iPhone 14,2 17.0 (21A329), 17.0.1 (21A340), 26.6.1 (23G83) et
27.0 (24A437) lus à distance dans les IPSW Apple (api.ipsw.me), non conservés.
`13pro/kexts/SHA256SUMS` liste les empreintes.

| Version | CoreTrust `__text` (taille, sha256 court) | CoreTrust `__const` | AMFI `__text` |
| --- | --- | --- | --- |
| 17.0 (21A329) | 32 436 o `10de2be0` | 3 712 o | 147 576 o `c5618a68` |
| 17.0.1 (21A340) | 32 548 o `d4b89069` | 3 712 o | 147 576 o `5c716560` |
| 26.6.1 (23G83) | 41 080 o `8b9396eb` | 15 328 o | 164 808 o `c43a8382` |
| 27.0 (24A437) | 44 740 o `77a8010d` | 36 616 o | 173 896 o `04fb0fa3` |
| 27.2.1 (24B156) | 44 756 o `0397fd24` | 36 632 o | 173 996 o `a6c2af01` |
| 27.3 (24C69) | 44 756 o `d3857572` | 36 632 o | 174 136 o `e659fb46` |
| 27.3.1 (24C101) | = 27.3 | = 27.3 | = 27.3 |
| 27.4 bêta 1 (24D5036h) | 44 912 o `3789dadb` | 36 632 o | 174 264 o `b86c1e78` |

- 27.3 et 27.3.1 : CoreTrust et AMFI identiques octet pour octet.
- 27.2.1 → 27.3 : CoreTrust `__text` change (1 569 o, même taille) ; AMFI
  `__text` +140 o.
- 27.3 → 27.4 bêta 1 : CoreTrust `__text` +156 o, `__auth_stubs` +16 o ;
  AMFI `__text` +128 o, `__cstring` +80 o. Nature du changement (correctif
  de sécurité ou entretien) à déterminer par diff fonctionnel.
- Référence : 17.0 → 17.0.1 (CVE-2023-41991) = +112 o dans CoreTrust `__text`
  (88 fonctions ; 16 de forme différente ; la plus grosse 310 → 323
  instructions), `__const` inchangé ; AMFI `__text` change à taille égale.
- 27.4 bêta 1, diff fonctionnel :
  - CoreTrust : 109 fonctions ; 15 changent de forme : fn 2, 3, 5, 6, 7, 8
    (+8 à +12 o : nouveau champ de pile initialisé `str xzr, [sp,#0x20]` +
    `mov w8,#2; str w8,[sp,#0x18]`), fn 9, 39, 43, 45, 90 (+8 à +16 o),
    fn 69 (+20 o), fn 98 (+16 o), et déplacement de code entre fn 23
    (800 → 744 o) et fn 38 (840 → 896 o). Pas de nouvelle chaîne.
  - AMFI : `__cstring` +80 o = une seule nouvelle chaîne :
    « AMFI: hook..execve() killing %s (pid %u): '%s' is not signed as a
    main binary. » (date 11/12/2026). 27.2.1 → 27.3 : message launch type
    reformulé (« parent changed » → « parent trusted? »).
  - Lecture : AMFI 27.4 bêta 1 tue les execve de binaires non signés
    « main binary » (cf. bitcoin #37305 sur macOS 27.4 bêta 1) ; depuis
    iOS 26, `CS_EXECSEG_MAIN_BINARY` est déjà exigé sur tout exécutable à
    privilèges (zsign #396). ChOma/fastPathSign ne l'écrit pas (0 occurrence
    de « execSeg » dans ChOma).
- 27.3 : les chaînes `CMS.c`, `CTEvaluate.c`, `X509Chain.c` ont disparu de
  CoreTrust (seule reste `1.0.0d1` + noms de certificats) ; code très
  différent de 17.x (88 → 109 fonctions, `__text` 32 436 → 44 756 o).
- Piège : le kernelcache est un Mach-O fileset (filetype 12) ; les segments
  d'un kext ont des `fileoff` relatifs au kernelcache entier. `fileset_extract.py`
  recopie chaque segment et corrige les offsets (segments, sections, linkedit).

## backupd / MobileBackup (22/12/2026)

`lab/backupd/` contient les binaires extraits des images système 27.3
(24C69) et 27.3.1 (24C101) avec `ipsw` 3.1.763 (blacktop), sans télécharger
l'IPSW complet (lecture à distance par ranges, ≈ 15–17 Mo) :

```
/tmp/ipsw/ipsw extract --remote --files --ranged \
  --pattern '^/(System/Library/PrivateFrameworks/MobileBackup\.framework|usr/libexec)/(backupd|MobileBackup)$' \
  -o lab/backupd "<URL IPSW>"
/tmp/ipsw/ipsw dyld extract "<URL IPSW>" \
  /System/Library/PrivateFrameworks/MobileBackup.framework/MobileBackup \
  --device iPhone14,2 -o <dir>
```

| Fichier | Taille | SHA-256 (début) |
| --- | --- | --- |
| `backupd-27.3-24C69` | 4 300 608 o | `2d09bf6f…` |
| `backupd-27.3.1-24C101` | 4 257 888 o | `52333716…` |
| `MobileBackup-27.3-24C69` | 528 384 o | `56d88305…` |
| `MobileBackup-27.3.1-24C101` | 528 384 o | `158f95a6…` |

Empreintes complètes : `lab/backupd/SHA256SUMS`.

- `MobileBackup.framework` : `__text` identique entre 27.3 et 27.3.1 ;
  45 octets diffèrent (UUID, versions, métadonnées).
- `backupd` : `__text` 27.3 → 27.3.1 = +1 128 o (`__cstring` +176 o,
  `__oslogstring` +40 o, `__cfstring` +160 o, `__objc_methname` +16 o,
  `__objc_stubs` +32 o, `__LINKEDIT` −42 720 o).
- Diff fonctionnel (`fdiff.py`, 8 933 → 8 936 fonctions) : nouveau helper
  `_MBShouldCompactFileAtRelativePath` (`0x1001677f4` en 27.3.1) et son
  initialiseur de dictionnaire (`0x1001679b4`) ; **4 sites d'appel réels**
  (`-[MBCKFile isSQLiteFile]`, `MBUploadAssets`, `-[MBFileScanner
  _foundFile:…]`, `-[MBDriveBackupEngine fileHandleWithPath:…]`). Le bloc
  `0x1000f1444` cité d'abord n'appelle pas le helper (faux positif).
  Dictionnaire décodé : `HomeDomain → @[@"Library/MessagesMetaData"]`,
  `MediaDomain → @[@"Library/SMS/Attachments", @"Library/SMS/Parts",
  @"Library/SMS/StickerCache", @"Library/SMS/Recents"]`. Voir
  `research/notes/05-cve-2026-145459.md` et `lab/backupd/prof/RAPPORT.md`.
- `libsqlite3.dylib` (extrait à part, hors workspace) : identique octet pour
  octet en 27.3 et 27.3.1 (SHA-256 `9e269802…`, SQLite 3.54.0).
- `dis/` : désassemblages annotés (`ipsw macho disass`) des fonctions clés
  27.3 et 27.3.1 ; `a27_compactSQLite.txt` :
  `+[MBSQLiteFileHandle compactSQLiteDatabaseAtPath:toPath:error:]` ;
  `b31_1677f4.txt` : helper `_MBShouldCompactFileAtRelativePath`.
- `env/` : profil d'exécution de `backupd` et `BackupAgent2` (plists
  LaunchDaemons, entitlements, sandbox `MobileBackup`, `RAPPORT.md`) ; les
  deux tournent en root ; `BackupAgent2` (sauvegarde locale) contient sa
  propre copie du code de compaction et le correctif 27.3.1.
- `prof/` : appelants de la compaction, critère « fichier SQLite » (magic
  `SQLite format 3\0`, fichier régulier, non dataless, chemin ≤ 1008 o),
  dictionnaire du filtre, `RAPPORT.md`.

## `plists/` — plists extraits des IPSW (22/12/2026)

`lab/plists/24C69__iPhone14,2/` (et `24C101__iPhone14,2/` pour
`BackupAgent2`) : LaunchDaemons (`com.apple.backupd`,
`com.apple.mobilebackup2`, `nanobackupd`, `SecureBackupDaemon`,
`cache_delete_mobile_backup`), `MobileBackup.framework` (`Info.plist`,
`Domains.plist`, `CompatibilityVersions.plist`, `XPCServices/`, `PlugIns/`),
`usr/libexec/BackupAgent2`. Extraction : `/tmp/ipsw/ipsw extract --remote
--files --ranged -o lab/plists --pattern '<regex>' "<URL IPSW>"`.
`Domains.plist` confirme : `HomeDomain` contient `Library/MessagesMetaData` ;
`MediaDomain` contient `Library/SMS/Attachments`, `Library/SMS/Parts`,
`Library/SMS/StickerCache`, `Library/SMS/Recents` (racine `/var/mobile` ;
`Media/DCIM` et `Media/PhotoData` sont redirigés vers `CameraRollDomain`).

## `sqlite/` — SQL smuggling par VACUUM et chaîne FTS5 (SQLite 3.54.0)

- `sim.c` : générateur et harnais (open READONLY + `VACUUM main INTO`, comme
  `_sqlite3_db_copy_compact`) ; `run_tests.sh` recompile SQLite 3.54.0
  (amalgame) en normal et ASan.
- `README.md` : SQL smuggling confirmé sans `writable_schema` (vue `pwn` +
  ligne `sqlite_schema` falsifiée `CREATE TABLE IF NOT EXISTS pwn AS
  <SELECT>`, rootpage valide) ; `results/gen_select_transcript.txt` montre la
  table `pwn(v)` avec 42 dans la base de sortie.
- Chaîne FTS5 (CVE-2026-154739, `pgsz=65536` + `NEAR`) via `VACUUM INTO` :
  `results/asan_vacuum_fts5.txt` = heap-buffer-overflow READ dans
  `sqlite3Fts5GetVarint32` ← `fts5ExprNearIsMatch` ← `execSql` ←
  `sqlite3RunVacuum`. Sans ASan : `VACUUM` rc=0, corruption silencieuse.
- `dis_*.txt` : désassemblages Apple (`isSQLiteFileAtPath`,
  `isSQLiteFileHandle`, `calculateFreeListRatio`).

## `sqlite-prim/` — primitives de la `libsqlite3` Apple 3.54.0

`RAPPORT.md` : 69 options compilées ; `fts3_tokenizer` 1 et 2 arguments
actif par défaut (leak de pointeur `libsqlite3`, enregistrement d'un pointeur
arbitraire, crash local avec `0x4141…` ; pas une exécution de code autonome
sur arm64e/PAC) ; modules présents (`fts3/4/5`, `rtree`, `dbstat`,
`bytecode`, `tables_used`, JSON1) ; absents (`load_extension`, `eval`,
`writefile`, `readfile`, `zipfile`, `sqlite_dbpage`).

## Outils (ajout IA 3)

- `scripts/audit_codesign.py` — auditeur de signature iOS 26+/27
  (règles execSeg/MAIN_BINARY/ALLOW_UNSIGNED/version CD/CMS/DER ; cf.
  `docs/p3-trollstore-port.md` § 4). Tests : `tests/test_audit_codesign.py`.
  Limites : structure et flags uniquement, pas la validation cryptographique.
