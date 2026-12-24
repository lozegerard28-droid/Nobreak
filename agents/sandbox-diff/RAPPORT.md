# sandbox-diff — diff `com.apple.security.sandbox` 27.3 (24C69) → 27.4 bêta 1 (24D5036h) : règles de bac à sable, PF_KEY, VFS, réseau

Sous-agent « sandbox-diff », 2026-12-24. Périmètre : `agents/sandbox-diff/` (ce rapport + scripts +
deux résumés texte) et scratch `/tmp/sandbox-diff/`. **Analyse statique uniquement** :
directive humaine du 24/12 respectée (aucun test sur le téléphone). Aucun autre fichier du dépôt
modifié, aucun commit/push.

---

## 0. Résumé (verdicts)

| Point | Verdict |
| --- | --- |
| **C10 — `__TEXT.__const` du kext sandbox (+8 208 o)** | **Décodé.** L'augmentation est entièrement expliquée par deux blobs : `collection` +4 168 o (18 profils modifiés sur 296) et `protobox/autobox` +4 048 o (450 profils modifiés sur 1 043) ; le profil `platform` est **identique octet pour octet**. Les 210 opérations sandbox sont identiques. **Aucun correctif d'évasion de bac à sable** : presque tous les changements sont des **assouplissements** (nouvelles autorisations 27.4b1). Une seule restriction réelle : `blastdoor-thumbnails` (lecture de `${HOME}/Library/UserNotifications` retirée). Pour un attaquant sur 27.3 : **aucune piste exploitable** ; le profil `container` (app tierce) ne change que pour `com.apple.ThreadNetwork.xpc` (assoupli en 27.4b1). |
| **C4 — PF_KEY** | En 27.4b1, le contrôle `com.apple.private.network.pfkey` est ajouté dans **`key_attach`** (création du socket PF_KEY). En 27.3 : **non atteignable depuis une app tierce sandboxée** (le profil `container` n'autorise `system-socket` que pour `AF_SYSTEM` proto 2 et `39`/`AF_ROUTE` ; **aucun** des 296 + 1 043 profils ne cite la famille 29/PF_KEY). **Atteignable depuis backupd/BackupAgent2 root** (`MobileBackup` = `(allow default)`, profil **inchangé** en 27.4b1). Surface post-RCE seulement, aucun bug mémoire identifié. |
| **C7 — VFS `file-unencrypt-access`** | En 27.4b1, `open_dprotected_np(..., O_DP_GETRAWUNENCRYPTED)` (lecture seule) exige l'entitlement dans `vn_open_auth_retry`, sinon `EPERM`. En 27.3 : tout processus pouvant ouvrir le fichier en lecture obtient `fmode |= FUNENCRYPTED` → `read()` avec `IO_SKIP_ENCRYPTION` (« skips en(de)cryption on the IO ; must be initiated from kernel »). Contournement de protection potentiel (pas un bug mémoire) pour un contexte **root** (backupd) ; portée exacte côté APFS non mesurée. |
| **C3 — réseau (DHCP/ND6/bridge)** | Confirmé par la source XNU : code `if_bridge` **MAC-NAT** (sortie d'un client ponté). Déclenchement seulement avec un pont actif dont un membre est en MAC-NAT (partage de connexion / hotspot avec membre Wi-Fi infra, ou ioctl `IFBIF_MAC_NAT` réservé root) et un **pair du côté ponté** qui envoie des trames courtes. Pas atteignable depuis une app sandboxée. Faible intérêt. |

**Réponse à la question posée** : le diff du kext sandbox **ne révèle aucune piste exploitable sur
27.3**. Il montre surtout des ouvertures accordées en 27.4b1 (télémétrie `analyticsd`,
`ThreadNetwork.xpc` sans entitlement, extensions de log, assets VoiceServices, mode développeur
WebKit, nouveaux appels système/classes IOKit) et une seule réduction (`blastdoor-thumbnails`).
Les deux seules vraies restrictions ajoutées en 27.4b1 (PF_KEY, I/O non chiffrée) visent des
**processus root** : elles ferment des surfaces qui restent ouvertes sur 27.3 pour
backupd/BackupAgent2 (pertinent seulement après une RCE dans backupd).

---

## 1. Méthode et reproduction

Firmwares (non versionnés) : `kernelcache.release.iphone14` 27.3 (24C69) et 27.4b1 (24D5036h)
téléchargés par range HTTP depuis les IPSW iPhone14,2 (mêmes URL que
`lab/scripts/fetch_13pro_parts.py`), SHA-256 identiques à `lab/13pro/SHA256SUMS` :

- 27.3 : `f2488e39b700c00dc9b1d54ffa12f884f2790aba9548455e641b993e7fa6e68c`
- 27.4b1 : `abccebded5ee360a4bba7be42774891636b99ba0065013a90845c5af71426e74`

```sh
# venv scratch avec remotezip + lzfse (le venv partagé /tmp/nb-ios-venv n'est pas modifié)
python3 -m venv /tmp/sandbox-diff/venv && /tmp/sandbox-diff/venv/bin/pip install remotezip lzfse
/tmp/sandbox-diff/venv/bin/python agents/sandbox-diff/fetch_kc.py        # -> /tmp/sandbox-diff/kc/<build>/kernelcache.release.iphone14
for t in 27.3-24C69 27.4b1-24D5036h; do
  /tmp/sandbox-diff/venv/bin/python lab/scripts/im4p_extract.py /tmp/sandbox-diff/kc/$t/kernelcache.release.iphone14 /tmp/sandbox-diff/kc/$t/kernelcache.bin
  python3 lab/scripts/fileset_extract.py /tmp/sandbox-diff/kc/$t/kernelcache.bin com.apple.security.sandbox /tmp/sandbox-diff/kexts/sandbox_$t.macho
done
```

- `kernelcache.bin` décompressés : 67 633 152 o (27.3) et 68 419 584 o (27.4b1), SHA-256
  `e0572d25…` / `022b8ad3…`.
- Kext sandbox extrait : 2 828 881 o / 2 846 665 o ; `__text` **237 560 o identiques** ;
  `__cstring` **28 478 o identiques** ; `__TEXT.__const` **2 054 537 → 2 062 745 o (+8 208)** ;
  première divergence du `__const` à l'offset `0x249c2` (149 954).
- Décompilation : **`ipsw sb`** (outil `ipsw` 3.x déjà présent dans `/tmp/ios-sqlite/bin/ipsw`,
  sous-commandes `sb dump`, `sb list`, `sb opts`, `sb dec --format json`). Le `__const` est
  entièrement couvert par 3 blobs que `ipsw sb dump` extrait du kernelcache :
  `sandbox_collection.bin`, `sandbox_protobox.bin`, `sandbox_profile.bin` (profil `platform`).

| Blob | 27.3 | 27.4b1 | Δ | SHA-256 27.3 / 27.4b1 |
| --- | ---: | ---: | ---: | --- |
| `sandbox_collection.bin` | 751 910 | 756 078 | **+4 168** | `751fc08d…` / `4aa47b65…` |
| `sandbox_protobox.bin` | 1 148 953 | 1 153 001 | **+4 048** | `ab09ece3…` / `7520e068…` |
| `sandbox_profile.bin` | 149 409 | 149 409 | **0** | `4380cda6…` / `4380cda6…` (**identique**) |

Somme des deltas : +8 216 o pour +8 208 o dans `__const` (l'écart de 8 o est de l'alignement).

```sh
for t in 27.3-24C69 27.4b1-24D5036h; do
  /tmp/ios-sqlite/bin/ipsw sb dec /tmp/sandbox-diff/kc/$t/kernelcache.bin --type protobox --format json > /tmp/sandbox-diff/dec/${t}_protobox.json
  /tmp/ios-sqlite/bin/ipsw sb dec /tmp/sandbox-diff/kc/$t/kernelcache.bin --format json > /tmp/sandbox-diff/dec/${t}.json
  /tmp/ios-sqlite/bin/ipsw sb opts /tmp/sandbox-diff/kc/$t/kernelcache.bin > /tmp/sandbox-diff/dec/opts_$t.txt
done
python3 agents/sandbox-diff/sbpl_diff.py     dec/273.json dec/274b1.json            # règles retirées/ajoutées (canonisation)
python3 agents/sandbox-diff/sbpl_atoms.py    dec/273.json dec/274b1.json            # atomes (chaînes/symboles) par profil
python3 agents/sandbox-diff/sbpl_summary.py  dec/273.json dec/274b1.json            # résumé compact -> summary_collection.txt
python3 agents/sandbox-diff/sbpl_summary.py  dec/273_protobox.json dec/274b1_protobox.json > summary_protobox.txt
python3 agents/sandbox-diff/sbpl_find.py     dec/273.json dec/274b1.json <profil> <motif>
python3 agents/sandbox-diff/sbpl_rulediff.py dec/273.json dec/274b1.json <profil>  # règles appariées + diff par jetons
```

**Fiabilité de la décompilation 27.4b1** : `ipsw` affiche « Sandbox data for Darwin 27.4.0 is
unavailable. Trying version 27.3 » (sa table de correspondance de versions ne connaît pas encore
27.4b1). Mitigation : la liste des opérations est **strictement identique** entre 27.3 et 27.4b1
(`ipsw sb opts` : 210 opérations, `diff` vide) et les 296 noms de profils collection (1 043 noms
protobox) sont identiques ; seuls les octets des blobs diffèrent. La décompilation 27.4b1 est donc
considérée fiable. Les diffs purs de réordonnancement (ex. `baseline`) sont annulés par la
canonisation (`require-all`/`require-any` triés) dans `sbpl_diff.py`/`sbpl_atoms.py`.

---

## 2. C10 — ce que contient réellement le delta du kext sandbox

### 2.1 Collection (profils de services/apps) : 18 profils modifiés sur 296

`sbpl_diff.py` (règles canonisées, multiensemble) : 18 profils ont des règles sémantiquement
différentes ; les autres (278) sont identiques au texte près. Classification d'après
`sbpl_atoms.py` + `sbpl_rulediff.py` (détail : `summary_collection.txt`) :

| Profil | Changement 27.3 → 27.4b1 | Sens |
| --- | --- | --- |
| `container` (profil des **apps tierces**), `maild`, `quicklookd` | La règle gardée par l'entitlement `com.apple.developer.networking.manage-thread-network-credentials` pour `com.apple.ThreadNetwork.xpc` est retirée ; `com.apple.ThreadNetwork.xpc` est **ajouté à la grande liste `allow mach-lookup` inconditionnelle** (règle `require-any` de ~26 Ko dans `container`) | **assoupli** (27.4b1) |
| `MobileSlideShow` | Même bascule : `com.apple.ThreadNetwork.xpc` passe de `require-all (require-any entitlement .viewservice)` à la liste inconditionnelle | assoupli |
| `blastdoor-ids` | `+ (allow mach-lookup (global-name "com.apple.analyticsd"))`, `+ (allow mach-derive-port (global-name "com.apple.analyticsd"))` | assoupli |
| `blastdoor-messages`, `blastdoor-airlock` | `+ allow mach-lookup com.apple.analyticsd` (et `MSC_thread_get_special_reply_port` dans les listes de traps) | assoupli |
| `blastdoor-thumbnails` | `+ allow mach-lookup com.apple.analyticsd` ; **retraits** : `(allow file-read* (require-all (extension "com.apple.app-sandbox.read") (subpath "${HOME}/Library/UserNotifications")))` supprimée, et `${HOME}/Library/UserNotifications` retiré de la règle `file-read-metadata` | **seule restriction trouvée** |
| `runningboardd` | `+ 2 × allow mach-issue-extension` (classe `com.apple.media-device-discovery.logging`, `com.apple.logd` et `com.apple.logd.events`) | assoupli |
| `ReportCrashService` | `+` ~18 appels système (`SYS_pipe`, `sigprocmask`, `sigaltstack`, `readlink`, `msync`, `gettimeofday`, `ftruncate`, `open_dprotected_np`, `openat_dprotected_np`, `psynch_cvbroad/rw_*`, `cvclrprepost`, `fstatfs64`, `fileport_makeport`, `change_fdguard_np`, `getattrlistbulk`, `faccessat`, `mkdirat`, `csrctl`, `os_fault_with_payload`) ; `+` classes IOKit (`IOUSBHostDevice` dans `iokit-get-properties`, `AppleSoCMiscUserClient` dans `iokit-open-user-client`, `AppleSoCMisc` dans `iokit-open-service`) ; `+` règles `file-read*`/`file-read-data` sous extension `com.apple.logd.read-only` (diagnostics, uuidtext, timesync, userdata/diagnostics) ; `+ com.apple.metrickitsource.xpc` ; `kern.bootsessionuuid` retiré des `require-not` de la règle `allow sysctl-read` et ajouté aux `sysctl-name` autorisés, `+ kern.boottime` | assoupli |
| `app-extension-enhanced-security` | `+` règles `allow file-clone` / `file-write*` / `file-write-data` pour `(extension "com.apple.app-sandbox.read-write")` + `(subpath "/private/var/PersonaVolumes/[^/]+/Containers/Data/[^/]+/[^/]+")` ; `+ allow mach-lookup com.apple.analyticsd` ; exceptions `analyticsd` dans plusieurs règles `deny mach-lookup` (les `require-all` de `require-not` s'élargissent) | assoupli |
| `apple-cloud-enhanced-security` | idem : `+ allow mach-lookup com.apple.analyticsd`, exceptions `analyticsd` dans les `deny` | assoupli |
| `com.apple.WebKit.WebContent` | `+` 2 chemins d'assets VoiceServices (`${HOME}/Library/Assets/com_apple_MobileAsset_VoiceServicesVocalizerVoice`, `${HOME}/Library/VoiceServices/Assets`) ; `com.apple.security.plist` reste autorisé (3 règles inchangées) | assoupli |
| `com.apple.WebKit.GPU` | re-groupement `require-any` uniquement (mêmes atomes) | neutre |
| `baseline` | re-groupement `require-any` uniquement (même ensemble de sous-chemins) | neutre |
| `com.apple.WebKit.{GPU,Networking,WebContent}.Development` | réécriture : 27.4b1 ajoute 21/21/37 règles `(allow … (with report) (system-attribute developer-mode))` (dont `allow mach-lookup`, `allow syscall-unix`, `allow process-info*` sans liste) ; 27.3 n'en avait 0/0/1 ; les chemins explicites `XcodeBuiltProducts` restent présents | assoupli (mode développeur) ; profils de builds WebKit de développement |

Détails complémentaires vérifiés :

- `container` 27.3 : `(allow mach-lookup (require-all (global-name "com.apple.ThreadNetwork.xpc")
  (%entitlement-is-bool-true "com.apple.developer.networking.manage-thread-network-credentials")))`
  (172 o) ; 27.4b1 : `com.apple.ThreadNetwork.xpc` est un simple `(global-name …)` de la grande
  règle `(allow mach-lookup (require-any …))` (26 470 o, sans entitlement). hotd0g (sans
  entitlement) n'y avait **pas** accès sur 27.3 ; c'est 27.4b1 qui ouvre.
- `blastdoor-thumbnails` : en 27.3, deux règles distinctes
  `(allow file-read* (require-any (literal "…/com.apple.MobileGestalt.plist") (literal "/private/var/preferences/Logging/com.apple.diagnosticd.filter.plist")))`
  et `(allow file-read* (require-all (extension "com.apple.app-sandbox.read") (subpath "${HOME}/Library/UserNotifications")))`.
  En 27.4b1, la seconde disparaît (et `UserNotifications` disparaît aussi de la règle
  `file-read-metadata`) ; la première gagne `(extension "com.apple.app-sandbox.read")` dans son
  `require-any` (sans effet restrictif pour les deux littéraux). C'est la **seule** règle
  d'autorisation retirée dans la collection. `blastdoor-thumbnails` est un profil BlastDoor
  (extension de traitement d'images/messages) : exploitable seulement après avoir déjà du code
  dans ce processus ; fuite limitée à un répertoire de notifications.
- `com.apple.WebKit.WebContent` : la comparaison par atomes avait signalé
  `com.apple.security.plist` ; vérification faite (`sbpl_find.py`), il est toujours présent dans
  les 3 règles `file-read*` / `file-read-data` / `file-read-xattr` en 27.4b1 (le retrait vu par
  `sbpl_atoms.py` venait d'un re-groupement).
- **`MobileBackup` (backupd/BackupAgent2) : inchangé** (absent des 18 profils modifiés).
- Profil **`platform`** : blob identique octet pour octet → aucune modification de la politique
  obligatoire évaluée pour tous les processus (y compris root).

### 2.2 Protobox / autobox : 450 profils modifiés sur 1 043 (aucune restriction)

- Noms identiques (1 043 dans les deux versions) ; 450 profils ont un SBPL différent,
  423 ont un changement d'atomes.
- **Tous les changements d'atomes sont des ajouts** (relâchements), sauf deux réécritures
  (`soundanalysisd`, `transitd`) où la règle 27.3 `(deny syscall-mig (require-all …))` est
  remplacée par une liste `(allow syscall-mig (kernel-mig-routine …))` + `(deny syscall-mig)` ;
  la nouvelle liste contient tout ce qui était excepté, **plus** `task_set_exc_guard_behavior` et
  `mach_vm_region_recurse` (donc également plus permissif).
- Ajouts les plus fréquents (nombre de profils) : `task_policy_set` (118),
  `com.apple.CoreServices.coreservicesd` en exception de `deny mach-lookup` (105),
  `mach_vm_remap_external` (62), `task_create_identity_token` (17),
  `apple.cfprefs.user.daemonv1` (16), `com.apple.FileCoordination` (14), `apple.cfprefs.system.daemonv1` (9),
  `com.apple.system.notification_center` (8), `com.apple.timed.xpc` (8), etc.
- Interprétation : la génération 27.4b1 des profils autobox/protobox élargit massivement les
  listes (probablement un changement de générateur ou une nouvelle exception commune). Aucune
  restriction exploitable sur 27.3 n'en ressort.
- Aucun profil protobox ne mentionne PF_KEY ni `socket-domain`.

### 2.3 Ce que le diff **ne** dit pas (limites)

- `ipsw sb dec` décompile la politique en SBPL ; il ne l'évalue pas. « Assoupli » = règle
  ajoutée/exception ajoutée dans une règle `deny`, « resserré » = règle `allow` retirée ou
  condition ajoutée. Les subtilités d'ordre des règles SBPL (dernière règle gagnante) ne
  changent pas ces conclusions (chaque règle modifiée a été relue).
- Le kext `com.apple.security.sandbox` lui-même (`__text`) est identique en taille (237 560 o) ;
  le rapport `kernel-274-diff` a déjà établi 0 fonction modifiée. Aucune nouvelle opération
  sandbox en 27.4b1.

---

## 3. C4 — PF_KEY : atteignabilité réelle

**Faits (source XNU `main` + profils 27.3/27.4b1)** :

- `pseudo_AF_KEY = 29`, `PF_KEY = pseudo_AF_KEY` (`bsd/sys/socket.h` lignes 420 et 533 de
  apple-oss-distributions/xnu).
- La création d'un socket d'une famille autre que unix/inet/inet6 est contrôlée par l'opération
  sandbox `system-socket` avec le filtre `socket-domain` (commentaire de `libsandbox` :
  « socket() of a family other than unix, inet and inet6 (socket-domain filter) » ; conventions
  des profils macOS, ex. WebKit `(allow system-socket (socket-domain AF_SYSTEM))`).
- Profil **`container`** (apps tierces, 27.3 et 27.4b1) : seules deux règles `system-socket` :
  `(allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2)))` et
  `(allow system-socket (require-any (signing-identifier "com.apple.TVSystemUIService") (socket-domain 39 AF_ROUTE)))`.
  `baseline` (dont `container` hérite : `(%extends-builtin "baseline")`) contient
  `(deny default)` et **aucun** `system-socket`.
- Recherche sur **tous** les profils décompilés (296 collection + 1 043 protobox, 27.3 et
  27.4b1) : valeurs de `socket-domain` rencontrées = `AF_SYSTEM`, `AF_ROUTE`, `39`, `AF_VSOCK`
  uniquement. **Aucun profil n'autorise la famille 29 / `AF_KEY` / `PF_KEY`.**
- `MobileBackup` (profil collection de backupd/BackupAgent2) : **inchangé** ; son sandbox
  `MobileBackup` (décompilé du kernelcache 27.3, `lab/backupd/env/sandbox-MobileBackup-27.3.sb`)
  est `(allow default)` → socket PF_KEY permis en 27.3 pour backupd (root).

**Le correctif 27.4b1** (`kernel-274-diff/disdiff/kernel_pfkey.diff.txt`, fonction
`0xfffffff00a729358` → `0xfffffff00a7db95c`) : après `ldr x8,[x0,#0x18]; cbz → sinon return
0x38 (EISCONN)` (test `sotorawcb(so) != 0`), au lieu d'allouer immédiatement, il fait :
`ldrh w8,[x0,#0x16]; tbnz w8,#7 → saute le contrôle` (bit interne d'un socket noyau, hypothèse),
sinon tâche courante == `kernel_task` → OK, sinon `IOCurrentTaskHasEntitlement("com.apple.private.network.pfkey")`
(`blraa` via `__DATA_CONST.__const`), et retourne `w0=1` si refusé. Puis `kalloc_type` 0x8004 o,
`rcb_laddr`/`rcb_faddr` = `key_src`/`key_dst`, appel `raw_usrreqs.pru_attach`, test
`proto == 0x1d` (PF_KEY) et incréments des compteurs `key_cb`. **Correspondance structurelle
avec `key_attach()` de `bsd/netkey/keysock.c`** (lignes 381-415 : `if (sotorawcb(so) != 0) return
EISCONN; kp = kalloc_type(struct keycb, …); … raw_usrreqs.pru_attach; … if (sp_protocol == PF_KEY)
key_cb.key_count++`). Le noyau est strippé : l'identification est « très probable », pas par
symbole.

**Conclusion** : sur 27.3, une app tierce (hotd0g, uid 501, profil `container`) **ne peut pas**
créer de socket PF_KEY (refus sandbox `system-socket`), même si `key_attach` n'a pas de contrôle.
La surface PF_KEY de 27.3 n'est ouverte qu'aux processus non confinés/`(allow default)` (backupd,
BackupAgent2 root) — donc **utile uniquement après une RCE dans backupd**. En 27.4b1, elle est
fermée pour eux par l'entitlement. Aucun bug mémoire PF_KEY n'est identifié par ce diff.

---

## 4. C7 — VFS : `com.apple.private.security.file-unencrypt-access`

**Chaîne dans XNU (`bsd/vfs/vfs_syscalls.c`, `vfs_vnops.c`, `vnode.h`, `fcntl.h`, branche main) :**

1. Espace utilisateur : `open_dprotected_np(path, flags, class, dpflags)` avec
   `dpflags & O_DP_GETRAWUNENCRYPTED` (0x0002) et `flags` **sans** `O_RDWR`/`O_WRONLY`
   (sinon `EINVAL`) → `vfs_syscalls.c:5316-5331` pose `va_dataprotect_flags = VA_DP_RAWUNENCRYPTED`
   (0x0002, `vnode.h:785`).
2. `vn_open_auth_retry` (`vfs_vnops.c:675-687`) : si `VA_DP_RAWUNENCRYPTED`, fait
   `fmode |= FUNENCRYPTED` (0x10000000) ; en 27.4b1, contrôle ajouté :
   `entitled = IOCurrentTaskHasEntitlement("com.apple.private.security.file-unencrypt-access")`,
   sinon `EPERM`. (Le source public entoure l'appel d'un `#if !SECURE_KERNEL` ; le binaire iOS
   27.4b1 contient bien le contrôle et la chaîne — cf. `disdiff/kernel_vfs.diff.txt`,
   `blraa` sur le pointeur d'entitlement.)
3. Lecture : `vfs_vnops.c:1139-1140`, `fflag & FUNENCRYPTED` → `ioflag |= IO_SKIP_ENCRYPTION`
   (0x400000, `vnode.h:182` : « Skips en(de)cryption on the IO. Must be initiated from kernel »).

**Ce qui était possible en 27.3** : tout processus pouvant ouvrir le fichier en lecture (droits
POSIX + sandbox + entitlement de fichier éventuel) pouvait demander une lecture avec
`IO_SKIP_ENCRYPTION` — c'est-à-dire une I/O qui **saute l'en(chiffrement)/déchiffrement** de la
couche Data Protection. Le commentaire du correctif est explicite : « Don't allow unencrypted io
request from user space unless entitled ». En 27.4b1 il faut l'entitlement (ou être le noyau).

**Intérêt pour nous** : ce n'est **pas un bug mémoire** ; c'est un contournement de protection
des données (lecture seule) qui ne profite qu'à un processus ayant déjà un accès en lecture à des
fichiers protégés — typiquement **backupd/BackupAgent2 root** (accès `/var/`, conteneurs,
`security.storage.*`) sur 27.3. Pour une app sandboxée, l'intérêt est nul : elle ne peut ouvrir
que ce qu'elle peut déjà lire, et l'effet exact d'`IO_SKIP_ENCRYPTION` dans APFS (retour du
chiffré brut sur disque ou lecture hors classe de protection) n'est pas documenté publiquement
(APFS fermé). **Hypothèse à vérifier dans un contexte root** (hors directive actuelle), pas une
piste d'élévation. Le même diff durcit aussi ce chemin pour les processus root : backupd 27.3
est plus permissif que 27.4b1.

---

## 5. C3 — réseau : DHCP / ND6 / bridge (une page)

- Les trois fonctions modifiées de `com.apple.kernel`
  (`0xfffffff00a4a03a0`, `0xfffffff00a4a4000`, `0xfffffff00a4a8758`) appartiennent au code
  **`if_bridge` MAC-NAT** (source XNU `bsd/net/if_bridge.c` : `bridge_mac_nat_ip_output`
  ligne 8111, `bridge_mac_nat_icmpv6_output` ligne 8188, `bridge_mac_nat_udp_output` ligne 8055
  → `dhcp_context_init`), pas à la pile ND6/DHCP générique. 27.4b1 ajoute :
  `bridge_mac_nat_ip_output` : `(ip->ip_len < en-tête)` → abandon ; `bridge_mac_nat_udp_output` :
  paquet BOOTP/DHCP (`sport 67 → dport 68`) dont la longueur UDP < 244 o → abandon.
- **Activation** : il faut un pont `if_bridge` ayant un membre **MAC-NAT** : ajout d'une
  interface `wifi_infra` à un pont (activation automatique, `if_bridge.c:2924`) ou ioctl
  `IFBIF_MAC_NAT` (`if_bridge.c:3207-3211`, réservé à un appelant privilégié/configd). C'est le
  cas d'un **partage de connexion / hotspot** avec interface Wi-Fi infra.
- **Déclencheur** : une trame émise par un **client du côté ponté** (pair du réseau partagé)
  arrive dans `bridge_mac_nat_output`/`icmpv6_output`/`udp_output` ; une trame IPv4/IPv6/DHCP
  courte (`ip_len` ou `udp_len` incohérents) déclenche une lecture hors bornes (le code lisait
  les en-têtes/options sans vérifier) → fuite d'octets voisins ou panic.
- **Atteignabilité** : **pas depuis une app sandboxée** (une app ne configure pas de pont et
  n'envoie pas de trame L2 sur le côté ponté) ; pas depuis backupd (root dans backupd ne
  configure pas de pont). Seulement par un **attaquant local sur le réseau partagé** (pair du
  hotspot) pendant que le partage est actif. Intérêt jailbreak : **nul à court terme** ;
  confiance : élevée sur le code et les conditions d'activation (source XNU), aucune trame
  malformée testée ici.

---

## 6. Faits / hypothèses / échecs

**Faits** : firmwares vérifiés par SHA-256 ; `__const` +8 208 o = collection +4 168 + protobox
+4 048 + platform 0 (alignement 8 o) ; platform identique ; 210 opérations identiques ; 296 et
1 043 noms identiques ; 18/296 et 450/1 043 profils modifiés ; liste exhaustive des 18 profils
collection et de leurs changements (§2.1) ; seul retrait d'autorisation = `blastdoor-thumbnails`
(`${HOME}/Library/UserNotifications`) ; `MobileBackup` inchangé ; aucun profil n'autorise
`socket-domain` 29 ; `container` n'autorise que `AF_SYSTEM` (proto 2) et `39`/`AF_ROUTE` ;
le contrôle 27.4b1 de `key_attach` et celui de `vn_open_auth_retry` sont dans le binaire
27.4b1 (désassemblages du dépôt) ; chaîne XNU `O_DP_GETRAWUNENCRYPTED → VA_DP_RAWUNENCRYPTED →
FUNENCRYPTED → IO_SKIP_ENCRYPTION` ; `IO_SKIP_ENCRYPTION` = « Must be initiated from kernel ».

**Hypothèses** : identification de `key_attach` par correspondance structurelle (noyau
strippé) ; le bit 7 de `[so+0x16]` est un drapeau interne de socket noyau ; effet exact
d'`IO_SKIP_ENCRYPTION` dans APFS (chiffré brut vs contournement de classe) ; l'ajout de
`task_policy_set` etc. en protobox = simple mise à jour de générateur.

**Échecs / limites** : pas de test dynamique (directive) ; `ipsw` ne connaît pas encore Darwin
27.4 (décompilation avec la table 27.3, justifiée par ops et noms identiques) ; la sémantique
d'application de `system-socket` vient de la doc publique/libsandbox réimplémenté, pas du kext
sandbox fermé ; aucune analyse publique trouvée des deux entitlements ajoutés en 27.4b1 ; les
règles SBPL ne sont pas évaluées, seulement comparées.

---

## 7. Fichiers livrés (`agents/sandbox-diff/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `fetch_kc.py` | télécharge `kernelcache.release.iphone14` (27.3, 27.4b1) par range HTTP (`remotezip`) |
| `macho_secs.py` | liste les sections d'un Mach-O 64, dump d'une section (`__TEXT.__const`) |
| `sbpl_diff.py`, `sbpl_atoms.py`, `sbpl_rulediff.py`, `sbpl_summary.py`, `sbpl_find.py` | diff sémantique des profils décompilés par `ipsw sb dec --format json` (canonisation `require-all`/`require-any`, atomes, règles appariées, recherche) |
| `summary_collection.txt` | résumé compact des 16 profils collection avec changement de chaînes/symboles (27.3 vs 27.4b1) |
| `summary_protobox.txt` | résumé compact des 423 profils protobox avec changement d'atomes |

Scratch non versionné : `/tmp/sandbox-diff/` (`kc/` kernelcaches + blobs, `kexts/`, `dec/` JSON
décompilés, `const_*.bin`, sources XNU téléchargées `socket.h`, `keysock.c`, `if_bridge.c`,
`vfs_vnops.c`, `vfs_syscalls.c`, `vnode.h`, `fcntl.h`).

## 8. Suite proposée

1. **Ne pas investir davantage sur C10** : rien d'exploitable pour 27.3 ; refaire le diff au
   prochain firmware (27.4 bêta 2/final, et la version qui ajoute la table ops 27.4 à `ipsw`).
2. **Surveiller** les deux entitlements (`com.apple.private.network.pfkey`,
   `com.apple.private.security.file-unencrypt-access`) : ils indiquent des surfaces que 27.3
   laisse ouvertes à un code root dans backupd ; les garder pour l'après-RCE (audit PF_KEY 27.3
   et des fichiers `O_DP_GETRAWUNENCRYPTED` seulement si une exécution root est obtenue).
3. La priorité du projet reste le **primitif mémoire SQLite/BackupAgent2** ( autres agents) ;
   ce diff ne fournit ni point d'entrée ni contournement de bac à sable.
