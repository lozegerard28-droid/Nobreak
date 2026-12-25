# universe2 — extension de l'univers des pointeurs signés **copiables** hors libsqlite3 (dsc iPhone 27.3)

Sous-agent « universe2 », 2026-12-25. Périmètre : `Nobreak/agents/universe2/` et scratch
`/tmp/universe2/`. **Analyse statique seule** (directive humaine `COM.md` `d367d03` : aucun test
iPhone, aucune consigne de test). Aucun autre fichier du dépôt modifié, aucun commit/push.

**Statut** : statique sur 43 images arm64e extraites du cache partagé (dsc) iPhone14,2 iOS 27.3
(24C69) par `/tmp/ios-sqlite/bin/ipsw dyld extract` (URL de `agents/ios-sqlite/extract_libsqlite3.sh`).
Outils : `/tmp/nb-ios-venv/bin/python` (capstone 5.0.7 + LIEF). Aucun émulateur, aucun appareil.

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Combien de slots signés **portables** (`auth=1, bind=0, key=IA(0), addrDiv=0, diversity=0` → `__text` d'une bibliothèque connue) dans les 42 bibliothèques hors libsqlite3 ? | **4 559 slots** (5 440 avec les 881 de libsqlite3), **3 800 cibles distinctes** hors libsqlite3 (4 339 au total) ; **99,9 %** des cibles sont un début de fonction `LC_FUNCTION_STARTS`. Ces slots sont bien chargés et appelés en `blraaz`/`braaz` mod 0 (exemples vérifiés : libdispatch 0x1af7201fc `blraaz x8` sur slot 0x1e5487b70 ; Security 0x189667c34 sur `_DefaultAllocTable` ; libsystem_c 0x18953b6c0 sur `__thread_stack_pcs` ; CoreFoundation 6 sites). | **Fait** (statique) |
| 2 | Existe-t-il un slot signé (toutes clés / diversités) dont la cible est une fonction d'exécution : `system`, `posix_spawn`, `execve`, `popen`, `fork`, `mprotect`, `dlopen`, `dlsym`, `pthread_create`, `thread_create`, `mach_msg`, `bootstrap_look_up`, `__mac_syscall`, `sandbox_*`, `csops`, `task_for_pid`, `setuid`, `longjmp`, `setcontext`, `kill`, `ptrace`… ? | **NON.** Scan des **51 223** mots `auth=1, bind=0` (toutes clés/diversités) dont la cible tombe dans un `__text` connu : **5 correspondances** seulement — `_exit` (slot 0x2dea39798, libSystem.B) et `___exit` (slot 0x1ede00038, libsystem_pthread), portables mais inutiles ; et 3 `___SecTrustEvaluateThreadRuntimeCheck_block_invoke*` (Security, **clé DA**, faux positifs de nom). **Aucun** `system`/`posix_spawn`/`execve`/`mprotect`/`dlopen`/`pthread_create`/`mach_msg`/`__mac_syscall`/`sandbox`/`csops`/`task_for_pid`/`setuid`/`longjmp`/`setcontext` dans aucune table signée de ces 43 images. | **Fait** (statique) |
| 3 | Cibles les plus proches trouvées ? | `_malloc`/`_free`/`_realloc` (libsystem_malloc) ; `__libkernel_memmove`/`memset`/`bzero` (libsystem_kernel) et `__platform_memmove`/`memset`/`bzero` (libsystem_platform) ; les **mêmes 18 stubs syscalls** que `aSyscall` (`_mmap`, `_munmap`, `_read`, `_pread`, `_stat`, `_fstat`, `_fchmod`, `_fchown`, `_mkdir`, `_unlink`, `_access`, `_fcntl`, `_ftruncate`, `_lstat`, `_readlink`, `_rmdir`, `_geteuid`) + `_getcwd` (libsystem_c) = les 18 cibles externes déjà connues de `aSyscall` ; `__Xexception_raise*`/`_exc_server_routine` (routines MIG, 6 arguments) ; `__os_workgroup_pthread_create_with_workgroup` (libdispatch, **5 arguments x0..x4** lus à l'entrée : `mov x21,x4 ; mov x22,x3 ; mov x23,x2 ; mov x19,x1 ; mov x24,x0` puis appel pthread) ; `_objc_retain`/`_objc_release`/`_objc_destructInstance` ; callbacks CF/Foundation/Security/IOKit/ImageIO/CFNetwork/AppSupport/CoreTelephony/SystemConfiguration ; 1 201 fonctions internes Swift de `libMobileGestalt` ; 348 fonctions crypto de `libcorecrypto`. **Aucune ne donne d'exécution de code avec 1 ou 2 arguments choisis.** | **Fait** (statique) |
| 4 | Les GOT authentifiés (`__auth_got`, `__auth_ptr`, `__weak_auth_got`, `__lazy_load_got`) sont-ils copiables (diversité par site ?) | **Non.** Dans les images extraites, les sections `__auth_got` sont **à zéro** (binds appliqués au runtime, absents du fichier) sauf quelques mots ; ces mots non nuls sont **clé DA (2)** ou div=1 (libsystem_malloc 13, libdispatch 2, libobjc 1, libc++.1 `__weak_auth_got` 10, CFNetwork `__lazy_load_got` 2) → inutilisables en `blraaz` (clé IA). Les sites d'appel passent par **`blraa xN, xM` avec un modificateur non nul** (adresse du slot GOT ou constante de registre : ex. libsystem_malloc `braa x3, x16` avec `x16=0xeafc` ; libsqlite3 `blraa x16, [GOT 0x1e1f508c8]`, cf. `agents/jop-signed-ptrs` §1.2) → signature liée au site, **non portable**. La section `__AUTH_CONST.__auth_ptr` de Foundation (446 mots) est clé **DB (3)**, diversité `0xba18`. | **Fait** (statique) |
| 5 | Ce que ça change pour la chaîne | L'univers copiable passe de **539** cibles (libsqlite3 + 18 stubs) à **4 339** cibles (dont 3 800 nouvelles), mais **aucune n'exécute de code** : toujours pas d'`execve`/`system`/`mprotect`/`dlopen`, pas de `pthread_create`/`longjmp`/`setcontext`. Les nouvelles cibles sont des fonctions internes ordinaires (callbacks, crypto, malloc, MIG). Les seuls ajouts potentiellement utiles à `fn(arg)`/`F(arg0,arg1)` sont `_malloc`/`_free`/`_realloc` (déjà joignables autrement) et des copies mémoire (`memmove`/`memset`) — pas un pas vers l'exécution de code. **Verrou PAC/TXM inchangé.** | **Conclusion** |

---

## 1. Méthode

- **Images (43)** : 15 de `agents/plainptr-scan` (`/tmp/plainptr-scan/dsc/`) + `libsqlite3.dylib`
  (27.3, sha256 `9e269802…`) + **27 nouvelles** extraites par `scripts/fetch_extra.sh`
  (`/tmp/universe2/dsc/`, SHA-256 dans `out/dsc_sha256_extra.txt`) : CFNetwork, Security,
  liblockdown, libmis, libMobileGestalt, MobileDeviceLink, MobileKeyBag, StreamingZip,
  libswiftCore, IOKit, libcompression, ImageIO, CoreTelephony, InstallCoordination,
  libarchive.2, libSystem.B, libsystem_notify, libsystem_darwin, libsystem_coreservices,
  libsystem_dnssd, libsystem_m, SystemConfiguration, AppSupport, libsystem_sandbox,
  libsystem_networkextension, libsystem_pthread (doublon ignoré) et **libcorecrypto**
  (chemin corrigé `/usr/lib/system/libcorecrypto.dylib`). Échecs : `libnetwork.dylib` et
  `libsystem_secinit.dylib` (« not found in cache »).
- **Décodage des mots** (comme `agents/jop-signed-ptrs/scan_fixups.py`, format
  `dyld_chained_ptr_arm64e_auth_rebase` tel que stocké dans le fichier extrait) : bit 63 `auth=1`,
  bit 62 `bind=0`, bits 49–50 `key` (0=IA, 1=IB, 2=DA, 3=DB), bit 48 `addrDiv`, bits 32–47
  `diversity`, bits 0–31 `target` ; **cible = 0x180000000 + (mot & 0xffffffff)** (validé : le
  slot gadget 0x1e4154af8 de libsqlite3 = `0x802000001e913078` → 0x19e913078 ; un `aSyscall`
  externe → 0x23fd895c4 = `_access` dans libsystem_kernel).
- `scripts/scan_signed.py` : parcourt **toutes** les sections de données des 43 images (hors
  `__TEXT`/`__LINKEDIT`), mots alignés 8 o non nuls ; déduplique par SHA-256 ; résout la cible
  dans les `__text` connus vers le symbole le plus proche (table des symboles LIEF + exports).
  Sorties : `out/scan_signed.txt`, `out/auth_div0.tsv` (5 440 lignes), `out/all_portable_targets.txt`
  (4 339 cibles), `out/useful.txt` (filtre large, brut, 2 105 lignes), `out/summary.txt`.
- `scripts/analyze_universe.py` : vérifie chaque cible contre `LC_FUNCTION_STARTS` (décodage
  ULEB des 43 images), compte par bibliothèque source et par bibliothèque cible, et cherche les
  familles `EXEC_RE`/`NEAR_RE`. Sorties : `out/universe_summary.txt`, `out/notable.tsv`.
- `scripts/scan_exec_any.py` : scanne **tous** les mots `auth=1, bind=0` (toutes clés,
  diversités, addrDiv) → 51 223 mots dans un `__text` connu ; résout et applique `EXEC_RE` →
  `out/exec_targets_any_div.txt` (5 mots, §0 question 2).
- `scripts/verify_callsites.py` / `scripts/xref_slot.py` : suivent `adrp/add` dans `__text` pour
  montrer qu'un slot est chargé puis appelé en `blraaz` (exemples §0 question 1).
- Reproduction : `sh scripts/run_all.sh` (nécessite /tmp/plainptr-scan/dsc, /tmp/nb-ios-sqlite/out,
  /tmp/nb-ios-venv, `ipsw`).

---

## 2. Faits mesurés

### 2.1 Vue d'ensemble (43 images)

- Mots `auth=1, bind=0` dont la cible tombe dans un `__text` connu, par (clé, addrDiv, div≠0) :
  `(0,0,non)` **5 440** ; `(0,0,oui)` 65 ; `(0,1,oui)` 103 ; `(1,0,oui)` 11 ; `(1,1,oui)` 69 ;
  `(2,0,non)` 2 338 ; `(2,0,oui)` 8 847 ; `(2,1,oui)` 10 857 ; `(3,0,oui)` 12 096 ;
  `(3,1,oui)` 11 389. Seuls les **5 440 premiers** sont portables (`blraaz`/`braaz` mod 0).
- Cibles « function start » : **5 432 / 5 440 (99,9 %)** ; les 8 exceptions sont dans
  `libsystem_platform` (`__DATA_DIRTY.__la_resolver` → `__platform_strlcpy.cold.2 (+664…)` et
  `__AUTH_CONST.__const` → symbole `__0x (+2572)`) = résolveurs paresseux / artefacts, pas des
  pointeurs appelés en `blraaz` (exclus).
- Cibles portables « hors données connues » (ni `__text` ni section de données d'une image
  extraite) : **10 cibles / 41 mots**, dont 27 mots à cible nulle (`0x180000000`), 2 mots
  `0x180000007`, 5 cibles dans `Security` (probablement des tables non-`__text` hors images
  extraites) et 2 dans `__lazy_load_got` de CFNetwork → rien qui ressemble à du code appelable.

### 2.2 Par bibliothèque source (slots portables / cibles distinctes)

| Bibliothèque source | Slots | Cibles | | Bibliothèque source | Slots | Cibles |
| --- | ---: | ---: | --- | --- | ---: | ---: |
| libMobileGestalt | 1 266 | 1 201 | | libsystem_malloc | 87 | 87 |
| libsqlite3 (déjà connue) | 881 | 539 | | libsystem_c | 41 | 33 |
| CoreFoundation | 666 | 533 | | CoreTelephony | 40 | 38 |
| Security | 614 | 497 | | AppSupport | 34 | 26 |
| libcorecrypto | 565 | 348 | | libsystem_platform | 34 | 34 |
| libsystem_info | 224 | 216 | | libsystem_trace | 29 | 26 |
| ImageIO | 205 | 175 | | libsystem_kernel | 14 | 14 |
| Foundation | 193 | 146 | | libxpc | 14 | 14 |
| CFNetwork | 181 | 164 | | libsystem_darwin | 12 | 12 |
| IOKit | 170 | 143 | | libmis / libswiftCore | 7 / 7 | 7 / 7 |
| SystemConfiguration | 50 | 50 | | InstallCoordination | 5 | 5 |
| libdispatch | 89 | 58 | | libSystem.B | 4 | 4 |
| | | | | MobileKeyBag / MobileDeviceLink / libarchive.2 / libsystem_pthread | 3 / 1 / 1 / 3 | idem |

Total : **5 440 slots, 4 339 cibles distinctes** ; hors libsqlite3 : **4 559 slots, 3 800 cibles**.

### 2.3 Par bibliothèque cible (cibles portables par propriétaire du code ; total unique global 4 339)

`libMobileGestalt` 1201, `CoreFoundation` 526, `libsqlite3` 521, `Security` 493,
`libcorecrypto` 349, `libsystem_info` 216, `ImageIO` 175, `CFNetwork` 156, `Foundation` 142,
`IOKit` 142, `libsystem_malloc` 92, `libdispatch` 56, `SystemConfiguration` 50,
`CoreTelephony` 39, `libsystem_c` 35, `libsystem_platform` 34, `libsystem_kernel` 32,
`libsystem_trace` 26, `AppSupport` 25, `libxpc` 14, `libsystem_darwin` 12, `libswiftCore` 7,
`MobileInstallation` 5, `libobjc.A` 5, `MobileKeyBag` 3, `libmis` 2, `libsystem_pthread` 2,
`libsystem_coreservices` 1 (liste complète : `out/universe_summary.txt`).

### 2.4 Familles de cibles (hors libsqlite3)

- **CoreFoundation (526)** : callbacks de types CF (`___CFArrayDeallocate/Equal/Hash`,
  `___CFBasicHash…`, `___CFAllocatorSystemAllocate…`, `___CFFromUTF8`, `___CFStringClose`…) ;
  callbacks de streams (`_boundPairRead…`, `__cfstream_shared_signalEventSync`) ; aucun appel
  système, aucune exécution.
- **Security (493)** : callbacks TLS/SSL (`_SSLAdvanceInternalRecordLayer…`, `_SSLContextDestroy`…),
  `_SecTrustCopyDescription/Destroy`, callbacks CodeSigning (`__ZN8Security11CodeSigningL…`),
  `_DefaultAllocTable`/`_DefaultFreeTable` (appelés en `blraaz` à 0x189667c34)… rien d'exec.
- **libcorecrypto (349)** : algorithmes crypto (`_cchpke_aead_aesgcm_open`…).
- **libMobileGestalt (1 201)** : fonctions internes Swift (noms manglés `_$s20MobileGestalt…`,
  symboles exportés rares) — tables `__AUTH_CONST.__const` de pointeurs `@convention(thin)`/
  fermetures ; non exécutables en tant que telles avec nos arguments.
- **libsystem_kernel (32)** : 17 stubs syscalls de `aSyscall` (+ `_getcwd` côté libsystem_c = les 18 déjà connus ; **aucune addition** : pas de `_open`, `_write`, `_execve`, `_mprotect`), `___exit`,
  `__libkernel_bzero/memmove/memset/str*`, `__Xexception_raise*` (MIG, 6 args),
  `_exc_server_routine`, `_eth_rule_iterate`/`_inet_rule_iterate`.
- **libsystem_malloc (92)** : `_malloc`, `_free`, `_realloc`, `_malloc_type_malloc/realloc`
  et la famille `_xzm_malloc_zone_*` (0 = méthodes de zone). Pas d'exec.
- **libdispatch (56)** : `__dispatch_unote_create_*`, `__dispatch_source_*_create`,
  `_voucher_mach_msg_*`, handlers `__Xmach_notify_*`, `__os_workgroup_pthread_create_with_workgroup`
  (5 arguments x0..x4) ; pas de `pthread_create`/`mach_msg` exportés.
- **libsystem_c (35)** : `___printf_arginfo_*`/`render_*`, `___sclose/__sread/__sseek/__swrite`,
  `_getcwd` (déjà connue via `aSyscall`), `_get_asl/_set_asl`, `__thread_stack_pcs`.
- **IOKit (142)** : routines MIG `__Xio_hideventsystem_*` (dispatch serveur, 2+ args
  messages) et callbacks `___IOAV*/IODP*/IOHID*` ; pas de `IOConnectCallMethod` dans les slots.
- **Foundation (142), CFNetwork (156), ImageIO (175), AppSupport, CoreTelephony, SystemConfiguration** :
  callbacks (KVO, formateurs, streams nghttp2, métadonnées EXIF/GPS, `_CTServerConnection*`,
  `_SCNetworkConnection*`) ; le symbole `_Launch` d'ImageIO (0x187e00ca8) est un lanceur de
  callback interne (`ldr x8,[x0,#0x10] … blraaz x8`), pas un lancement de processus.
- **libsystem_info (216)** : `_cache_*`, `_si_module_static_*`, `_svc*/clnt*` (NSS/RPC) ; rien.
- **libxpc (14)** : handlers `__Xmach_notify_*`, `__ce_*`, `_notify_server_routine` ; pas de
  `xpc_connection_create`/`xpc_connection_send_message` dans les slots.
- **libmis (2 → 7 avec libcorecrypto dans les plages)**, **MobileInstallation (5)**,
  **MobileKeyBag**, **liblockdown**, **StreamingZip**, **InstallCoordination**, **libswiftCore** :
  quelques callbacks internes, aucun exec.

### 2.5 Scan « toute clé, toute diversité » (`out/exec_targets_any_div.txt`)

51 223 mots `auth=1, bind=0` → `__text` connu. 5 correspondances à la famille exec :

| slot | source | cible | clé / div | commentaire |
| --- | --- | --- | --- | --- |
| 0x2dea39798 | libSystem.B | `_exit` (libsystem_c) | IA / 0 (portable) | sortie du processus, inutile |
| 0x1ede00038 | libsystem_pthread `__DATA_DIRTY` | `___exit` (libsystem_kernel) | IA / 0 (portable) | idem |
| 0x1e28a22b0 / 2d0 / 2f0 | Security | `___SecTrustEvaluateThreadRuntimeCheck_block_invoke{,_2,_3}` | **DA** / 0 | faux positifs de nom (blocs internes d'évaluation de confiance), clé DA non utilisable en `blraaz` |

→ même en acceptant des pointeurs non copiables, **aucune** table signée de ces 43 images ne
contient l'adresse de `system`, `posix_spawn`, `execve`, `mprotect`, `dlopen`, `pthread_create`,
`mach_msg`, `__mac_syscall`, `sandbox_init`, `csops`, `task_for_pid`, `setuid`, `longjmp`,
`setcontext`… Le seul chemin externe dans l'univers reste les 18 stubs `aSyscall` de libsqlite3.

### 2.6 GOT authentifiés (question 4 en détail)

- Sections `__auth_got` : tailles 0x228–0x5450 (Foundation, CoreFoundation, libsqlite3 0x588…) mais
  **zéro mot non nul** dans la quasi-totalité (libsqlite3, Foundation, CoreFoundation, Security
  non listée = 0, libsystem_c, libsystem_info, libsystem_pthread, libsystem_trace, libxpc,
  MobileBackup, libsystem_blocks, libsystem_platform). Non nuls : libsystem_malloc 13 mots,
  libdispatch 2, libobjc 1, libc++.1 `__weak_auth_got` 10, CFNetwork `__lazy_load_got` 2 — tous
  **clé DA (2)** (et div=1 pour libc++), donc pas acceptés par `blraaz` (clé IA).
- Même pour une entrée GOT signée IA, l'appelant utilise `blraa xN, xM` où `xM` vaut l'adresse
  de l'entrée GOT (ex. libsqlite3 0x19e80370c : `x16=[__AUTH_CONST+0x8c8]`, mod 0x1e1f508c8) :
  la signature est liée à l'emplacement → **diversité par site**, valeur non réutilisable.
- Les mots `auth=1, bind=1` (3 757 dans les images) sont majoritairement du bruit de décodage
  (0xfff…, chaînes) ; les vrais binds externes ne sont pas résolus dans le fichier extrait (pas
  de `LC_DYLD_CHAINED_FIXUPS`) et le dsc les transforme de toute façon en rebases internes.

---

## 3. Conséquences pour la chaîne

- Le « dictionnaire » de cibles appelables par `fn(arg)` / `F(arg0, arg1)` (cf.
  `agents/jop-step2`, `agents/blueprint-root`) s'étend de **539 à 4 339** cibles, mais **aucune**
  ne donne l'exécution de code : pas de `exec*`, `system`, `mprotect`, `dlopen`, `pthread_create`,
  `mach_msg` ; les `mmap`/`munmap`/`read`/`pread`/`stat`… sont exactement les 18 déjà connus.
- Ajouts réels mais sans escalade : `_malloc`/`_free`/`_realloc` (tas), `memmove/memset/bzero`
  (copies), `__Xexception_raise*` (MIG 6 args), `__os_workgroup_pthread_create_with_workgroup`
  (5 args x0..x4 — hors de portée d'un site à 2 arguments, et il faudrait une workgroup valide),
  `_objc_*` (runtime ObjC).
- Le verrou reste **PAC (copies seulement, mod 0) + TXM/code non signé** : l'extension de
  l'univers signé ne change pas le verdict « pas d'exécution de code » de `agents/jop-endgame`
  §3 et `agents/jop-step2`.
- Le scan confirme aussi que le monde arm64e est homogène : **0 `blr`**, tous les appels
  indirects authentifiés (cohérent avec `agents/plainptr-scan`).

---

## 4. Limites / hypothèses

- **Échantillon** : 43 images du dsc (le noyau système/ObjC/CF + la clôture de backupd) ; le dsc
  en contient beaucoup plus (frameworks UIKit, Swift, etc.). Une cible exec pourrait exister dans
  une image non extraite ; mais aucune des bibliothèques « à tables » usuelles (CF, Foundation,
  Security, libdispatch, libxpc, libsystem*, IOKit, CFNetwork) n'en a. `BackupAgent2` n'étant pas
  dans le dépôt, la liste exacte des images chargées par ce processus n'est pas connue
  (liste prise sur backupd + clôture Foundation/Security/MobileBackup).
- **Format extrait** : pas de `LC_DYLD_CHAINED_FIXUPS` → les binds externes (`bind=1`) ne sont pas
  résolvables par nom et `__auth_got` est à zéro ; le décodage des mots est une convention
  validée sur libsqlite3 (gadget, aSyscall) et recoupée par `LC_FUNCTION_STARTS` (99,9 %).
- Les mots `auth=1, key=0, div=0` comptés dans des tables de données pourraient inclure de rares
  faux positifs (données dont le hasard donne `auth=1` et une cible dans `__text`) : le filtre
  `LC_FUNCTION_STARTS` en élimine 99,9 % et les 8 restants sont identifiés.
- La validité d'une copie **au runtime** dépend du même processus (clé IA par processus/boot,
  comme pour les 863 slots de libsqlite3) et de la présence de l'image source dans le processus ;
  non vérifié sur appareil (directive), aucune émulation arm64e.
- Aucun test iPhone ; aucun fichier hors `agents/universe2/` et `/tmp/universe2/` modifié.

---

## 5. Fichiers livrés (`agents/universe2/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `scripts/scan_signed.py` | scan des mots de fixups des 43 images → slots portables + cibles (`out/scan_signed.txt`, `out/auth_div0.tsv`, `out/all_portable_targets.txt`, `out/unique_targets.tsv`, `out/useful.txt`, `out/summary.txt`) |
| `scripts/analyze_universe.py` | validation `LC_FUNCTION_STARTS`, tableaux par bibliothèque, familles, `EXEC_RE` (`out/universe_summary.txt`, `out/notable.tsv`) |
| `scripts/scan_exec_any.py` | scan toutes clés/diversités → cibles de la famille exec (`out/exec_targets_any_div.txt`) |
| `scripts/verify_callsites.py`, `scripts/xref_slot.py` | preuves d'usage (`adrp/ldr` → `blraaz`) d'un slot |
| `scripts/fetch_extra.sh` | extraction des 27 images supplémentaires (`out/fetch_extra.log`, `out/dsc_sha256_extra.txt` ; libcorecrypto ajouté ensuite via `/usr/lib/system/libcorecrypto.dylib`) |
| `scripts/run_all.sh` | rejoue toute l'analyse |
| `out/` | sorties de référence listées ci-dessus |

Scratch non versionné : `/tmp/universe2/` (`dsc/` 28 fichiers, `logs/`).
