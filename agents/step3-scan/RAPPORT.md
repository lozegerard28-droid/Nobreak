# step3-scan — chasse au « site d'appel signé à ≥3 arguments-valeur » dans TOUT l'univers portable (4 361 cibles)

Sous-agent « step3-scan », 2026-12-26. Périmètre : `Nobreak/agents/step3-scan/` et scratch
`/tmp/step3-scan/`. **Analyse statique seule** (directive humaine `COM.md` `d367d03` : aucun test
iPhone, aucune consigne de test). Aucun autre fichier du dépôt modifié, aucun commit/push.

**Statut** : statique sur les images arm64e d'iOS 27.3 (24C69) extraites du cache partagé (dsc)
iPhone14,2 par `/tmp/ios-sqlite/bin/ipsw` v3.1.763 (29 images, SHA-256 non rejoués ici : ce sont
les mêmes chemins/URL que `agents/universe2/scripts/fetch_extra.sh` et
`agents/plainptr-scan/fetch_libs.sh` ; libsqlite3 sha256 `9e269802…`). Outils :
`/tmp/nb-ios-venv/bin/python` (capstone 5.0.7 + LIEF). Aucun émulateur, aucun appareil.

---

## 0. Réponse courte

| Question | Réponse | Statut |
| --- | --- | --- |
| Existe-t-il, dans l'univers signé portable (4 361 adresses cibles des 5 440 slots `auth=1, key=IA(0), addrDiv=0, div=0`), une fonction `T` telle que `T(A0)` (A0 = structure contrôlée) charge **≥3 arguments-valeur** depuis `[A0+..]` et appelle quelque chose ? | **NON** pour un appel à 3 valeurs libres vers un but utile. Le scan enregistre 47 sites `nV≥3` : **37** sont des routines serveur MIG `__X*` (IOKit 28, AppSupport 5, libdispatch 2, libsystem_kernel 2) qui déballent un message Mach en 3–6 valeurs et appellent l'implémentation serveur (MIG/XPC, portes, réponses) ; les **10** autres sont relus un par un (§3) : préparation SQL SQLite, `sendto`/`recvfrom` (libsystem_info), construction de description CF (SystemConfiguration), faux positif BoringSSL, `memcpy` probable mais complexe (ImageIO), etc. Aucun n'est un `write`/`pwrite`/`open`/`rename`/`link`/`symlink` ni une exécution de code. | **Fait** (statique, 4 353 cibles / 16 139 appels/enregistrements) |
| Et un `F` à 2 arguments qui transmettrait un 3e argument (constant ou lu dans A0/A1) à une fonction utile ? | **Non trouvé** : 122 sites `nV==2` (110 groupes). Ceux dont `x0,x1` sont chargés de A0 avec `x2` constant/A1 : `sqlite3` interne `x2=0`, `corecrypto` tail-call, `ImageIO` `x2=A1` — rien d'utile. Les stubs 3-args de `libsqlite3` (`read`, `write`, `pwrite`, `pread`) ne sont jamais appelés avec 3 arguments chargés de A0 (même négatif que `jop-step2`, confirmé ici sur les `bl` directs). | **Négatif étayé** |
| Découverte annexe utile ? | **`___IOUSBDeviceDataRelease` (IOKit, `0x18f3b81c8`, 4 instructions)** : `T(A0) = F'([A0+0x20], [A0+0x30])` avec `F' = [A0+0x28]` (pointeur signé copiable) → **dispatcheur 2 arguments propre**, sans échange de slot ni mutex (même pouvoir que `T→F` `unixClose`, en plus simple). Le 3e argument (`x2`) vaut le pointeur signé lui-même, pas une valeur libre. | **Fait** (désassemblage) |
| Et un `T(A0)` qui écrirait directement mémoire (valeur + adresse choisies) ? | 81 écritures « vers un pointeur chargé de A0 avec une valeur chargée de A0 » ; **aucune inconditionnelle** : `_TIFFInitJPEG` and co. (ImageIO, libtiff) sont gardées par `w1 == 7` (A1 = pointeur pile du gadget → jamais 7), les autres sont des mises à jour de champs/listes. Le thunk write-8 via `T→F` reste la référence. | **Fait** (statique) |
| Ce que ça change pour la chaîne | **Rien de plus** : le plafond reste « 2 arguments choisis + écriture 8 o arbitraire en-processus + syscalls root à 2 arguments ». Toujours pas d'exécution de code, pas de contournement de signature, pas de persistance. | Conclusion |

---

## 1. Méthode

- **Cibles** : `agents/universe2/out/auth_div0.tsv` (5 440 slots portables → **4 361** adresses cibles
  distinctes ; les cibles des slots `auth=1, bind=0, key=IA, addrDiv=0, diversity=0`).
- **Images (29)** extraites dans `/tmp/step3-scan/dsc/` par `scripts/fetch_images.sh` (mêmes URL/chemins
  que `universe2`/`plainptr-scan`, plus `/usr/lib/libSystem.B.dylib`) : AppSupport, CFNetwork,
  CoreFoundation, CoreTelephony, Foundation, IOKit, ImageIO, MobileInstallation, MobileKeyBag,
  Security, SystemConfiguration, libMobileGestalt, libSystem.B, libcorecrypto, libdispatch, libmis,
  libobjc.A, libsqlite3, libswiftCore, libsystem_c, libsystem_coreservices, libsystem_darwin,
  libsystem_info, libsystem_kernel, libsystem_malloc, libsystem_platform, libsystem_pthread,
  libsystem_trace, libxpc. **4 353 / 4 361** cibles tombent dans le `__text` d'une de ces images ;
  les **8** restantes sont les artefacts `libsystem_platform` déjà signalés par `universe2`
  (résolveurs paresseux hors `__text`).
- **Scanner** (`scripts/scan.py`, `scripts/lib3.py`) : pour chaque cible `T`, désassemblage
  capstone de `T` jusqu'à la fin de fonction (`LC_FUNCTION_STARTS` décodé depuis le brut, base =
  vmaddr du segment `__TEXT` — piège corrigé : la section `__text` commence 0x998 plus haut dans
  ces images), plafonné à 0x1000 o / 420 instructions. Suivi symbolique linéaire de `x0..x7` :
  `V64/V32` = valeur chargée par chaîne de pointeurs enracinée en `A0` (`[A0+c]`, `[[A0+c]+d]`…),
  `P(…)` = adresse dérivée de `A0`, `D` = idem enraciné en `A1`, `C` = constante, `A` = registre
  d'argument brut, `U` = inconnu. Compté avant chaque appel : `bl` direct (interne, image voisine ou
  stub), `blraaz`/`braaz`/`blraa`/`braa`/`blr`, `tail b` ; `x0..x18` sont remis à `U` après un appel
  (sauf `tailb`). Les stores `str/stp` sont enregistrés (`out/stores.tsv`).
- **Limites du scan** : linéaire, sans suivi de chemins ni d'état mémoire (les valeurs peuvent
  provenir d'une branche non prise → sur-approximation ; ex. `_SSLRecordReadInternal` §3) ; les
  fonctions utilisant `x19..x28` pour garder des valeurs sont sous-approximées ; les stubs de
  `bl` hors images (`ext:` : 0x1a00…, 0x1881…, 0x1900…, 0x1981…) ne sont **pas résolus en noms**
  (îlots de stubs du dsc, absents des images extraites — la résolution est l'objet du sous-agent
  `stubs-resolve`) ; les images manquantes (libnetwork, libsystem_secinit, autres dylibs non
  ciblées par un slot) ne sont pas analysées comme appelantes.
- **Compte global** : 4 353 fonctions, **16 139 appels/stores** enregistrés (dont 2 100 stores) ;
  `nV==2` : 122 sites (110 groupes T+cible) ; `nV>=3` : 47 sites ; écritures directes filtrées : 81.

### Comptes par bibliothèque (cibles / appels / nV=2 / nV≥3)

| Bibliothèque | Cibles | Appels | nV=2 | nV≥3 |
| --- | ---: | ---: | ---: | ---: |
| libMobileGestalt | 1 201 | 3 635 | 0 | 0 |
| CoreFoundation | 526 | 1 513 | 7 | 0 |
| libsqlite3 | 521 | 3 158 | 60 | 1 |
| Security | 493 | 2 337 | 9 | 2 |
| libcorecrypto | 349 | 1 327 | 7 | 0 |
| libsystem_info | 216 | 498 | 3 | 4 |
| ImageIO | 175 | 753 | 4 | 1 |
| CFNetwork | 156 | 510 | 3 | 0 |
| Foundation | 142 | 306 | 0 | 0 |
| IOKit | 142 | 740 | 5 | 29 |
| libsystem_malloc | 92 | 102 | 0 | 0 |
| libdispatch | 56 | 105 | 5 | 2 |
| SystemConfiguration | 50 | 457 | 2 | 1 |
| CoreTelephony | 39 | 107 | 1 | 0 |
| libsystem_c | 35 | 195 | 0 | 0 |
| libsystem_platform | 34 | 17 | 0 | 0 |
| libsystem_kernel | 32 | 37 | 0 | 2 |
| libsystem_trace | 26 | 108 | 0 | 0 |
| AppSupport | 25 | 55 | 15 | 5 |
| libxpc | 14 | 60 | 0 | 0 |
| libsystem_darwin | 12 | 25 | 0 | 0 |
| libswiftCore | 7 | 4 | 0 | 0 |
| MobileInstallation | 5 | 70 | 0 | 0 |
| libobjc.A | 5 | 6 | 0 | 0 |
| MobileKeyBag | 3 | 9 | 1 | 0 |
| libmis | 2 | 9 | 0 | 0 |
| libsystem_pthread | 2 | 0 | 0 | 0 |
| libsystem_coreservices | 1 | 7 | 0 | 0 |

(Table brute : `out/summary.txt` ; lignes : `out/scan_all.tsv`.)

---

## 2. Les 47 sites `nV≥3` (`out/top3plus.txt`)

### 2.1 Routines serveur MIG `__X*` — 37 sites (non exploitables ici)

- **IOKit (28)** : `__Xio_hideventsystem_open`, `_copy_event_for_service`,
  `_set_element_value_for_service`, … : signature `X(A0 = message Mach entrant, A1 = réponse)` ;
  le démultiplexeur charge 3–6 valeurs du message (`[A0+0x1c]`, `[A0+0x28]`, …) et appelle en
  direct l'implémentation serveur `__io_hideventsystem_*` (`bl 0x18f3…`). Exemple relu :
  `__io_hideventsystem_open` (0x18f3924f8) prend 8 arguments puis appelle une série de helpers
  internes (dont `0x1900caad0`, appelé en fin de routine par tous ces serveurs) ; aucune écriture
  fichier ni exécution.
- **AppSupport (5)** : `__XMessage`, `__XTwoWayMessage`, `__XTwoWayMessageWithPortPassing`,
  `__XNonBlockingMessage`, `__XDeliverNotification` → `__CPDMMessage` et co. (messagerie
  distribuée CFMessagePort/XPC ; `__CPDMMessage` est un simple tail-call vers `0x194f74130`).
- **libdispatch (2)** : `__Xpush_reply` → `_firehose_client_push_reply` ; `__Xpush_notify_async` →
  `_firehose_client_push_notify_async` ; `_firehose_client_push_reply` (0x1af742448) se termine
  par **`brk #1`**.
- **libsystem_kernel (2)** : `__Xexception_raise_state`, `__Xexception_raise_state_identity` →
  `_internal_catch_exception_raise_state[_identity]` (routines d'exception MIG, `mach_msg`).
- **Pourquoi non exploitables** : ce sont des points d'entrée serveur (message Mach bien formé,
  ports et droits associés) ; `BackupAgent2` n'a ni port IOKit HID ni service CPDM ; l'effet est un
  appel MIG/XPC, pas un appel système à 3 arguments ; aucune cible d'exécution de code.

### 2.2 Autres sites `nV≥3` — 10 sites relus à la main

| T | Bibliothèque | Site / cible | Constat (désassemblage) |
| --- | --- | --- | --- |
| `0x19e91b758` | libsqlite3 | `bl 0x19e918868` | Wrapper (début d'une variante de `sqlite3_prepare`) : `x0=[A0+0x18]` (db), `x1=[A0+0x30]` (SQL), `x2=[A0+0x38]` (n), `x3=A4` → appelle le préparateur SQLite `0x19e918868` (`sqlite3Prepare` : construit un `sqlite3*`, `bl 0x19e918afc`). **Prépare du SQL**, pas un appel arbitraire ; c'est le seul `nV≥3` de libsqlite3 (les scans `jop-step2` ne regardaient que les appels indirects). |
| `0x1abce7170` | SystemConfiguration | `bl 0x1abcafee4` (`___SCNetworkReachabilityGetFlagsFromPath`) | `x0=A0+0xc1`, `x1=const`, `x2..x5=[A0+0xf8/0x50/0x110/0x118]` → helper de construction de description CF (CFString/CFDictionary). Pas d'effet fichier/exéc. |
| `0x19e780348` | libsystem_info | `bl ext:0x1a00f8080` ×2 (`_clntudp_call`) | Motif `sendto(fd, buf, len, flags, &addr, &len)` : `x0=fd`, `x1=buf`, `x2` inconnu (résidu), `x3=0`, `x4`, `x5` pointeurs vers A0. Appel réseau. |
| `0x19e786658` | libsystem_info | `bl ext:0x1a00f8050` (`_svcudp_recv`) | Motif `recvfrom(fd, buf, len, 0, &from, &fromlen)` : `x0=fd`, `x1=[A0+0x40]`, `x2=len` (3 valeurs), `x4/x5 = A0+0x14/A0+0x10`. Appel réseau. |
| `0x19e786804` | libsystem_info | `bl ext:0x1a00f8080` (`_svcudp_reply`) | `sendto` (idem). |
| `0x1895e4174` | Security | `bl ext:0x1900d1940` (`_SSLRecordReadInternal`) | **Faux positif** : `x1 = sxtw(w0)` du retour d'un appel précédent (`0x1900d1910`), pas une valeur de A0 ; `x2=[A0+0x18]` ; stub BoringSSL (lecture I/O), 5 arguments dont 2 seulement issus de A0. |
| `0x1896c4964` | Security | `bl ext:0x1900cf280` (`_SecOTRSessionCopyFormatDescription`) | `x3,x4,x5` lus de A0 mais `x0,x1,x2` inconnus/constante → pas 3 valeurs utiles ; fonction de description CF. |
| `0x187b5baa4` | ImageIO | `bl ext:0x188151c60` (`__ZL21alphaProviderGetBytesPvS_m`) | 3 valeurs : `x0=[A0+0x20]`, `x1=[A0+0x10]`, `x2=[A0+0x80]` → stub `0x188151c60`, **très probablement `memcpy`** (encadré par `0x188151c50` = alloc et `0x18816a030` = free, motifs d'usage cohérents ; non résolu ici). **Mais** chemin complexe : `w8=[A0+0x88] ∈ {2,4,6}`, `w24=[A0+0xa8]`, boucle avec `udiv`/bornes `[A0]`, `[A0+0x60]`, `[A0+8]`, allocations si `[A0+0x20]==0`, etc. Au mieux `memcpy(dst, src, n)` = **copie de bloc à longueur choisie** (même famille de pouvoir que l'écriture 8 o déjà acquise), pas un appel système. |
| `0x18f3b81c8` | IOKit | `braaz [A0+0x28]` (`___IOUSBDeviceDataRelease`) | 4 instructions : `ldp x8,x2,[x0,#0x20] ; ldr x1,[x0,#0x30] ; mov x0,x8 ; braaz x2` → `F'([A0+0x20], [A0+0x30])` où `F' = [A0+0x28]` (pointeur **signé** copiable, clé IA). `x2` (3e arg) = le pointeur signé lui-même. **Dispatcheur 2 args propre** (voir §3). |

---

## 3. Sites `nV==2` notables (`out/top2plus.txt`, 122 lignes / 110 groupes)

- **`___IOUSBDeviceDataRelease` (IOKit, `0x18f3b81c8`)** : meilleur `T` à 2 arguments choisis —
  `T(A0) = F'([A0+0x20], [A0+0x30])`, `F' = [A0+0x28]`. Avantage sur `unixClose` (`T→F` via
  `aSyscall.munmap`) : aucune écriture de slot, aucun mutex, aucune zérotation de 0xc0 o, 4
  instructions ; il faut juste un pointeur signé copiable dans `[A0+0x28]` (notre écriture VDBE le
  pose). Même plafond : **2 arguments**.
- Autres dispatchs à 2 args : `___IOHIDNotificationExtFinalize` (`braaz [A0+0x30]`, args
  `[A0+0x38], [A0+0x40], A0`), `___CFAllocatorCustomFree` (`braaz [A0+0xc0]`, args `A1(=[pile]),
  [A0+0x90], [A0+0xc0]`), `_ccentropy_rng_get_seed` (1 valeur + A1/A2), thunks
  `__sqlite3_apple_unarchive` (18 cibles identiques : `braaz [[A0+0x20]+off]`, 1 valeur + A1 + A2).
- 60 lignes `nV==2` dans libsqlite3 : les motifs déjà connus (`unixClose` → `aSyscall.munmap`
  5 cibles ; thunks `apple_unarchive` ; `_sqlite3_bind_int64` qui échange deux champs liés ;
  `bl` internes à 2 valeurs). Rien de mieux que §3.
- Côté stubs : les 3 appels `bl` externes à 2 valeurs de `jop-step2` (`0x1a00db260`,
  `0x1a00cf680`, `0x1a00d9120`) restent non résolus ; relus ici : `0x1a00d9120` est appelé avec
  `x2=0` constant (`T=0x19e92e860`, remise à zéro d'un accumulateur), `0x1a00db260` (`sqlite3_bind_*`,
  `x0` inconnu), `0x1a00cf680` (`T=0x19e8c0834`, `x0=[A0+0x78]`, `x1=[A0+0x40]`) → pas un
  3-argument déguisé.

---

## 4. Écritures directes (`out/direct_writes.txt`, 81 lignes)

- **Aucune écriture inconditionnelle « valeur choisie → adresse choisie »** dans un `T(A0)` :
  - ImageIO `_TIFFInitJPEG` (`0x187c0e248`) et cousins (`_TIFFInitOJPEG`, `_TIFFInitZIP`,
    `_TIFFInitLZW`, `_TIFFInitPixarLog`, `_TIFFInitSGILog`) : motif intéressant
    `*(u64*)([A0+0x450]+0x500) = [A0+0x510]`, `+0x508 = [A0+0x508]`, `+0x510 = [A0+0x518]`,
    `+0x490 = A0`, … mais **gardé par `cmp w1, #7 ; b.ne`** en tête (A1 = pointeur pile du gadget
    → jamais 7) puis par un `bl` de validation → inatteignable avec le gadget `xLog`.
  - Le reste : mises à jour de champs de structures liées (`unixClose` : `[A0+0x30]+8 ↔
    [A0+0x10]+0x28`, `_xdrrec_putlong`, `sqlite3` compteurs, etc.), ajouts de compteurs,
    `_SecCurve25519*Init` (copie 16 o de la pile `[A1]` vers `[A0+0x18]`), snaps XDR.
- Conclusion : l'écriture 8 o arbitraire existante (`T→F` + thunk `0x19e803ff8`) reste le meilleur
  primitive d'écriture ; rien de neuf ici.

---

## 5. Faits / hypothèses / échecs

**Faits (statique, reproductible)** : 29 images, 4 353 cibles scannées, 16 139 appels/stores,
47 sites `nV≥3` (37 MIG + 10 relus), 122 sites `nV==2`, 81 écritures directes filtrées ;
`___IOUSBDeviceDataRelease` = dispatcheur 2 args en 4 instructions ; `libsqlite3` n'a qu'un seul
site `nV≥3` (wrapper de préparation SQL, `0x19e91b758` → `0x19e918868`) ; les `bl` stubs de
`libsystem_info` `0x1a00f8050`/`0x1a00f8080` ont le motif exact de `recvfrom`/`sendto`.

**Hypothèses (non vérifiées)** : `0x188151c60` (ImageIO) = `memcpy`, `0x188151c50` = alloc,
`0x18816a030` = free (déduit des motifs d'appel, stub non résolu — îlot de stubs du dsc) ;
`0x1a00f8050`/`0x1a00f8080` = `recvfrom`/`sendto` (motif à 6 arguments et contexte `svcudp_*` /
`clntudp_*`) ; les cibles des images non extraites (si un slot pointait hors des 29 images) — il
n'y en a pas dans `auth_div0.tsv` hormis les 8 artefacts `libsystem_platform`.

**Échecs / limites** : pas de suivi de chemins (quelques faux positifs, signalés §2.2) ; pas de
résolution des stubs d'îlots (`ext:`) ; pas d'émulation arm64e pour confirmer `T→F'` ou le chemin
`alphaProviderGetBytes` ; les 8 cibles `libsystem_platform` hors `__text` ignorées (artefacts).

---

## 6. Fichiers livrés et reproduction

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `scripts/fetch_images.sh` | extraction des 29 images dsc (ipsw remote, ~150 Mo au total) vers `/tmp/step3-scan/dsc` |
| `scripts/lib3.py` | Mach-O générique (sections, `LC_FUNCTION_STARTS` brut, symboles LIEF) + trace symbolique arm64e |
| `scripts/scan.py` | scan des 4 361 cibles → `out/scan_all.tsv`, `calls_3v.tsv`, `calls_2v.tsv`, `stores.tsv`, `summary.txt` |
| `scripts/analyze.py` | mise en forme + verdicts relus → `out/top3plus.txt`, `top2plus.txt`, `direct_writes.txt` |
| `scripts/run_all.sh` | tout rejouer (exit 0 constaté le 26/12) |
| `out/*.tsv`, `out/*.txt` | résultats complets (non tronqués) |

Reproduction : `bash agents/step3-scan/scripts/run_all.sh` (~10 s si les images sont dans
`/tmp/step3-scan/dsc`, ~2 min sinon ; prérequis : ipsw, venv capstone+lief, dylib 27.3).

---

## 7. Prochaines étapes proposées (hors périmètre de ce sous-agent)

1. Faire résoudre les stubs `ext:0x188151c60` (ImageIO), `ext:0x1900d1940` (Security) et les
   `0x1a00…` de libsqlite3 par le sous-agent `stubs-resolve` (il faut les îlots de stubs du dsc).
2. Si `0x188151c60` = `memcpy` et si le chemin de `alphaProviderGetBytes` est franchissable avec
   A0 entièrement choisi : c'est un `memcpy(dst, src, n)` (copie de bloc) — confort, pas une
   escalade (pas d'appel système à 3 arguments pour autant).
3. Le plafond de la chaîne reste inchangé : il manque toujours un site signé à ≥3 arguments-valeur
   (`write`/`pwrite`/`rename`/`link`) ou une cible d'exécution dans l'univers signé, ou une faille
   noyau/CoreTrust. Aucun test téléphone (`d367d03`).
