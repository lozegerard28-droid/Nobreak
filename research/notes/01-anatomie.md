# 01 — Anatomie d'un jailbreak rootless et pièces réutilisables

Source principale : diapositives POC 2026 de Lars Fröder (opa334), « iOS
Jailbreaking: From P(PL)ast to PreS(PTM)ent » (`docs/ppl-to-sptm.txt`), et
le code de Dopamine 3 (`upstream/Dopamine`).

## 1. Définition pratique

Un jailbreak rootless, c'est :

- lancer un binaire non signé par Apple (`posix_spawn` doit marcher) ;
- injecter des tweaks (`.dylib`) via `DYLD_INSERT_LIBRARIES` ;
- fournir un gestionnaire de paquets (Sileo/Zebra), un terminal, SSH ;
- ranger tout ça hors de la racine système (`/var/jb`), d'où « rootless ».

Pour y arriver il faut une chaîne : **entrée → accès noyau → contournement
PPL/SPTM → accès physique → code non signé autorisé → userland**.

## 2. Les briques de Dopamine (côté userland)

D'après les diapositives et le dépôt :

1. **Physical read/write** : création d'une table de pages auto-référente
   dans le processus, puis lecture/écriture par adresse virtuelle. Sur SPTM,
   deux différences : `phystokv` passe par `libsptm_papt_ranges` /
   `libsptm_n_papt_ranges` (table dynamique) ; le compteur de références des
   tables de pages vit dans `libsptm_frame_table` (struct `sptm_frame`, champs
   `mapping_refcnt`, `nested_refcnt`, `level`), plus dans `pv_head_table`.
2. **Trust Cache Injection** : insérer les empreintes (CDHash) des binaires
   dans la liste de confiance. La variable a changé de nom : `ppl_trustcache_rt`
   devient `txm_trustcache_root`.
3. **Code signing bypass**.
4. **Disable page signing** : sur PPL, mettre `pmap->wx_allowed` à vrai ; sur
   SPTM, `pmap->txm_addr_space->allowsInvalidCode`. Depuis iOS 26, ce n'est
   plus assez : `vm_protect(... VM_PROT_EXEC)` exige l'entitlement
   `com.apple.private.cs.debugger`. Dopamine ajoute `hookd`, un service qui
   fait l'appel à la place de l'appelant.
5. **Fork fix** : l'enfant d'un `fork()` perd les droits d'exécution. Sur SPTM
   il faut aussi copier le drapeau `vme_xnu_user_debug` (iOS 16+), et depuis
   iOS 18 insérer les régions dans l'arbre rouge-noir `codeRegions` de
   `TXMAddressSpace`.
6. **setuid fix** : remplacer l'objet `ucred` par un `ucred` construit par un
   processus victime (iOS 17+).
7. **Root Helper Mitigation** : contourner le blocage de
   `com.apple.private.persona-mgnt` (iOS 17.6+) pour lancer un helper root.
8. **CD_ADHOC enforcement sur TXM** : ajouter le drapeau `CS_ADHOC` à la
   signature avant d'insérer le CDHash.
9. **launchd server** : service central qui applique ces opérations avec
   l'accès noyau.

Tout cela est **déjà écrit et testé sur SPTM** (A15, iOS 17.0–17.3.1). Pour
l'iPhone 13 Pro, la partie userland n'est donc pas le vrai obstacle.

## 3. Les modules « exploits » de Dopamine 3

D'après les `Info.plist` du dépôt (`Application/Dopamine/Exploits/`) :

| Module | Type | Plage / puces |
| --- | --- | --- |
| DarkSword | Kernel (KRW) | 15.0–18.7.1 et 19.0–26.0.1, besoin d'un mappage contigu |
| ClearSword | Kernel | mêmes plages (mécanisme différent : OOB physique, socket, etc.) |
| kfd (landa / physpuppet / smith) | Kernel | ≤ 16.6.1 selon variante |
| weightBufs | Kernel | selon builds listés |
| multicast_bytecopy | Kernel | 15.0–15.1.1 (selon builds) |
| badRecovery | PAC | 15.0–15.4.1 |
| dmaFail | PPL | ≤ 16.5.1 |
| Titan | PPL | A14–A17, 16.1–17.3.1 |
| momentarius | PPL/SPTM | A12/A13, 15.0–26.0.1 |

Le gestionnaire d'exploits de Dopamine choisit un module par **type**
(`Kernel`, `PPL`, `PAC`) et par plage de versions + puces + builds. Ajouter
iOS 27.3, c'est donc ajouter des modules conformes à cette interface, plus
les symboles et offsets du noyau 27.3.

## 4. Le contournement SPTM vu de l'intérieur

- SPTM vit dans l'image `Ap,SecurePageTableMonitor.img4`. TXM est à côté.
- XNU n'écrit pas les tables de pages protégées. Il appelle SPTM.
- Contourner proprement veut dire : soit obtenir un accès à GL2/SPTM
  (matériel, DMA, faille dans SPTM lui-même), soit tromper SPTM/TXM pour
  qu'il accepte d'exécuter du code non signé.
- Momentarius (A12/A13) n'attaque pas PPL/SPTM : il abuse d'un défaut du
  matériel graphique (registres `IOMobileFramebuffer`, mappage physique par
  `IOSurface`, réécriture d'entrées de table de pages). Voir
  `upstream/momentarius/src/momentarius_a13.c`.
- Rocket/Titan (≤ 17.3.1) utilisaient aussi le GPU (IOGPU).
- Pistes SPTM modernes évoquées publiquement : voir `03-pistes.md`.

## 5. Entrée par le bac à sable : hotd0g

`upstream/hotd0g` (GPL-3.0, Simon Münch / lostfnm). Chaîne :

1. `siriactionsd` expose `com.apple.siri.VoiceShortcuts.xpc`. La méthode
   `resolveBookmarkData:completion:` ne vérifie ni `allowFileBookmarksAccess`
   ni le HMAC du signet (bookmark), contrairement à `resolveFilePath:...`.
2. Le signet forgé pointe vers `PhotosFileProvider` avec un chemin
   `../../../../Data/Application` : traversée de chemin vers
   `/private/var/mobile/Containers` et `/private/var/mobile/Media`.
3. `LocalStorage` avec `fid=<inode>` donne aussi `/private/var/mobile/Library`.

Résultat : une app normale lit et écrit les données des autres apps (hors
Keychain, TCC, santé en direct). **Pas de noyau, pas de root, pas de tweaks.**
C'est une brique d'entrée, utile si elle marche encore sur 24C69 (à tester).

## 6. Conclusion

Pour 27.3 / iPhone 13 Pro, les pièces manquantes sont :

1. une faille noyau exploitable (lecture/écriture noyau) ;
2. un contournement SPTM/TXM sur A15 (et le contournement PAC associé) ;
3. les symboles, offsets et patchs noyau de 27.3.

Le reste (bootstrap, Sileo, ElleKit, fork fix, hookd, etc.) se reprend de
Dopamine 3.
