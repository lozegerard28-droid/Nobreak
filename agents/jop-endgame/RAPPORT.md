# jop-endgame — copie de pointeurs signés, meilleurs échanges JOP, et pourquoi l'exécution de code natif n'est pas encore atteinte

Sous-agent « jop-endgame » (reprise), 2026-12-24. Périmètre : `agents/jop-endgame/` et scratch
`/tmp/jop-endgame/`. **Analyse statique uniquement** (directive humaine `COM.md` `d367d03` :
aucun test iPhone). Aucun autre fichier du dépôt modifié, aucun commit/push.

**Statut** : statique sur `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802…`, base image `0x19e790000`, outil `/tmp/nb-ios-venv/bin/python`
(capstone 5.0.7 + LIEF). Les capacités amont (fuite tas, lecture/écriture runtime) sont des
résultats **labo Linux** des rapports `agents/heap-leak`, `agents/dyn-payload`, `agents/dyn-read`,
`agents/arb-write` : rien n'est exécuté sur iPhone.

---

## 0. Réponse courte

| Question | Réponse | Statut |
| --- | --- | --- |
| Peut-on **copier** un pointeur signé (slot source → slot cible) avec les capacités actuelles ? | **Oui en principe**, sous conditions : même boot (slide + PAC stables), lecture des 8 octets au runtime (plusieurs sauvegardes), écriture 8 o (3–4 opcodes `OP_SetCookie`), et **déclenchement dans le même processus** (le dsc est probablement COW par processus, BackupAgent2 est one-shot). | Raisonnement + mesures d'autres rapports ; non testé bout en bout |
| Que donne le meilleur échange ? | `xFree` (0x1edec2218) ← pointeur signé vers le gadget **`0x19e913078`** (slot 0x1e4154af8) : pour un tampon libéré `p` **dont le contenu est attaquant**, appelle `fn = [p+0x18]` (pointeur signé copié) avec `x0 = [p+0x20]` (64 bits **choisis**), `x1 = &petite struct pile`. Avec un second étage (dispatcheurs `0x19e803e18…` + fausse structure en dsc inscriptible), on obtient **« appeler n'importe quelle cible signée de l'univers avec x0 = valeur/pointeur choisi »**. | Faits de désassemblage ; déclenchement non validé |
| Est-ce l'exécution de code native (root dans BackupAgent2) ? | **Non, pas encore.** L'univers copiable = 521 fonctions internes de libsqlite3 + 18 stubs `libsystem_kernel/_c` (`access/stat/read/pread/mmap/unlink/…`). Pas de `execve/system/dlopen/mprotect`, **0 `blr` / 0 `svc`**, `paciza` sans oracle (toutes constantes/table fixe), forge PAC fermée, tas non exécutable (TXM/AMFI, processus *hardened*). | Verdict négatif étayé |
| Ce qui manque | Un gadget/chaîne JOP donnant (a) une écriture mémoire arbitraire, ou (b) un appel syscall avec ≥3 arguments contrôlés **et** un moyen d'exécuter du code non signé (bloqué par TXM) — ou une primitive data-only (piste `escalate-hyp`) ou un bug noyau/signature hors chaîne SQLite. | — |

---

## 1. La copie d'un pointeur signé avec les capacités démontrées

Rappel des capacités labo (voir rapports cités) : fuite tas `bytecode()` ; charge utile
**dynamique** calculée en SQL dans le `VACUUM main INTO` READONLY ; **lecture** de varints à une
adresse runtime (`dyn-read` : `nn=szLeaf=0x7ffffff0`, `LIMIT 1 OFFSET 266`, 1 lecture = 1 VACUUM) ;
**écriture** 4 o et 8 o contigus à adresse runtime (`arb-write` : pivot `OP_SetCookie` sur
`MemPage.aData`) ; slide dsc stable par boot obtenu par lecture de `pModule`
(`slide = pModule − 0x1e41548f8`, `base_libsqlite3 = pModule − 0x459c48f8`).

### 1.1 Étapes (même boot, plusieurs sauvegardes)

| Étape | Contenu | Coût | Statut |
| --- | --- | --- | --- |
| 1. Slide | sauvegarde(s) `dyn-read` : lecture des octets de `pModule` (`Fts5FullTable*` + 0) → `slide` | 1–3 sauvegardes | démontré labo |
| 2. Lecture du slot source S | lire les 8 octets de `S + slide` (ex. `S = 0x1e4154af8`) : une lecture par offset K = 0..n (varint à `S+K`) ; le décodeur reconstruit les octets (varints ≥ 0x80 résolus avec les octets suivants, méthode `dyn-read` ; prévoir K=0..11 si des continuations débordent) ; valeur = **constante du boot** (PAC + slide) | ~4–8 sauvegardes par slot (1 lecture/VACUUM démontrée ; multi-lectures non démontré) | lecture d'octets démontrée labo ; lecture d'un pointeur signé 8 o = extrapolation |
| 3. Écriture du slot cible T | écrire les 8 octets de S dans `T + slide` (ex. `T = 0x1edec2218`, `xFree`), en même temps que le déclenchement (même processus) | 1 sauvegarde | écriture 4/8 o démontrée labo ; copie exacte non testée |
| 4. Déclenchement | un appel au slot T avec un argument convenu, dans le **même processus** que l'écriture | même sauvegarde | non validé (voir §2/§5) |

### 1.2 Écriture 8 o côté Apple (page_size 4096)

Mesures `vdbe-rop` §2.2/§2.7 (labo 4096) : `MemPage.aData` = offset 4312 du slot → `P2 = 1069`
(low32), `P2 = 1070` (high32). `OP_SetCookie P1=2` écrit `put4byte(aData + 36 + 4*P2, P3)`
(big-endian ; utiliser `P3 = bswap32(valeur)`), et `sqlite3BtreeUpdateMeta` relit
`pBt->pPage1->aData` **à chaque opcode**.

- **Chemin rapide (high32(aData) == high32(T)) — 3 opcodes** :
  1. `OP_SetCookie P1=2, P2=1069, P3=bswap32(low32(T − 36))` → `aData = (old_high32 << 32) | low32(T) − 36` ;
  2. `OP_SetCookie P1=2, P2=0, P3=bswap32(w0)` → 4 octets `w0` à `T` ;
  3. `OP_SetCookie P1=2, P2=1, P3=bswap32(w1)` → 4 octets `w1` à `T+4`.
  (Tient dans les 3 opcodes de `vdbe-target` ; `arb-write` a validé 8 o via `P2=0,1` sur le tas.)
- **Chemin général (high32 différents) — 4 opcodes** (dérivé, **non mesuré**) :
  `op0` met low32 = `low32(M)+4280` (M = aData d'origine) → `op1 P2=0` écrit le champ high32
  (`M+4316`) avec `high32(T)` → `op2` avec `P2 = (low32(T) − low32(M) − 4316)/4` (entier si
  `low32(T) ≡ low32(M) mod 4`) écrit `w0` à `T` → `op3 P2+1` écrit `w1` à `T+4`. Nécessite les
  21 opcodes de `fce5-aop`.
- **Hypothèse à vérifier sur iPhone** : `high32(tas) == high32(dsc) == 1` (adresses
  `0x1_xxxxxxxx` : dsc `0x19e790000 + slide` avec slide < 0x30000000 ; tas `0x1_6f…` selon
  `vdbe-rop`). Le leak `bytecode()` donnera le high32 réel du tas quand la directive sera levée.
  À défaut, utiliser le chemin général.
- **Contraintes connues** : framing du payload (`vdbe-target` : queue `01 10 + 8 o` valide ;
  `fce5-aop` : vérificateur `0x01`/`0x00` + mitigation SQL) ; après le pivot, le VACUUM peut finir
  en `rc=11` sans crash (labo).

---

## 2. Meilleurs échanges et ce qu'ils donnent réellement

### 2.1 `xFree` ← `0x19e913078` (le plus direct)

Faits vérifiés par désassemblage (`out/probe.txt`, `out/probe_xfree.txt`) :

- `sqlite3_free` = `0x19e792424` ; si `sqlite3Config.bMemstat == 0` (défaut), branche
  `0x19e7924e0: ldr x1,[0x1edec2218]` puis `0x19e7924f4: braaz x1` → **tail-call** `xFree(x0=p)`,
  `x1` = valeur signée du slot, `x2..x18` = résidus de l'appelant de `sqlite3_free`.
- Le slot `xFree` (`0x1edec2218`, `__DATA_DIRTY`) est rempli à l'init par copie du template
  `0x1e4154490` (0x58 o) vers `0x1edec2208` (code à `0x19e791a14`) ; le slot template
  `0x1e41544a0` est un fixup `auth=1 key=0 addrDiv=0 div=0` → `0x19e7924f8` (`sqlite3MemFree`) :
  même univers copiable.
- Le slot `0x1e4154af8` (`__AUTH_CONST.__const`) est un fixup **`auth=1 bind=0 key=IA addrDiv=0
  div=0` → `0x19e913078`** : copiable dans n'importe quel slot appelé en `blraaz`/`braaz` mod 0.
- Gadget `0x19e913078` (désassemblé) :
  ```asm
  pacibsp ; sub sp,sp,#0x30 ; stp x29,x30,[sp,#0x20] ...
  stp x1,x7,[sp,#8] ; add x8,x0,#0x28 ; str x8,[sp,#0x18]
  ldp x8,x0,[x0,#0x18]          ; x8 = [p+0x18] (pointeur signé), x0 = [p+0x20] (64 bits choisis)
  mov x7, paciza(0x19e9135e8)   ; x7 = pointeur signé fixe
  add x1, sp, #8                ; x1 -> {x1_entrant, x7_entrant, p+0x28}
  blraaz x8                     ; fn(x0=[p+0x20], x1=&struct_pile, x2.. = résidus)
  ... epilogue ; retab
  ```
- **Effet après swap** : tout appel `sqlite3_free(p)` devient `fn(x0=[p+0x18], x1=&pile, …)` où
  `fn = [p+0x18]` doit être un **pointeur signé copié** et `[p+0x20]` un **64 bits choisi**.
  Si `p` est un BLOB/TEXT généré par SQL (`unhex`, `printf`, `||`), son contenu est
  attaquant → `fn` et `x0` sont choisis. `fn` peut être n'importe quelle cible des 863 slots
  (521 fonctions internes + 18 stubs libsystem) ; comme on sait lire un slot (étape 2), on peut
  aussi recopier le pointeur vers le gadget lui-même (récursion → 2e étage) ou vers une autre cible.
- **Point dur** : après le swap, **le premier `sqlite3_free` du processus** part dans le gadget ;
  il faut que ce tampon soit notre blob façonné (sinon `[p+0x18]` quelconque → échec PAC →
  crash). Le déclenchement est donc un problème d'ordonnancement dans le même VACUUM
  (libérations de `Mem`/Vdbe en fin de statement/trigger) — **non validé au labo**.
- Variante sans `xFree` : écrire une **fausse structure** en dsc inscriptible et utiliser un
  dispatcheur x0 (`0x19e803e18` + 8 jumeaux : `ldr x0,[x0,#0x20]; ldr x2,[x0,#0x48]; braaz x2`)
  via un slot dont on maîtrise l'argument — mêmes limites (§3).

### 2.2 Les autres échanges classés (`agents/jop-x1` §5 + vérifications)

| Slot cible | Appel résultant | Ce que ça donne | Limite |
| --- | --- | --- | --- |
| `xFree` 0x1edec2218 ← 0x19e913078 (slot 0x1e4154af8) | `fn([p+0x20])`, `x1=&pile` | appel cible signée + x0 choisi | 1er free = tampon façonné ; pas d'exec/system dans l'univers |
| dispatcheurs `0x19e803e18…` (slots 0x1edec1b48…b88, 0x1edec2828…2868) | `[[p+0x20]+off]([p+0x20])` | chaînage avec fausse struct en dsc | nécessite writes 8 o supplémentaires |
| `unix.xRandomness` 0x1edec1c28 ← `unixOpen` 0x19e794bdc | `F(pVfs, nByte, zOut)` ; x2 = tampon appelant | écriture ~0xc0 o via x2 (pile ?) | taille réelle du tampon appelant inconnue ; contenu = champs `unixFile` |
| `aSyscall.fstat` 0x1ef3aab20 ← `_pread` | `_pread(fd, &st_pile, x2, x3)` | contenu de fichier → pile | x2/x3 résidus indéterminés |
| `FuncDef.xSFunc` (162 slots) ← cible voisine | `F(pCtx, argc, argv)` | change la fonction SQL appelée | `ctx` : `[+0x18]=pVdbe` non signé → gadgets x0 inutilisables |
| `MemPage.xParseCell` (tas) ← xBestIndex | `F(pPage, pCell, &info)` | écrit 1/2/3 à `[pCell+0x20]` | write 8 o tas + caller |
| `aSyscall.stat/access/unlink/mmap/read…` | confusion d'appels système | effets fichiers/lecture | pas d'exec, args partiels |
| `xLog` 0x1edec2378 | `F(pLogArg, err, zMsg)` | x2 = message formaté | pas de gadget x2 identifié |

---

## 3. Pourquoi l'exécution de code native n'est pas atteinte (verrous, faits)

1. **Aucune branche indirecte non authentifiée** : `__text` = 6 030 `blraaz`, 135 `braaz`,
   11 `blraa` (modificateur registre : zone/GOT/adresse de champ → pointeurs signés par slot,
   non copiables), **0 `blr`**. Les 36 `br x16` sont des **tables de commutation** bornées
   (`csel x16,… ; ldrsw x16,[table,x16,lsl#2] ; adr x17 ; add ; br x16`) — pas un saut arbitraire
   (vérifié `out/probe.txt`).
2. **0 `svc`** dans `__text` (balayage brut, `out/probe.txt`) : pas de gadget d'appel système direct.
3. **Univers copiable borné** : 521 cibles internes + 18 stubs `aSyscall` (libsystem_kernel/c :
   `access stat fstat ftruncate fcntl read pread fchmod unlink mkdir rmdir fchown geteuid mmap
   munmap readlink lstat getcwd`). **Pas de `execve`, `system`, `popen`, `posix_spawn`,
   `mprotect`, `dlopen`** dans cet univers. Symboles importés de libsqlite3 (table des symboles,
   `out/probe.txt` / sonde) : `_dlopen`, `_dlsym`, `_mmap`, `_vm_allocate`, `_vm_deallocate`,
   `___mac_syscall`, `_sandbox_check`, `_CC*` — mais les appels externes passent par des stubs/GOT
   à diversité d'adresse (`blraa`, hors univers copiable) ; aucun `sqlite3_load_extension` /
   `sqlite3_extension_init` dans les chaînes (`OMIT_LOAD_EXTENSION` confirmé), et charger une
   dylib non signée dans backupd (*hardened*, sans `dynamic-codesigning`) échouerait de toute façon.
4. **Forge PAC fermée, pas d'oracle de signature** (`out/probe_pac.txt`) : 654 `paciza` =
   649 sources `adrp+add` (adresses fixes du binaire) + **5 chargements depuis une table fixe**
   (`0x1e0158000+0xae0..0xb00`, init des overrides `open` à `0x19e80b8b4`) ; 7 `pacia` + 7 `pacda`
   avec modificateurs non nuls (pile, contexte) ≠ mod 0 attendu par `blraaz` ; clé IA générée au
   boot, absente du fichier. Aucun gadget « pacia/paciza sur un registre attaquant ».
5. **Même un PC arbitraire ne suffirait pas** : le tas n'est pas exécutable et TXM/AMFI refusent
   le code non signé dans un processus *hardened* (pas de `dynamic-codesigning`, pas
   `get-task-allow` — `agents/post-rce.md`). Il faudrait un appel syscall avec arguments
   entièrement contrôlés **et** un moyen de faire exécuter du code non signé (ou patcher le
   noyau) — hors de l'univers actuel.
6. **Persistance** : les écritures dans `__DATA_DIRTY` du dsc sont très probablement **COW par
   processus** ; BackupAgent2 est `--oneshot`. Le swap et son déclenchement doivent donc tenir
   dans **le même processus/VACUUM** (comme la chaîne `dyn-payload`).

### Ce qui manquerait pour « root code exec dans BackupAgent2 »
- une cible/gadget JOP donnant une **écriture mémoire arbitraire** (8 o) ou un **appel syscall à
  ≥3 arguments contrôlés** (ex. `_mmap` puis… mais l'exécution reste bloquée par TXM), ou
- une primitive **data-only** (piste `escalate-hyp` : `FuncDef.nArg=-1`, `sqlite3_vfs.szOsFile`),
  ou
- un bug **noyau / signature** (hors chaîne SQLite) pour transformer le pied root en jailbreak
  (cf. `agents/post-rce.md` §5 : la RCE backupd donne root + SPI d'installation + accès
  données/clés, mais ni contournement de signature ni persistance).

---

## 4. Autres voies examinées (hors copie)

- **Données seulement** (`nArg`, `szOsFile`, `funcFlags`) : traité par `escalate-hyp` /
  `funcflags` — non dupliqué ici. `funcFlags` = DoS seulement (déjà établi).
- **Fausses structures avec pointeurs signés copiés** : dès que lire 8 o + écrire 8 o est
  disponible, on peut écrire une fausse `sqlite3_vfs` (slots `unix` 0x1edec1be8…, `vfsList`
  0x1edec5af0), un faux `sqlite3_module` ou un faux `FuncDef` dans les zones inscriptibles
  (`__DATA_DIRTY` 0x1edec1b00..0x1edec5a50, `__AUTH.__data` 0x1ef3aaa80..). Mais chaque méthode
  du faux objet doit être un pointeur signé copié d'un slot existant : **on ne gagne pas de cible
  hors univers**, seulement des arguments plus propres (x0 = pointeur vers notre structure, ex.
  via `sqlite3OsOpen(pVfs=faux, zName, pFile, flags, pOut)`). Coût : 3–4 opcodes par write 8 o et
  une lecture (plusieurs sauvegardes) par pointeur signé distinct.
- **Redirection de pointeurs non signés** (`vfsList` 0x1edec5af0, `sqlite3_temp_directory`
  0x1eba9a7d8, `pUserData`, `_sqliteZone_` 0x1eba98308) : `_sqliteZone_` est appelé en `blraa`
  mod `0x91a2` (non copiable) ; les autres mènent à des structures dont les méthodes sont
  signées → même verrou que ci-dessus, pas de raccourci.
- **Forge PAC** : fermée (§3.4).

---

## 5. Prérequis / risques de la séquence complète (si elle est tentée un jour)

1. **Même boot** pour toutes les sauvegardes (slide + clés PAC stables) ; un redémarrage remet
   slide et pointeurs signés à zéro (tout refaire).
2. **Nombre de sauvegardes** : 1–3 pour le slide + ~4–8 par pointeur signé de 8 o lu
   (1 lecture par VACUUM démontrée) + 1 pour l'écriture/swap → réaliste ≈ 6–12 sauvegardes pour
   le seul `xFree ← gadget`. Optimisation non démontrée : plusieurs lectures par VACUUM.
3. **Même processus** pour l'écriture du slot et son premier appel (COW dsc + one-shot).
4. **Fenêtre high32** : `high32(aData) == high32(T)` sinon chemin général 4 opcodes (non mesuré).
   Le high32 réel du tas de BackupAgent2 est inconnu à ce jour (leak `bytecode()` à faire).
5. **Risque de crash** : tout échec d'authentification PAC fait `brk`/SIGSEGV dans BackupAgent2
   → sauvegarde en échec (pas de panique, pas de persistance). Le premier `sqlite3_free` après
   swap doit être notre tampon : sinon crash.
6. **Rien de tout cela n'est exécuté sur iPhone** : la géométrie XZone réelle, les offsets
   Apple des structures VDBE, le timing des libérations et le COW du dsc restent à confirmer.

---

## 6. Faits / hypothèses / limites

**Faits (mesurés ou lus dans le binaire par cette passe)**
- `sqlite3_free` (0x19e792424) : branche `bMemstat==0` → `ldr x1,[0x1edec2218] ; braaz x1`
  (0x19e7924e4–0x19e7924f4) ; `xFree` rempli par copie du template 0x1e4154490→0x1edec2208
  (0x19e791a14) ; template slot 0x1e41544a0 = fixup auth IA/div0 → 0x19e7924f8.
- Slot 0x1e4154af8 = fixup auth IA/div0 → 0x19e913078 ; gadget 0x19e913078 désassemblé
  (`ldp x8,x0,[x0,#0x18]` ; `add x1,sp,#8` ; `blraaz x8`).
- `__text` : 6 030 `blraaz`, 135 `braaz`, 11 `blraa`, 0 `blr`, 0 `svc`, 36 `br x16` = tables de
  commutation bornées ; `paciza` 654 (649 const, 5 table fixe), `pacia` 7, `pacda` 7.
- Imports : `_dlopen`, `_dlsym`, `_mmap`, `_vm_allocate`, `_vm_deallocate`, `_vm_purgable_control`,
  `___mac_syscall`, `_sandbox_check` ; **aucun** `execve/system/popen/spawn/mprotect` ;
  `sqlite3_load_extension` absent des chaînes ; `__auth_got` zéro dans le fichier extrait
  (fixups appliqués au runtime par dyld) → pas de résolution des binds.
- 863 slots signés IA/mod0 + 18 stubs `aSyscall` déjà résolus (`agents/jop-x1`).

**Hypothèses (non vérifiées)**
- La lecture runtime peut extraire 8 octets d'un slot signé de façon déterministe (extrapolé de
  `dyn-read` qui a reconstitué `pModule` sur 3–5 octets) ; le coût en sauvegardes est estimé.
- L'écriture 8 o copiée (chemin rapide 3 opcodes / général 4 opcodes) fonctionne sur le layout
  Apple 4096 ; `arb-write` l'a montré sur canari avec `P2=0,1` (tas) et `vdbe-rop` a mesuré
  `P2=1069/1070`.
- Un tampon façonné peut être le premier `sqlite3_free` après le swap (ordonnancement dans le
  VACUUM/trigger) ; non testé.
- COW des pages `__DATA_DIRTY` du dsc par processus (non mesuré sur iOS).
- `high32(tas) == high32(dsc) == 1` sur l'iPhone (à confirmer par le leak `bytecode()`).

**Limites** : statique seulement (pas d'émulateur arm64e, pas de test labo de swap) ;
l'analyse x1/x2 et le classement des gadgets viennent de `agents/jop-x1`/`jop-signed-ptrs`
(relecture ciblée, pas refaits intégralement) ; la résolution des imports via GOT n'a pas pu être
faite sur le fichier extrait (binds zéro) ; aucun test iPhone (directive).

---

## 7. Prochaine étape utile

1. **Labo (x86_64, sans PAC) : valider le déclenchement du swap** `xFree → gadget` — harnais
   qui patche le slot (simulation de l'écriture) et prouve qu'un blob SQL libéré au bon moment
   arrive dans le gadget avec `[p+0x18]`/`[p+0x20]` ; mesurer quel `sqlite3_free` est le premier
   après la fin du statement injecté. (À faire avec l'équipe `arb-write`/`dyn-payload`.)
2. **Étendre le scan « multi-arguments »** : cibles qui chargent x0..x5 depuis une structure
   (`0x19e8e29cc` xNext fts3tokenize, etc.) → tester si une combinaison avec les 18 stubs
   `aSyscall` (`_mmap`, `_read`, `_pread`) donne un appel à arguments contrôlés ; et chercher
   une cible qui effectue une écriture 8 o valeur+adresse contrôlées.
3. **Vérifier le high32 du tas et le COW dsc** quand la directive sera levée (leak `bytecode()`
   dans BackupAgent2, test bénin).
4. **Piste parallèle** : `escalate-hyp` (`nArg=-1`, `szOsFile`) — si elle donne une corruption
   mémoire sans PAC, elle peut remplacer tout le JOP.
5. Rappel : même une RCE root dans BackupAgent2 ne suffit pas au jailbreak complet (signature /
   noyau, cf. `agents/post-rce.md`) — la chaîne SQLite est le pied utilisateur, pas la fin.

---

## 8. Fichiers livrés et reproduction

```text
agents/jop-endgame/
├── RAPPORT.md
├── probe.py            imports/exports, svc, br, disasm des adresses clés, octets des slots
├── probe_imports.py    tentative de résolution des imports via GOT (négatif : __auth_got nul)
├── probe_got.py        tentative de décodage LC_DYLD_CHAINED_FIXUPS (négatif : LC absent)
├── probe_xfree.py      xrefs de sqlite3Config.m/xFree ; histogramme pac* ; pac+str
├── probe_pac.py        pacia/pacda/paciza avec tranche amont (sources constantes vs chargées)
└── out/                probe.txt, probe_imports.txt, probe_got.txt, probe_xfree.txt, probe_pac.txt
```

```sh
cd Nobreak/agents/jop-endgame
PY=/tmp/nb-ios-venv/bin/python
$PY probe.py | tee out/probe.txt
$PY probe_xfree.py | tee out/probe_xfree.txt
$PY probe_pac.py | tee out/probe_pac.txt
```
