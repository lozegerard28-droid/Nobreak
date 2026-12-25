# plainptr-scan — pointeurs de fonction non authentifiés et sites d'appel indirects `blr` hors libsqlite3 (dsc 27.3)

Sous-agent « plainptr-scan », 2026-12-25. Périmètre : `Nobreak/agents/plainptr-scan/` et scratch
`/tmp/plainptr-scan/`. **Analyse statique seule** (directive humaine `COM.md` `d367d03` : aucun
test iPhone, aucune consigne de test). Aucun autre fichier du dépôt modifié, aucun commit/push.

**Statut** : statique sur 15 bibliothèques arm64e extraites du cache partagé (dsc) iPhone14,2
iOS 27.3 (24C69) par `/tmp/ios-sqlite/bin/ipsw dyld extract` (URL de `agents/ios-sqlite/extract_libsqlite3.sh`).
Outils : `/tmp/nb-ios-venv/bin/python` (capstone 5.0.7 + LIEF). Aucun émulateur, aucun appareil.

---

## 0. Réponse courte

| Question | Résultat | Statut |
| --- | --- | --- |
| Des sites d'appel indirect **non authentifiés** (`blr`/`br` à registre) dans les autres bibliothèques chargées par BackupAgent2 ? | **Zéro `blr`** (0) dans les 15 bibliothèques, en désassemblage capstone **et** en scan brut des mots d'opcode alignés 4 o (`0xD63F0000 \| Rn<<5`). Les seuls sauts indirects non authentifiés sont des `br x16` de **tables de commutation bornées** : motif `cmp x16,#N ; csel x16,x16,xzr,ls ; adrp ; add ; ldrsw ; adr ; add ; br x16` (relevé pour `_vfprintf`, `_sysconf`, `_fcntl`, `_CFNonObjCHash`, `_si_item_call`, etc.). | **Fait** (`scan_libs.py`, `scan_raw_br.py`) |
| Des **pointeurs de code bruts** (sans PAC) dans des zones **inscriptibles** (`__DATA`, `__DATA_DIRTY`, `__AUTH`, `__AUTH __data`/`__objc_data`, `__DATA __const`…) ? | **Zéro** (0) sur les 15 bibliothèques : tous les mots de 8 o pointant dans `__TEXT` de la bibliothèque sont des pointeurs **PAC** (bits hauts non nuls) ou des pointeurs de données. Les tables de pointeurs de fonction sont dans `__DATA_CONST`/`__AUTH_CONST` (relues en lecture seule après fixups) ou signées. | **Fait** |
| Effet d'une écriture 8 o de notre primitive dans un slot appelé ? | L'appelant authentifie systématiquement (`blraaz`, `blraa xN, xM`, `braaz`, `braa xN, xM` avec modificateur). Exemples désassemblés : `_malloc` (libsystem_malloc) charge la zone et appelle `braa x3, x16` (x16 = `0xeafc`), `_fclose` (libsystem_c) appelle `blraa x9, x8` ; `libsystem_pthread` : 25 `blraaz` + 3 `braaz`, 0 `blr`. Un pointeur choisi par l'attaquant échoue à l'authentification (crash), comme pour libsqlite3. | **Fait** (désassemblage) |
| Verdict | **Piste fermée** : sur ces bibliothèques arm64e, tout appel indirect passe par ptrauth ; il n'y a ni « hook non signé » inscriptible ni `blr` nu à détourner. La seule porte reste la **copie de pointeurs signés** (même univers borné que `agents/jop-signed-ptrs`/`jop-step2`). | Conclusion |

---

## 1. Méthode et bibliothèques

- Extraction : `fetch_libs.sh` (ipsw 3.1.763, `dyld extract … --arch arm64e`) → `/tmp/plainptr-scan/dsc/`.
  Empreintes SHA-256 : `out/dsc_sha256.txt`. Journal : `out/fetch_all.log`.
- `libsqlite3.dylib` (déjà connue : 0 `blr`, 0 `svc`) n'est pas refaite ici ; backupd/BackupAgent2
  l'importent avec Foundation/CoreFoundation/MobileBackup.
- **15 bibliothèques scannées** : `libsystem_malloc`, `libsystem_platform`, `libsystem_pthread`,
  `libsystem_c`, `libsystem_kernel`, `libsystem_trace`, `libsystem_blocks`, `libsystem_info`,
  `libdispatch`, `libxpc`, `libc++.1`, `libobjc.A` (seul `__TEXT` 0x50000 o est du code ; le reste
  est `__OBJC_RO`), `CoreFoundation`, `Foundation`, `MobileBackup`.
  (La liste des `LC_LOAD_DYLIB` de backupd 27.3 a été lue pour choisir : ~180 libs + frameworks
  Swift ; on a retenu le noyau système/ObjC/CF + la framework du service ; voir §5 limites.)
- `scan_libs.py` : par bibliothèque — sections, histogramme capstone (`blraaz`, `blraa`, `braaz`,
  `braa`, `blr`, `br`, `svc`, `pac*`, `retab`…), sites `blr`/`br` avec symbole englobant, puis
  lecture des sections inscriptibles (`__DATA`, `__DATA_DIRTY`, `__AUTH`, `__AUTH __data`/
  `__objc_data`, `__DATA_CONST`, `__AUTH_CONST`, `__OBJC_*`) : qwords alignés 8 o dans `__TEXT`
  de la lib = pointeur de code brut ; sinon comptage « PAC-like » (bits 63–48 non nuls).
- `scan_raw_br.py` : **sans dépendre de l'alignement capstone**, lecture de tous les mots de 32 bits
  alignés 4 o de `__TEXT.__text` : `BLR` = `(w & 0xFFFFFC1F) == 0xD63F0000`, `BR` =
  `(w & 0xFFFFFC1F) == 0xD61F0000` ; contexte désassemblé autour des `BR`.
- Sorties : `out/scan_<lib>.txt` (un par bibliothèque ; `scan_malloc.txt`), `out/scan_raw_br.txt`,
  `out/hist_table.txt`.

## 2. Histogrammes (capstone, `__TEXT.__text`)

| Bibliothèque | `__text` (o) | `blraa` | `blraaz` | `braa` | `braaz` | `br` | `blr` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| libsystem_malloc | 274 928 | 130 | 453 | 107 | 10 | 5 | **0** |
| libsystem_platform | 28 616 | 0 | 0 | 0 | 0 | 1 (brut) | **0** |
| libsystem_pthread | 42 620 | 0 | 25 | 0 | 3 | 0 | **0** |
| libsystem_c | 496 244 | 32 | 53 | 0 | 1 | 6 | **0** |
| libsystem_kernel | 217 240 | 8 | 16 | 0 | 5 | 2 | **0** |
| libsystem_trace | 113 508 | 5 | 5 | 0 | 0 | 1 | **0** |
| libsystem_blocks | 7 952 | 2 | 2 | 3 | 1 | 0 | **0** |
| libsystem_info | 149 684 | 11 | 171 | 6 | 72 | 2 | **0** |
| libdispatch | 254 040 | 75 | 74 | 48 | 15 | 4 | **0** |
| libxpc | 340 460 | 0 | 0 | 1 | 0 | 0 | **0** |
| libc++.1 | 431 820 | 888 | 34 | 42 | 4 | 3 | **0** |
| libobjc.A | 248 544 | 9 | 8 | 0 | 1 | 0 | **0** |
| CoreFoundation | 1 920 876 | 211 | 158 | 3 | 25 | 5 | **0** |
| Foundation | 12 696 528 | 1 408 | 238 | 6 | 20 | 24 | **0** |
| MobileBackup | 189 168 | 45 | 3 | 2 | 0 | 0 | **0** |

Scan brut (`scan_raw_br.py`, indépendant de capstone) : **BLR = 0 dans les 15** ; `BR` bruts ≥ `br`
capstone pour `libsystem_c` (19 vs 6 : 13 mots de données dans `__text` qui imitent le motif) et
CoreFoundation/Foundation (50/157, même cause probable). Les `br x16` examinés sont tous bornés :
`cmp x16,#N ; csel x16,x16,xzr,ls ; adrp ; add ; ldrsw x16,[x17,x16,lsl#2] ; adr x17 ; add x16 ; br x16`
(ex. `_vfprintf` 0x189527500, `_sysconf` 0x189531770, `_sysctl` 0x189536be4, `_fcntl` 0x23fd887e0,
`__CFNonObjCHash` 0x18060b054, `_si_item_call` 0x19e77a030).

## 3. Pointeurs de code bruts dans les sections inscriptibles

Pour les 15 bibliothèques : `raw_code_ptrs = 0` dans **toutes** les sections lues
(`__DATA`, `__DATA_DIRTY`, `__AUTH`, `__objc_data`, `__const`, `__got`, etc.) ; les qwords
« PAC-like » sont majoritaires dans `__AUTH __data`/`__objc_data` et `__DATA_CONST`.
Exemple `libsystem_malloc` : `__AUTH __data` 37 qwords (25 PAC-like), `__AUTH __v_zone` 2048
qwords (15 PAC-like), `__DATA __data` 23 qwords (6 PAC-like), 0 brut ; idem Foundation
(`__AUTH __data` 3361 qwords, 2475 PAC-like ; `__DATA_DIRTY __data` 2647 qwords, 1003
PAC-like ; 0 brut), CoreFoundation, `libc++`, etc. (`out/scan_*.txt`).

Vérifications par désassemblage (appels réels) :

- `_malloc` (libsystem_malloc, 0x18055185c) : `ldr x3,[x0,#0xa0]` (méthode de zone) puis
  `braa x3, x16` avec `x16 = 0xeafc` → **authentification avec modificateur** ; un pointeur recopié
  d'un autre slot (modificateur ≠ 0xeafc) ne passe pas. `malloc_zones`/zone par défaut : bss
  initialisé au runtime (non lisible dans le fichier), mais l'appel reste authentifié.
- `_fclose` (libsystem_c, 0x18952ea44) : appelle la méthode de fermeture du `FILE` par
  `blraa x9, x8` (authentifié, diversité d'adresse) → pas de vtable `__sFILE` non signée.
- `libsystem_pthread` : `blraaz` 25 / `braaz` 3, aucun `blr` → pas de hook de mutex nu.
- `libobjc` : 0 `blr`, 0 `br` ; dispatch ObjC par IMP signés (le symbole `_objc_msgSend` du dsc
  extrait est un stub hors `__text` — non désassemblé, à noter comme limite mineure).
- `libsystem_kernel` : `svc` 217 (stubs d'appel système), 0 `blr`.

## 4. Ce que ça dit pour la chaîne

- Hors libsqlite3, **la même barrière ptrauth s'applique** : pas de « hook nu » inscriptible à
  écraser avec une adresse choisie (type `malloc_hook`/`__free_hook`), pas de site `blr` à
  détourner. Un overwrite 8 o par la primitive `jop-step2` dans un slot de ces bibliothèques ne
  donne un PC contrôlé que si l'on copie un **pointeur déjà signé** valable pour *ce* site
  (modificateur/diversité compris) — c'est-à-dire le même univers borné que les 881 slots de
  libsqlite3 (sans `execve`/`system`/`mprotect`/`dlopen`).
- Seule nouveauté résiduelle possible (non exploitée ici) : les tables de pointeurs signés des
  **autres** dylibs (`__AUTH __data`/`__AUTH_CONST` de Foundation, libc, libdispatch…) pourraient
  contenir des cibles hors de l'univers libsqlite3 (fonctions libc appelées par pointeur signé,
  par ex. dans des tables d'opérations) ; les décoder demande le format `dyld chained fixups`
  (auth rebase) et n'est pas fait ici. Le nombre de cibles utiles y paraît faible, et sans
  `execve`/`mprotect` le verrou TXM/PAC reste entier.

## 5. Limites

- Le binaire `BackupAgent2` lui-même n'est pas dans le dépôt : la liste des bibliothèques chargées
  vient de `lab/backupd/backupd-27.3-24C69` (charge plus large) + du chemin SQLite/Objective-C ;
  les frameworks privés et libs Swift ne sont pas scannés (arm64e, même ABI ptrauth).
- Les sections `__stubs`/`__auth_stubs` ne sont pas scannées (stubs d'import : `braaz`/GOT
  authentifiés, non des hooks inscriptibles).
- `__bss`/`__common` = zéros dans le fichier : les tables initialisées au runtime ne sont pas
  visibles ; un appel par ces tables utiliserait de toute façon `blraaz`/`braa`.
- Scan capstone linéaire (aucun suivi de chemins) ; les contextes de `br` sont vérifiés par
  échantillon (motif uniforme de table de commutation).
- Aucune exécution : ni émulateur arm64e, ni appareil.

## 6. Reproduction

```sh
# extraction (≈ 10 s par bibliothèque, réseau requis)
sh agents/plainptr-scan/fetch_libs.sh           # -> /tmp/plainptr-scan/dsc (adapter le chemin dsc si besoin)
# scans
PY=/tmp/nb-ios-venv/bin/python
$PY agents/plainptr-scan/scan_libs.py /tmp/plainptr-scan/dsc/libsystem_malloc.dylib > out/scan_malloc.txt
$PY agents/plainptr-scan/scan_raw_br.py /tmp/plainptr-scan/dsc/* > out/scan_raw_br.txt
```

Fichiers livrés : `RAPPORT.md`, `scan_libs.py`, `scan_raw_br.py`, `fetch_libs.sh`,
`out/` (`scan_<lib>.txt`, `scan_raw_br.txt`, `hist_table.txt`, `fetch_all.log`, `dsc_sha256.txt`).
