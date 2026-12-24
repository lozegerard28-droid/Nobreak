# jop-x1 — slots signés à arguments riches (x1/x2) : xParseCell, VFS, aSyscall, xSFunc ; échanges JOP classés

Sous-agent « jop-x1 » (suite de `agents/jop-signed-ptrs`), 2026-12-24. Périmètre :
`agents/jop-x1/` et scratch `/tmp/jop-x1/`. **Analyse statique uniquement** (directive humaine
`COM.md` `d367d03` : aucun test iPhone). Aucun autre fichier du dépôt modifié, aucun commit/push.

**Statut** : statique sur `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base image `0x19e790000`.
Outils : `/tmp/nb-ios-venv/bin/python` (capstone 5.0.7, lief), module
`agents/ios-sqlite/tools/disasm_libsqlite.py`. Compléments extraits du dsc 27.3 par
`ipsw dyld extract` (ranges HTTP, ~1 min chacun) : `libsystem_kernel.dylib`,
`libsystem_c.dylib`, `libsystem_m.dylib` (scratch `/tmp/jop-x1/dsc/`). Aucun émulateur arm64e,
aucun appareil.

Hypothèse de travail (celle de `jop-signed-ptrs`) : l'attaquant peut **copier** un pointeur de
fonction déjà signé (8 octets lus au runtime dans un slot source, réécrits dans un slot cible)
et écrire 8 octets dans les données inscriptibles du dsc. Question de cette passe : les
**arguments x1/x2** des sites d'appel (souvent des données attaquant) ouvrent-ils de meilleurs
échanges que le cas x0 = tampon de `xFree` ?

---

## 0. Réponse courte

| Question | Réponse | Statut |
| --- | --- | --- |
| 1. Swaps à `xParseCell(pPage, pCell, &info)` / `xCellSize(pPage, pCell)` (x1 = octets de page attaquant) | **78 cibles** parmi les 521 lisent x1, **112 stores** via x1 ; aucun appel indirect via x1/x2. Meilleurs gadgets : les **xBestIndex de vtabs** (`sqlite3_index_info` en x1 : `0x19e916450`, `0x19e921208`, `0x19e8bf818`, …) → **écriture de petites constantes (1, 2, 3) à une adresse attaquant** `[pCell+0x20] + 8*i` ; et `0x19e8bb180` (liste liée : `[P+0x48] = pCell`, décréments). Effet réel possible mais **conditionné** : `[pCell+8]` doit pointer une mémoire lisible au bon motif, et l'appel retourne avec `info` non rempli (souvent déjà zéroé) → le caller part sur un chemin d'erreur/continuation non garanti. | Faits (désassemblage) + hypothèse d'exécution |
| 2. `aSyscall[].pCurrent` (24 entrées inscriptibles `__AUTH.__data`) | 18 cibles hors lib **résolues** : stubs `libsystem_kernel` `_access _stat _fstat _ftruncate _fcntl _read _pread _fchmod _unlink _mkdir _rmdir _fchown _geteuid _mmap _munmap _readlink _lstat` + `libsystem_c` `_getcwd` ; 6 wrappers internes (`open`, `close`, `write`, `pwrite`, `openDirectory`, `getpagesize`). Tous `auth=1 key=IA div=0` → **interchangeables entre eux et avec les 863 slots**. Un swap = **confusion d'appels système** avec les arguments du site (chemin, fd, tampon, &stat sur pile). Meilleur candidat : `fstat ← _pread` (écrit le contenu du fichier dans le tampon `struct stat` de la pile, taille = résidus x2/x3) ; `stat ← _unlink/_mkdir` ; `access ← _unlink`. Pas d'exécution de code en soi. | Faits (symboles exacts) ; effet = hypothèse |
| 3. Classement des échanges | 1) `xFree` (0x1edec2218) ← gadget x0 (déjà connu) ; 2) `unix.xRandomness` (0x1edec1c28) ← cible qui écrit via x2 (ex. `unixOpen` 0x19e794bdc, ~0xc0 o) ; 3) `aSyscall.fstat ← _pread` ; 4) `FuncDef.xSFunc` (162 slots) ← cible utilisant x2=argv (écritures dans le tableau argv / lectures chaînées) ; 5) `unix.xOpen` ← F(path, pFile, flags) ; 6) `xParseCell` ← xBestIndex (écriture de 1/2/3 à adresse attaquant) ; 7) `xLog` ; 8) modules vtab `__AUTH` (`bytecode`, `dbstat`, …). **Aucun échange ne donne directement du code arbitraire** : tous exigent la copie signée (lecture 8 o + écriture 8 o). | Classement argumenté |
| 4. Mieux que la copie (champ non signé / structure redirigée) | Champ non signé le plus concret : **`FuncDef.nArg`** (i16, entrée+0x00, inscriptible) mis à `-1` sur une fonction à argc fixe → l'implémentation (asserts compilés hors) lit `argv[i]` au-delà du tableau (pointeurs `sqlite3_value*` hors bornes) → à vérifier au labo. Aussi : **`sqlite3_vfs.szOsFile`** (unix+0x04) diminué → allocations `pFile`/`Pager` plus petites que la structure `unixFile` (0xc0 o) écrite par `unixOpen` → débordement de tas (hypothèse). `funcFlags` (déjà `dsc-target`). `FuncDef.pUserData` non signé = données (`compareInfo*`, `&sqlite3Config`) sans adresse contrôlée utile. Rediriger une structure (`sqlite3_vfs`, `io_methods`, `FuncDef`, module) vers un objet contrôlé exige des pointeurs signés copiés + une adresse connue → revient à la copie. | Faits + hypothèses à tester |
| Bonus (nouveau) | Les `pUserData` des fonctions mathématiques sont des **pointeurs signés (auth fixup, key=IA) vers `libsystem_m`** : `_sin _cos _tan _pow _fmod _exp _sqrt _acos _asin _atan _atan2 _sinh _cosh _tanh _acosh _asinh _atanh _trunc`, appelés en `blraaz x8` (0x19e8ab73c). Champ `diversity=1` dans le fixup ≠ 0 (les 4 autres `ceil/floor/radians/degrees` sont des cibles internes div=0, déjà dans les 863) → **univers signé hors libsqlite3 à confirmer** (cf. §4). | Fait + point ouvert |

---

## 1. Méthode et fichiers

- `xscan.py` — trace symbolique des **521 cibles in-text** (celles de
  `agents/jop-tokenizer/data/candidates.tsv`, 863 slots) : suit x0..x7 (`A0..A7`), forme
  `L[...]`/`DYN(...)`, et enregistre tout accès/écriture/appel dont l'adresse ou la cible
  dérive de A1/A2 : sortie `out/xscan.txt` + `out/xscan.json`.
- `xparse_sites.py` — sites d'appel `MemPage+0x80` (xParseCell) et `+0x78` (xCellSize) :
  `ldr xN,[xM,#0x80]` suivi de `blraaz/braaz xN` (fenêtre 8 insns) + contexte des arguments :
  sortie `out/xparse_sites.txt` (à comparer à `agents/vdbe-rop/pac_xparsecell_273.txt`).
- `stubs_map.py` — résolution des 24 `aSyscall[].pCurrent` et des `pUserData` signés dans les
  dylibs extraites du dsc : sortie `out/asys_stubs.txt`.
- Dump brut des entrées `FuncDef` (aBuiltinFunc, 162 entrées de 0x48 o, base 0x1edec2888) :
  `out/funcdef_slots.txt` (xSFunc à +0x18, xFinalize à +0x20, pUserData à +0x08, zName à +0x38).

Reproduction (réseau OK ; IPSW 27.3 iPhone14,2, URL dans `lab/scripts/fetch_13pro_parts.py`) :

```sh
mkdir -p /tmp/jop-x1/dsc && cd /tmp/jop-x1/dsc
U="https://updates.cdn-apple.com/2026FallFCS/a78b8702-7658-49ec-a510-29b8e47ba505/iPhone14,2_27.3_24C69_Restore.ipsw"
for d in libsystem_kernel libsystem_c libsystem_m; do
  /tmp/ios-sqlite/bin/ipsw dyld extract "$U" /usr/lib/system/$d.dylib --arch arm64e ; done
cd Nobreak/agents/jop-x1
/tmp/nb-ios-venv/bin/python xscan.py --json out/xscan.json > out/xscan.txt
/tmp/nb-ios-venv/bin/python xparse_sites.py > out/xparse_sites.txt
/tmp/nb-ios-venv/bin/python stubs_map.py > out/asys_stubs.txt
```

---

## 2. xParseCell / xCellSize : arguments et cibles de swap (question 1)

### 2.1 Sites d'appel (faits)

`agents/vdbe-rop` : `xParseCell` = `MemPage+0x80` (37 sites `ldr [xM,#0x80]` + `blraaz`),
`xCellSize` = `MemPage+0x78` (33 sites). Notre passe stricte (fenêtre 8 insns) retrouve
25 / 29 sites (`out/xparse_sites.txt`). Lecture des contextes :

- **Sites « riches »** (x0 = `MemPage*`, **x1 = pCell** = pointeur dans les octets de la page —
  contenu de base attaquant, **x2 = &CellInfo sur la pile**, struct de 0x18 o
  généralement **zéroée avant l'appel** : `stp xzr,xzr,[sp+..]; str xzr,[sp+..]`) :
  `0x19e7dccc8`, `0x19e7def84`, `0x19e7df3ac`, `0x19e7df4b8`, `0x19e7dfe0c`, `0x19e7e056c`,
  `0x19e7e05f8`, `0x19e7fec38`, `0x19e8423c8`, `0x19e842590`, `0x19e84292c`, `0x19e848bdc`,
  `0x19e854118` ; ex. `0x19e7def74: ldr x8,[x23,#0x80]; sub x2,x29,#0xb0; mov x0,x23;
  mov x1,x24; blraaz x8` puis relecture `ldurh w8,[x29,#-0x9c]; ldur w9,[x29,#-0xa0];
  cmp w9,w8; b.ls → chemin erreur`.
- Sites avec `x1 = 0` / `x2 = 0` (p. ex. `0x19e7a71c8`, `0x19e7c9be0`, `0x19e80c7e8`,
  `0x19e83b948`) : pas de pCell à attaquer (le swap y donne `F(pPage, 0, 0)`).
- Sites où `x1 = x21/x22` (pCell) sans x2 = &info (`0x19e7e7f78`, `0x19e7def84` voisins) :
  même famille.

Conséquence : un swap du champ `MemPage.xParseCell` (ou `xCellSize`) appelle
`F(x0=pPage, x1=pCell, x2=&info, x3..x5=résidus)` avec **x1 = octets arbitraires de la base**.
Prérequis d'accès : écrire 8 octets signés dans un `MemPage` (objet **tas**, adresse inconnue
sauf fuite) — p. ex. 2 × `OP_SetCookie` `P2=1081/1082` (relatif à `aData`, `agents/vdbe-rop`
§2.2) avec une charge utile dynamique, ou une écriture 8 o sur le tas.

### 2.2 Ce que font les cibles avec x1 (scan des 521 cibles, faits)

- Cibles touchant A1 (x1) : **78** ; événements A1 : 181 lectures, **112 stores** ; A2 :
  106 cibles, 738 lectures, 45 stores. **Aucun appel indirect dérivé de x1/x2** : tous les
  appels indirects des 521 cibles chargent leur cible depuis x0 (`from_a=['0']`) — seuls les
  x0-comme-structure (cf. `jop-signed-ptrs`) donnent des dispatches.
- Cibles avec événements A1 « propres » (avant tout `bl`) : 127 (liste complète dans
  `out/xscan.txt`). Les motifs rencontrés :

| Motif (cibles) | Effet quand `x1 = pCell` | Valeur / conditions |
| --- | --- | --- |
| **xBestIndex de vtab** : `0x19e916450`, `0x19e921208`, `0x19e8bf818`, `0x19e923534` (bytecode), `0x19e85ece8`, `0x19e85738c`, `0x19e857cd8` | lisent `nConstraint=[x1]`, `aConstraint=[x1+8]` (tableaux de 12 o), écrivent `[usage + 8*i] = 1/2/3` avec `usage=[x1+0x20]` ; coût flottant `[x1+0x40]`, drapeaux `[x1+0x28]`, `[x1+0x3c]`, `[x1+0x38]` | **écriture de 4 o (petites constantes 1..3) à une adresse attaquant `usage+8*i`** ; il faut que `[pCell+8]` pointe une mémoire **lisible** dont les enregistrements (12 o) satisfont : dword `[r]==0` (sauf variante), octet `[r+4]==2` (ou 8/0x10/0x20/4 selon la cible), octet `[r+5]!=0` ; jusqu'à 3 écritures (valeurs 1, 2, 3) ; retour `w0=0` sans toucher `x2` |
| **Liste liée** `0x19e8bb180` | `P=[x1+0x20]` (adresse attaquant) ; `[P+0x38]--`, `[x1+0x18]=[P+0x48]`, **`[P+0x48]=x1`** (pointeur tas), `[[P+8]]--` | écrit un pointeur (pCell) à `[P+0x48]` ; exige P lisible/inscriptible et `[P+8]` valide |
| **Set/get 3–4 insns** : `0x19e7fd0cc`, `0x19e803ff8`, `0x19e857a90`, `0x19e858d98`, `0x19e85f5cc`, `0x19e8c0c34`, `0x19e8c8188`, `0x19e8e2b0c`, `0x19e91771c`, `0x19e923334`, `0x19e923fb0`, `0x19e924734`, `0x19e92ebe4` | `str x8,[x1]` : recopient un champ de `pPage` (x0+off : 0x8/0x10/0x18/0x30/0x58/0x90/0x128/0x81c) **dans les octets de page** à pCell | inoffensif en soi (modifie la page) |
| **xColumn/xRowid et assimilés** (`0x19e923ce8` bytecode, `0x19e907280`, `0x19e9076f4`, `0x19e912d78`, `0x19e9193e8`, …) | lisent/écrivent des champs de struct curseur/ctx à `[x1+0x28..0x50]` | écritures de petits drapeaux dans pCell ; pas de levier |
| **Déréférencements chaînés** `0x19e906428`, `0x19e9066e8`, `0x19e906860`, `0x19e90749c`, `0x19e908004`, `0x19e8c0b38`, `0x19e8c3f54`, `0x19e8c7e20`, `0x19e8c7fa0`, `0x19e8e4840`, `0x19e9…` | lisent `[x1+off]` → pointeur P, puis lisent/écrivent `[P+…]` (souvent après un `bl`) | dépendent d'un 2e niveau ; conditions plus lourdes |

**Suite après l'appel (hypothèse)** : comme `F` ne remplit pas `&info` (x2), le caller lit des
champs restés à zéro (`nPayload`, `nKey`…) et branche (p. ex. `cmp w9,w8; b.ls → erreur`).
Le devenir exact dépend du site (13 sites riches) ; **l'écriture a lieu avant** le retour au
caller. Aucun test d'exécution n'a été fait (ni labo ni appareil).

**Verdict xParseCell** : la voie « x1 = octets attaquant » offre au mieux une écriture de
**petites constantes (1,2,3) à adresse attaquant** (ou un pointeur pCell à `[P+0x48]`) avec
trois préconditions cumulées : copie 8 o dans un MemPage (adresse tas), tableau `aConstraint`
lisible au bon motif, et sortie du caller non garantie. C'est **moins bon** que les slots dsc
(xFree, VFS, aSyscall) et ne remplace pas la copie signée.

---

## 3. `aSyscall[].pCurrent` : 24 slots inscriptibles, stubs résolus (question 2)

Table `aSyscall` = `__AUTH.__data` 0x1ef3aaaa0, 24 entrées de 0x18 o (`{zName, pCurrent,
pDefault}` ; `pCurrent` à +0x08, `pDefault` NUL partout). Les 24 valeurs sont des fixups
`auth=1, key=IA, addrDiv=0, diversity=0` → **toutes copiables entre elles et vers/depuis les
863 slots**. Résolution (`out/asys_stubs.txt`) :

| Nom | Slot `pCurrent` | Cible | Nature |
| --- | --- | --- | --- |
| open | 0x1ef3aaaa8 | 0x19e8332ec | wrapper interne (`openat`/override globals 0x1edec5b08/b10) |
| close | 0x1ef3aaac0 | 0x19e83334c | wrapper interne (close/override) |
| access | 0x1ef3aaad8 | 0x23fd895c4 = **`_access`** | libsystem_kernel (svc 0x21) |
| getcwd | 0x1ef3aaaf0 | 0x18953cf94 = **`_getcwd`** | libsystem_c |
| stat | 0x1ef3aab08 | 0x23fd8983c = **`_stat`** | libsystem_kernel (svc 0x152) |
| fstat | 0x1ef3aab20 | 0x23fd843d4 = **`_fstat`** | libsystem_kernel (svc 0x153) |
| ftruncate | 0x1ef3aab38 | 0x23fd8b354 = **`_ftruncate`** | svc 0xc9 |
| fcntl | 0x1ef3aab50 | 0x23fd88bd0 = **`_fcntl`** | libsystem_kernel |
| read | 0x1ef3aab68 | 0x23fd88ee0 = **`_read`** | svc 3 |
| pread | 0x1ef3aab80 | 0x23fd841d8 = **`_pread`** | svc 0x99 |
| (pread64, pwrite64, fallocate : pCurrent NULL) | — | — | non signés |
| write | 0x1ef3aabb0 | 0x19e833368 | wrapper interne (buf = chaîne const) |
| pwrite | 0x1ef3aabc8 | 0x19e833394 | wrapper interne (buf = chaîne const) |
| fchmod | 0x1ef3aabf8 | 0x23fd8bbf4 = **`_fchmod`** | libsystem_kernel |
| unlink | 0x1ef3aac28 | 0x23fd89490 = **`_unlink`** | libsystem_kernel |
| openDirectory | 0x1ef3aac40 | 0x19e7a8370 | wrapper interne (chemin temporaire snprintf) |
| mkdir | 0x1ef3aac58 | 0x23fd89438 = **`_mkdir`** | svc 0x88 |
| rmdir | 0x1ef3aac70 | 0x23fd88b20 = **`_rmdir`** | libsystem_kernel |
| fchown | 0x1ef3aac88 | 0x23fd885c4 = **`_fchown`** | svc 0x7b |
| geteuid | 0x1ef3aaca0 | 0x23fd89b18 = **`_geteuid`** | svc 0x19 |
| mmap | 0x1ef3aacb8 | 0x23fd89d8c = **`_mmap`** | libsystem_kernel |
| munmap | 0x1ef3aacd0 | 0x23fd8a344 = **`_munmap`** | libsystem_kernel |
| getpagesize | 0x1ef3aad00 | 0x19e8333c8 | wrapper interne |
| readlink | 0x1ef3aad18 | 0x23fd88a70 = **`_readlink`** | svc 0x3a |
| lstat | 0x1ef3aad30 | 0x23fd8961c = **`_lstat`** | svc 0x154 |

Conventions observées aux sites d'appel (`agents/jop-signed-ptrs/out/asys_probe.txt`,
vérifiées) : `access(path, 0)` ; `getcwd(buf_pile, 0x400)` ; `stat(path, &st_pile)` (zone
pile de 0x90 o zéroée) ; `fstat(fd, &st_pile)` ; `ftruncate(fd, size)` ; `fcntl(fd, 0x5c,
&arg_pile)` ; `read(fd, buf, n)` ; `pread(fd, buf, n, off)` ; `write(fd, "<const dsc>", 1)` ;
`pwrite(fd, "<const dsc>", 1, off)` ; `fchmod(fd, mode)` ; `unlink(path)` ; `mkdir(path, mode)`
; `fchown(...)` ; `geteuid()` ; `mmap(0, len, prot, flags, fd, off)` ; `munmap(addr, len)` ;
`readlink(...)` ; `lstat(...)`.

**Effets d'un swap (copie signée)** — confusion d'appels système avec les arguments du site :

- `fstat ← _pread` : `_pread(fd, &st_pile, x2_résidu, x3_résidu)` → écrit le contenu du
  fichier **dans la pile** (taille = résidus x2/x3, non déterminés statiquement) ;
  candidat le plus intéressant (écrasement de pile avec des octets du fichier temp/DB).
- `stat ← _unlink` / `access ← _unlink` : supprime un chemin que SQLite s'apprête à stater
  (fichiers DB/journal/temp) ; `unlink ← _stat`/`_mkdir` : neutralise un unlink.
- `getcwd ← F` : `F(buf_pile, 0x400)` ; avec un stub : `_mmap(buf_pile, 0x400, …)` (échoue) ;
  avec une cible libsqlite3 : dépend de x0/x1.
- `write`/`pwrite` (wrappers, x1 = chaîne constante du dsc) : peu utiles en cible ; en
  **source**, copier le wrapper `write` (0x19e833368) dans un autre slot ne donne qu'un
  write(fd, x1_résidu, x2_résidu).
- Aucune combinaison ne donne d'appel indirect ni d'écriture mémoire arbitraire : au mieux
  des effets de fichiers en root (backupd) ou un écrasement de pile via `_pread`.
- Note : le wrapper `open` compare `pCurrent` à `paciza(0x19e8332ec)` (0x19e833574) ; un
  override y prend un chemin différent (globals 0x1edec5b08/b10) — un swap y est donc
  « actif » sans contrôle préalable.

---

## 4. Univers signé hors libsqlite3 (bonus)

- **18 stubs aSyscall** (ci-dessus) : `auth=1, key=IA, diversity=0` → même classe que les 863
  slots (copiables dans n'importe quel slot appelé `blraaz`/`braaz`). Leurs cibles ne sont
  utiles qu'avec une convention d'appel compatible (slots aSyscall) ; copiés dans `xFree`, ils
  reçoivent x0=tampon attaquant → `_read(fd=tampon_bas32, …)` = échec/crash.
- **Fonctions mathématiques** : 25 `pUserData` sont des fixups **auth** :
  4 internes div=0 (`ceil/floor/radians/degrees` : 0x19e8ab030, 0x19e8ab2d8, 0x19e8aba48,
  0x19e8aba58 — déjà dans les 863) et **17 vers `libsystem_m`** (base 0x2d13ad000) :
  `_sin` 0x2d13ad648, `_cos` 0x2d13ad7b4, `_tan` 0x2d13ada98, `_pow` 0x2d13afbe0 (pow/power),
  `_fmod` 0x2d13b0d90 (mod), `_exp` 0x2d13aeb80, `_sqrt` 0x2d13b9890, `_acos`, `_asin`,
  `_atan`, `_atan2`, `_sinh`, `_cosh`, `_tanh`, `_acosh`, `_asinh`, `_atanh`, `_trunc`
  (`math1Func`/`math2Func` : `ldr x8,[ctx,#8]` = pFunc ; `ldr x8,[x8,#8]` = pUserData ;
  `blraaz x8` à 0x19e8ab73c / 0x19e8ab698). **Point ouvert** : leur fixup porte
  `diversity=1` (key=IA, addrDiv=0) alors que les 863 ont `diversity=0` ; `blraaz` authentifie
  avec modificateur 0. Si dyld signe avec `diversity` comme modificateur, ces pointeurs ne
  s'authentifieraient pas en `blraaz` — or le site d'appel est bien `blraaz` (documents Apple
  `signPointer` : modificateur = `diversity`, ou blend si `addrDiv`). Il faut donc soit un
  mécanisme runtime (re-signature/init), soit une autre sémantique : **non tranché
  statiquement** → ne pas compter ces 17 cibles comme copiables avant vérification.
- Autres `pUserData` non signés (rebases) : `glob`/`like` → `compareInfo*` en dsc
  (0x1e9314b9/0x1e9314bd) ; `julianday/date/time/...` → `sqlite3Config` (0x1edec21e8) ;
  entiers divers (ltrim=1, …). Aucun pointeur non signé vers du code.

---

## 5. Slots inscriptibles et échanges classés (question 3)

Slots signés **inscriptibles** (données `__DATA_DIRTY`/`__AUTH`, ≠ `__AUTH_CONST` RO) :
- `__DATA_DIRTY` : 10 tables de méthodes VFS (dont `unix` à 0x1edec1bc0 : xOpen 0x1edec1be8,
  xDelete 0x1edec1bf0, xAccess 0x1edec1bf8, xFullPathname 0x1edec1c00, xRandomness 0x1edec1c28,
  xSleep 0x1edec1c30, xCurrentTime 0x1edec1c38, xGetLastError 0x1edec1c40,
  xCurrentTimeInt64 0x1edec1c48, xSetSystemCall 0x1edec1c50, xGetSystemCall 0x1edec1c58,
  xNextSystemCall 0x1edec1c60 ; `szOsFile`=0xc0 @+0x04, `mxPathname`=0x400 @+0x08, `pAppData`
  @+0x20) ; **162 `FuncDef.xSFunc`** (entrée+0x18) + **18 `xFinalize`** (entrée+0x20) ;
  `aBuiltinFunc` à partir de 0x1edec2888 (stride 0x48).
- `__AUTH.__data` : `aSyscall` (24) ; modules vtab intégrés (`bytecode` 0x1ef3ab0a0+,
  `dbstat` ~0x1ef3ab238+, `tables_used`… ; 111 slots) — méthodes appelées avec
  (curseur, ctx, i) / (curseur, idxNum, idxStr, argc, argv).
- (Non inscriptibles : `__AUTH_CONST.__const` 359 slots — modules FTS5/rtree/tokenizers,
  io_methods, templates de méthodes — et `__DATA_CONST`.)

Classement (slot cible ← cible signée copiée ; prérequis : lecture 8 o du slot source +
écriture 8 o dans le slot cible, p. ex. 2 × 4 o dynamiques) :

| # | Slot cible | Appel résultant | Meilleur usage identifié | Difficulté |
| --- | --- | --- | --- | --- |
| 1 | `xFree` 0x1edec2218 | `F(x0 = tampon libéré au contenu attaquant)`, tail-call `braaz`, retour propre | gadgets x0 déjà listés (`jop-signed-ptrs` §3.2) : `0x19e913078` (appelle `[buf+0x18]([buf+0x20])` signé), stubs 3 insns `0x19e803e18…` (`[[buf+0x20]+0x48]`), écritures `0x19e8e6b28`/`0x19e8c7e20`/`0x19e8e67bc` (0/ptr à adresse `[buf+…]`) | écriture 8 o + lecture |
| 2 | `unix.xRandomness` 0x1edec1c28 | `F(pVfs, nByte, zOutBuf)` ; x2 = tampon de sortie (souvent pile) | cibles qui écrivent via x2 : `unixOpen` 0x19e794bdc (stores vecteurs `[x2+0..0xa0]`, ~0xc0 o) → débordement de pile si zOut < 0xc0 ; autre cible à profil A2-store | à mesurer (taille du tampon appelant) |
| 3 | `aSyscall.fstat` 0x1ef3aab20 | `_pread(fd, &st_pile, x2, x3)` | écriture de contenu de fichier dans la pile (taille = résidus) | résidus à déterminer ; effet fichier/stack |
| 4 | `FuncDef.xSFunc` (162 slots à entrée+0x18, ex. 0x1edec4238 pour `sin` ; cf. `out/funcdef_slots.txt`) | `F(pCtx, argc, argv)` ; x0 = `sqlite3_context` (pOut +0, pFunc +8, pMem +0x10, pVdbe +0x18), x1 = argc choisi par l'appel SQL, x2 = argv (`sqlite3_value**` → `Mem*`) | scan A2 : `0x19e803cfc` (stores `[argv]`, `[argv+0x20]`), `0x19e9066e8` (`[argv]=valeur issue de pCtx`), `0x19e8a2e1c`/`0x19e8ded70`/`0x19e8df67c` (chaînes `[[argv+…]+…]` de builtins) ; pas de chaîne démontrée | écriture 8 o dsc ; effet non prouvé |
| 5 | `unix.xOpen` 0x1edec1be8 | `F(pVfs, zName, pFile, flags, pOutFlags)` | x1 = chemin (chaîne, pas des octets arbitraires), x2 = `sqlite3_file*` (0xc0 o), x3 = flags ; cibles utilisant A2 (écriture dans pFile) | chemins peu contrôlés en VACUUM |
| 6 | `MemPage.xParseCell` (tas) | `F(pPage, pCell, &info)` | cf. §2 : xBestIndex → écrit 1/2/3 à `[pCell+0x20]+8*i` ; `0x19e8bb180` → `[P+0x48]=pCell` | écriture 8 o **tas** + tableau lisible + caller |
| 7 | `sqlite3Config.xLog` 0x1edec2378 | `F(pLogArg, errcode, zMsg)` | x2 = message formaté (texte influençable), pLogArg réglable par une autre écriture ; pas de gadget x2 identifié | — |
| 8 | modules vtab `__AUTH` (ex. `bytecode` xColumn 0x1ef3ab0f8, xFilter 0x1ef3ab0e0 ; `dbstat`…) | `F(curseur, ctx, i)` / `F(curseur, idxNum, idxStr, argc, argv)` | idxStr/argv = pointeurs issus du plan ; scan x1/x2 : rien de direct | complexe |
| 9 | 18 `xFinalize` (0x1edec2d28 min, 0x1edec2db8 max, 0x1edec38b0 sum, …) | `F(pCtx)` | même profil que xFree mais x0 = ctx (non contrôlé) | — |
| 10 | `aSyscall` autres (stat, access, unlink, getcwd…) | cf. §3 | confusion d'appels système | — |

**Conclusion §5** : aucun échange ne donne « valeur 64 bits arbitraire à adresse arbitraire »
ni un appel avec argument entièrement choisi hors des cas déjà connus. Les gains de cette
passe sont : (a) les 3 gadgets x1 (xBestIndex → écriture de 1..3 à adresse attaquant ;
liste liée → écrit un pointeur pCell) utilisables si le slot cible passe x1 = données
attaquant ; (b) les conventions aSyscall exactes et leurs 24 stubs résolus ; (c) le profil
x2 des cibles (utile pour xRandomness ← unixOpen, xSFunc).

---

## 6. Mieux que la copie : champs non signés / structures redirigées (question 4)

- **`FuncDef.nArg`** (i16 à entrée+0x00, `__DATA_DIRTY`, non signé, inscriptible par 4 o) :
  passer une fonction à argc fixe (p. ex. `abs`, `length`, `instr`, `substr`, `printf`…) à
  `-1` (varargs) → SQLite accepte n'importe quel nombre d'arguments et transmet `argc` réel ;
  l'implémentation compilée sans asserts lit `argv[1]`, `argv[2]`… **au-delà du tableau**
  (`sqlite3_context` alloué avec `argc` emplacements dans `sqlite3VdbeExec`/`OP_Function`) →
  lecture de `sqlite3_value*` hors bornes → déréférencements `Mem*` sauvages (crash probable,
  levier à explorer). NON testé (à faire au labo avec un patch de l'entrée ou un harness).
- **`sqlite3_vfs.szOsFile`** (`unix+0x04` = 0x1edec1bc4, int, non signé) : diminuer (ex.
  0x50) → `pFile = sqlite3MallocZero(pVfs->szOsFile)` (sqlite3.c:27966) et le bloc `Pager`
  (`ROUND8(pVfs->szOsFile)` par fd, sqlite3.c:63863/63882) deviennent plus petits que la
  structure `unixFile` (0xc0 o) que `unixOpen` écrit → **écrasement de tas** avec les champs
  d'`unixFile` (pMethods signé, fd, flags…). Hypothèse (vérifier tailles Apple : unixFile
  0xc0 = szOsFile actuel).
- **`sqlite3_vfs.mxPathname`** (`unix+0x08`) : diminuer → `sqlite3_snprintf(MIN(nFull,
  mxPathname), …)` tronque, allocations `mxPathname` plus petites dans `unixGetTempname`/
  `FullPathname` (44834, 47284, 75331) ; pas de débordement identifié (troncature seulement).
- **`FuncDef.funcFlags`** (entrée+0x04, u32, non signé) : `SQLITE_FUNC_INTERNAL` (0x40000)
  (déjà `agents/dsc-target`) ; aussi `SQLITE_FUNC_DIRECT` (0x80000), `SQLITE_FUNC_RUNONLY`
  (0x8000), `SQLITE_FUNC_UNSAFE` (0x200000) : p. ex. retirer `DIRECT` à des fonctions
  réservées ; aucun levier majeur identifié ici.
- **`FuncDef.pUserData`** (entrée+0x08, non signé sauf maths) : `like`/`glob` = `compareInfo*`
  (0x1e9314b9/0x1e9314bd, dsc) ; date/heure = `sqlite3Config` ; pointeurs de données → une
  redirection exigerait un objet contrôlé à adresse connue (non disponible) ; les maths sont
  signés (§4).
- **Pointeurs non signés de `sqlite3Config`** (`vfsList` 0x1edec5af0, `pLogArg`…,
  `_sqliteZone_` 0x1eba98308) : rediriger `vfsList` vers un faux `sqlite3_vfs` exige que les
  12 pointeurs de méthodes du faux objet soient **signés** (copie) et une adresse connue de
  l'objet → pas de raccourci non signé. `_sqliteZone_` est appelé via `blraa` avec
  modificateur `0x91a2` (non copiable, cf. `jop-signed-ptrs`) → faux `malloc_zone_t` = PAC
  à forger : fermé.
- **Structures recopiées/redirigées** (`sqlite3_module`, `io_methods`, `CollSeq`, `FuncDef`) :
  toutes leurs méthodes sont signées ; un objet factice exige la copie des 8 octets signés
  → même verrou.

---

## 7. Faits / hypothèses / limites

**Faits (désassemblage et résolution de symboles)**
- 521 cibles in-text scannées : 78 touchent x1 (181 loads / 112 stores), 106 touchent x2
  (738 loads / 45 stores) ; 0 appel indirect via x1/x2 ; 127 cibles avec événements
  A1/A2 avant tout `bl`.
- Familles x1 pour xParseCell : xBestIndex de vtab (`0x19e916450`, `0x19e921208`,
  `0x19e8bf818`, `0x19e923534`, `0x19e85ece8`, `0x19e85738c`, `0x19e857cd8` : writes
  `[usage+8*i]=1..3`), liste liée `0x19e8bb180`, setters 4 insns, xColumn, chaînes.
- Sites xParseCell riches : ~13 avec x1=pCell et x2=&info (pile zéroée avant l'appel) ; des
  sites avec x1=0/x2=0.
- `aSyscall` : 24 entrées ; 18 stubs libsystem résolus exactement (table §3) ; 6 wrappers
  internes ; fixups IA/div0 → copiables. Conventions d'arguments relevées aux sites.
- Maths : 25 `pUserData` signés (4 internes div=0 ; 17 → `libsystem_m` div=1, appelés en
  `blraaz x8`).
- `sqlite3_vfs` unix : `szOsFile`=0xc0, `mxPathname`=0x400, slots de méthodes 0x1edec1be8…c60.
- `aBuiltinFunc` : 162 entrées × 0x48 ; xSFunc +0x18 (162 non nuls), xFinalize +0x20 (18).

**Hypothèses (non vérifiées)**
- L'écriture `[usage+8*i]=1..3` via un xBestIndex swappé dans xParseCell fonctionne et le
  caller survit (ou pas) ; le tableau `aConstraint` doit être lisible au bon motif
  (dsc ou tas fuité).
- `unix.xRandomness ← unixOpen` déborde le tampon `zOut` de l'appelant (taille à vérifier
  dans `sqlite3_randomness`/appelants).
- `aSyscall.fstat ← _pread` : x2/x3 résidus donnent une taille d'écriture utile.
- `nArg = -1` sur une fonction fixe → lecture hors bornes d'`argv` exploitable.
- `szOsFile` diminué → débordement de tas dans `unixOpen`.
- Sémantique du `diversity=1` des pointeurs libm (copiables ou non).

**Limites** : statique seulement (pas d'émulateur arm64e) ; le scan symbolique est linéaire
(sur-approxime les chemins, sous-estime après les `bl`) ; seuls les 521 in-text ont été
scannés en x1/x2 (les 18 stubs libsystem le sont par symboles, pas de code à scanner) ;
aucun test labo ni appareil.

---

## 8. Prochaine étape utile

1. Trancher la **copie signée** (prérequis de tous les échanges) : lecture 8 o au runtime
   (cf. `agents/apple-offsets` : méthode octet par octet, contrainte `szLeaf`) + écriture
   8 o (2 × 4 o dynamiques, cf. `agents/vdbe-rop` pivot `aData`) d'un slot source dsc vers un
   slot cible.
2. Au labo (SQLite 3.54.0, harness sans PAC) : simuler les 3 meilleurs échanges avec des
   slots mémoire : `xRandomness ← unixOpen` (mesurer la taille du tampon appelant réel),
   `fstat ← _pread` (résidus x2/x3 au site 0x19e79559c), `xFree ← 0x19e913078` (déjà
   documenté) ; et tester `nArg = -1` (harnais C qui modifie l'entrée `FuncDef`).
3. Vérifier le point `diversity=1` des pointeurs libm (doc dyld / petit test arm64e hors
   périmètre ici).
4. Vérifier `unixFile` (0xc0) vs `szOsFile` dans le binaire Apple (`unixOpen` écrit jusqu'à
   quel offset ?) pour confirmer la piste §6.

---

## 9. Fichiers livrés

```text
agents/jop-x1/
├── RAPPORT.md            ce rapport
├── xscan.py              trace symbolique x0..x7 des 521 cibles (A1/A2 : loads/stores/indirect/bl)
├── xparse_sites.py       sites +0x80 (xParseCell) / +0x78 (xCellSize) et contexte des arguments
├── stubs_map.py          résolution aSyscall + pUserData maths (dylibs dsc extraites)
└── out/
    ├── xscan.txt / xscan.json     résultat du scan (events, compteurs)
    ├── xparse_sites.txt           sites et instructions autour
    ├── asys_stubs.txt             table aSyscall résolue + pUserData signés
    └── funcdef_slots.txt          inventaire FuncDef (xSFunc/xFinalize/pUserData)
```
