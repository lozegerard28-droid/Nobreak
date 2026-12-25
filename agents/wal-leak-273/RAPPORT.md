# wal-leak-273 — CVE-2026-119375 (désaccord taille de page WAL/base) : le correctif EST présent dans Apple libsqlite3 27.3

Sous-agent « wal-leak-273 », 2026-12-25. Périmètre : `Nobreak/agents/wal-leak-273/` et scratch
`/tmp/wal-leak-273/`. **Aucun autre fichier du dépôt modifié, aucun commit/push, aucun test iPhone**
(directive humaine `COM.md` `d367d03` : statique + labo Linux seulement).

**Statut** : statique sur `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69), sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base image `0x19e790000`
(outil `/tmp/nb-ios-venv/bin/python`, capstone 5.0.7 + LIEF, module
`agents/ios-sqlite/tools/disasm_libsqlite.py`) ; contrôles labo SQLite 3.53.0 / 3.54.0
(amalgames officiels, Linux x86_64).

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Le correctif de CVE-2026-119375 est-il absent ou présent dans Apple libsqlite3 27.3 ? | **PRÉSENT.** Le code de `sqlite3WalReadFrame` est inliné par Apple dans `readDbPage` (fonction `0x19e7ac0a0`, 81 instructions) : on y lit le décodage de `pWal->hdr.szPage`, puis `subs w1, w2, w24 ; b.le` (pageSize > sz ?), puis **`bzero(pOut+sz, pageSize−sz)`** (stub `0x1a00cf240`) et le clamp `nOut = sz` avant l'appel signé `xRead`. C'est exactement la logique du correctif upstream (`if( nOut>sz ){ memset(pOut+sz, 0, nOut-sz); nOut = sz; }`). La queue de page n'est plus jamais du contenu recyclé. | **Fait** (désassemblage) |
| 2 | Le PoC / la fuite donne-t-il encore quelque chose ? | **Non sur 27.3.** Le désaccord WAL 512 / base 4096 reste accepté à la récupération, mais chaque lecture de page passe par le chemin ci-dessus : les 3584 o de queue sont mis à zéro **avant** `xRead`, donc la page rendue est bien initialisée (zéro) et le `SELECT` ne renvoie plus de mémoire résiduelle. La conclusion précédente (« probablement encore ouvert, 27.3 non désassemblé », `agents/sqlite-ndays-2612`) est **corrigée** : fermé. | **Fait** (statique + labo) |
| 3 | Et si la fuite existait quand même (intérêt pour la chaîne) ? | Rappel des mesures 3.53.0 : 1504 o de queue de page recyclée par lecture (2000 o de BLOB dont 496 dans le frame), y compris dans le BLOB de la sortie compactée de `VACUUM main INTO`. C'est une **fuite opportuniste de page-cache** de la même connexion (pages d'autres tables déjà lues, résidus de tas possibles), **sans choix d'adresse** et en lecture seule : cela ne remplace pas `dyn-read` (lecture à une adresse **choisie**, 1 octet par VACUUM) et ne donne aucune écriture ni escalade. Abraxas Labs : « not RCE », pas de contrôle du contenu, pas de pointeurs `PgHdr` vivants garantis. Avec le correctif, ce point est sans objet sur 27.3. | Analyse (sources vérifiées) |
| 4 | Autres correctifs WAL d'août 2026 (CVE-2026-119371…119379) ? | **Non traités ici** (hors mission). Seul CVE-2026-119375 est instruit. | Limite |

---

## 1. Le bug et le correctif upstream (faits, sources publiques)

- **CVE-2026-119375** (CWE-908, divulgation d'information ; crédits Winter, Abraxas Labs,
  D. Richard Hipp) : « SQLite before 3.54.0 contains an information disclosure vulnerability that
  allows attackers to read uninitialized page-cache memory by supplying a WAL file with an
  undersized page size. » (cve.org, NVD, VulnCheck, Red Hat, Ubuntu).
- **Mécanisme** (analyse Abraxas Labs, 09/10/2026, labo 3.53.4) : `walIndexRecover` accepte
  n'importe quelle taille de page valide lue dans l'en-tête du `-wal` (ici 512) sans la comparer
  à celle de la base (ici 4096). Le pager, lui, alloue des pages de 4096 o. À la lecture d'un
  frame, `sqlite3WalReadFrame` recopiait `min(nOut, sz)` octets dans le tampon de page sans
  toucher la queue `[sz, nOut)` → 3584 o du contenu précédent du slot `pcache` (ou résidu
  `malloc`). Une cellule de feuille de table qui déclare un BLOB local plus grand que le frame
  (2000 o) est alors satisfaite par la queue non initialisée → `SELECT`/`substr()`/`hex()`
  renvoient la mémoire recyclée.
- **Correctif** : commit `e5bf119821f25be1d7f10ef0a2edbe175289166e` / fossil
  `f9b4ee3695` du **2026-08-16** (drh), « When reading a frame from a WAL file where the WAL
  pagesize and the database pagesize disagree, be sure to fully initialize the page that is
  read. » Un seul hunk, dans `sqlite3WalReadFrame` (`src/wal.c`) :

  ```c
  if( nOut>sz ){
    memset(pOut+sz, 0, nOut-sz);
    nOut = sz;
  }
  ...
  return sqlite3OsRead(pWal->pWalFd, pOut, nOut, iOffset);   /* avant : (nOut>sz ? sz : nOut) */
  ```

  Version corrigée : **3.54.0** (et 3.55.0). Le bloc et la ligne finale ont été vérifiés dans
  les amalgames 3.54.0 et 3.55.0 ; 3.53.0 n'a que la forme `(nOut>sz ? sz : nOut)`.
  Copie du hunk : `logs/upstream_fix_e5bf119821.txt`.

---

## 2. Statut dans Apple libsqlite3 27.3 (désassemblage)

`libsqlite3.dylib` 27.3 est strippé (2536 fonctions via `LC_FUNCTION_STARTS`, 608 symboles,
aucun symbole WAL interne). `sqlite3WalReadFrame` est une fonction `static` à appelant unique :
clang/Apple l'a **inlinée dans `readDbPage`**.

### 2.1 Identification de la fonction

`scripts/find_wal_readframe_273.py` (sortie `logs/find_wal_readframe_273.txt`) retrouve **une
seule** fonction qui porte le motif complet : `ldrh [x,#0x56]` + décodage `szPage` +
`bl 0x1a00cf240` + `blraaz` :

- **`readDbPage` = `0x19e7ac0a0`** (81 instructions), appelée par `0x19e83ce00` (site
  `0x19e83d010`) et `0x19e8456ec` (site `0x19e8457ac`).
- Champs Apple lus par la fonction (offsets observés) : `pPg->pPager` `+0x28`, `pPg->pData`
  `+0x08`, `pPg->pgno` `+0x30`, `pPager->pWal` `+0x158`, `pPager->pageSize` `+0xc8`,
  `pPager->fd` `+0x48`, et dans `Wal` : `pWal->hdr` à `+0x48` donc **`hdr.szPage` (u16) à
  `+0x56`**, `pWal->pWalFd` `+0x10`. Concordance : la fonction `0x19e7aaa54` (appelée deux fois
  par `0x19e7a9000`) relit `hdr.szPage` à `+0x56` (`orr lsl#16 ; and #0x1fe00`) et écrit
  `pWal->szPage` à `[x0,#0x38]`.
- Ce n'est pas la récupération : `walIndexRecover` = `0x19e7a9000` (753 instructions, chaîne
  « recovered %d frames from WAL file %s » à `0x19e93b64b`) ; il écrit `pWal->szPage` à
  `0x19e7a94a4` avec la taille lue dans l'en-tête WAL, sans comparaison à la base (le commit
  correctif ne touchait pas ce point).

### 2.2 Le chemin WAL de `readDbPage` (faits, extrait)

```text
19e7ac0ec: ldr   w2, [x21, #0xc8]      ; nOut = pPager->pageSize (4096)
19e7ac0f0: ldr   x20, [x19, #8]        ; pOut = pPg->pData
19e7ac0f4: ldrh  w8, [x23, #0x56]      ; sz = pWal->hdr.szPage
19e7ac0f8: orr   w8, w8, w8, lsl #16
19e7ac0fc: and   w24, w8, #0x1fe00     ; sz = (sz&0xfe00) + ((sz&1)<<16)   (512 ici)
19e7ac100: subs  w1, w2, w24           ; nOut - sz
19e7ac104: b.le  #0x19e7ac114          ; si nOut <= sz : rien à zéroer
19e7ac108: add   x0, x20, w24, uxtw    ; dst = pOut + sz
19e7ac10c: bl    #0x1a00cf240          ; bzero(dst, nOut - sz)   <-- ZÉROAGE DE LA QUEUE
19e7ac110: mov   x2, x24               ; nOut = sz  (clamp)
19e7ac114: sub   w8, w22, #1           ; iFrame - 1
19e7ac118: orr   w9, w24, #0x18        ; sz + 24
19e7ac11c: umull x8, w9, w8            ; (iFrame-1)*(sz+24)
19e7ac120: ldr   x0, [x23, #0x10]      ; pWal->pWalFd
19e7ac124: ldr   x9, [x0]              ; pMethods
19e7ac128: ldr   x9, [x9, #0x10]       ; xRead (pointeur signé)
19e7ac12c: add   x3, x8, #0x38         ; offset = (iFrame-1)*(sz+24) + 32 + 24
19e7ac130: mov   x1, x20               ; pOut
19e7ac134: blraaz x9                   ; xRead(pWalFd, pOut, sz, iOffset)
```

- `0x1a00cf240` = **`bzero(ptr, len)`** du cache partagé : 235 sites d'appel dans `__text`,
  toujours 2 arguments `(x0, x1)` (ex. `0x19e790ad8 : mov x0,x21 ; mov w1,#0x350 ; bl` →
  zéroage d'un objet `sqlite3` de `0x350` o, taille Apple connue). `logs/bzero_stub_evidence.txt`.
- Le prédicat exact est `subs w1, w2, w24 ; b.le` (auparavant le compilateur aurait produit un
  `cmp` + `csel` pour `(nOut>sz ? sz : nOut)`, sans appel) ; la présence de l'appel `bzero`
  **conditionnel** + `nOut = sz` démontre que le code Apple contient le correctif.
- Même conclusion pour la branche sans WAL (fallback `0x19e7ac13c`+) et le traitement
  `pgno==1` (copie de `pPager->dbFileVers`) : inchangés.

### 2.3 Conséquence

Avec un `-wal` d'en-tête 512 à côté d'une base 4096, 27.3 : `pageSize=4096 > sz=512` →
`bzero(page+512, 3584)` puis `xRead(…, 512, offset)`. La page lue est entièrement initialisée
(512 o du frame + 3584 zéros). La cellule qui déclare 2000 o lit 496 o utiles + 1504 zéros
→ **aucune fuite**. Le désaccord de taille reste accepté (comportement « corruption tolérée »),
mais il n'est plus exploitable.

---

## 3. Contrôles labo (3.53.0 vs 3.54.0)

Rejeu des PoC de `agents/sqlite-ndays-2612` (`pocs/walpoc.db` + `-wal` 512/4096 ; base à 605
pages pour le montage VACUUM) avec un harnais 3.54.0 compilé pour la mission
(`scripts/run_lab_controls.sh`, logs `logs/lab_35[34]_{leak,vac}.txt`) :

| Test | 3.53.0 | 3.54.0 |
| --- | --- | --- |
| `wal_probe leak` (READONLY, `cache_size=16`, `SELECT` sur `t`) | `len=2000`, `b1=51×24`, `@497=4E45535…` = `NESS_WAL_LEAK!WITNESS_WAL_LEAK!…` | `len=2000`, `b1=51×24`, `@497=0000…`, `@1000=0000…` (**queue zéroée**) |
| `wal_probe vac` (READONLY + `VACUUM main INTO out`, base 605 pages, `prime` 600 lignes) | `VACUUM rc=0`, BLOB de `out.t` : `@497=4E45535…` / `@1000=45414B21…` (fuite dans la base compactée) | `VACUUM rc=0`, `@497=0000…` / `@1000=0000…` (**aucune fuite**) |

Les deux résultats 3.54.0 sont exactement ceux attendus du bloc `if( nOut>sz )` et confirment
le désassemblage. (La mesure 3.53.0 reproduit celle déjà consignée par `sqlite-ndays-2612`.)

---

## 4. Ce que la fuite aurait donné pour la chaîne (analyse, sans objet sur 27.3)

Pour mémoire, si le correctif avait été absent :

- **Nature** : lecture de la queue `[sz, nOut)` d'une page de pager, c'est-à-dire du contenu
  résiduel du page-cache `pcache1` (slots recyclés sans zéroage) ou d'un bloc `malloc` neuf non
  `calloc`é. Le contenu dépend de l'historique de la connexion (pages d'autres tables lues
  avant, ex. `prime`), pas d'une adresse choisie.
- **Volume** : jusqu'à `nOut − sz` = 3584 o dans le cas 512/4096 (les mesures 3.53.0 montrent
  1504 o visibles dans le BLOB de 2000 o) ; reproductible, contenu « pilotable » seulement en
  choisissant ce que la connexion lit avant (churn du cache).
- **Portée** : lecture seule, opportuniste. La description CVE mentionne des « internal
  pointers » possibles (résidus de tas) mais Abraxas Labs précise : pas de pointeurs `PgHdr`
  vivants (ils sont après le tampon de page), pas de contrôle du contenu, « not RCE ».
- **Pour Nobreak** : ne remplace pas `dyn-read` (lecture à une adresse **choisie**, slide dsc
  `pModule`, puis slots signés) ; au mieux une source supplémentaire de résidus (pointeurs
  tas/dsc éventuels) si elle était ouverte. **Elle est fermée en 27.3** : à rayer des pistes.

---

## 5. Faits / hypothèses / limites

**Faits (désassemblage 27.3)** : `readDbPage` = `0x19e7ac0a0` (appelée par `0x19e83ce00` et
`0x19e8456ec`) ; `hdr.szPage` à `[pWal,#0x56]`, décodage `(sz|sz<<16)&0x1fe00` ; `pageSize` à
`[pPager,#0xc8]` ; `subs w1,w2,w24 ; b.le` ; `bl 0x1a00cf240` = `bzero(pOut+sz, pageSize−sz)` ;
`mov x2, x24` ; offset `(iFrame−1)*(sz|0x18)+0x38` ; `xRead` signé `blraaz`. `walIndexRecover`
= `0x19e7a9000` (écrit `pWal->szPage` = taille de l'en-tête WAL, sans comparaison à la base).

**Faits (labo, 3.53.0 / 3.54.0)** : tableau §3 ; amalgames officiels 3.53.0 (vulnérable),
3.54.0 et 3.55.0 (corrigés).

**Hypothèses / non vérifié** : rien de bloquant. Les offsets de structure Apple (`Wal`, `Pager`,
`PgHdr`) sont déduits des instructions de `readDbPage` et concordent avec `0x19e7aaa54` et
`walIndexRecover` (`0x19e7a9000`) ; aucune structure n'a été lue sur appareil. Les autres
CVE WAL d'août 2026 ne sont pas instruits. Aucun test iPhone.

**Correction à reporter** (hors périmètre de mes fichiers) : `agents/sqlite-ndays-2612/tools/
build_wal_poc.py` (docstring) et `agents/sqlite-ndays-2612/RAPPORT.md` (§3.3 et tableau)
indiquent « absent de Apple 27.3 / probable ouvert » — c'est faux, le correctif est présent
(désassemblage ci-dessus). `docs/state-of-play.md` n'en parlait pas dans §2.6.

---

## 6. Fichiers livrés (`agents/wal-leak-273/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `scripts/find_wal_readframe_273.py` | localise le motif `sqlite3WalReadFrame` inliné dans `readDbPage` et verdict (sortie : `logs/find_wal_readframe_273.txt`) |
| `scripts/run_lab_controls.sh` | compile 3.53.0/3.54.0 (`wal_probe`, CLI) et rejoue leak + vac (logs : `logs/lab_35[34]_{leak,vac}.txt`) |
| `logs/find_wal_readframe_273.txt` | désassemblage complet de `readDbPage` (`0x19e7ac0a0`) + verdict |
| `logs/bzero_stub_evidence.txt` | preuves que le stub `0x1a00cf240` est `bzero(ptr,len)` |
| `logs/upstream_fix_e5bf119821.txt` | hunk upstream CVE-2026-119375 (source : commit GitHub) |
| `logs/lab_353_leak.txt`, `lab_354_leak.txt`, `lab_353_vac.txt`, `lab_354_vac.txt` | sorties labo |

Reproduction :

```sh
cd Nobreak/agents/wal-leak-273
/tmp/nb-ios-venv/bin/python scripts/find_wal_readframe_273.py | tee logs/find_wal_readframe_273.txt
# amalgames 3.53.0 / 3.54.0 dans $SQ (sqlite.org/2026/sqlite-amalgamation-*.zip)
SQ=/tmp/wal-leak-273/sq WORK=/tmp/wal-leak-273/work sh scripts/run_lab_controls.sh
```

Scratch non versionné : `/tmp/wal-leak-273/` (`sq/`, `build/`, `work/`).
