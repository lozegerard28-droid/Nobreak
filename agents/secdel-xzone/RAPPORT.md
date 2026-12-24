# secdel-xzone — CVE-2026-119374 sur le vrai `libsqlite3` 27.3 + débordement sous XZone : voisin, contrôle, limites

Sous-agent « secdel-xzone », 2026-12-24. Périmètre : `agents/secdel-xzone/` + scratch
`/tmp/secdel-xzone/`. Aucun autre fichier du dépôt modifié, aucun commit/push, **aucun test
iPhone** (directive humaine du 24/12, `COM.md` `d367d03`).

**Statut** : statique (désassemblage arm64e du binaire Apple 27.3) + laboratoire Linux x86_64
(SQLite 3.53.0 + modèle XZone `agents/xzone-exploit`). Rien n'a été exécuté sur un appareil.

---

## 0. Résumé

| Question | Réponse | Confiance |
| --- | --- | --- |
| `fts5DoSecureDelete` (CVE-2026-119374, corrigé le 11/08/2026, absent du fork Apple du 09/04/2026) est-il **vulnérable** dans `libsqlite3.dylib` 27.3 ? | **OUI — vérifié par désassemblage**. La fonction est **inlinée** dans `fts5FlushSecureDelete` (`0x19e8fd434..0x19e8fe758`, image base `0x19e790000`). La boucle du footer (`0x19e8fdb84..0x19e8fdc84`) accumule `iKeyIn` en **32 bits** (`add w27, w8, w27` à `0x19e8fdc28`) et **n'a aucun contrôle `iKeyIn > nPg`** ; `nPg` sert de compteur de sortie recyclé (`mov x20, x3` à `0x19e8fdb94`). C'est la forme 3.53.0 vulnérable, pas la forme 3.54.0 corrigée (`i64 iKeyIn` + rejet `FTS5_CORRUPT` = `0x10b`). | ÉLEVÉE |
| Le PoC `trig1.db` (VACUUM + trigger) produit-il le débordement sous XZone simulé ? | **OUI** : 32 appels à `fts5DoSecureDelete` ; un seul déborde, l'étape #31 (`nn=590`, `szLeaf=22`, `nIdx=568`) : `nPg` 13 → **804**, soit **180 o hors du bloc XZone de 640** (194 o hors de l'allocation logique de 626 o). Même valeur que la mesure glibc de `agents/dml-triggers` (804). VACUUM `rc=1` (`no such table: main.v_data`, attendu), **aucun abort XZone**. | ÉLEVÉE (modèle) |
| Quel objet est touché ? | **`aIdx`, le tampon de travail de `fts5DoSecureDelete` lui-même** (`nIdx+16 = 584 o` → bac 640, chunk tiny 22 bidx 3), alloué **juste après** la feuille `Fts5Data` (632 o → bac 640, même chunk, bidx 2). Le débordement écrit dans `aIdx[0..179]` (141 octets modifiés) alors que la boucle lit déjà `aIdx[442..]` → **aucune rétroaction** ; `aIdx` n'est plus relu, puis il est **libéré** (XZone tiny : `bzero` du bloc ≤ 1024 + cookie/lien) → **aucune trace après libération**. | ÉLEVÉE (modèle) |
| Primitif exploitable obtenu ? | **Aucun en l'état** : pas d'écriture libre, pas de fuite, pas de contrôle de flot. Le débordement frappe le tampon scratch de la même fonction. Bornes démontrées : sortie max ≈ **1,8 × nIdx** (entrées 5 o négatives → varints 9 o) ; si `aIdx` et la feuille sont dans le même bac B, le débordement ≤ 0,8·(B−16) < B → **il ne peut jamais dépasser le bloc `aIdx`**. Pour l'étape #31 : max 409 o hors bloc (< 640). | ÉLEVÉE (modèle) |
| Peut-on viser un autre voisin ? | Seulement en sortant `aIdx` du bac 640 (exiger `nIdx+16 ≤ 512`, donc `szLeaf ≥ nByte−496`) : le voisin serait alors le bloc suivant de la feuille dans le chunk 22. Dans ce montage, les seuls autres objets vivants du bac 640 sont **2 allocations Vdbe** (requête 560 o, blocs 0/1, cf. backtraces), placées **avant** la feuille ; le bloc 3 serait **libre** (cookie/lien → abort au prochain pop = DoS) ou **frais** (sans effet). **Non testé** (façonnage du footer non résolu). | MOYENNE (raisonnement) |

---

## 1. Vérification statique du binaire Apple 27.3 (FAIT)

Binaire : `/tmp/nb-ios-sqlite/out/libsqlite3.dylib` (27.3, arm64e, sha256
`9e269802171110a4d554559400ee7df90cd1ad849618186e6a157e88b2d4123e`, base image `0x19e790000`).
Outils : `/tmp/nb-ios-venv/bin/python` (LIEF 1.0.0, capstone 5.0.7), scripts
`find_securedelete.py`, `find_xrefs.py`, `dump_range.py`.

### 1.1 Localisation

1. Chaîne `REPLACE INTO %Q.'%q_config' VALUES ('version', %d)` (utilisée par
   `fts5FlushSecureDelete` en 3.53.0, source ligne 255602) → VA `0x19e943b99`.
2. Unique xref ADRP+ADD : `0x19e8fd494/0x19e8fd498` → dans la fonction
   **`fts5FlushSecureDelete` = `0x19e8fd434..0x19e8fe758`** (prologue `pacibsp` à
   `0x19e8fd434`, `retab` final ; test `iVersion != 5` à `0x19e8fd474..0x19e8fd47c`).
   Enchaînement vérifié : `sqlite3_mprintf` (`0x19e8fd49c`), `fts5IndexPrepareStmt`
   (`0x19e8fd4d0`), `sqlite3_step/finalize` (via `blraaz`), `fts5MultiIterNew`
   (`0x19e8fd5d8` → `0x19e8fa258`), `fts5MultiIterNextFrom` (`0x19e8fd650` → `0x19e8f2d18`),
   `fts5MultiIterFree` (`0x19e8fd5f4` → `0x19e8eeec0`).
3. Après le test du rowid (`0x19e8fd69c..0x19e8fd6a8`), **`fts5DoSecureDelete` est inlinée**
   dans la même fonction (`0x19e8fd6ac`..) :
   - `0x19e8fd6c0..c8` : `pLeaf = pSeg->pLeaf` ; `aPg = pLeaf->p` (`ldr x21,[x8]`) ;
     `w27 = pLeaf->nn`, `w25 = pLeaf->szLeaf` (`ldp w27,w25,[x8,#8]`) ;
     `nIdx = nn − szLeaf` (`sub w8,w27,w25` à `0x19e8fd6cc`) ;
   - `0x19e8fd6f8` : `aIdx = sqlite3Fts5MallocZero(&p->rc, nIdx+16)` (allocation à
     `0x19e8fd704` → `0x19e807130` = `sqlite3_malloc64` ; check
     `cmn w22,#0xf ; b.lt` = garde de taille `((i64)nIdx)+16`).
   - zone `fts5SecureDeleteOverflow` inlinée ensuite (`0x19e8fe240..0x19e8fe65c`) et
     `fts5SecureDeleteIdxEntry` (`0x19e8fdfa4` → `0x19e8ffefc`), `fts5DataWrite`
     (`0x19e8eb934`) aux sites `0x19e8fd...`, `0x19e8fe444`, `0x19e8fe618`, `0x19e8fdfc8`
     (fin de `fts5DoSecureDelete` : `0x19e8fdfa0..0x19e8fdfcc`, `nPg` en `w3`).

### 1.2 La boucle du footer est la version VULNÉRABLE (3.53.0)

Code source 3.53.0 (lignes 255555–255568) :

```c
    int iPrevKeyOut = 0;
    int iKeyIn = 0;                       /* 32 bits */
    ...
    iPgIdx -= nShift;
    nPg = iPgIdx;                         /* recyclé en compteur de sortie */
    fts5PutU16(&aPg[2], iPgIdx);
    for(iIdx=0; iIdx<nIdx; ){
      u32 iVal = 0;
      iIdx += fts5GetVarint32(&aIdx[iIdx], iVal);
      iKeyIn += iVal;
      if( iKeyIn!=iDelKeyOff ){
        int iKeyOut = (iKeyIn - (iKeyIn>iOff ? nShift : 0));
        nPg += sqlite3Fts5PutVarint(&aPg[nPg], iKeyOut - iPrevKeyOut);
        iPrevKeyOut = iKeyOut;
      }
    }
```

Code corrigé 3.54.0 (lignes 257718–257740) : `i64 iKeyIn`, `int nNewPg = 0` séparé de `nPg`,
et dans la boucle `iKeyIn += iVal; if( iKeyIn>nPg ){ FTS5_CORRUPT_IDX(p); break; }`.

Correspondance dans le binaire 27.3 (`logs/disasm_fts5DoSecureDelete_273.txt`) :

| Source 3.53.0 | arm64e 27.3 | Commentaire |
| --- | --- | --- |
| `iPgIdx -= nShift; nPg = iPgIdx;` | `0x19e8fdb6c sub w3,w25,w11` puis `0x19e8fdb90 str w3,[sp,#0x60]` ; `0x19e8fdb94 mov x20,x3` | `w3=[sp+0x60]=iPgIdx` ; `w20=nPg` ( **même compteur** ) |
| boucle `iIdx<nIdx` | `0x19e8fdb84..0x19e8fdc84` ; test `0x19e8fdbb4 ldr x8,[sp,#0x70]; cmp w24,w8; b.ge` | `nIdx` à `[sp+0x70]`, `iIdx` en `x24`, `aIdx` en `x28` |
| `fts5GetVarint32(&aIdx[iIdx], iVal)` | `0x19e8fdbc0..0x19e8fdc24` (décodage 1–3 octets inline, sinon `bl 0x19e8f41a0` = `fts5GetVarint`) | |
| `iKeyIn += iVal;` | **`0x19e8fdc28 add w27, w8, w27`** | **addition 32 bits** (un `i64` donnerait `add x27,…,uxtw`) |
| `if( iKeyIn!=iDelKeyOff )` | `0x19e8fdc2c cmp w27,w26; 0x19e8fdc30 b.eq #0x19e8fdbb0` | `iDelKeyOff` en `w26` |
| **`if( iKeyIn>nPg ){ FTS5_CORRUPT_IDX; break; }`** | **ABSENT** : après `cmp w27,w26` vient directement `0x19e8fdc34 cmp w27,w22` (`iKeyIn>iOff`), `csel w8,w11,wzr,gt`, `sub w28,w27,w8` (`iKeyOut`), `0x19e8fdc40 add x0,x21,w20,sxtw` (`&aPg[nPg]`), `sub w8,w28,w25` (delta), `cmp w8,#0x7f` → `strb`/2 octets inline, sinon `0x19e8fdc78 bl 0x19e84cd70` | aucun test contre `nPg` (`[sp+0x3c]` ou `w20`), aucune branche vers `FTS5_CORRUPT` (`0x10b` → `[x19,#0x3c]`, cf. `0x19e8fe31c`, `0x19e8fe354`, `0x19e8fe3ec` pour les autres chemins) |
| `nPg += sqlite3Fts5PutVarint(...)` | `0x19e8fdba4 add w20,w0,w20` | |
| `if( iPgIdx==nPg && nIdx>0 && iLeafPgno!=1 )` | `0x19e8fdc84..0x19e8fdc94` (`ldr w8,[sp,#0x60]; cmp w8,w20; b.ne`) | compare bien `iPgIdx` à `nPg` |

`0x19e84cd70` est le writer varint lents (`lsr x8,x1,#0x38; cbnz` = test `v ≥ 2^56` → 9 octets),
c.-à-d. `fts5PutVarint64` (chemin `NOINLINE` de `sqlite3Fts5PutVarint`, 1–2 octets inline).

**Conclusion §1** : le code arm64e exécuté sur 27.3 pour la suppression sécurisée FTS5 est la
version vulnérable à CVE-2026-119374. (L'`iKeyIn` 32 bits et l'absence du contrôle sont les deux
marqueurs du correctif `d9de6eedbe` du 11/08/2026, postérieur au source-id Apple
`2026-04-09 12:25:13 8fa8248e…aapl`.)

---

## 2. Laboratoire XZone : exécution du PoC `trig1.db`

### 2.1 Montage

- SQLite **3.53.0** (amalgame officiel, `sqlite-amalgamation-3530000`) patché par
  `patch_sim_353.py` : routage `SQLITE_MALLOC/FREE/REALLOC/MALLOCSIZE` → `nb_*`
  (`xz_sim.c` de `agents/xzone-exploit`, bacs exacts 16..32768, chunks tiny 16 Kio LIFO avec
  cookie, small 64 Kio bitmap ; `SQLITE_MALLOCSIZE` défini → allocations sans en-tête de 8 o,
  comme le binaire Apple) + traces `[F5READ]`, `[F5FREE]`, `[SEC]` (boucle du footer :
  `CROSS`, taille, mutation de `aIdx`, dump optionnel `NB_DUMP_DIR`).
- Pilote `sim_driver.c` : `sqlite3_open_v2(READONLY)` + `VACUUM main INTO out.db` (même
  chemin que BackupAgent2).
- Base : `agents/dml-triggers/poc/trig1.db` (28 672 o, sha256 `eb4935f5…`), inchangée.
- Commande :
  ```sh
  cd agents/secdel-xzone && sh build_353.sh        # → /tmp/secdel-xzone/sim_xz353
  cd /tmp/secdel-xzone
  NB_LOG=1 NB_LOG_MIN=400 ./sim_xz353 run trig1.db out.db   # run2.err (tableau ci-dessous)
  NB_LOG=1 NB_BT=1 NB_LOG_MIN=513 ./sim_xz353 run trig1.db out.db  # run5.err (backtraces)
  ```
- Résultat global : `VACUUM main INTO 'out.db': rc=1 extended=1 err=no such table: main.v_data`
  (attendu, cf. `dml-triggers`), **pas de `XZSIM ABORT`**, code de sortie 3.

### 2.2 Trajectoire des 32 appels à `fts5DoSecureDelete` (`logs/step_table.txt`)

Chaque ligne = un terme/doclist retiré de la feuille `v_data` (rowid 137438953473, segid 1
page 1) ; `leafBk` = bac XZone de la feuille (`ROUND8(16+nn+20)`), `aIdxBk` = bac de
`aIdx` (`ROUND8(nIdx+16)`), `nPgOut` = taille après la boucle du footer, `ovfBlk` = octets
au-delà de la fin du bloc de la feuille (`nPgOut − (bac−16)`), `ovfAllc` = au-delà de
l'allocation logique `16+nn+20`.

```text
  #    nn  szLf  nIdx leafBk aIdxBk  nPgIn nPgOut  ovfBlk ovfAllc  iIdxX  mut
  1  1330   274  1056   1536   1280    264    865    -655    -501    626    0
  2   865   264   601   1024    640    255    855    -153     -46    371    0
  3   855   255   600    896    640    245    844     -36     -47    385    0
 ...
 26   639    66   573    768    640     57    629    -123     -46    572    0
 27   629    57   572    768    640     48    619    -133     -46      -    0
 28   619    48   571    768    640     39    609    -143     -46      -    0
 29   609    39   570    768    640     30    599    -153     -46      -    0
 30   599    30   569    640    640     22    590     -34     -45      -    0
 31   590    22   568    640    640     13    804   >>> 180     178    442  141
 32   804    13   791    896    896      9    351    -529    -489      -    0
```

- **Un seul débordement : étape #31.** `nPg` part de `iPgIdx−nShift = 22−9 = 13` et finit à
  **804** → 180 o hors du bloc de 640 ; 194 o hors de l'allocation logique de 626 o
  (16 + 590 + 20), cohérent avec `agents/dml-triggers` (nPg 590→804). Aucun autre appel ne
  dépasse la fin de son bloc (les valeurs `nPgOut` des étapes 2–30 restent sous `bac−16`).
- Les étapes 30, 31 et 32 sont les seules où feuille et `aIdx` partagent le même bac
  (640 / 640 / 896). Seule #31 déborde : à #30 `nPgOut=590 < 624` ; à #32 `nPgOut=351 < 880`
  (`nIdx+16 = 791+16` → 896).
- `iIdxX` = valeur de `iIdx` (curseur de lecture de `aIdx`) au moment où `nPg` franchit 624
  (début d'écriture dans `aIdx`) ; « - » = jamais franchi.

### 2.3 État du chunk XZone 22 (bac 640, tiny 16 Kio, 25 blocs) à l'étape #31

Extrait `logs/xzone_chunk22_step30_31.txt` (run2.err) ; backtraces symbolisées
`logs/backtraces_symbolized.txt` (run5.err, `addr2line` sur `sim_xz353` `-no-pie -g -rdynamic`) :

| Bloc (bidx) | Allocation | Taille (req) | Origine (backtrace) | Vivant à l'étape #31 ? |
| --- | --- | --- | --- | --- |
| 0 | `0x…f000` | 560 o | `sqlite3VdbeMakeReady` / `sqlite3VdbeSetNumCols` ← `sqlite3Prepare`/`sqlite3Select` (bloc Vdbe) | oui (libéré seulement seq 3779, fin du VACUUM) |
| 1 | `0x…f280` | 560 o | idem (bloc Vdbe) | oui (libéré seq 3798) |
| 2 | `0x…f500` | **632 o** (`nAlloc 626`) | `fts5DataRead ← fts5LeafRead ← fts5SegIterNextPage ← fts5SegIterSeekInit ← fts5MultiIterNew` | oui (la feuille) |
| 3 | `0x…f780` | **584 o** (`nIdx+16 = 568+16`) | `sqlite3Fts5MallocZero ← fts5DoSecureDelete` (ligne 255319) = **`aIdx`** | oui (le tampon de travail) |
| 4..24 | — | — | jamais utilisés dans ce run | non (frais) |

Séquence exacte (run2.err lignes 500–518) :

```text
XZALLOC seq=3317 op=M ptr=0x72de1d306500 binblk=640 zone=tiny chunk=22 bidx=2 req=640 alive=1
[F5READ] rowid=137438953473 nByte=599 nAlloc=635 pRet=0x72de1d306500 aPg=0x72de1d306510
XZALLOC seq=3319 op=M ptr=0x72de1d306780 binblk=640 zone=tiny chunk=22 bidx=3 req=592 alive=1
[SEC] #30 ... nIdx=569 ... -> after nPg=590 (pas de débordement)
XZALLOC seq=3320 op=F ptr=0x...6780 (aIdx #30)   XZALLOC seq=3322 op=F ptr=0x...6500 (feuille #30)
XZALLOC seq=3325 op=M ptr=0x72de1d306500 binblk=640 zone=tiny chunk=22 bidx=2 req=632 alive=1
[F5READ] rowid=137438953473 nByte=590 nAlloc=626 pRet=0x72de1d306500 aPg=0x72de1d306510
XZALLOC seq=3327 op=M ptr=0x72de1d306780 binblk=640 zone=tiny chunk=22 bidx=3 req=584 alive=1
[SEC] #31 ... aPg=0x72de1d306510 nn=590 szLeaf=22 nIdx=568 iOff=10 iNextOff=19 nShift=9 iDelKeyOff=13
[SEC] CROSS nPg=630 iIdx=442 iKeyIn=4294945033 iPrevKeyOut=-22263 aIdxOff=6
[SEC] after nPg=804 over_block_end=180 iIdx=568 iKeyIn=2147454740 aIdx_mutated=141 first_mut=0 nIdx=568
bytes_at_block_end=7bfffffffffc8080800587fffffb7bfffffffffc80808005... (180 o dans aIdx[0..179])
XZALLOC seq=3328 op=F ptr=0x72de1d306780 ... (aIdx libéré)  → zéro du bloc (≤1024) + cookie/lien
[F5FREE] pRet=0x72de1d306500 nn=590
XZALLOC seq=3330 op=F ptr=0x72de1d306500 ... (feuille libérée)
XZALLOC seq=3333 op=M ptr=0x72de1d3b2e00 ... binblk=896 ... req=840 (nouvelle feuille, nn=804)
```

**Mécanique** : l'allocation de `aIdx` suit immédiatement celle de la feuille dans le même bac
et le même chunk (ici bidx 2 puis bidx 3 ; ordre LIFO : la feuille reprend le bloc 2, `aIdx` le
bloc 3). Le débordement de 180 o démarre à `feuille + 640 = aIdx + 0` : il écrit dans
`aIdx[0..179]`.

**Pas de rétroaction** : à ce moment la boucle a déjà lu `aIdx` jusqu'à `iIdx = 442`
(`CROSS … iIdx=442`), et les écritures ne couvrent que `aIdx[0..179]`. La boucle continue de
lire `aIdx[442..567]` intacts et se termine avec `iIdx=568`, `nPg=804` — identique à la mesure
glibc (`agents/dml-triggers`). 141 des 180 octets écrits diffèrent de l'ancien footer.

**Après** : `aIdx` n'est plus relu ; `fts5DataWrite` écrit la page de 804 o dans `v_data`, puis
`sqlite3_free(aIdx)` : dans XZone un bloc tiny ≤ 1024 est **entièrement remis à zéro**
(`bzero(block, block_size)`) avant d'écrire le cookie (`freelist_cookie ^ adresse`) et le lien
signé ; il repart en tête de freelist. Relire ce bloc plus tard ne donne que des zéros + cookie
(et le sim fait `memset(p,0,16)` au pop suivant). **Aucun résidu** du débordement.

---

## 3. Analyse d'exploitation

### 3.1 Contrôle des octets écrits

Les octets écrits hors bornes sont les **varints FTS5** produits par
`sqlite3Fts5PutVarint(&aPg[nPg], iKeyOut − iPrevKeyOut)` (1–2 o inline, 3–9 o via
`fts5PutVarint64`) à partir des entrées du footer forgé (`aIdx`, copie du footer de la feuille
de la base). Ils sont donc **partiellement contrôlés** via le footer de la feuille :

- le footer d'origine du PoC (`leaf_orig.bin`) : 145 entrées = 32 × 1 o + 113 × 9 o
  (valeurs `0x7fffffffffffff80…`, position-list doclist forgée) ; après l'étape 1 : 145 entrées
  = 31 × 1 o + 114 × 5 o ; à l'étape #31 l'entrée est : 3 × 1 o + 113 × 5 o = 568 o ; la sortie
  de l'étape #31 (`dumps/sec_31.bin`) : 2 × 1 o + 57 × 5 o + 56 × 9 o = 791 o (premier octet
  `7b`, puis groupes `ff ff ff ff fc 80 80 80 05`, `87 ff ff fb …`).
- **Forme d'un varint** : sortie 1–2 o si `delta` (int 32 bits) est positif petit ; **9 o** si
  `delta` est négatif (converti en `u64` → `v ≥ 2^56` : octets `0..7` ∈ `0x80..0xFF`, octet 8
  quelconque). Ce ne sont donc pas des octets arbitraires : chaque groupe de 9 o est un varint
  valide (bits de continuation obligatoires).
- **Ratio maximal sortie/entrée = 9/5 = 1,8** : pour un `delta` négatif entretenu il faut des
  entrées `iVal` négatives en u32 (≥ `0x80000000`), qui s'encodent en **5 o** (minimum) ; les
  entrées 1–4 o ne donnent que des deltas positifs (1–4 o), sauf le franchissement unique de
  `iOff` (delta `iVal − nShift`, une fois).
- Pour l'étape #31 (nIdx=568) : sortie max théorique = 3 × 1 + 113 × 9 = **1 020 o** →
  `nPg ≤ 13 + 1020 = 1 033` → **≤ 409 o hors bloc** (mesuré 180 o). Toujours `< 640` (taille
  du bloc de `aIdx`).

### 3.2 Borne générale quand `aIdx` partage le bac de la feuille

Soit B la taille du bac de la feuille (`ROUND8(16+nn+20)`) ; `aIdx` est dans le même bac si
`ROUND8(nIdx+16) ≤ B`, donc `nIdx ≤ B−16`. Sortie ≤ 1,8·nIdx ; débordement =
sortie − (B−16) ≤ 1,8(B−16) − (B−16) = **0,8(B−16) < B**. Le débordement ne peut donc
**jamais** sortir du bloc de `aIdx` quand il partage le bac de la feuille (cas de toutes les
étapes où les deux sont dans le même bac, dont #31). Il n'atteint ni le bloc suivant, ni un
autre objet.

### 3.3 Changer de voisin ?

Pour que le débordement touche le bloc **suivant la feuille** dans son chunk, il faut que
`aIdx` aille dans un **autre bac** : `ROUND8(nIdx+16) < B`, c.-à-d. `nIdx+16 ≤ 512` quand la
feuille est en 640 (`nByte` 513..604) → `szLeaf ≥ nByte − 496` (ex. szLeaf ≥ 94 pour
nByte 590). Le footer serait alors plus court que la zone d'entrées de la feuille.
Dans ce cas, le bloc visé (bidx 3 du chunk 22) serait, dans ce montage :

- à l'étape #31 : le bloc 3 **libre** (venant de l'étape #30, remis à zéro + cookie/lien) →
  l'écriture écrase cookie et lien → au prochain pop (toute allocation de 640, p. ex. au
  nettoyage/VACUUM suivant) : **abort XZone « corrupt tiny freelist »** (DoS ; dans le sim :
  `XZSIM ABORT: corrupt tiny freelist`), ou un bloc **frais** (jamais utilisé) → écriture sans
  effet (les blocs 4..24 de ce chunk sont frais) ;
- aucun objet **vivant** utile n'est placé après la feuille dans ce flux : les seuls autres
  objets vivants du bac 640 sont les 2 blocs Vdbe (req 560) aux blocs 0/1, alloués **avant**
  la feuille (chunk neuf : 0,1 puis 2 pour la feuille, 3 pour `aIdx`).
- pour qu'un objet vivant (ex. une autre `Fts5Data`, un `Fts5Iter` 632→640, un `Fts5Buffer`)
  suive la feuille, il faudrait un flux à deux curseurs FTS5 simultanés (comme
  CVE-2026-154740 dans `agents/xzone-exploit`) ou un façonnage du chunk ; le chemin
  trigger/flush de `trig1.db` n'en produit pas (un seul curseur pendant le flush).

### 3.4 Autres leviers (non démontrés)

- **Rétroaction lecture/écriture** : si, pour un autre état de feuille, `nPg` franchissait 624
  avant que `iIdx` n'atteigne la zone écrite (write cursor > read cursor), la boucle relirait
  ses propres varints. Le débit restant borné par `iIdx < nIdx` et le ratio 9/5, la sortie
  totale resterait ≤ ~1,8·nIdx ; pas de croissance illimitée trouvée par calculateur.
- **Dernier bloc du chunk** (bidx 24) : le débordement sortirait du chunk de 16 Kio (tranche
  suivante / page de garde / autre chunk) — non modélisable sans connaître le voisinage réel.
- **szLeaf plus grand** : feuille forgée à construire (le `.recover` de `trig1.db` ne
  fonctionne pas pour ça : reconstruire la base via `.recover` perd les lignes
  `sqlite_schema` `type='index'` qui portent le levier trigger/vtab → `VACUUM rc=0` sans
  aucun `[SEC]`, vérifié). Non fait.

---

## 4. Échecs / limites / non fait

- **Modèle XZone mono-thread et déterministe** (`xz_sim.c`) : pas de magazines par thread,
  cache par thread, sélection de chunk approchée, `type_id` non modélisé. Le voisin `aIdx`
  dépend de l'ordre LIFO local ; sur l'appareil, BackupAgent2 peut compacter plusieurs bases en
  parallèle et d'autres threads/allocations peuvent modifier le remplissage du chunk. La
  conclusion « victime = aIdx » est vraie dans le modèle ; sur iOS, la borne §3.2 (si même bac)
  reste vraie dans tous les cas, et l'issue « voisin libre → abort » / « frais → sans effet »
  reste la plus probable sinon.
- **Pas de test iPhone** (directive) ; pas de trace dynamique réelle du tas.
- **Pas de variante façonnée** (szLeaf plus grand / footer plus long) construite ; §3.3–3.4
  sont des raisonnements bornés, pas des mesures.
- Le PoC direct `poc.db` (`DELETE FROM t WHERE rowid=1`) n'a pas été rejoué sous XZone.
- Le `.recover` de `trig1.db` produit une base qui ne déclenche plus le bug (perte du levier
  `type='index'`) ; échec documenté, sans conséquence.
- Les octets écrits sont des varints (contrainte de forme) : pas de contenu arbitraire.

---

## 5. Fichiers livrés et reproduction

```text
agents/secdel-xzone/
├── RAPPORT.md                         ce rapport
├── find_securedelete.py               chaîne → xref ADRP+ADD → fonction (capstone/LIEF)
├── find_xrefs.py                      recherche d'xref robuste (string va)
├── dump_range.py                      dump d'instructions arm64e (plage VA)
├── build_353.sh                       compile sim_xz353 (SQLite 3.53.0 patché + xz_sim + driver)
├── patch_sim_353.py                   patch 3.53.0 : nb_* + traces [F5READ]/[F5FREE]/[SEC] + dumps
├── sim_driver.c                       pilote VACUUM READONLY → out.db
├── analyze_trace.py                   tableau par étape (bacs, débordement, CROSS)
├── symbolize_bt.py                    backtraces XZALLOC → addr2line
└── logs/
    ├── disasm_fts5DoSecureDelete_273.txt   extraits arm64e (entrée, inline, boucle, fin)
    ├── step_table.txt                       tableau des 32 étapes
    ├── xzone_chunk22_step30_31.txt          extrait brut run2.err (allocs/frees, étapes 30–31)
    └── backtraces_symbolized.txt            allocations bac 640 chunk 22 + symboles
```

Reproduction (scratch `/tmp/secdel-xzone`, venv `/tmp/nb-ios-venv` pour capstone/LIEF) :

```sh
cd Nobreak/agents/secdel-xzone
/tmp/nb-ios-venv/bin/python find_securedelete.py /tmp/nb-ios-sqlite/out/libsqlite3.dylib
/tmp/nb-ios-venv/bin/python dump_range.py /tmp/nb-ios-sqlite/out/libsqlite3.dylib 0x19e8fdb44 0x19e8fdcb0 all
# labo : SQLite 3.53.0 dans /tmp/secdel-xzone/sqlite-amalgamation-3530000, xz_sim.{c,h} copiés
# depuis agents/xzone-exploit par build_353.sh
sh build_353.sh
cd /tmp/secdel-xzone && cp Nobreak/agents/dml-triggers/poc/trig1.db .
NB_LOG=1 NB_LOG_MIN=400 ./sim_xz353 run trig1.db out.db
python3 Nobreak/agents/secdel-xzone/analyze_trace.py run2.err
```

---

## 6. Résumé factuel final

1. **Bug présent sur 27.3 ? OUI** — `fts5DoSecureDelete` inlinée dans
   `fts5FlushSecureDelete` (`0x19e8fd434..0x19e8fe758`) contient la boucle vulnérable
   (`0x19e8fdb84..0x19e8fdc84` : `add w27, w8, w27` 32 bits, pas de test `iKeyIn > nPg`,
   `nPg` recyclé en compteur).
2. **Voisin atteignable ? OUI mais c'est `aIdx`** — l'unique débordement du PoC (étape #31,
   180 o hors bloc de 640, 194 o hors allocation de 626) écrit dans le tampon de travail
   `aIdx` (584 o, même bac 640, bloc suivant la feuille dans le chunk 22), derrière le curseur
   de lecture (`iIdx=442`) → pas de rétroaction ; `aIdx` est ensuite libéré et remis à zéro
   par XZone. Les autres objets du bac (2 blocs Vdbe 560 o) sont avant la feuille ; le reste
   du chunk est frais.
3. **Primitif obtenu ? AUCUN** en l'état sous le modèle XZone (borné par construction :
   ≤ 0,8·(B−16) < B quand `aIdx` partage le bac ; max 409 o pour l'état #31). Pistes
   restantes : sortir `aIdx` du bac (feuille à grand `szLeaf` + footer à delta négatifs →
   voisin libre/frais → DoS ou sans effet), ou placer un objet vivant après la feuille via un
   flux à deux curseurs FTS5 — hors de ce chemin trigger/flush.
