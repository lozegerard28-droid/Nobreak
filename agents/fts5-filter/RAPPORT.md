# fts5-filter — exploitation de `fce5d43893` (FTS5 `fts5PoslistFilterCallback`) sous XZone

Sous-agent « fts5-filter », 2026-12-23. Périmètre : `Nobreak/agents/fts5-filter/` et
`/tmp/fts5-filter*/`. Aucun commit, aucun push, aucun appareil touché.

**Statut : laboratoire Linux x86_64 uniquement** (SQLite 3.53.0 / 3.54.0 / 3.55.0 + modèle
XZone simulé de `agents/xzone-exploit`). Rien n'a été exécuté sur iPhone. Faits, hypothèses et
échecs sont séparés (§6).

---

## 0. Résumé

1. **Correction d'une lecture hâtive de apple-353** : le rapport ASan « WRITE of size 2056 »
   désigne la taille du `memcpy`, pas le nombre d'octets hors bornes. Dans le PoC d'origine
   (`f842_vac.db`), `pBuf->n` vaut 2051 avant la dernière copie de 2052 octets : le
   débordement réel est de **7 octets** (fin d'écriture 4103 > `nSpace` 4096).
2. **Mécanique** : `pBuf` est `pIter->poslist` (champ de `Fts5Iter`), son tampon `p` est alloué
   par `sqlite3Fts5BufferSize` (doublement 64→…→4096) dans `fts5SegiterPoslist`, appelé par
   `fts5IterSetOutputs_Full` quand une requête à filtre de colonne (`MATCH 'c0 : a'`,
   `detail=full`) a une poslist répartie sur plusieurs feuilles. `pBuf->nSpace = 4096` pour
   `nPos = 4088` (bac XZone exact 4096 = chunk tiny 16 Kio / 4 blocs).
3. **Amplification** : chaque feuille dont le dernier varint dépasse `nChunk` ajoute jusqu'à
   8 octets (3.54 : `fts5IndexSkipVarint` plafonné à 9 octets ; 3.53 : boucle non bornée + `i++`,
   même résultat avec `7×0x80 + 0x00` après le chunk). En découpant la poslist en feuilles d'un
   octet, chaque octet déclaré produit 9 octets écrits. Testé : **20 090 octets ajoutés à un
   tampon de 4096 → débordement de 15 994 octets, `VACUUM rc=0`** dans le simulateur
   (`gen_amp.py --tiny 2000`). Maximum théorique avec `nPos=4088` : `9×4088 − 4096 = 32 696` o.
4. **Contrôle du contenu** : les petits chunks donnent `[octet, 0x80×7, 0x00]` ; un chunk de
   taille suffisante placé au bon endroit porte des **octets arbitraires** (sauf `0x01` en début
   de varint ; le dernier varint doit continuer au-delà du chunk). `gen_over.py` place ainsi un
   chunk de 64 octets à `pBuf + 4096` : ses 16 premiers octets sont l'en-tête
   `Fts5Data {u8 *p; int nn; int szLeaf}` choisi, les 70 octets copiés débordent de 70 octets.
5. **Cible utile sous XZone** : avec `ty` (table FTS5, requête préfixe `'a*'`, `R=175`,
   poslists corrompues) en boucle **externe** et `tx` (requête à filtre de colonne forgée) en
   boucle **interne** — ordre imposé par `CROSS JOIN` —, le chunk tiny 4096 contient :
   `s.doclist` (4096) alloué, puis `pData` (`Fts5Data`, requête 4056 : `nn=4032`) alloué,
   puis `s.doclist` libéré ; le `pBuf` de `tx` **réutilise le bloc libéré** (freelist LIFO) et
   se retrouve immédiatement avant `pData`. Le débordement de `pBuf` écrase donc l'en-tête de
   `pData` **pendant que `ty` l'utilise**. Vérifié pour `page_size=1024` (aOp bidx0, pBuf
   bidx1, pData bidx2) et `page_size=4096` (pTmpSpace bidx0, aOp bidx1, pBuf bidx2, pData
   bidx3).
6. **Effet démontré** : avec l'en-tête `p=0x5353a0` (faux doclist de démo), `nn=22`,
   `szLeaf=22`, `ty` décode un delta `0x1122334455` à l'offset 14 de la mémoire pointée et son
   `y.rowid` devient `75735712598`, recopié dans la table `pwn` de la base de sortie du
   `VACUUM` (`rc=0`). En-tête nul → EOF silencieux ; `p=0x4141…` → SIGSEGV (139) ; sans
   `CROSS JOIN` → pas de corruption de `pData` (le débordement tombe dans un bloc libre).
   Même DB sous SQLite 3.53.0 ASan : `WRITE of size 70` à 0 octet après une région de 4096 o.
7. **Limite** : c'est une **écriture contrôlée dans un objet choisi** (`Fts5Data`), mais l'effet
   obtenu reste une **primitive de lecture** (varint à une adresse connue, restitué dans la
   sortie) — pas d'écriture arbitraire, pas de libération de pointeur arbitraire, pas de
   contrôle de flot. Aucune cible à pointeur de fonction n'est atteignable dans le bac 4096
   au moment du débordement dans ce modèle.

---

## 1. Builds et instrumentation

- Amalgames : `/tmp/apple-353/sqlite-amalgamation-3530000` (base du fork Apple),
  `-3540000` (utilisé pour le labo XZone, contient encore le bug), `-3550000` (corrigé).
  Binaires déjà construits : `/tmp/apple-353/sqlite3_353_exact_asan` (ASan, tailles exactes),
  `sqlite3_355`, etc.
- `build.sh` reconstruit `$WORK/sim_f` : amalgame 3.54.0 + `patch_sim_xz.py` (repris de
  `agents/xzone-exploit` : `SQLITE_MALLOC` → `nb_malloc`, tailles exactes sans en-tête de 8 o,
  hooks de trace) + `patch_f.py` (instrumentation de `fts5PoslistFilterCallback` : lignes
  `NBFILT entry/exit`, `NBFILT1 over`, appels `nb_report_overflow` / `nb_report_neighbors`).
- `sim_xz.c`, `xz_sim.c`, `xz_sim.h`, `patch_sim_xz.py` sont les fichiers de
  `agents/xzone-exploit` (inchangés). `sim_f` est piloté comme backupd : ouverture
  `SQLITE_OPEN_READONLY` + `VACUUM main INTO`.
- `gen_over.py` et `gen_amp.py` n'ont besoin que de Python 3 avec FTS5 (testé 3.45.1) ; pas de
  CLI sqlite3 externe.

---

## 2. Mécanique exacte de `fce5d43893`

### 2.1 Chemin d'appel et propriétaire du tampon

`SELECT … WHERE tx MATCH 'c0 : a'` sur une table FTS5 `detail=full` place un filtre de
colonne (`pIter->pColset != 0`). Pour une entrée dont la poslist ne tient pas dans la feuille
courante (`iLeafOffset + nPos > szLeaf`), `fts5IterSetOutputs_Full` (sqlite3.c:256096 en
3.54.0) appelle `fts5SegiterPoslist(pIndex, pSeg, pColset, &pIter->poslist)`.

- `pBuf` = `&pIter->poslist` (champ `Fts5Buffer {u8 *p; int n; int nSpace;}` de `Fts5Iter`).
- `fts5BufferGrow(pBuf, pSeg->nPos + 8)` → `sqlite3Fts5BufferSize` : `nSpace` double depuis 64
  jusqu'à couvrir la demande. Pour `nPos = 4088` : demande 4096 → **`nSpace = 4096`**
  (`pBuf->p` = `sqlite3_realloc64(…, 4096)`).
- `fts5ChunkIterate` découpe la poslist en chunks `nChunk = MIN(nRem, szLeaf − iOffset)` (page 1)
  ou `MIN(nRem, szLeaf − 4)` (pages suivantes), et appelle `fts5PoslistFilterCallback` pour
  chaque chunk.
- `fts5BufferSafeAppendBlob(pBuf, src, len)` est un simple `memcpy` + `assert(nSpace >= n+len)`
  (asserts inactifs en release) : aucune borne réelle.

### 2.2 Les deux boucles (3.53.0 vs 3.54.0)

3.53.0 (sqlite3.c:253605) :

```c
do {
  while( i<nChunk && pChunk[i]!=0x01 ){
    while( pChunk[i] & 0x80 ) i++;   /* pas de borne */
    i++;
  }
  if( pCtx->eState ) fts5BufferSafeAppendBlob(pCtx->pBuf, &pChunk[iStart], i-iStart);
  ...
} while( i<nChunk );
```

3.54.0 remplace la boucle interne par `fts5IndexSkipVarint(pChunk, i)` (macro `iEnd = iOff+9`,
  donc **au plus 9 octets** par varint). Si un varint commence avant `nChunk` et continue
  au-delà, `i` dépasse `nChunk` (au plus 8 octets en 3.54 ; davantage en 3.53 si les octets
  après le chunk ont la bit 7 set). La copie `&pChunk[iStart] … i` inclut alors les octets
  hors chunk (lus dans le padding de l'allocation `Fts5Data`, `p[nByte]=p[nByte+1]=0`).

### 2.3 PoC d'origine : 7 octets, pas 2056

Trace `NBFILT` sur `f842_vac.db` (3.54.0, 3 pages forgées de `apple-353/pocs/03…`) :

| chunk | `nChunk` | `i` | octets ajoutés | `pBuf->n` après |
| --- | ---: | ---: | ---: | ---: |
| page 1 | 1014 | 1016 | 1016 | 1016 |
| page 2 | 1027 | 1035 | 1035 | 2051 |
| page 3 | 2047 | 2052 | 2052 | **4103** |

`nSpace = 4096` : le débordement réel est `4103 − 4096 = 7` octets ; ASan rapporte
`WRITE of size 2056` parce que le `memcpy` fautif fait 2052 octets (2056 dans le PoC
d'origine) et commence dans la région valide.

### 2.4 Amplification du débordement

Chaque chunk peut dépasser `nChunk` de 8 octets (3.54) ; en 3.53 la boucle va jusqu'au premier
octet < 0x80 après le chunk. Pour rendre les deux versions identiques, `tiny_page()` écrit
`szLeaf=5` : 1 octet de chunk + `0x80×7` + `0x00` → 9 octets lus, **9 octets ajoutés pour
1 octet déclaré** dans les deux versions. (Avec `0x80×8`, 3.53 lit en plus un 0x00 du padding
et ajoute 10 octets, 3.54 en ajoute 9 : ne pas utiliser cette variante pour un alignement
commun.)

- Débordement total = (octets ajoutés) − 4096. Avec `nPos = 4088` et `m` chunks d'un octet :
  ajoutés = 1016 (page 1) + 9·m + reste. Maximum si chaque octet déclaré est son propre chunk :
  `9×4088 = 36 792` ajoutés → **32 696 octets de débordement** (théorique).
- **Testé** (`gen_amp.py --tiny 2000`) : page 1 + 2000 chunks d'un octet + chunk final propre de
  1074 octets → **20 090 octets ajoutés, 15 994 octets hors bornes**, `VACUUM rc=0` dans le
  simulateur (`pBuf->n=20090`, `NBFILT1 over` ×2002). Le tampon est dans le chunk tiny 16 Kio
  (bidx2) ; le simulateur mappe 16 Kio supplémentaires après le chunk, ce qui absorbe ce
  débordement sans faute ; en mémoire XZone réelle, la suite appartient à d'autres chunks.
- Avec 3 080 pages (toutes petites), le simulateur atteint `n = 28 673` puis SIGSEGV en
  touchant la fin de son mapping (32 Kio) — artefact du simulateur, pas de SQLite.

### 2.5 Contrôle du contenu

- Chunk d'un octet : ajoute `[b, 0x80×7, 0x00]` avec `b >= 0x80` imposé par la continuité du
  varint ; 8 octets à bit 7 set + un zéro.
- Gros chunk : la copie est `&pChunk[iStart] … i`. Le contenu du chunk est **arbitraire** à
  condition que les octets en début de varint ne soient pas `0x01` (sinon le callback y voit un
  séparateur de colonne) et que le ou les derniers octets forment un varint inachevé
  (≥ 0x80) qui déborde sur `8` octets max (3.54). `big_chunk_page(3002, 6)` utilise 3000 zéros
  + `0x80 0x80` puis 5 `0x80` + `0x00` → 3008 octets ajoutés (overshoot 6).
- `payload_page(hdr16, 64)` : 16 octets d'en-tête choisis, 47 zéros, un `0x80` final, puis
  `0x80×5 + 0x00` hors `szLeaf` → 70 octets copiés, dont les 16 premiers sont exactement
  l'en-tête `Fts5Data`.
- Contrainte sur l'en-tête : pas d'octet `0x01` en début de varint. L'en-tête utilisé
  `a0 53 53 00 00 00 00 00 16 00 00 00 16 00 00 00` passe (aucun `0x01`).

---

## 3. XZone : ordre d'allocation et cible utile

Rappel du modèle (détail dans `agents/allocator-273/RAPPORT.md` et `agents/xzone-exploit/`) :
bac 4096 → chunk **tiny** de 16 Kio = 4 blocs de 4096 ; blocs libres en **LIFO** avec cookie
`^ adresse` + lien PAC (corrompre un bloc libre = `abort` au prochain pop, donc à éviter) ;
16 premiers octets remis à zéro à l'allocation ; blocs frais pris par indice croissant.

### 3.1 Objets du bac 4096 observés pendant le `VACUUM`

Trace `over_fake_full.err` (page_size=1024, `CROSS JOIN`) :

```text
XZALLOC seq=1992 M chunk=24 bidx=0 req=4000   <- Vdbe aOp (growOpArray)
XZALLOC seq=2256 M chunk=24 bidx=1 req=4096   <- ty s.doclist.p (Fts5MergePrefixLists)
XZALLOC seq=2261 M chunk=24 bidx=2 req=4056   <- ty pData (Fts5Data nn=4032)  [vivant]
XZALLOC seq=2263 F chunk=24 bidx=1            <- libération de s.doclist
XZALLOC seq=2440 M chunk=24 bidx=1 req=4096   <- tx pBuf (poslist), réutilise bidx=1
  NBFILT n=4096 nSpace=4096 pChunk nChunk=64 i=70 -> write_end=4166 over=70
  XZREPORT next seq=2261 alive=1 req=4056 chunk=24 bidx=2 delta=4096
XZALLOC seq=2483 F chunk=24 bidx=1            <- libération de tx pBuf
...
XZALLOC seq=2551 F chunk=24 bidx=2            <- pData libéré (ty à EOF / curseur fermé)
```

Autres observations :

- **Vdbe aOp (4000)** : alloué avant `pBuf` (bidx0 en page_size 1024, bidx1 si pTmpSpace
  occupe bidx0). Un débordement vers l'avant depuis `pBuf` ne peut donc pas l'atteindre dans
  le même chunk.
- **pTmpSpace** : req = taille de page de la base (4096 si `page_size=4096`, 1024 sinon).
  Avec `page_size=4096` on obtient chunk 21 : pTmpSpace bidx0, aOp bidx1, s.doclist→pBuf
  bidx2, pData bidx3 — le débordement touche quand même pData (vérifié : `over_p4096.db`,
  `pwn` contient 75735712598).
- **Pages pager (pcache)** : pas des allocations 4096 du bac ; `pcache1` utilise des
  allocations en gros blocs (ex. req 48720 / 87360 / 65544 dans les traces) → hors d'atteinte
  d'un débordement intra-chunk 4096.
- **Fts5Iter** : taille = `SZ_FTS5ITER(nSlot) + nSlot×sizeof(Fts5CResult)` avec `nSlot` puissance
  de deux ≥ nSeg : 2432 o pour nSlot=16 (bac 2560), ~4768 o pour nSlot=32 (bac 5120) — jamais
  dans le bac 4096, donc ses pointeurs `xSetOutputs`/`xNext` ne sont pas atteignables ici.
- **ty pData (`Fts5Data`)** : alloué juste après `s.doclist` par `fts5SetupPrefixIter`, vivant
  pendant toute l'itération de `ty` ; c'est la cible retenue.

### 3.2 Effet de l'ordre de jointure (`CROSS JOIN`)

- Requête `… FROM ty('a*') y, tx('c0 : a') x` : le planificateur choisit `tx` en boucle externe
  (aucune statistique sur `ty`). `tx` alloue `pBuf` **avant** `ty` : le débordement tombe dans
  un bloc frais (non alloué), aucune corruption utile (contrôle : `out_over_nocross.db`, pas de
  rowid injecté).
- Requête `… FROM ty('a*') y CROSS JOIN tx('c0 : a') x` : `ty` est forcée en boucle externe.
  `ty` alloue `s.doclist` (4096) puis `pData` (4056), libère `s.doclist` ; à l'itération
  interne suivante, `tx` alloue `pBuf` (4096) qui **dépile le bloc libéré** de `s.doclist` —
  exactement devant `pData`. Le débordement commence à `pBuf+4096 = pData+0`.

---

## 4. Chaîne exploit labo (`gen_over.py`)

Construction de la base (11 feuilles forgées pour `tx`, `page_size=1024`, `ty` R=175) :

| feuille | rôle | `nChunk` | ajouté | `pBuf->n` |
| --- | --- | ---: | ---: | ---: |
| 1 | `PAGE1` du PoC (terme `0a`, rowid 1, nPos 4088) | 1014 | 1016 | 1016 |
| 2–9 | 8 chunks d'un octet (`tiny_page`) | 1 ×8 | 9 ×8 | 1088 |
| 10 | gros chunk (`big_chunk_page(3002, 6)`) | 3002 | 3008 | **4096** |
| 11 | payload (`payload_page(hdr16, 64)`) | 64 | 70 | **4166** |

- `tx_data` : id 10 = structure (cookie 0, nLevel 1, segid 42, pgnoFirst 1, pgnoLast 11),
  id 42≪37 + 1..11 = feuilles.
- `ty` : `gen_two.make_table` + `corrupt_table` (poslists d'un octet → `0x01`) ; `ty('a*')`
  fusionne en `nOut=3145 → nSpace 4096`, `nn=4032`, `Fts5Data` req 4056 → bac 4096.
- Ligne piégée : vue `pwn` + ligne `sqlite_schema` `type='table', name='pwn', rootpage=2`,
  `sql='CREATE TABLE IF NOT EXISTS pwn AS SELECT y.rowid FROM ty('a*') AS y CROSS JOIN
  tx('c0 : a') AS x'` (ligne exécutée par `execSql` dans `vacuum_db` pendant `VACUUM main INTO`).

Résultats mesurés (simulateur XZone, SQLite 3.54.0) :

| En-tête écrit dans `pData` | Effet | Sortie |
| --- | --- | --- |
| `p=0x5353a0, nn=22, szLeaf=22` (faux doclist à offset 14 : delta `0x1122334455`, `02 02`) | `ty` decode le delta à `p+14` ; `iRowid` passe de 2147483393 à **75735712598** | `VACUUM rc=0` ; `pwn` contient `[(1,1), (2147483393,1), (75735712598,1)]` |
| `00…00` | `p=NULL, nn=szLeaf=0` : EOF silencieux | `VACUUM rc=0` ; `pwn = [(1,1),(2147483393,1)]` |
| `41414141414141414433221188776655` | déréférence de `0x4141…` | **SIGSEGV (139)** |
| sans `CROSS JOIN` (même en-tête) | débordement dans un bloc frais | `VACUUM rc=0` ; pas de rowid injecté |
| même DB avec `page_size=4096` | layout pTmpSpace/aOp/s.doclist→pBuf/pData | `VACUUM rc=0` ; rowid `75735712598` présent |
| même DB avec SQLite **3.55.0** (corrigé) | `Fts5PoslistFilterCallback` refuse (`i>nChunk`) | `rc=1`, `fts5: corruption in table "ty"` |
| même DB avec SQLite **3.53.0 ASan exact** | 1re faute = copie du payload | `WRITE of size 70` à 0 octet après une région de **4096 o** (`fts5PoslistFilterCallback`, sqlite3.c:253611) |

Traces clés (extraites dans `logs/trace_over_fake_354.txt`) :

```text
NBFILT1 over pBuf=… n=4096 nSpace=4096 pChunk=… nChunk=64 i=70 iStart=0 len=70 eState=1 -> write_end=4166 over_nSpace=70 over_block=70
XZOVERFLOW … out.p=0x…7000 out.n=4096 nSpace=4096 block=4096 zone=tiny chunk=24 bidx=1 len=70 write_end=4166 beyond_block=70
XZREPORT tag=overflow … block_end=0x…8000
XZREPORT next seq=2261 alive=1 ptr=0x…8000 req=4056 block=4096 zone=tiny chunk=24 bidx=2 delta=4096
NBSEGNEXT pSeg=(nil) pLeaf=0x…8000 a=0x5353a0 nn=22 szLeaf=22 iLeafOffset=6 nPos=8 iRowid=2147483393
NBSEGNEXT pSeg=(nil) pLeaf=0x…8000 a=0x5353a0 nn=22 szLeaf=22 iLeafOffset=21 nPos=1 iRowid=75735712598
```

---

## 5. Portée, limites, comparaison

**Ce qui est démontré** : un débordement de tas contrôlé et mesurable de `fts5PoslistFilterCallback`
(70 octets dans la chaîne alignée, jusqu'à ~16 Ko sans faute dans le modèle, ~32 Ko théoriques),
écrit dans un objet `Fts5Data` vivant et adjacent grâce à une remise en ordre de la freelist
XZone (`s.doclist` libéré → `pBuf`), avec contenu choisi pour l'en-tête → lecture d'un varint à
une adresse connue, restitué dans la base de sortie du `VACUUM` (donc de la sauvegarde).

**Ce n'est pas démontré / limites** :

- **Pas d'écriture arbitraire ni de contrôle de flot** : l'objet écrasé est `Fts5Data` ; `ty` ne
  fait que lire `p/nn/szLeaf` (décodage de doclist). `fts5DataRelease(pLeaf)` libère le pointeur
  réel du bloc, pas `pLeaf->p` ; pas de `free()` arbitraire. Aucun pointeur de fonction dans le
  bac 4096 n'est atteignable au moment du débordement (aOp alloué avant, Fts5Iter dans les bacs
  2560/5120).
- **Adresse connue requise** : `p` doit viser une adresse lisible et parsable (sur iOS, base du
  dyld shared cache via la fuite `fts3_tokenizer('simple')`, stable par boot). Le tas de
  BackupAgent2 est recréé à chaque sauvegarde ; pas de fuite de tas ici.
- **Modèle XZone simulé** : mono-thread, chunks mmap séparés (+16 Kio de rembourrage),
  pas de caches/segments réels ; un débordement > 4 Kio sort du chunk et, dans la réalité,
  atteindrait des chunks voisins inconnus (non modélisé, non testé).
- **Pas de test iPhone** ; pas de désassemblage individuel de `fts5PoslistFilterCallback` dans
  `libsqlite3` 27.3 (le source-id du 9 avril 2026 est antérieur au correctif du 4 décembre ;
  3.53.0 reproduit, 3.55.0 rejette).
- **Comparaison CVE-2026-154740** : même bac/cible (`Fts5Data` d'un curseur joint) et même
  résultat (lecture d'un varint) ; `fce5d43893` offre un débordement bien plus grand
  (15 994 o testés vs 31–32 o) et un contenu arbitraire sur toute la longueur, mais exige des
  feuilles forgées et un `CROSS JOIN` ; 154740 n'exige qu'une table FTS5 forgée « classique ».
  Aucune des deux ne donne de write primitif pour l'instant.

---

## 6. Faits / hypothèses / échecs

**Faits (exécutés)** : propriétaire et taille de `pBuf` ; débordement réel de 7 o dans le PoC
d'origine ; 70 o contrôlés dans `over_fake.db` (3.53 ASan + 3.54 simulateur) ; 15 994 o de
débordement avec `VACUUM rc=0` (`gen_amp.py`) ; layout XZone exact pour `page_size=1024` et
`page_size=4096` ; corruption de `pData` par `CROSS JOIN` et rowid injecté dans `pwn` ;
contrôles zéro/pointeur invalide/sans CROSS JOIN ; rejet 3.55.0.

**Hypothèses** : sur iOS 27.3, le code 3.53.0 de `fts5PoslistFilterCallback` est bien celui du
binaire (source-id) ; la séquence d'allocation réelle de BackupAgent2 suit celle du modèle
(mono-thread, un seul `VACUUM` à la fois) ; un débordement > 4 Kio en XZone réelle atteindrait
les chunks voisins (non vérifié).

**Échecs / pistes écartées** :

- Viser `Vdbe aOp` : impossible en avant dans le même chunk (alloué avant `pBuf`).
- Viser les pages du pager : `pcache1` alloue en gros blocs hors bac 4096.
- Viser `Fts5Iter` (pointeurs `xSetOutputs`/`xNext`) : tailles 2432 ou ~4768, pas 4096.
- Corrompre un bloc libre tiny (cookie/lien PAC) : `abort` au pop suivant, pas exploitable sans
  lever l'ASLR du tas et le PAC.
- `f842_vac.db` sans `CROSS JOIN` ou avec `tx` externe : débordement dans un bloc frais/libre,
  aucun effet utile.
- Le « WRITE of size 2056 » de apple-353 n'est pas 2056 octets de débordement (7 o réels).

---

## 7. Reproduction

```sh
cd Nobreak/agents/fts5-filter
sh demo.sh                 # WORK=/tmp/fts5-filter par défaut
# -> « ALL OK » : exploit (pwn contient 75735712598), contrôles, amplification 15 994 o
```

Prérequis : gcc, python3 (sqlite3 avec FTS5), amalgame 3.54.0 (copié depuis
`/tmp/apple-353/sqlite-amalgamation-3540000` s'il existe, sinon téléchargé depuis sqlite.org).
Pour la confirmation ASan 3.53.0 :

```sh
python3 gen_over.py over_fake.db --header-hex a0535300000000001600000016000000
/tmp/apple-353/sqlite3_353_exact_asan "file:over_fake.db?mode=ro" \
  "VACUUM main INTO 'out_x.db';"        # WRITE of size 70, 0 bytes after 4096-byte region
```

Variables utiles de `sim_f` : `NB_TRACE=1` (lignes `NBFILT*`), `NB_LOG=1 NB_LOG_MIN=4000`
(traces `XZALLOC`), `XZ_FAKE_FILE=<leaf>` (adresse connue de démo, symbole `xz_fake_leaf`).

## 8. Fichiers livrés

- `RAPPORT.md` — ce rapport.
- `build.sh`, `patch_f.py`, `patch_sim_xz.py`, `xz_sim.c`, `xz_sim.h`, `sim_xz.c` — build du
  harnais XZone + instrumentation `fts5PoslistFilterCallback`.
- `gen_over.py` — générateur de la base d'exploit (en-tête 16 o écrit dans `pData` via pBuf).
- `gen_amp.py` — générateur de démonstration d'amplification (15 994 o de débordement).
- `make_fake_leaf.py` — faux doclist + en-tête `Fts5Data`.
- `demo.sh` — démonstration complète (exploit + contrôles + amplification).
- `logs/` — sorties : `demo_output.txt`, `asan353_over_fake.err`, `trace_over_fake_354.txt`,
  `amplification.txt`, `controls.txt`.
