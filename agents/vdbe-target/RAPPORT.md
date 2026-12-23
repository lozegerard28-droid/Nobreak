# vdbe-target — des primitives FTS5 vers une écriture arbitraire / contrôle VDBE dans BackupAgent2

Sous-agent « vdbe-target », 2026-12-23. Périmètre : `Nobreak/agents/vdbe-target/` (nouveau dossier)
et `/tmp/vdbe-target/` (scratch). Aucun autre fichier du dépôt modifié, aucun commit/push, aucun
appareil touché.

**Statut : laboratoire Linux x86_64, SQLite 3.54.0, allocateur XZone *simulé* d'après le binaire
27.3 (harnais `agents/xzone-exploit`). Rien n'est testé sur iPhone ; aucun exploit arm64e complet
n'est écrit.** Les faits mesurés, les hypothèses et les échecs sont séparés.

---

## 0. Résumé

1. **Objets alloués dans les bacs utiles** (§1) : relevé par traces d'allocation + piles d'appel
   pendant le VACUUM d'une base piégée (bacs 1024, 2048, 4096, 8192). Les tampons de page du
   pager (req 4104 / 8200) tombent en **5120 / 10240**, pas en 4096 / 8192. En 1024 : tableaux
   `aOp` de Vdbe (req 1000, 25 opcodes de 40 o) et tampons FTS5 (1024). En 2048 : tables de
   hachage du page cache (2048), `aOp` 2000, `out` (nSpace 2048), `Fts5Data` (1808), `s.aBuf`
   (1920). En 4096 : `pTmpSpace` (4096), `aOp` 4000, `out` (4096), `Fts5Data` (3600).
2. **`Fts5Data` corrompu = lecture seule, pas de free arbitraire** (§2) : `fts5DataRead` alloue
   un seul bloc `Fts5Data` + données inline (`p = pData + 16`) ; `fts5DataRelease` fait
   `sqlite3_free(pData)` (le pointeur de base, non modifié par l'en-tête forgé). Aucun code du
   chemin de lecture n'écrit via `pLeaf->p`. La piste « free() de pointeur arbitraire » est donc
   fermée pour ce vecteur ; seul le canal de lecture d'un varint (xzone-exploit) reste.
3. **Résultat principal : détournement du programme VDBE via `aOp` voisin de `out` (bac 1024)**
   (§3). Avec une table FTS5 `ft` (R=44 lignes famille overflow-max, sentinelle K=106) et une
   requête smuggled `SELECT count(*) FROM n CROSS JOIN ft('a*')` (table ordinaire `n` en outer,
   FTS5 en inner), le tampon `out` (nSpace 1024, chunk XZone tiny 17, bloc 1) est suivi dans le
   même chunk du tableau **`aOp` vivant (req 1000, 18 opcodes)** de la requête interne FTS5
   `SELECT pgno FROM 'main'.'ft_idx' WHERE segid=? AND term<=? ORDER BY term DESC LIMIT 1`.
   Le débordement réel de `fts5MergePrefixLists` (102 octets, `out.n=1018` → 1126) réécrit
   **op0 (40 o), op1 (40 o) et 22 o de op2** (dont 6 octets de P4). Comme le curseur FTS5 est
   refiltré pour chaque ligne de `n`, `fts5IdxNextStmt` fait `sqlite3_reset` + `step` sur la
   même Vdbe : **pc=0 réexécute op0 corrompu** (3 exécutions pour n=3 lignes).
4. **Effets démontrés** :
   - contrôle total d'op0 : `OP_Halt` → `VACUUM rc=0`, programme arrêté proprement ;
     octets arbitraires (`03 41 41 …`) → **SIGSEGV (code 139)** ; contrôle `op0=Init` d'origine
     → comportement normal (`rc=0`) ;
   - **`OP_SqlExec`** (opcode 149) avec `P4 = adresse connue` d'une chaîne SQL (dans le labo :
     tampon global `xz_fake_leaf`, équivalent d'une adresse connue du dyld shared cache) :
     SQL `SELECT 1` → `rc=0` ; SQL `ATTACH '/…/proof_attach.db' AS zz` → `rc=14` (CANTOPEN,
     preuve que le texte SQL a bien été exécuté par `sqlite3_exec`) ; `PRAGMA
     writable_schema=ON` + `CREATE TEMP TABLE` → `rc=0`. **Exécution SQL arbitraire démontrée
     au labo dès qu'on dispose d'une chaîne SQL à adresse connue.**
5. **Limites** : sur iOS il n'existe pas (à ce jour) de tampon d'adresse connue à contenu
   attaquant ; les seules chaînes à adresse connue sont dans le dyld shared cache (lecture
   seule, contenu fixe). `OP_Function` exige un `sqlite3_context *` (P4_FUNCCTX) valide, non
   disponible à adresse connue. Aucune écriture mémoire arbitraire ni appel natif générique n'est
   démontré. Le placement `out` → `aOp` n'a été obtenu qu'en bac 1024 ; en 2048/4096 le voisin
   naturel de `out` reste `Fts5Data`. Modèle XZone mono-thread ; rien sur iPhone.

---

## 1. Objets alloués dans les bacs 1024 / 2048 / 4096 / 8192 (mesuré)

Méthode : harnais `agents/xzone-exploit` étendu dans `/tmp/vdbe-target` (backtraces de 16
cadres dans `nb_malloc`, symbolisation `addr2line`, `NB_LOG=1 NB_BT=1 NB_LOG_MIN=1`), puis
`sim_xz_dbg` maison (mêmes sources + impressions `NBEXEC`/`NBVAR`/`NBDUMP`, hors dépôt).
Le VACUUM est celui de `agents/xzone-exploit` (`VACUUM main INTO` sur connexion READONLY).

| Bac / req | Objet (rôle) | Site d'appel (pile) | Vivant pendant l'exécution du SELECT ? |
| --- | --- | --- | --- |
| 1024 / 1000 | **Vdbe `aOp` (25 slots de 40 o)** | `growOpArray ← sqlite3VdbeAddOp3 ← sqlite3StartTable / sqlite3Select / sqlite3Pragma / sqlite3Update` | oui pour les statements internes FTS5 (`ft_idx`, `ft_config`, `PRAGMA data_version`) |
| 1024 / 1024 | tampon FTS5 (`Fts5Buffer`) | `sqlite3Fts5BufferSize ← fts5AppendPoslist` (`pIter->poslist`) ; et `out` si nSpace=1024 | oui (tampon de poslist) |
| 2048 / 2048 | **table de hachage page cache** (`pcache1ResizeHash`, 256 pointeurs) | `sqlite3PcacheOpen` (main) et `attachFunc` (vacuum_db) | oui (2 blocs, b0/b1 du chunk 9) |
| 2048 / 2000 | Vdbe `aOp` (50 slots) | `growOpArray ← sqlite3Update / sqlite3WhereCodeOneLoopStart` | préparé avant l'exécution (b2, libéré/reloué) |
| 2048 / 2048 | **`out`** (Fts5Buffer, nSpace 2048) | `sqlite3Fts5BufferSize ← fts5MergePrefixLists ← fts5SetupPrefixIter` | oui (b3) |
| 2048 / 1808 | **`Fts5Data`** (16 o + 1778 o + 8) | `sqlite3Fts5MallocZero ← fts5IdxMalloc` | oui (b4 après out, cf. xzone-exploit) |
| 2048 / 1920 | `s.aBuf[120]` (120 × Fts5Buffer 16 o) | `fts5SetupPrefixIter` | libéré avant le merge suivant |
| 4096 / 4096 | **`pTmpSpace`** (buffer de clé B-tree) | `pcache1Alloc ← allocateTempSpace ← btreeCursor` | oui (b0 du chunk 21, jusqu'à la fin) |
| 4096 / 4000 | Vdbe `aOp` (100 slots) | `growOpArray ← sqlite3Update ← NestedParse ← sqlite3EndTable` | oui (b1 ; c'est le `CREATE TABLE AS SELECT` smuggled) |
| 4096 / 4096 | **`out`** (nSpace 4096) | `fts5MergePrefixLists` | oui (b2) |
| 4096 / 3600 | `Fts5Data` | `fts5IdxMalloc` | oui (b3, voisin naturel de out) |
| 8192 | aucun objet dans les traces de ce montage (aOp 8000 si nOp>100, Fts5Buffer 8192, Fts5Data jusqu'à ~8192) | — | — |

Notes : les tampons de page du pager sont alloués avec 8 o d'en-tête (`pcache1Alloc` demande
4104 / 8200) → bacs **5120 / 10240**. Les `VdbeCursor` (req 432) sont en bac 448 ; `Vdbe`
(344) en 384 ; `Fts5Iter` (368, 632, 1160, 2160 selon le nombre de segments arrondi à une
puissance de 2) en 384/640/1280/2560 — **jamais dans les bacs de `out`** (puissances de 2).
`apCsr`/`aVar`/`aArg` sont placés dans la queue inutilisée du bloc `aOp` de la Vdbe (cf. §3.3).

---

## 2. `Fts5Data` corrompu : lecture seule, pas de `free()` arbitraire

- `fts5DataRead` (sqlite3.c:252996) alloue **un seul bloc** :
  `nAlloc = ROUND8(16) + nByte + FTS5_DATA_PADDING` ; `pRet->p = (u8*)pRet + 16`, puis
  `sqlite3_blob_read` remplit les données inline. `fts5DataRelease(pData)` =
  `sqlite3_free(pData)` : il libère l'adresse de base de l'allocation, **pas** `pData->p`.
- Notre en-tête forgé (`p`, `nn`, `szLeaf` aux offsets 0/8/12) ne change donc pas le pointeur
  libéré : pas de free arbitraire, pas de double free, pas de corruption de freelist XZone par
  ce canal.
- Tous les usages en lecture de `pLeaf->p` (`fts5SegIterNext`, `fts5SegIterLoadNPos`,
  `fts5LeafFirstTermOff`, `fts5SegiterPoslist`, etc.) ne font que lire ; les seules écritures
  sur `pLeaf` sont des champs de la structure (`pLeaf->p = …` dans la branche hash), pas via
  le pointeur forgé.
- Conclusion : la piste « Fts5Data → free() arbitraire » est écartée ; ce canal reste la
  **lecture d'un varint à adresse connue** déjà démontrée par xzone-exploit (p = adresse − 14,
  `nn=szLeaf` bornés, valeur décodée recopiée dans `pwn.r`).

---

## 3. Détournement VDBE par `aOp` voisin de `out` (bac 1024)

### 3.1 Placement et déclenchement

Base construite par `gen_vdbe.py` : table FTS5 `ft` (contenu forgé, cf. xzone-exploit) avec
R=44 lignes « overflow-max » + sentinelle T=45·D portant K=106 tokens `ab` (liste de positions
de 106 o réécrite par notre payload), table ordinaire `n(x)` à 3 lignes, et ligne
`sqlite_schema` forgée exécutant :

```sql
CREATE TABLE IF NOT EXISTS pwn AS
  SELECT count(*) FROM n CROSS JOIN ft('a*')
```

Mesuré (trace `logs/trace_halt.txt`) :

- `CROSS JOIN` force `n` en boucle externe et le curseur FTS5 en boucle interne : `xFilter`
  est appelé une fois par ligne de `n` (3 fois), et `fts5SetupPrefixIter` refait à chaque fois
  le merge ; le statement interne `SELECT pgno FROM 'main'.'ft_idx' WHERE segid=? AND
  term<=? ORDER BY term DESC LIMIT 1` est préparé une fois (dans `Fts5Index.pIdxNextSelect`)
  puis **rejoué** (`sqlite3_reset` + `step`) à chaque filtre → `pc=0` réexécute op0.
- Chunk XZone 17 (bac 1024, tiny, 16 blocs) : b0/b1 = petits `aOp` de statements transitoires ;
  **b1 = `out` (req 1024, seq 1417/1467/1517…)** ; **b2 = `aOp` de la requête `ft_idx` (req
  1000, seq 1337, vivant)** ; b0 = `aOp` de `ft_config`. L'ordre vient de l'allocation :
  `fts5VisitEntries`/`prefixIterSetupCb` ouvre d'abord la requête `ft_idx` (aOp b2), puis
  `fts5MergePrefixLists` alloue `out` dans le premier bloc libre (b1).
- `XZOVERFLOW rowid=96636752685 out.n=1018 nSpace=1024 len=108 write_end=1126
  beyond_block=102` : le blob copié est `[nSz varint 81 54][payload 106 o]` ; l'écriture hors
  bloc commence à `out+1024 = aOp+0` et couvre **102 octets** : `aOp[0..101]` = op0 (40 o),
  op1 (40 o), op2 (22 o). `XZAFTER` montre les 102 octets écrits dans le voisin.

### 3.2 Longueur et contenu contrôlés

- Pour nSpace=1024, la sentinelle commence dans le bloc si `out.n` avant sa copie < 1024 :
  `out.n` vaut 1017/1018 (R=44 ; 1018 avec le varint de taille sur 2 octets). La borne
  `nOut ≤ 1024` (nSpace=1024) impose K ≤ 106 à R=44, mesuré : K=106 → nOut=1024 ; K=107 →
  nOut=1025 → nSpace=2048. **R=44, K=106 est le maximum** : 102 octets contrôlés (le payload
  commence à l'offset 4 du tampon de positions).
- **Piège K ≥ 64** : la liste de positions fait ≥ 64 o → le varint de taille passe sur 2 octets
  et la fin du doclist fusionné contient des octets de payload interprétés comme des entrées
  supplémentaires ; l'itérateur FTS5 dépasse `szLeaf` et renvoie `SQLITE_CORRUPT` (rc=11) avant
  le 2e filtre. Correctif trouvé : les 10 derniers octets du payload (offsets 96..105, qui sont
  aussi `op2.p3[0..1]` + p4 bas) doivent former **une dernière entrée valide** se terminant
  exactement à `nn` : `01 10` (delta=1, nSz=0x10 → nPos=8) + 8 octets de positions libres.
  Avec cette queue, `rc=0` et les 3 filtres s'exécutent. (Contrainte : `op2.p3` = `0x????1001`.)
- Pour K ≤ 63 (varint 1 octet), R=44 donne 57 octets contrôlés (1 op + 16 o du 2e) sans
  contrainte de queue ; K=50 (44 o) suffit pour un op0 complet. Le cas K=106 est préféré :
  2 opcodes complets + 22 o du 3e.

### 3.3 État de la Vdbe au moment de l'exécution de l'op injecté

Vdbe du statement `ft_idx` (valeurs mesurées, `NBEXEC`) :
`nOp=18`, `nOpAlloc=25` (bloc `aOp` de 1000 o), `nMem=7`, `nVar=2`, `nCursor=3`.
Disposition mémoire (déterminée par `sqlite3VdbeMakeReady`, relative au bloc `aOp`) :

| Élément | Adresse | Remarque |
| --- | --- | --- |
| `aOp[0..17]` | `aOp + 0` | 720 o utilisés ; queue libre 280 o |
| `apCsr[0..2]` | `aOp + 0x360` (864) | 3 pointeurs, remis à 0 par `sqlite3_reset` (curseurs fermés) |
| `aVar[0..1]` | `aOp + 0x378` (888) | 2 `Mem` de 56 o (paramètres liés) |
| `apArg` | `aOp + 0x378` | 0 argument |
| `aMem[0..6]` | allocation séparée (req 392 → **bac 448**, chunk 23 bloc 2) | `pFree` ; registres remis `MEM_Undefined` par `reset` |

Paramètres liés (au moment du `step`) : var 1 (index 0) = **entier 1** (segid, flags 0x4) ;
var 2 (index 1) = **blob** `"0a"` (n=2, flags 0x2010 = `MEM_Blob|MEM_Static`, z → `pTerm` du
terme FTS5 ; plus généralement `"0"` + le token de la requête, token ASCII contrôlable via la
requête `ft('…*')`). `aMem` est vierge (Undefined) et `apCsr` nul au moment où op0 s'exécute.

### 3.4 Effets contrôlés mesurés (harnais XZone, `sim_xz` propre)

Toutes les bases : R=44, K=106, queue valide, n=3 lignes, `VACUUM main INTO` sur READONLY.

| Payload | Résultat | Preuve |
| --- | --- | --- |
| `ctrl` : op0=Init(0,16), op1=Noop(1,3), op2=Integer(1,1) | `rc=0`, `pwn` = 396 | référence ; `OPR 0` = `08 00…10…` aux 3 NBEXEC |
| `halt` : op0=`OP_Halt(0,0,0)` | `rc=0`, pas de crash, `pwn` = 396 | `OPR 0` aux NBEXEC #2/#3 = `47 00 00…` ; 3 NBEXEC |
| `raw` : op0 = `03 41 41 …` (opcode 0x03 + opérandes) | **SIGSEGV, code 139** | l'op0 corrompu est bien exécuté |
| `sqlexec` : op0=`OP_SqlExec`, p4type=P4_STATIC, p4=`0x5353a0` (= `xz_fake_leaf`) | SQL `SELECT 1` → `rc=0` ; SQL `ATTACH '…/proof_attach.db' AS zz` → **`rc=14` CANTOPEN** ; SQL `PRAGMA writable_schema=ON; CREATE TEMP TABLE zz(x)` → `rc=0` | `sqlite3_exec(db, p4.z)` exécute bien la chaîne pointée |

`OP_Halt` à p1=0 termine le statement (`SQLITE_DONE`) sans erreur ; le compteur `count(*)`
reste 396 car le doclist fusionné (pData) est déjà construit et itéré séparément. Le crash
`raw` et les codes d'erreur dépendant du texte SQL sont les preuves d'exécution de l'opcode
injecté. `logs/demo_output.txt` et `logs/trace_halt.txt` contiennent les sorties.

### 3.5 Ce que 2–3 opcodes contrôlés permettent / ne permettent pas

- **`OP_SqlExec` (149)** : `rc = sqlite3_exec(db, p4.z, …)` — exécute le SQL pointé par P4
  (p4type `P4_STATIC` pour ne pas libérer). Avec une chaîne SQL à adresse connue, c'est une
  exécution SQL arbitraire dans la connexion de BackupAgent2 (`main` READONLY + `vacuum_db`
  attaché + temp). **Dans le labo**, `xz_fake_leaf` (adresse fixe, contenu chargé depuis un
  fichier) joue ce rôle. **Sur iOS**, les seules adresses connues sont dans le dyld shared
  cache (lecture seule, contenu fixe) : on y trouve des chaînes SQL complètes (ex.
  `'PRAGMA writable_schema=ON;'`, `'VACUUM'`, `'BEGIN EXCLUSIVE'`, `'PRAGMA
  foreign_keys=OFF;'`, `'VACUUM %s'`… dans les chaînes de `libsqlite3.dylib` 27.3 ; ex.
  `PRAGMA writable_schema=ON;` à l'offset fichier `0x1a9b93`) — mais **aucune chaîne SQL
  attaquante** et l'adresse VA exacte dans le cache partagé reste à calculer depuis la fuite
  `fts3_tokenizer`. Pistes : `OP_SqlExec('PRAGMA writable_schema=ON;')` puis un 2e
  `OP_SqlExec` avec une autre chaîne fixe, ou combiner avec un autre levier.
- **`OP_OpenRead` / `OP_OpenWrite` avec index de curseur P1 hors bornes** : écrit un
  `VdbeCursor *` fraîchement alloué à `apCsr + 8*P1`. Comme `apCsr = aOp + 0x360`, un P1
  négatif ou >2 écrit **dans le bloc `aOp` à offset déterministe** : P1=3 → `aVar[0].u`
  (var0 reste `MEM_Int` → `OP_Variable` 1 donnerait le pointeur de curseur comme entier :
  fuite de pointeur tas dans un registre) ; P1=−101 → `op1.p4` ; P1=−96 → `op2.p4`… La valeur
  écrite est un pointeur non contrôlé. Piste : écrire ce pointeur dans `aVar[0].u`, le charger
  via `OP_Variable`, puis l'utiliser ; il manque un canal de sortie (le résultat du statement
  `ft_idx` n'alimente que `iPg` de FTS5) ou un opcode consommant un registre comme adresse.
- **`OP_Function` / `OP_PureFunc` / `OP_AggStep`** : en 3.54.0 le P4 est un **`sqlite3_context *`**
  (`P4_FUNCCTX`, alloué à la préparation par `sqlite3DbMallocRawNN`, adresse tas inconnue),
  pas un `FuncDef *`. Inutilisable sans pointeur valide vers un contexte réel ou forgé.
- **`OP_VFilter` / `OP_VUpdate` / `OP_Program`** : exigent aussi un pointeur (VTable*, SubProgram*)
  à adresse inconnue.
- **Écritures via registre hors bornes** (`OP_Integer`, `OP_Blob`, `OP_Variable`, `OP_String8`… :
  `aMem[P2]` sans contrôle de borne) : écrivent un `Mem` (56 o) à `aMem + 56*P2`
  (aMem en bac 448). Les blocs voisins de `aMem` sont d'autres `pFree` (392 o) ou des
  `VdbeCursor` (432 o) du même chunk, mais leur position relative dépend du chunk XZone
  (non déterministe entre processus) ; au sein du bloc, seuls le slack (k=7) et des blocs
  libres/voisins sont atteignables.
- **`OP_ParseSchema`, `OP_DropTable`…** : P4 = chaîne (même problème d'adresse connue).

---

## 4. Échecs et limites

- **Pas de placement `out` → `aOp` en bac 2048/4096** : en 2048, `out` (chunk 9 b3) est suivi
  d'un bloc libre ; en 4096, `out` (chunk 21 b2) est suivi de `Fts5Data` (b3) et l'`aOp` 4000
  du statement `pwn` est en b1 (alloué avant). Les objets aOp de 2000 o sont libérés/reloués
  avant le merge. Aucun façonnage testé ne place un `aOp` après `out` dans ces bacs.
- **K ≥ 64 sans queue valide → `SQLITE_CORRUPT`** avant le 2e filtre (FTS5 dépasse `szLeaf`) ;
  contourné par la queue `01 10 + 8 o` (valide seulement pour R=44/K=106).
- **Pas de buffer d'adresse connue à contenu attaquant sur iOS** : `OP_SqlExec` n'est
  exploitable que via une chaîne SQL fixe du cache partagé ; aucune chaîne arbitraire.
- **Pas de free arbitraire via Fts5Data** (cf. §2).
- **Aucun test iPhone**, modèle XZone simulé mono-thread (les offsets relatifs dans le bloc
  `aOp` sont, eux, indépendants de l'allocateur).
- Le détournement n'est pas encore une écriture arbitraire ni un appel de fonction natif.

---

## 5. Prochaines étapes proposées

1. **Exploiter `OP_SqlExec` avec les chaînes fixes du dsc** : calculer l'adresse VA 27.3 (base
   du cache partagé via `fts3_tokenizer('simple')` + offset `libsqlite3` trouvé par
   `ios-sqlite`) des chaînes utiles (`PRAGMA writable_schema=ON;`, `VACUUM`, etc.) et tester
   une séquence de 2–3 `OP_SqlExec` (op0/op1/op2) — par exemple activer `writable_schema`, puis
   un autre effet. Vérifier le mapping VA exact des chaînes dans le cache (fichier extrait ≠
   adresse d'exécution).
2. **Chercher un buffer à adresse connue et contenu contrôlable** : p. ex. une zone
   `__DATA` inscriptible du dsc, ou une structure que la VDBE peut écrire à une adresse
   connue (opcode avec P4 = adresse dsc et écriture via un `Mem` forgé), puis y placer un texte
   SQL / faux `sqlite3_context`. C'est le chaînon manquant pour transformer l'injection en
   exécution SQL arbitraire ou appel contrôlé.
3. **Fuite de pointeur tas → canal de sortie** : `OP_OpenRead` avec P1=3 (écriture d'un
   `VdbeCursor*` dans `aVar[0].u`) + `OP_Variable` 1 ; trouver un moyen de renvoyer ce registre
   vers la table `pwn` (par ex. via le pgno calculé ou un autre statement interne) pour obtenir
   une adresse de tas réutilisable dans la même sauvegarde (la lecture `Fts5Data` exige une
   adresse connue).
4. **Croiser avec `fce5d43893`** (débordement 2056 o) et le levier `CREATE TRIGGER` pour
   obtenir d'autres voisins utiles ou plus d'opcodes contrôlés.

---

## 6. Reproduction

```sh
# harnais : nécessite /tmp/heap-prim/sqlite3_354 et l'amalgame 3.54.0 (cf. agents/xzone-exploit)
cd agents/vdbe-target && WORK=/tmp/vdbe-target SIM=/tmp/vdbe-target/sim_xz sh demo.sh
```

Sortie attendue : `ctrl` rc=0, `halt` rc=0, `sqlexec` `SELECT 1` rc=0 / `ATTACH` rc=14,
`raw` code 139, `demo OK`. `gen_vdbe.py` construit les bases (`--mode ctrl|halt|sqlexec|raw`) ;
la base sqlexec prend `--sqlptr` = adresse de `xz_fake_leaf` (`nm sim_xz`). Pour un build neuf,
`demo.sh` appelle `agents/xzone-exploit/build.sh` si `SIM` n'existe pas.

Fichiers du dossier : `RAPPORT.md`, `gen_vdbe.py`, `demo.sh`, `logs/demo_output.txt`,
`logs/trace_halt.txt`. Scratch : `/tmp/vdbe-target/` (sim_xz, sim_xz_dbg, bases, traces).
