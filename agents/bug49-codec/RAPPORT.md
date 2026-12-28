# bug49-codec — bug 49 (FTS3/FTS4 NEAR, `d829805113`) : langage du flux copié, encodeur de contenu et alignement ; ce que ça peut écrire dans un `VdbeOp`

Sous-agent « bug49-codec », vague 27, 2026-12-28. Périmètre : `Nobreak/agents/bug49-codec/`
et scratch `/tmp/bug49-codec/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : labo Linux x86_64 + statique).

Statut : **laboratoire Linux x86_64, SQLite 3.54.0 (amalgame officiel), ASan** ; le
placement XZone réel du tampon est hors périmètre (sous-agent `bug49-xzone`, même vague).
Rien n'est testé sur iPhone ; aucun exploit arm64e.

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Quel est le flux d'octets copié par le débordement bug 49 ? | Une **column-list** de `aTmp` (sortie de `fts3PoslistPhraseMerge`), copiée par `fts3ColumnlistCopy` dans `fts3PoslistMerge` (2e `fts3EvalNearTrim`). C'est une **suite de varints FTS3 canoniques de valeur ≥ 2** : jamais d'octet `0x00` ; `0x01` seulement comme dernier octet d'un varint multi-octets ; les varints d'un octet valent 2..127 ; 10 octets max. | **Modèle + binaire** |
| 2 | Pourquoi « pas de 0x00 » ? Y a-t-il des `0x01` ? | `sqlite3Fts3PutVarint` ne termine jamais un varint par `0x00` (la boucle s'arrête quand `vu==0`, le dernier octet vaut 1..127). Un `0x00` n'apparaît que pour un delta 0 (`putvarint(0)`) : il **termine** la column-list pour `fts3ColumnlistCopy` (troncature). Un `0x01` est un delta 1 (ou une fin de varint) : au début d'un varint, `fts3PoslistMerge` le lit comme `POS_COLUMN` (c'est le marqueur `01 07` du PoC amont). Deltas 0 et 1 naissent des **écritures refusées** par le garde du 12/06 (delta négatif refusé, `iPrev -= 2` à chaque refus) après une descente *wraparound* de position (varint 10 octets). Démontré : sauvegardes [100,95,96] → `66 00 00` ; [100,95,97] → `66 01 00`. | **Mesuré** (modèle) |
| 3 | Un modèle Python fidèle ? | Oui : `tools/model.py` (varints, `phrase_merge`, `poslist_merge` avec colcopies, `near_merge`) rejoue le PoC amont 2.2 **au bit près** : trim1 `written=333` (PM 330/331), trim2 PM 330/330, `colcopy (src=7, n=323, dst=332)`, sortie 656 o — identique aux traces `[T]/[P]/[N]/[M]/[C]/[E]` du binaire 3.54.0 instrumenté. | **Mesuré** |
| 4 | Peut-on choisir *tout* le flux copié ? | **Oui** pour toute suite de varints ≥ 2 (dans la limite ci-dessous). Construction `tools/encode.py` : `out1 = varint(v0) ‖ 01 ‖ varint(c) ‖ S`, `out2 = varint(v0) ‖ 03 ‖ varint(c) ‖ S` ; le merge fusionne la colonne 0 (= out2), voit `out1` passer en colonne c alors que `out2` est à END → `fts3ColumnlistCopy` copie **S** (après `01 varint(c)`) à `dst`. Validé : 500/500 suites aléatoires (modèle), cibles réelles jusqu'à 800 o, **binaire ASan** (mémoire + `VACUUM main INTO` READONLY). | **Mesuré** |
| 5 | Longueur et alignement ? | `nDoclist = 14 + lv0 + lc + |S|` ; requête `R = nDoclist + 11 = 25 + lv0 + lc + |S|` ; `dst = 3 + lv0 + 2·lc + |S|` (offset dans le tampon `aaOutput[0]`) ; débordement hors requête = `|S| + lc − 21` octets. `lv0 = len(varint(v0))` (1 ou 2), `lc = len(varint(c))` (1..). **Parité** : `dst−|S| ≡ 3+lv0 (mod 2)` → `v0=102` (1 o) place les cibles **paires**, `v0=150` (2 o) les **impaires**. `dst mod 8` réglable par `lv0/lc/|S|`. | **Mesuré** |
| 6 | Qu'atterrit-il dans le voisin ? | `S = remplissage(m) ‖ T` où **T est la cible** ; le voisin reçoit **T puis `0x00`** (le `*p++ = POS_END` final de `fts3PoslistMerge`) ; `m = U(R) − dst` (`U` = taille utilisable du bloc : ASan = multiple de 8 ; XZone/glibc = classe). `encode_target(T)` résout `m` (remplissage) et `v0` : longueurs 1..48 toutes placées ; validé ASan : T=`47` (m=24), T=`bd7f` (m=24), T=`01` (m=24, varint commencé dans le tampon), T=`41`×8 (m=21) — le 1er octet hors bornes est exactement `T[0]`. | **Mesuré** |
| 7 | Langage des T possibles ? | `tools/window.py` : pas de `0x00` ; T se termine par une fin de varint ; chaque varint ≤ 10 octets ; varint 1 octet ∈ [2,127] ; `0x01` permis seulement en fin de varint multi-octets, ou comme `T[0]` s'il termine un varint commencé dans le tampon (`… 81 ‖ 01`) ; `T[0]` peut être ≥ `0x80` (continuation). | **Mesuré** |
| 8 | Un programme `VdbeOp` complet (comme `fce5-aop`) est-il encodable ? | **Non, sauf `Noop`/`Explain`.** Un slot entier écrit = 40 octets **tous non nuls** ; or tout opcode autre que `Noop`/`Explain` lit `p1/p2/p3` (≥ `0x01010101`) ou `p5`/`p4` comme index/pointeur → hors bornes (crash). `Halt` : `p1≠0` → branche d'erreur → `p5` (≥0x0101) → `azType[p5−1]` hors bornes puis `p4.z` déréférencé (pointeur impossible : octets hauts nuls). Un slot `Noop` complet est encodable (`BD 7F 7F…`, p4type=0x7F positif → pas libéré) mais ne fait rien, et un programme tout-Noop sort du tableau `aOp` sans `Halt` encodable. | **Statique + modèle** |
| 9 | Alors quoi pour le VDBE ? | **Swap d'opcode par préfixe** (1–2 octets) : T=`[op][p4type]` remplace le début de la slot, `0x00` tombe sur `p5` bas (p5=0 si `p5` d'origine=0), `p1..p4` **d'origine conservés**. `|T|=1` : opcode 2..127 (126 opcodes Apple, ex. `Halt=72`, `SetCookie=102`, `ResultRow=86`, `Integer=73`, `Copy=82`, `Column=96`, `Concat=112`, `Goto=9`) + `p4type=0` ; `|T|=2` : opcodes ≥128 (ex. `SqlExec=150`, `Noop=189`, `Explain=190`). Ex. : slot 0 = `OP_Init` (p1=0, p2=…, p5=0) → T=`48` (Halt Apple, p1=0) = arrêt propre du statement (`rc=0`, 0 ligne) ; c'est le seul « power move » générique démontrable sans le programme voisin. Les autres swaps (ex. réécrire en `SetCookie`/`ResultRow`) dépendent des opérandes déjà présents dans la slot atteinte → **placement (`bug49-xzone`)**. | **Statique** |
| 10 | Verdict | Contenu = **suite libre de varints ≥ 2** (même famille que `fce5d43893`, autre fonction, autre marqueur) + suffixe `0x00` ; encodeur et placements validés en ASan. Pour le VDBE : **pas** de programme complet utile ; au mieux un **swap d'opcode 1–2 octets** sur la slot voisine (valeur réelle = programme écrasé, à déterminer par `bug49-xzone`). | — |

---

## 1. Méthode et reconstruction

- Amalgame officiel 3.54.0 (`/tmp/nb-sq/sqlite-amalgamation-3540000`, source id `be8d059e…`,
  9/10/2026) ; options proches d'Apple (`FTS3/4/5, FTS3_TOKENIZER, RTREE, DBSTAT, MATH,
  COLUMN_METADATA, PERCENTILE, PREUPDATE_HOOK, STMT_SCANSTATUS, BYTECODE_VTAB, NORMALIZE,
  CARRAY, DQS=3, MAX_PAGE_SIZE=65536, THREADSAFE=0`, `-O1 -g`).
- `build.sh` → `/tmp/bug49-codec/` : `sqlite3_trace_asan` (traces + ASan) et `sqlite3_plain`
  (sans ASan, pour construire les bases). `tools/patch_trace.py` ajoute les traces `[T]`
  (doclist), `[P]` (sortie de `fts3PoslistPhraseMerge`), `[N]` (aiguillage nearMerge), `[M]`
  (boucle de `fts3PoslistMerge`), `[C]` (la **vraie** `fts3ColumnlistCopy`), `[E]`
  (`fts3EvalNearTrim`).
- `tools/genroot.py` : racine forgée (`varint(0)+2+"aa"+varint(len d1)+d1 …`), SQL mémoire
  et SQL « VACUUM smuggled » (`mkvac22` de `bug49-273`).
- `tools/model.py` : simulateur fidèle (voir §0 ligne 3). `tools/check_model.py` compare au
  binaire. `tools/synth.py` / `tools/encode.py` : construction du flux choisi.
  `tools/window.py` : langage des fenêtres. `tools/vdbe_slots.py` : table des préfixes
  `VdbeOp` + opcodes Apple (`agents/blueprint-root/out/apple_ops.tsv`).
- Rejeu : `sh run_all.sh` → **exit 0, « ALL OK »**, 14 vérifications (`logs/run_all.txt`).

---

## 2. Faits mesurés (modèle + binaire 3.54.0 ASan)

### 2.1 Le flux copié : varints ≥ 2

- `fts3ColumnlistCopy(&p, &p1)` (dans la boucle de `fts3PoslistMerge`, branche `iCol1<iCol2`)
  copie les octets de `aTmp` à partir du début de la column-list jusqu'au terminateur
  (`0x00` ou `0x01` non précédé d'une continuation), sans le copier.
- `aTmp` est la sortie de `fts3PoslistPhraseMerge` : suite de `sqlite3Fts3PutVarint` de deltas
  (`fts3PutDeltaVarint`, garde : écrit seulement si `iVal - *piPrev >= 0`).
- `sqlite3Fts3PutVarint` : groupes de 7 bits poids faible d'abord, tous les octets sauf le
  dernier ont `0x80` ; le dernier est `(vu & 0x7f)` avec `vu != 0` → **1..0x7f** (jamais 0x00).
  Un varint d'un octet vaut donc 1..127 ; valeur 1 (`0x01`) = `POS_COLUMN` pour le parseur ;
  valeur 0 (`0x00`) impossible en fin de varint canonique ; valeur 0 = `putvarint(0)` = `0x00`.
- Deltas 0 et 1 : le garde du 12/06 (`85afd8e291`) refuse les deltas **négatifs** sans mettre à
  jour `iPrev` ; dans `fts3PoslistPhraseMerge`, chaque sauvegarde fait `iPrev -= 2`. Après une
  descente *wraparound* (position d'entrée qui recule de D ≥ 3 via un delta 10 octets
  `2^64−D+2`), les sauvegardes intermédiaires sont refusées et la suivante peut écrire
  `delta 0` (`0x00`) ou `delta 1` (`0x01`). Vérifié dans le modèle :
  sauvegardes `[100, 95(refusée), 96]` → `66 00 00` ; `[100, 95(refusée), 97]` → `66 01 00`.
  C'est exactement le mécanisme du PoC amont : `out1` = `94 01 07 07 07` puis `01 07` (col 7)
  puis 323 o (`0x07`…) ; `out2` = `94 01 07 07 07 03 07 …` (colonne 0, pas de marqueur).
- Rôle de `0x00` : dans `fts3ColumnlistCopy`, c'est le terminateur (la boucle s'arrête avant
  lui) ; dans `fts3PoslistMerge`, `iCol=0x7fffffff` (END). Un `0x00` émis au milieu d'une
  liste la **tronque**. `0x01` joue le rôle de `POS_COLUMN` (début d'une nouvelle colonne).

### 2.2 Reproduction exacte du PoC amont (modèle = binaire)

| Grandeur | Binaire (traces) | `model.py` |
| --- | --- | --- |
| nDoclist A / B | 343 / 346 | 343 / 346 |
| trim 1 : PM 330 + 331 → `written` | 333 | 333 |
| trim 2 : PM1 / PM2 | 330 / 330 (331 / 331 avec term.) | 330 / 330 |
| merge trim 2 : itérations | col 0 (out=330), col 7 vs END (off1=5, off2=330) | idem |
| `colcopy` | `n=323 src=aTmp+7 dst=buf+333` | `(7, 323, 332)` depuis pList = buf+1 |
| sortie totale | 656 o | 656 o |

### 2.3 Encodeur : flux choisi S, cible T

Construction (`tools/encode.py`) :
- **A** (terme « aa », doclist `01 ‖ deltas ‖ 00`) : positions `T1 = v0−2`, `Td = T1−10`
  (descente), `T2 = T1−7`, `T3 = T1−3`, `T4 = T1+c−5`, puis `T5…` avec
  `T_{k+1} = T_k + u_k − 2` pour chaque valeur varint `u_k` de S.
- **B** (terme « bb ») : `[T1−10, T1−5, T1+1, T1+5]` + `[T−5, T+5]` pour chaque `T` de `T5…`.
- Résultat : `out1 = varint(v0) ‖ 01 ‖ varint(c) ‖ S` ; `out2 = varint(v0) ‖ 03 ‖ varint(c) ‖ S` ;
  `trim1` laisse B intact (`B_t == B`) ; `trim2` : colonne 0 fusionnée = `out2` (car
  `pos(V0) ⊂ pos(out2)`), puis `iCol1=c < iCol2=END` → en-tête `01 varint(c)` + copie de S.
- Vérifié : **500/500** suites aléatoires de 1..40 valeurs (2..127, 2..2000, 2..2^40) dans le
  modèle ; cibles jusqu'à 800 o ; valeurs varint jusqu'à 2^62 (au-delà, la somme des positions
  dépasse 2^63 et la construction B casse : limite de la construction, pas du bug).
- Géométrie : `nDoclist = 14 + lv0 + lc + |S|`, `R = 25 + lv0 + lc + |S|`,
  `|out2| = lv0 + 1 + lc + |S|`, `dst = 1 + |out2| + 1 + lc = 3 + lv0 + 2·lc + |S|`
  (`lv0 = len(varint(v0))`, `lc = len(varint(c))`). Débordement hors requête `R` :
  `|S| + lc − 21` octets ; le tampon fait `R` octets demandés (`nDoclist + 11`).
- Binaire ASan (mémoire), exemples : S=`41`×40 → `colcopy n=40`, `dst−pList = 45` (= `dst−1`),
  `WRITE of size 40`, 1er octet hors bornes = `S[26]` (ASan arrondit `R` à 8).
  En non-ASan (glibc) : `double free or corruption (out)`, rc=134.

### 2.4 Fenêtre : ce qui atterrit dans le voisin

Le voisin reçoit `T = S[m:]` **suivi de `0x00`** (le `*p++ = POS_END` écrit après la boucle de
`fts3PoslistMerge`), avec `m = U(R) − dst`, `U` = taille utilisable du bloc alloué pour la
requête `R` (ASan : multiple de 8 ; XZone/glibc : classe).

- **Parité** : `m + m' = U − dst + m = U − (dst−|S|) − |T|` ; `U` pair ⇒ `|T| ≡ dst−|S| (mod 2)`.
  `dst−|S| = 3 + lv0 + 2·lc` : `v0=102` (lv0=1) → **cibles paires** ; `v0=150` (lv0=2) →
  **cibles impaires**. `encode_target(T)` essaie les deux.
- **Langage** (`tools/window.py`) : T valide ⇔ pas de `0x00` ; se termine par la fin d'un
  varint ; chaque varint ≤ 10 octets ; varint d'un octet ∈ [2,127] (un `0x01` seul interdit,
  sauf comme `T[0]` terminant un varint commencé dans le tampon : remplissage `… 81 ‖ 01`) ;
  `T[0]` peut être une continuation (≥0x80). Cas testés : `47` ✓, `bd7f` ✓, `01` ✓ (partiel),
  `410141` ✗, `00` ✗, `81`×9+`01` ✓ (10 o), `81`×10+`01` ✗ (>10 o), `4181` ✗ (fin mid-varint).
- **Placements validés en ASan** (`binary_check.py --target`) :

| Cible T | |T| | v0 | m | S | nDoclist | R | `dst` | `colcopy` | 1er octet hors bornes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `47` | 1 | 150 | 24 | 25 | 42 | 53 | 32 | n=25 | `S[24]` = `47` |
| `bd7f` | 2 | 102 | 24 | 26 | 42 | 53 | 32 | n=26 | `S[24]` = `bd` |
| `01` | 1 | 150 | 24 | 25 (`41`×23 `81` `01`) | 42 | 53 | 32 | n=25 | `S[24]` = `01` |
| `41`×8 | 8 | 102 | 21 | 29 | 45 | 56 | 35 | n=29 | `S[21]` = `41` |

  Toutes longueurs 1..48 (aléatoires, varints 1 octet) trouvent un placement `(m, v0)` dans le
  modèle ; cible mixte multi-octets (`81 01 41 41 41 ff 7f 02 02 02 02`) OK (m=23, v0=150).
- **Chemin chaîne** : même résultat via `file:db?mode=ro` + `PRAGMA trusted_schema=ON;
  VACUUM main INTO 'out.db'` sur base à ligne `sqlite_schema` forgée (pile `execSql` ←
  `sqlite3RunVacuum`) — validé pour T=`47` (`logs/bin_vac_47.txt`).
- **Alignement mod 40** : le voisin (s'il est un `aOp`) commence à sa slot 0 ; T commence à
  l'octet 0 du voisin, donc les champs visés sont choisis par la longueur/contenu de T ; `dst
  mod 8` est réglable (`lv0, lc, |S|`). Les 21 o « perdus » dans le tampon (`dst − m` ≈ 21 +
  arrondi) sont absorbés par le remplissage de `encode_target`.

### 2.5 VdbeOp : ce qui est encodable

`struct VdbeOp` 3.54.0 avec `STMT_SCANSTATUS` = 40 o : `u8 opcode; i8 p4type; u16 p5; i32 p1;
i32 p2; i32 p3; u64 p4; u64 nExec; u64 nCycle` (même disposition dans `agents/fce5-aop`).
Numérotation **Apple 27.3** (`agents/blueprint-root/out/apple_ops.tsv`, 192 entrées) :
`Init=8, Goto=9, Halt=72, Integer=73, String=75, Null=77, Blob=79, Move=81, Copy=82,
ResultRow=86, Column=96, SetCookie=102, Add=107, Concat=112, Close=124, Insert=130,
SqlExec=150, Noop=189, Explain=190, Abortable=191`.

**(a) Slot complète (|T| = 40) — impossible sauf Noop/Explain.**
- 40 octets tous non nuls ⇒ pour tout opcode autres que `Noop`/`Explain` (le `default:` du
  switch, qui ignore tous les champs), `p1/p2/p3/p4/p5` sont lus : `p1..p3 ≥ 0x01010101`
  (16,8 M) → `aMem[p1]`, `aOp[p2−1]`, `apCsr[p1]`… hors bornes ; `p4` = 8 octets non nuls (un
  pointeur valide a ses octets hauts nuls) ; `p5` (2 octets non nuls) ≥ 0x0101 → indices de
  bits/drapeaux faux.
- `OP_Halt` : `p1≠0` ⇒ `p->rc≠0` ⇒ branche d'erreur ; `p4type≠0` ⇒ pas la 1re branche ;
  `p5≥0x0101` ⇒ `azType[p5−1]` (table de 4 pointeurs) lu hors bornes, puis `p4.z`
  déréférencé ⇒ crash (non contrôlable). Pas de « Halt propre » en slot complète.
- `Noop` (Apple 189 = `0xBD`, continuation) et `Explain` (190 = `0xBE`) : slot complète
  encodable, ex. `BD 7F` + 38×`7F` (p4type=0x7F > −7 ⇒ `vdbeFreeOpArray` ne libère pas ;
  attention : p4type ∈ 0xF0..0xF9 = −16..−7 déclencherait `freeP4`). Utilité nulle en soi :
  un programme entièrement Noop sort du tableau `aOp` (`for(pOp=&aOp[pc];; pOp++)`) sans
  Halt encodable → memoire suivante. Un programme mixte n'est pas possible (cf. ci-dessus).

**(b) Préfixe (|T| = 1..8) — swap d'opcode.** Écriture = T sur les octets `0..|T|−1`, `0x00`
sur l'octet `|T|`, octets d'origine à partir de `|T|+1` :

| |T| | octets modifiés | effet |
| --- | --- | --- |
| 1 | opcode = T[0], p4type = 0x00 | **opcode 2..127** (126 opcodes Apple ; + `0x01`/AutoCommit si T[0] termine un varint commencé dans le tampon), `p4type=NOTUSED` (0), `p5/p1/p2/p3/p4` **d'origine** |
| 2 | opcode, p4type | opcodes **≥ 128** (T[0] continuation, ex. `BD 7F` = Noop, `96 7F` = SqlExec=150, `91 7F` = Insert) ; `0x00` sur `p5` bas → `p5 = p5_haut_origine × 256` (0 si p5 d'origine = 0) ; `p1..p4` d'origine |
| 3 | opcode, p4type, p5 bas ; `0x00` sur p5 haut | p5 = T[2] (1..127), `p1..p4` d'origine |
| 4 | + p5 complet ; `0x00` sur p1 bas | `p1 = p1_origine & 0xFFFFFF00` |
| 5..7 | + octets de p1 | p1 = octets de T (non nuls) puis `0x00` puis reste de p1 d'origine |
| 8 | + p1 complet ; `0x00` sur p2 bas | p2 tronqué |
| 39/40 | tout / tout+`0x00` après | cf. (a) |

- Conséquence pratique : le bug 49 ne donne **pas** le programme complet de `fce5-aop` ; il
  donne un **swap d'opcode** sur la slot où commence le voisin (typiquement la slot 0 d'un
  `aOp`, ou une slot alignée par le placement). Ce que le swap permet dépend des opérandes
  déjà dans la slot : ex. slot 0 = `OP_Init` (p1=0, p2=adresse, p3=0, p5=0, p4=…) → T=`48`
  (`Halt` Apple, p1=0) ⇒ arrêt propre du statement (`rc=0`, 0 ligne) ; T=`08`/`09` etc.
  Autres candidats 1 octet : `SetCookie=102` (si p1 = index de base valide et p3 = registre),
  `ResultRow=86` (si p1 = registre et p2 = nb colonnes : émet une ligne de plus), `Copy=82`,
  `Concat=112` (p1,p2,p3 registres), `Eq=54`, `If=16`, `Return=69`… — tous **conditionnels**
  au programme voisin, que `bug49-xzone` doit établir.

---

## 3. Hypothèses, limites, échecs

**Hypothèses (non vérifiées)**
- `U(R)` (classe du bloc) sous XZone / libmalloc réel : non modélisé ici ; `encode_target(T, U)`
  prend `U` en paramètre. ASan = `round8(R)` ; glibc ≈ 8/16 ; XZone = bacs de `allocator-273`
  (à fournir par `bug49-xzone`).
- Les octets de S autres que le débordement (remplissage dans le tampon) et le `0x00` final
  ne gênent pas l'exécution restante au-delà de l'écrasement : non testé hors ASan avec
  voisin réel (sous-agent `bug49-xzone`). En non-ASan le binaire labo s'arrête sur
  `double free or corruption (out)` (rc=134) pour S=`41`×40.
- Le comportement arm64e/PAC de `VdbeOp` en slot voisine : non testé (pas de binaire Apple
  exécutable ici) ; la disposition 40 o est supposée identique (compile option
  `STMT_SCANSTATUS` présente dans `libsqlite3` 27.3).

**Limites**
- Construction B : valeurs unitaires jusqu'à 2^62 ; la somme cumulée des valeurs doit rester
  < 2^63 − T4 (au-delà : positions négatives, `build_positions` ne trie plus correctement B ;
  échec constaté pour 10 varints dont un à 2^63−1). Toute la plage « exploitable » (petits
  octets de programme, petits entiers) est couverte.
- Une seule column-list copiée (un seul marqueur `01 c`) ; pas de scénario à plusieurs copies.
- Modèle x86_64/3.54.0 : pas de 3.55.0 (même code pour ce bug), pas de 3.53.0 (garde absente =
  inerte, cf. `bug49-273`), pas de 27.3 exécuté.

**Échecs / pièges rencontrés**
- Trace `[C]` d'abord posée par erreur dans `fts3PoslistCopy` (bloc identique) : corrigée
  (ancre `while( 0xFE …)`).
- Parité : avec `v0=102` seul, aucune cible impaire n'a de point fixe `m = U−dst` (cycle
  m=21↔28) — résolu par `v0=150` (varint 2 o, `dst−|S|` impair).
- 10-byte varint à valeur ≥ 2^62 : `encode_stream` échoue (limite ci-dessus).

---

## 4. Reproduction et fichiers

```sh
cd Nobreak/agents/bug49-codec
sh build.sh            # /tmp/bug49-codec : sqlite3_trace_asan + sqlite3_plain (3.54.0)
sh run_all.sh          # exit 0 (« ALL OK », 14 vérifications) -> logs/run_all.txt
python3 tools/binary_check.py 47 --target          # T=0x47 au debut du voisin (ASan)
python3 tools/binary_check.py bd7f --target
python3 tools/binary_check.py 47 --target --vacuum # chemin VACUUM main INTO READONLY
python3 tools/encode.py ; python3 tools/window.py ; python3 tools/vdbe_slots.py
```

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | binaires 3.54.0 instrumentés (`sqlite3_trace_asan`, `sqlite3_plain`) dans `/tmp/bug49-codec` |
| `run_all.sh` | rejeu complet (exit 0, 14 vérifs) |
| `tools/patch_trace.py` | instrumentation `[T]/[P]/[N]/[M]/[C]/[E]` de 3.54.0 |
| `tools/model.py` | simulateur fidèle (varints, phrase_merge, poslist_merge, near_merge) |
| `tools/synth.py`, `tools/encode.py` | construction du flux choisi + encodeur de cible `encode_target(T, U)` |
| `tools/window.py` | langage des fenêtres T + vérification du flux |
| `tools/genroot.py`, `tools/check_model.py`, `tools/analyze_stock.py` | racine forgée, comparaison modèle/binaire, structure du PoC amont |
| `tools/binary_check.py` | exécution ASan et vérifications (mémoire ou `--vacuum`, `--target`) |
| `tools/vdbe_slots.py` | table des préfixes `VdbeOp` + opcodes Apple accessibles |
| `logs/run_all.txt` | sortie du rejeu ; `logs/bin_*.txt` (ASan), `logs/check_model.txt`, `logs/window.txt`, `logs/fuzz.txt`, `logs/targets_model.txt`, `logs/vdbe_slots.txt`, `logs/delta01.txt` |

Non versionné (`/tmp/bug49-codec/`) : binaires, amalgame, bases et SQL générés.
