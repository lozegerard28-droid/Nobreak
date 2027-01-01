# issue4-ncol — encodage de `Mem.db` dans la trame Issue 4 (vague 33)

Sous-agent de la vague 33. Aucun test iPhone (directive `d367d03`). Labo Linux
x86_64 + SQLite 3.53.0 patché (même génération que la source Apple 27.3) +
XZone simulé. Dossier : `agents/issue4-ncol/`.

## Question

La vague 32 avait trouvé `A0 = 0x1e4154c08 = pModule+0x310` (plage nulle en
lecture seule, `+0x88/+0x158/+0x338` nuls) et conclu que son encodage dans la
trame Issue 4 demandait `nCol >= 227`. Cette vague devait construire cette
trame et vérifier si `A0` peut être encodé et exécuté au labo.

## Faits vérifiés

1. **Correction du varint (la « correction » de la vague 32 était fausse).**
   Les vraies fonctions FTS5 de SQLite 3.53.0 (`sqlite3Fts5GetVarint32`,
   `sqlite3Fts5GetVarint64`, `sqlite3Fts5PutVarint`, `tools/varint_probe.c`)
   donnent : `E4 01` = **12801** (2 octets), `81 64` = 228, `putvarint(228)`
   = `81 64`, `putvarint(12801)` = `E4 01`. Le varint `E4 01` ne vaut donc pas
   228. `logs/varint_probe.txt`.

2. **Limite de colonnes Apple.** Le dylib 27.3 (`sha256 9e269802…`, identique
   en 27.3.1) contient `MAX_COLUMN=2000`, `too many columns on %s`,
   `too many columns in %s`. En labo 3.53.0 (même défaut 2000) :
   `CREATE VIRTUAL TABLE ft USING fts5(<1993 colonnes>)` passe, 1994 est
   rejeté (« too many columns on ft »). Maximum utile : **1993 colonnes**.
   `logs/cols_1993.txt`, `logs/cols_1994.txt`.

3. **Modèle de trame (`tools/model.py`).** La trame S = 2048 o (P 1024 + T
   1024) d'Apple 27.3 est conservée (VdbeOp 40 o, opcodes 73/86/72, Mem 64 o,
   `apCsr[0..2]` = 0, `aVar[0]`/`aVar[1]` avec `.db` = adresse cible). Les
   8 octets de l'adresse doivent être une suite de varints canoniques.
   - `A0 = 0x1e4154c08` → octets `08 4c 15 e4 01 00 00 00` : le `E4 01`
     (delta 12801) impose `nCol >= 25679` (le reste de la marche monte
     jusqu'à l'offset 25587). Accepté par le modèle seulement à nCol=25679,
     rejeté à 160, 227, 1993, 12800, 25678. **Impossible avec le max 1993.**
   - Les 5 candidats zéro de `libsqlite3` trouvés en vague 32 demandent tous
     nCol > 1993 (min_ncol 25679, 30023205, 2777283, 1377155, 827641).
   - `nCol` 227/228/256/1993 ne change pas la trame de base (même S, a=4
     v0=133, max C 133).

4. **Nouveau candidat hors libsqlite3.** Scan des 10 dylibs extraits du cache
   partagé 27.3 (slide 0, nCol <= 1993) : `libsystem_kernel.dylib`, segment
   `__DATA_DIRTY` (zerofill), **`0x275268100`** ; octets
   `00 81 26 75 02 00 00 00` ; delta max 166 ; `min_ncol = 439` ;
   `C = 168` colonnes (max 438), `a=4`, `v0=93`, poslist 809 o, select 590 o.
   `nCol=438` rejeté, `nCol=439` construit. `libsqlite3.dylib` : aucune plage
   zéro encodable. `logs/scan_dsc.txt`, `logs/scan_libsqlite3.txt`,
   `logs/gen_pos.txt`.

5. **Labo à nCol=439 avec `0x275268100`** (`logs/pos_sim.txt`). Page zéro
   mappée `PROT_READ` à `0x275268100`, VACUUM READONLY INTO, XZone simulé :
   - trame construite, `aVar[0].db = aVar[1].db = 0x275268100` dans S ;
   - `pIdxSelect` : `aVar=aOp+0x380`, `apCsr=aOp+0x368`, `nOp=18`,
     `nOpAlloc=25`, `nMem=7`, `nVar=2`, `nCursor=3`, Mem 64, Op 40 ;
   - un seul `XZOVERFLOW` (1024 o, `src_head` = S[1024:1056]), `NBEXP=0`
     (deux `NBSEEK` `expmask=0`, `rc=100 val=2 iPg=1`) ;
   - **mais** le bloc de sortie (`out`, 1024 o) est placé APRÈS l'`aOp` du
     `pIdxSelect` : le bloc voisin à `out.p+1024` est un bloc neuf
     (`state=fresh`). Le débordement **rate l'aOp** : aucun `NBOP`, aucun
     programme forgé exécuté, `aVar[0].db` reste normal à la finalisation ;
   - `VACUUM` rc=0, aucun SIGSEGV, `pwn` = 3 lignes (résultat normal).

6. **Contrôle positif à nCol=168** (`fake_db=0x600000000000`, octets
   triviaux ; `logs/ctrl168_sim.txt`). Même labo : le voisin à `out.p+1024`
   est l'`aOp` vivant du `pIdxSelect` (`head` = S[1024:1056]), `NBOP n=1
   op=73 p1=2 p2=1 p4t=0` et `NBOP n=2 op=86 p1=1 p2=1 p4t=0`, `NBEXP=0`,
   finalisation avec `aVar[0].db=0x600000000000`, `VACUUM` rc=0,
   `pwn` = 3 lignes.

7. **Pourquoi le placement change avec nCol.** La liste libre de la classe
   1024 o (XZone simulé) reçoit les blocs dans un ordre différent quand le
   schéma grandit : à nCol <= 168, avant l'allocation de l'`aOp` du
   `pIdxSelect`, la pile libre est `[1,3,2]` (l'`aOp` prend 3, `out` prend 2,
   blocs voisins) ; à nCol=169..178 elle devient `[1,2,0]` (le débordement
   touche un autre bloc vivant à `bidx1`, pas l'`aOp` à `bidx2`) ; à partir de
   nCol=180, `out` prend un bloc neuf après l'`aOp`. Les traces
   `NB_LOG=1 NB_BT=1` montrent que les blocs de 1000 o sont des `aOp` VDBE
   (`growOpArray`) et le bloc de 1024 o un tampon FTS5
   (`sqlite3Fts5BufferSize` dans `ftS5IterSetOutputs_Col`).

8. **Contrôle 3.55.0** : le VACUUM de la base piégée à nCol=439 est rejeté
   (« fts5: corruption in table "ft" »). Scan statique : 54 vérifications
   `ok`, 0 `FAIL` (`tools/analyze.py`).

9. **Essais négatifs de placement** : nCol 439..1993 (échantillon 439, 450,
   470, 500, 550, 600, 650, 700, 750, 800, 850, 900, 1000, 1100, 1200, 1300,
   1400, 1500, 1600, 1700, 1800, 1900, 1993) : aucun `NBOP` ; ajout de
   tables factices de 1 à 700 colonnes ou de vues : aucun changement.

## Hypothèses

- Le placement dépend de l'état exact de l'allocateur (modèle XZone simplifié
  Linux) ; sur iOS réel, l'ordre pourrait différer, mais rien ne permet de
  l'affirmer ni de compter dessus.
- Le candidat `0x275268100` est une adresse du cache non glissée (slide 0) ;
  en réel, l'adresse vaut `0x275268100 + slide` (slide aléatoire par boot,
  multiple de 0x4000). Un échantillon de 12 slides montre 5 slides encore
  encodables à nCol=439, à revérifier slide par slide (et le slide est
  inconnu sans fuite).
- Le test `hit=True` à nCol=169..178 (débordement sur un autre aOp vivant)
  n'exécute pas le programme forgé et ne prouve rien pour l'exploit.

## Échecs / conclusions

- **Encodage de `A0` impossible** : il faudrait nCol >= 25679, or Apple
  plafonne à 1993 colonnes (MAX_COLUMN=2000). La piste « A0 via nCol >= 227 »
  de la vague 32 reposait sur un varint mal calculé (`E4 01` = 12801, pas
  228).
- **Candidat de remplacement `0x275268100`** : la trame et la poslist sont
  valides (nCol=439), le débordement a bien lieu avec la page `PROT_READ`,
  mais il **n'atteint pas l'`aOp`** dans le modèle dès que nCol >= 169
  (l'adjacence `out = aOp - 1024` n'est observée que pour nCol <= 168).
- Aucun autre candidat zéro encodable à nCol <= 168 n'a été trouvé dans les
  10 dylibs du cache disponibles (recherche limitée à ces 10 bibliothèques et
  au slide 0).

## Fichiers

- `tools/model.py`, `tools/gen.py`, `tools/analyze.py`, `tools/scan_zero.py`,
  `tools/sim_enc.c`, `tools/xz_sim.c`, `tools/xz_sim.h`,
  `tools/patch_ap.py`, `tools/varint_probe.c`, `build.sh`, `run_all.sh`
- `logs/varint_probe.txt`, `logs/cols_1993.txt`, `logs/cols_1994.txt`,
  `logs/zero_candidates_stats.txt`, `logs/gen_pos.txt`, `logs/pos_sim.txt`,
  `logs/gen_ctrl168.txt`, `logs/ctrl168_sim.txt`, `logs/scan_libsqlite3.txt`,
  `logs/scan_dsc.txt`, `logs/run_all.txt`
- Rejeu IA 1 : `WORK=/tmp/issue4-ncol /tmp/nb-ios-venv/bin/python
  tools/analyze.py` → 54 « ok », 0 « FAIL », `== ALL OK` (exit 0).
