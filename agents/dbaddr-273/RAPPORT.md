# dbaddr-273 — `aVar[0].db` sur 27.3 : lectures seules (`+0x88`, `+0x158`, `+0x338`), zone zéro lisible `pModule+0x310` ; limite d'encodage de la trame Issue 4

Sous-agent « dbaddr-273 », vague 32, 2026-01-01. Périmètre : `Nobreak/agents/dbaddr-273/` et
scratch `/tmp/dbaddr-273/`. Aucun autre fichier du dépôt modifié, aucun commit/push,
**aucun test iPhone** (directive humaine `COM.md` `d367d03` : statique 27.3 + labo Linux seulement).

Statut : analyse statique du vrai `libsqlite3.dylib` arm64e 27.3 (24C69 ; identique octet pour
octet en 27.3.1 24C101, sha256 `9e269802…`, base `0x19e790000`) + laboratoire Linux x86_64,
SQLite 3.54.0, XZone simulé, harnais dérivé d'`issue4-gen` (`sim_db`). Rien n'est exécuté sur
iPhone.

---

## 0. Réponse courte

| # | Question | Réponse | Statut |
| --- | --- | --- | --- |
| 1 | Quels champs de `Mem.db` (= `aVar[0].db`) sont lus/écrits par un programme forgé minimal (OP_Integer 73, OP_ResultRow 86, OP_Halt 72 sur Apple) ? | **Trois lectures, aucune écriture.** (a) `sqlite3VdbeMemSetStr` (`0x19e793110`), appelé par `bind_blob` du 2ᵉ paramètre (`term<=?`) depuis `fts5SegIterSeekInit` : `ldrsw x24,[x22,#0x88]` = `db->aLimit[SQLITE_LIMIT_LENGTH]` ; si la limite vaut 0 (zone zéro), la branche `SQLITE_TOOBIG` lit `db->pParse` (`+0x158`) et rend 18 si `pParse==0` (aucun store). (b) `releaseMemArray` dans `sqlite3VdbeClearObject` (`0x19e8067a4/7a8`) : `db = aVar[0].db` puis `ldr x8,[x22,#0x338]` = `db->pnBytesFreed` (Apple) ; `aVar[1].db` n'est pas relu (le `db` est chargé une fois). (c) `sqlite3_bind_int64` (param 1, `aVar[0]` forgé `MEM_Int`) et `sqlite3VdbeMemRelease` ne lisent **pas** `Mem.db` quand `flags` n'a pas `0x9000` et `szMalloc==0`. Le `db` du Vdbe (`Vdbe+0`, vrai `sqlite3*`) est distinct : les écritures `db+0x2b0`/`[0x78..0x80]` du prologue et d'OP_Halt visent le **vrai** db, pas le faux. | **Fait** (statique 27.3 + labo) |
| 2 | Une page en **lecture seule** suffit-elle ? | **OUI.** Labo `sim_db` : la page du faux db (0x600000000000) mappée `PROT_READ` seule (zéro, mode `ro` ; ou `aLimit=0x7fffffff` puis `mprotect(PROT_READ)`, mode `robig`) donne `VACUUM rc=0`, `NBOP` `Integer(72)` puis `ResultRow(85)`, `pwn` = 3 lignes. Aucune écriture dans la page (sinon SIGSEGV). Contrôles : `PROT_NONE` → SIGSEGV au **premier** accès `0x600000000088` (`[db+0x88]`, `aLimit`) ; `pnBytesFreed` non nul (`nz`) → rc=0, compteur intact. | **Mesuré** (labo) |
| 3 | Existe-t-il une adresse statique lisible et zéro sur 27.3 ? | **OUI, 5 zones** de ≥ 0x340 octets nuls dans l'image du dylib 27.3 (lecture seule) : **principal `A0 = 0x1e4154c08 = pModule + 0x310`** (`__AUTH_CONST`, plage nulle de 0x2dd0 o, `A0+0x340` dans le segment) ; secondaires `0x19e948750` (`__TEXT`, +0x1b8750), `0x1e0d45948` (`__DATA_CONST`), `0x1eba97f98` (`__DATA`), `0x1ef3ab298` (`__AUTH`). Pour toutes : `qword(+0x88)=qword(+0x158)=qword(+0x338)=0`. Adresse runtime : **`A0 = pModule_fuit + 0x310`** (le slide du dsc est stable par boot). | **Fait** (statique, 82 vérifs) |
| 4 | Le slide est-il connu au moment de la sauvegarde ? | Oui en 2 temps (même boot) : sauvegarde 1 = `dyn-read` (1 varint par VACUUM ; `pModule` = `&fts5Mod` à `0x1e41548f8 + slide`), sauvegarde 2 = payload avec `A0 = pModule + 0x310`. Voir `agents/dyn-read/RAPPORT.md`. | Fait antérieur + calcul |
| 5 | **Piège nouveau : la trame Issue 4 peut-elle écrire `A0` ?** | **NON en l'état.** Le flux `S` de `fts5PoslistOffsetsCallback` est une suite de varints émis `putvarint(iRead+2−iWrite)` avec `iRead ∈ C ⊆ [0, nCol−1]` : chaque varint décodé vaut au plus `nCol+1` (≈2001 ; FTS5 3.54 refuse déjà 2000 colonnes). Or `A0 = 0x1_8..`/`0x1_E4…` a des octets ≥ 0x80 (`A0` nu = `08 4C 15 E4 01 00 00 00`) : `0xE4` suivi de `0x01` se lit comme un varint de valeur 12801 (> 2001). Les octets ≥ 0x90 ne peuvent apparaître que comme 9ᵉ octet d'un varint négatif précédé de 8 × `0xFF`. Le modèle `issue4-gen` exige d'ailleurs déjà tous les octets du pointeur `< 0x80` (`tail_bytes`). **L'adresse mémoire est donc trouvée, mais pas encore encodable dans la trame actuelle (nCol=128).** | **Fait** (calcul + modèle) |
| 6 | Verdict | Le verrou « **adresse lisible** » est levé au plan mémoire : il suffit d'une adresse lisible (lecture seule), `A0 = pModule + 0x310`, avec `aLimit=0`, `pParse=0`, `pnBytesFreed=0`. Le verrou restant est celui de **l'encodage des octets ≥ 0x80** dans la trame Issue 4 (ou un autre chemin d'écriture sans cette contrainte). Pas d'exécution de code, pas de contournement de signature, rien de testé sur iPhone. | — |

---

## 1. Méthode

- Statique : `/tmp/nb/ios/libsqlite3.dylib` (sha256 vérifié), capstone 5.0.7 + LIEF 1.0.0
  (`/tmp/nb-ios-venv`), outils `agents/vdbe-layout-273/tools/vdbe_scan.py` et
  `agents/ios-sqlite/tools/disasm_libsqlite.py`.
- Labo : amalgame 3.54.0 (`/tmp/nb-sq/sqlite-amalgamation-3540000`), mêmes patchs qu'`issue4-gen`
  (`patch_trace.py`, `patch_sim_xz.py`, `patch_xz_extra.py`, `dbg_patch.py`), XZone simulé,
  `-DNDEBUG -no-pie`. Driver `tools/sim_db.c` (copie adaptée de `sim_i4.c`) : mêmes entrées que
  BackupAgent2 (`sqlite3_open_v2(READONLY)` + `VACUUM main INTO`), avec 5 modes pour la page du
  faux db : `rw`, `ro`, `robig`, `none`, `nz`.
- Rejeu : `sh run_all.sh` → **exit 0** ; `logs/run_all.txt` : **82 « ok » statiques + 27 « ok »
  labo, 0 FAIL** (`logs/check_static.txt`, `logs/check_lab.txt`, `logs/addr_candidates.txt`,
  `logs/p0_*_sim.txt`).

Fichiers : `RAPPORT.md`, `build.sh`, `run_all.sh`, `dbg_patch.py`,
`tools/{sim_db.c, check_static.py, check_lab.py, model.py, gen.py, framing.py, xz_sim.c,
xz_sim.h, patch_trace.py, patch_sim_xz.py, patch_xz_extra.py}`, `logs/`.

---

## 2. Faits statiques (Apple 27.3, adresses dans `libsqlite3.dylib`)

### 2.1 `Mem.db` (Mem 64 o, `db` à `+0x18`) : 3 lectures, 0 écriture

Rappel de la géométrie de la vague 31 : `Mem` = 64 o ; `flags +0x14`, `db +0x18`,
`szMalloc +0x20`, `zMalloc +0x28`, `xDel +0x30`.

1. **`bind_blob` du 2ᵉ paramètre (`term<=?`)** : `sqlite3_bind_blob` `0x19e7f2774` →
   `bindText` `0x19e7e369c` → `sqlite3VdbeMemSetStr` `0x19e793110`.
   - `0x19e793134: ldr x22,[x19,#0x18]` (Mem.db) ; `0x19e79313c: ldrsw x24,[x22,#0x88]`
     (`db->aLimit[SQLITE_LIMIT_LENGTH]`, même offset qu'en vanilla 3.54).
   - `0x19e793164: cmp x21,x24` ; si `nByte > aLimit` (ici `aLimit=0`, `nByte=8`) :
     `0x19e793410..` (`flags & 0x9000` → non pour `aVar[1]` flags=0), `strh #1` (MEM_Null),
     `0x19e793428: ldr x8,[x19,#0x18]` puis `0x19e793430: ldr x8,[x8,#0x158]` (**`db->pParse`**),
     `0x19e793434: mov w0,#0x12` (SQLITE_TOOBIG), `0x19e793438: cbz x8,#0x19e7934b4` → si
     `pParse==0` retour 18 sans store (les stores `[x8,#0x18]`/`[x8,#0x34]` à `0x19e79343c/448`
     ne sont pas exécutés).
   - Vérifié par script : **unique** accès via `x22` (db) dans toute la fonction = la lecture
     `[x22,#0x88]` ; aucune écriture via `x22`.
   - Note : `fts5SegIterSeekInit` ignore le code retour de `sqlite3_bind_blob` (le terme devient
     NULL) ; le `step` suivant exécute quand même le bloc `aOp` forgé (mesuré au labo dans tous
     les modes qui ne crashent pas).
2. **`sqlite3_bind_int64` (1er paramètre, `aVar[0]` forgé `{u.i=1, flags=MEM_Int}`)** :
   `0x19e7e6480: ldr x8,[x19,#0x80]` (aVar), `0x19e7e6488: ldrh w8,[x0,#0x14]`,
   `0x19e7e6490: tst w8,#0x9000`, `b.eq 0x19e7e64d0` → `str x20,[x0]` (u.i), `strh #4` (flags).
   Aucune lecture de `[x0,#0x18]` (Mem.db).
3. **`sqlite3VdbeMemRelease` `0x19e845920`** (appelé par `vdbeUnbind` avant chaque bind) :
   `flags & 0x9000` → helper seulement si dynamique ; sinon `szMalloc` (`+0x20`) : `cbz` saute
   `ldr x0,[x19,#0x18]` (db). Avec `flags=MEM_Int/0` et `szMalloc=0`, `Mem.db` n'est pas lu.
4. **Finalisation : `sqlite3VdbeClearObject` `0x19e806648`**, bloc `aVar` :
   - `0x19e80678c: ldr x21,[x19,#0x80]` (aVar) ; `0x19e806794: ldr w8,[x19,#0x20]` (nVar) ;
   - **`0x19e8067a4: ldr x22,[x21,#0x18]`** (`db = aVar[0].db`, chargé **une seule fois**) ;
     **`0x19e8067a8: ldr x8,[x22,#0x338]`** (`db->pnBytesFreed`) ; `0x19e8067ac: cbnz x8,…` ;
   - si `pnBytesFreed==0` : boucle `0x19e8067f8..` (flags `& 0x9000` → `sqlite3VdbeMemRelease` ;
     `szMalloc` → `sqlite3DbNNFreeNN(x22, zMalloc)`) ; nos deux `aVar` ont `flags` sans `0x9000`
     et `szMalloc=0` → rien d'autre n'est lu ;
   - vérifié : **unique** accès via `x22` dans tout le bloc = `ldr x8,[x22,#0x338]` ; les seuls
     stores du bloc visent `[x21,#0x14]` (flags) et `[x21,#0x20]` (szMalloc), jamais `[x22]`.
5. **Vrai `db` ≠ `aVar[0].db`** : dans `VdbeExec`, `x20 = [Vdbe+0]` = `p->db` (le vrai `sqlite3*`).
   C'est lui qui reçoit `str wzr,[x20,#0x2b0]` (prologue), `stp x8,x9,[x20,#0x78]` (OP_Halt), etc.
   Les handlers Integer (`0x19e7c1cc0`) et ResultRow (`0x19e7c9490`) ne lisent jamais `Mem.db`
   (ResultRow lit `db+0x67` `mallocFailed` et `db+0x6e` `mTrace`, le vrai db). Le faux db n'est
   donc utile qu'aux 3 lectures ci-dessus (toutes par `Mem.db`).

### 2.2 Adresses candidates (zones nulles ≥ 0x340 o, lisibles, dans l'image 27.3)

Scan des segments du dylib 27.3 (fichier) : plages de zéros ≥ 0x340 o alignées 8 dans un segment.
`logs/addr_candidates.txt` :

| Adresse (non slidée) | Segment | Plage nulle | `d_pmod` | `d_base` | `+0x88`/`+0x158`/`+0x338` |
| --- | --- | ---: | ---: | ---: | --- |
| **`0x1e4154c08`** | `__AUTH_CONST` | 0x2dd0 | **+0x310** | +0x459c4c08 | 0 / 0 / 0 |
| `0x19e948750` | `__TEXT` | 0x38b0 | −0x4580c1a8 | +0x1b8750 | 0 / 0 / 0 |
| `0x1e0d45948` | `__DATA_CONST` | 0x2198 | −0x340efb0 | +0x425b5948 | 0 / 0 / 0 |
| `0x1eba97f98` | `__DATA` | 0x3e68 | +0x79436a0 | +0x4d307f98 | 0 / 0 / 0 |
| `0x1ef3ab298` | `__AUTH` | 0x37e8 | +0xb2569a0 | +0x50c1b298 | 0 / 0 / 0 |

- Candidat principal : `A0 = 0x1e4154c08` = **`pModule (0x1e41548f8) + 0x310`**, dans
  `__AUTH_CONST` (`0x1e41539d8..0x1e41579d8`) ; `A0+0x340 = 0x1e4154f48` reste dans le segment ;
  0x340 octets nuls dans le fichier ; `pModule` est dans le même segment.
- Adresse runtime : `A0_runtime = pModule_fuit + 0x310` (ou `0x1e4154c08 + slide`, avec
  `slide = pModule_fuit − 0x1e41548f8`, stable par boot — cf. `agents/dyn-read`).
- LIEF ne signale aucune relocation dans la plage (0 relocation dans ce dylib extrait) ; des
  octets nuls ne peuvent pas être un emplacement de pointeur à rebaser.
- Lecture seule suffisante (cf. §3) : le dsc est mappé lecture/exécution, aucune écriture n'est
  tentée dans `A0`.

### 2.3 La contrainte d'encodage de la trame Issue 4 (piège)

Le flux `S` écrit par `fts5PoslistOffsetsCallback` est `putvarint(iRead + 2 − iWrite)` pour
`iRead ∈ C ⊆ [0, nCol−1]` (`C` = colonnes du colset de la requête `MATCH`). Donc chaque varint
décodé `v = w_k − w_{k−1} + 2` vérifie `2 − nCol ≤ v ≤ nCol + 1`. Conséquences sur les octets de
`S` (et donc des champs de la trame, dont `Mem.db`) :

- octets `0x00..0x7F` : varint 1 octet, OK ;
- octets `0x80..0x8F` : 1er octet d'un varint 2 octets (valeur ≤ 2047 avec `nCol≈2000`) ;
- octets `0x90..0xFE` : **impossibles** comme 1er octet (valeur > 12800) ou 2ᵉ octet (doit être
  `< 0x80`), sauf **9ᵉ octet** d'un varint 9 octets négatif (valeur `−H`, ex. `-28` →
  `ff ff ff ff ff ff ff ff e4`) ;
- `0xFF` : continuation des varints négatifs (ou 1er octet d'un 2-octets ≥ 0x1F80).

Or toute adresse du dsc 27.3 est dans `0x1_8000_0000..0x1_FFFF_FFFF` (octet 3 ≥ 0x80 ; souvent
`0x9E/0xE4/0xEB/0xF6`) et `A0` nu = `08 4C 15 E4 01 00 00 00` : `0xE4 0x01` se décode en 12801
(> 2001). Le modèle `issue4-gen` (`tools/model.py:tail_bytes`) impose d'ailleurs
`all(b < 0x80 for b in ptr)`. Donc :
- impossible d'écrire `A0` (ou les 4 autres candidats) dans la trame `nCol=128` actuelle ;
- la borne `nCol` : dans notre build 3.54.0, `CREATE VIRTUAL TABLE … fts5(2000 colonnes)` est
  refusé (« too many columns on ft ») ; maximum exact non déterminé ici (≤ 1999) ; le
  `SQLITE_MAX_COLUMN` par défaut est 2000 (source), la valeur compilée par Apple n'est pas
  vérifiée.

**Pistes ouvertes (non construites)** : (a) refaire la trame avec `nCol ≈ 2000` et viser une
adresse dont les octets sont encodables (par ex. plage `0x1_8000_0000..0x1_8FFF_FFFF` où l'octet 3
vaut `0x80..0x8F`, ex. `libsystem_malloc` à `0x180…`) : il faudrait y trouver une plage zéro lisible
et refaire la marche/le colset ; (b) écrire `aVar[0].db` par un autre débordement que l'Issue 4
(si un primitif accepte des octets bruts) ; (c) supprimer le besoin de `db` (impossible tel quel :
`releaseMemArray` lit toujours `[aVar[0].db+0x338]` dès que `aVar != 0 && nVar != 0`).

---

## 3. Faits mesurés au labo (3.54.0, XZone simulé, `sim_db`)

Base forgée : `int2` d'`issue4-gen` (128 colonnes, colset de 120, `S=2024`, `aVar[0] =
{u.i=1, flags=MEM_Int, db=0x600000000000, szMalloc=0}`, `aVar[1]` idem flags=0). Page du faux db :
`0x600000000000` (0x20000 o).

| Mode | Protection / contenu | Résultat |
| --- | --- | --- |
| `rw` | `PROT_READ|PROT_WRITE`, zéro | `VACUUM rc=0` ; `NBOP` slot0=`Integer(72,p1=2,p2=1)`, slot1=`ResultRow(85)` ; `pwn` = 3 lignes |
| `robig` | `aLimit[0] (+0x88) = 0x7fffffff`, puis `mprotect(PROT_READ)` (bind_blob réussit) | `VACUUM rc=0` ; `NBOP` 72/85 ; `pwn` = 3 lignes ; page `prot=1` |
| `ro` | `PROT_READ`, zéro (`aLimit=0` → branche TOOBIG, lecture `pParse +0x158`) | `VACUUM rc=0` ; `NBOP` 72/85 ; `pwn` = 3 lignes ; page `prot=1` |
| `none` | `PROT_NONE` | `SIMSEGV sig=11 addr=0x600000000088` (premier accès : `[db+0x88]`, `aLimit`) ; rc=139 |
| `nz` | RW, qword `+0x320` (vanilla `pnBytesFreed`) = `&nb_counter` | `VACUUM rc=0` ; `NBOP` 72/85 ; `pwn` = 3 ; `nz_counter=0` (aucune écriture) |

- **`ro` et `robig` réussissent** : le faux db n'a besoin que d'être **lisible** ; aucune écriture
  n'est faite dans la page (une écriture aurait donné SIGSEGV). C'était l'hypothèse à vérifier :
  confirmée.
- `none` montre que `Mem.db` est bien déréférencé dès le `bind_blob` (offset vanilla `+0x88`,
  identique à l'offset Apple `+0x88`), avant même les opcodes forgés (la sortie stdout est perdue
  par `_exit` dans le gestionnaire de crash ; la pile montre `sqlite3VdbeMemSetStr ← bindText ←
  sqlite3_bind_blob ← fts5SegIterSeekInit`).
- Dans `ro` (limite 0), `bind_blob` rend 18 (TOOBIG) et met `aVar[1]` à NULL ; le pas suivant
  exécute quand même le programme forgé (comme dans tous les modes sans crash).
- La lecture `[aVar[0].db+0x338]` à la finalisation est prouvée par le désassemblage Apple
  (§2.1-4) ; le labo `nz` ne la rend pas visible (avec `szMalloc=0`, un `pnBytesFreed` non nul ne
  fait rien). Le contrôle « `db=0` » n'a pas pu être fabriqué : le modèle refuse `fake_db=0`
  (la marche des varints change) ; `none` (adresse non mappée) le remplace et crashe à `+0x88`.

---

## 4. Faits / hypothèses / échecs / limites

**Faits (statique 27.3)**
- `Mem.db` n'est lu qu'à : `+0x88` (`aLimit[0]`, `MemSetStr` via `bind_blob`), `+0x158`
  (`pParse`, branche TOOBIG seulement), `+0x338` (`pnBytesFreed`, `releaseMemArray` de
  `aVar[0].db`). Aucune écriture via `Mem.db`.
- `bind_int64` et `MemRelease` ne lisent pas `Mem.db` pour `flags=MEM_Int`/0 et `szMalloc=0`.
- 5 zones nulles ≥ 0x340 o dans le dylib 27.3 ; `A0 = 0x1e4154c08 = pModule + 0x310` ; les
  offsets lus (+0x88, +0x158, +0x338) y sont nuls et dans le segment.
- Contrainte d'encodage de la trame Issue 4 (`v ≤ nCol+1`, `nCol` FTS5 ≤ ~1999 dans 3.54) :
  `A0` (`08 4C 15 E4 01 …`) n'est pas encodable ; `nCol=128` exige des octets < 0x80.

**Faits (labo 3.54.0, XZone simulé)**
- Page `PROT_READ` seule : succès complet (`ro`, `robig`) → lecture seule suffit, pas d'écriture.
- `PROT_NONE` : SIGSEGV à `fake+0x88` ; `pnBytesFreed` non nul : aucun effet visible.

**Hypothèses (non vérifiées)**
- Les accès Apple `+0x88`/`+0x158`/`+0x338` sont bien ceux exécutés sur le chemin réel de
  BackupAgent2 (déduits du désassemblage ; le labo est vanilla 3.54 avec `+0x320` et `pParse`
  à `0x160`).
- La valeur de `nCol` maximale acceptée par le FTS5 d'Apple (probablement 2000 par défaut) et
  l'absence de limite propre à Apple.
- L'absence de fixups dyld dans la plage `A0` (LIEF ne voit pas de `dyld_chained_fixups` pour ce
  dylib extrait ; des octets nuls ne sont pas des pointeurs à rebaser).

**Échecs / pièges**
- Confusion initiale : croire que `aVar[0].db` devait être inscriptible parce que `VdbeExec` écrit
  `db+0x2b0` etc. Faux : ces écritures visent `Vdbe.db` (le vrai `sqlite3*`) ; `aVar[0].db` n'est
  qu'un `Mem.db`.
- `fake_db=0` impossible à générer dans le modèle `issue4-gen` ; contrôle remplacé par `none`.
- Le candidat `A0` (et les 4 autres) échoue au test d'encodage des octets ≥ 0x80 : découvert en
  fin de mission, non contourné.

**Limites**
- Pas de test iPhone (`d367d03`) ; pas de source Apple ; géométrie XZone réelle non mesurée.
- La trame `nCol=128` ne peut pas écrire `A0` ; aucune trame `nCol≈2000` ni recherche de plage
  zéro dans un dylib de `0x1_8000_0000..0x1_8FFF_FFFF` n'a été faite ici.
- La lecture `[db+0x338]` n'est prouvée qu'en statique (pas de contrôle labo dédié).
- `nz` ne prouve rien sur le chemin `pnBytesFreed != 0` avec `szMalloc != 0` (non construit).

---

## 5. Reproduction

```sh
cd Nobreak/agents/dbaddr-273
sh run_all.sh        # build + 82 vérifs statiques 27.3 + 27 vérifs labo, exit 0
# logs : logs/run_all.txt, logs/check_static.txt, logs/check_lab.txt,
#        logs/addr_candidates.txt, logs/p0_{rw,ro,robig,none,nz}_sim.txt
```

Dépendances : `/tmp/nb/ios/libsqlite3.dylib` (script `agents/ios-sqlite/extract_libsqlite3.sh`),
`/tmp/nb-ios-venv` (capstone 5.0.7 + LIEF 1.0.0), `/tmp/nb-sq/sqlite-amalgamation-{3540000,3550000}`
(`build.sh` les télécharge si absents). Si le venv ou le dylib manque, `run_all.sh` saute les
vérifications statiques et le signale dans `logs/run_all.txt`.
