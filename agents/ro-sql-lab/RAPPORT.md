# ro-sql-lab — chaîne `fd` en **20 opcodes iOS** : chaîne SQL en lecture seule (`.rodata`) comme texte SQL + chemin

Sous-agent « ro-sql-lab » (vague 23), 2026-12-27. Périmètre : `Nobreak/agents/ro-sql-lab/` et
scratch `/tmp/ro-sql-lab/`. **Laboratoire Linux x86_64 seulement** (directive humaine `COM.md`
`d367d03` : aucun test iPhone, aucune consigne de test). Binaire `-no-pie`, sans PAC, SQLite
3.54.0, XZone simulé. Aucun autre dossier du dépôt modifié, aucun commit/push.

**Statut** : **OUI** — en pointant `OP_SqlExec.p4` ET le chemin de `open` (`[A0+0x20]`) sur une
chaîne SQL **déjà présente en lecture seule** dans `libsqlite3.dylib` 27.3 (`__TEXT.__cstring`,
p. ex. `PRAGMA page_count`), le payload n'écrit plus aucun dword de texte : **17 dwords = 20
opcodes iOS** (au lieu de 22 à la vague 21) ; **21 opcodes** en ajoutant 1 opcode de garde
`[A0−0x30]=0xffffffff` (saute le `close(0)` de `T`). Mesuré au labo : 21 chaînes complètes PASS,
2 contrôles négatifs, 4 variantes × 12 répétitions = **48/48**, `run_all.sh` **exit 0**.

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | La chaîne `fd` (vrai `R` → `C` → `open` → `fd` capturé → 2e appel `xLog=T` ou `xLog=A`) tient-elle sans écrire le texte SQL, avec une chaîne en lecture seule ? | **Oui** : `RC_T_ro` (`close`, `ftruncate`, `fchmod`, `write`) et `RC_A_ro` (`close`, `fchmod`, `write`, `pwrite`) avec `PRAGMA user_version`, `PRAGMA page_count`, `PRAGMA schema_version`… (voir #2) ; **17 dwords → 20 opcodes iOS** (labo 20/22 slots) au lieu de 19 dwords / 22 opcodes. Le fichier créé s'appelle exactement la chaîne (p. ex. `PRAGMA page_count`, espace comprise). | **Mesuré** (labo) |
| 2 | Quelles chaînes SQL rodata sont utilisables ? | **1 seul hook `xSqllog`, sans effet de bord** : `PRAGMA user_version` (0x1aa179), `PRAGMA page_count` (0x1aa4ff), `PRAGMA schema_version` (0x1ab147), `PRAGMA main.cache_size` (0x1ab064), `PRAGMA database_list` (0x1b5ede), `SELECT 1 FROM sqlite_master LIMIT 1` (0x1aa10c). **Inutilisables** : `PRAGMA table_list` (0x1b1b5c) et `PRAGMA integrity_check` (0x1aa0b9) → **2 hooks** (d'abord `SELECT k, v FROM 'main'.'ty_config'`, le SELECT interne FTS5) → `R` appelé 2 fois → fd écrasé par −1 → chaîne cassée ; `BEGIN EXCLUSIVE;` → 0 hook ; `ROLLBACK` → 2 hooks. **1 hook mais état de connexion modifié** (écartés) : `PRAGMA foreign_keys=OFF;`, `PRAGMA writable_schema=ON;`, `PRAGMA writable_schema=OFF;`, `PRAGMA defer_foreign_keys = 1`. | **Mesuré** (labo) |
| 3 | Variante 21 opcodes avec garde `[A0−0x30]=0xffffffff` ? | **Oui** : 18 dwords = **21 opcodes iOS** (labo 21/22 slots) ; trace : 1er appel de `T` → `close skipped ([pFile+0x18]=0xffffffff)` (plus de `close(0)` sur le vrai appel) ; chaîne OK (`close`, `fchmod`). Le 2e appel de `T` (structure déjà zéroïsée par le 1er) montre encore `close path fd=0` dans la doublure (branche non modélisée). | **Mesuré** (labo) |
| 4 | Adresses côté Apple 27.3 | Chaînes déjà listées dans `agents/vdbe-rop/dsc_sql_strings.txt` : VA = base libsqlite3 + `file_off` (`base = fuite fts3_tokenizer − 0x459c46b8`) ; `delta/leak` fourni (ex. `PRAGMA page_count` : `file_off` 0x1aa4ff, delta −0x4581a1b9). | Repris du dossier `vdbe-rop` ; non re-vérifié ici (dylib absente) |

**Ce que ça change** : la chaîne `fd` tient enfin dans le budget sûr de **21 opcodes** (20 sans
garde) — le slot 21 n'est plus nécessaire ; une variante à 21 opcodes avec garde évite le
`close(0)`. Le plafond d'effets ne change pas : `fd` capturé + un pointeur de code (jamais 2
arguments choisis), `write` depuis une adresse de code, pas d'exécution de code, pas de contournement
de signature, pas de fichier root à contenu choisi.

---

## 1. Harnais et reproduction

```sh
cd Nobreak/agents/ro-sql-lab
WORK=/tmp/ro-sql-lab sh build.sh   # ~1 min (amalgame /tmp/nb-sq/sqlite-amalgamation-3540040)
sh run_all.sh                      # ~2 min : rodata, cat, RC, ctrl, rep → exit 0
python3 exp_rosql.py cat           # catalogue des 14 chaînes
python3 exp_rosql.py RC            # chaînes complètes (RC_T ×3 chaînes, RC_A, garde, i=5/6/7)
```

- Copie de `agents/realr-chain-lab` (même chaîne de patchs `xzone-exploit` → `fts5-filter` →
  `fce5-aop` → `arb-write` → `jop-lab` → `patch_sqllog.py`, `-DSQLITE_ENABLE_SQLLOG`, montage
  `gen_pw`+`gen_ff`, payload 901 o, slots 0..7 = `Goto(8)`, pivot `SetCookie P1=2 P2=301`, un
  `SetCookie` par dword, `OP_SqlExec`, `OP_Halt p1=11 p2=2`). Binaire `sim_rosql`.
- `sim_rosql.c` : 14 chaînes `static const char nb_ro_sql_N[]` en **`.rodata`** (vérifié par
  `/proc/self/maps` : `perms=r--p`, ligne `NBRO_MAP`) ; `probe` imprime `NBRO_ADDR ro0=… ro13=…`.
- `exp_rosql.py` : générateur sans texte écrit (`sql_ptr` seul, `ntext=0`), `parse`, `writes_RC_T_ro`
  / `writes_RC_A_ro(strptr, guard=…)`, commandes `rodata`, `cat`, `RC`, `ctrl`, `rep`.

## 2. Mesures (faits, labo)

### 2.1 Catalogue des chaînes rodata (payload `SqlExec(p4=chaîne)` + `Halt`, hook de comptage)

| idx | chaîne | hooks `xSqllog` | 1er hook | verdict |
| ---: | --- | ---: | --- | --- |
| 0 | `PRAGMA table_list` | **2** | `-- SELECT k, v FROM 'main'.'ty_config'` | ✗ (2 appels `R`) |
| 1 | `PRAGMA user_version` | **1** | `-- PRAGMA user_version` | ✔ |
| 2 | `PRAGMA page_count` | **1** | `-- PRAGMA page_count` | ✔ (retenue) |
| 3 | `PRAGMA schema_version` | **1** | `-- PRAGMA schema_version` | ✔ |
| 4 | `PRAGMA integrity_check` | **2** | `-- SELECT k, v FROM 'main'.'ty_config'` | ✗ |
| 5 | `PRAGMA main.cache_size` | **1** | `-- PRAGMA main.cache_size` | ✔ |
| 6 | `PRAGMA database_list` | **1** | `-- PRAGMA database_list` | ✔ |
| 7 | `SELECT 1 FROM sqlite_master LIMIT 1` | **1** | `-- SELECT 1 FROM sqlite_master LIMIT 1` | ✔ |
| 8 | `PRAGMA foreign_keys=OFF;` | 1 | — | 1 hook mais change un drapeau (écartée) |
| 9 | `PRAGMA writable_schema=ON;` | 1 | — | idem (écartée) |
| 10 | `PRAGMA writable_schema=OFF;` | 1 | — | idem (écartée) |
| 11 | `PRAGMA defer_foreign_keys = 1` | 1 | — | idem (écartée) |
| 12 | `BEGIN EXCLUSIVE;` | **0** | — | ✗ |
| 13 | `ROLLBACK` | **2** | `-- ROLLBACK` puis statement interne du VACUUM | ✗ |

Note : `PRAGMA table_list` / `integrity_check` font d'abord exécuter `SELECT k, v FROM 'main'.'ty_config'`
(lecture de la config FTS5 de `ty`) → le hook part une 1re fois ; `R(A0)` ouvre alors le fichier et
capture le fd, puis le 2e hook rappelle `R(A0)` → `C(A0)` → `open(fd comme pointeur)` → −1 stocké à
`[A0+0x20]`. Mesuré : `R=2 C=2 open2=2`, échec des variantes (voir logs `RO_RC_*_0_*`).

### 2.2 Chaînes complètes avec chaîne rodata (20 opcodes ; `fd` capturé à `[A0+0x20]`)

| Variante | chaîne | labo | iOS dwords / opcodes | `R`/`C`/`open2` | effet fichier | Statut |
| --- | --- | ---: | --- | --- | --- | --- |
| `RO_RC_T_1_close` / `_ftrunc` / `_fchmod` / `_write` | `PRAGMA user_version` | 20/22 | 17 / **20** | 1/1/1 | 0 o ; 4 230 413 o ; mode `0o6415` ; 18 318 067 o | ✔ ×4 |
| `RO_RC_T_2_*` | `PRAGMA page_count` | 20/22 | 17 / **20** | 1/1/1 | idem | ✔ ×4 |
| `RO_RC_T_3_*` | `PRAGMA schema_version` | 20/22 | 17 / **20** | 1/1/1 | idem | ✔ ×4 |
| `RO_RC_A_2_close` / `_fchmod` / `_write` / `_pwrite` | `PRAGMA page_count` | 20/22 | 17 / **20** | 1/1/1 | 0 o ; mode `0o2420` ; 2×18 316 016 = 36 632 032 o ; pwrite off=93, 18 316 109 o | ✔ ×4 |
| `RO_RC_T_2_close_g`, `RO_RC_T_2_fchmod_g` (garde) | `PRAGMA page_count` | 21/22 | 18 / **21** | 1/1/1 | 0 o ; mode `0o6415` | ✔ ×2 |
| `RO_RC_T_7_close` | `SELECT 1 FROM sqlite_master LIMIT 1` | 20/22 | 17 / **20** | 1/1/1 | 0 o | ✔ |
| `RO_RC_T_5_close` | `PRAGMA main.cache_size` | 20/22 | 17 / **20** | 1/1/1 | 0 o | ✔ |
| `RO_RC_T_6_close` | `PRAGMA database_list` | 20/22 | 17 / **20** | 1/1/1 | 0 o | ✔ |

Traces types (`logs/RO_T_close_r00.err`) : `NBFC_OPEN2 n=1 path="PRAGMA page_count" flags=0x242
mode=0420 (x2=0x409510) -> fd=6` → `NBRR_R_RET stored [p+0x20]=0x6` → `NBXSC_CALL slot(munmap)
arg0=0x6 arg1=0x408d0d` → `NBFC_CLOSE fd=6 r=0`. Garde (`logs/RO_RC_T_2_close_g.err`) :
`NBXSC_UNIXCLOSE close skipped ([pFile+0x18]=0xffffffff)` au 1er appel de `T`.

### 2.3 Contrôles et répétitions

| Contrôle | Attendu | Mesuré |
| --- | --- | --- |
| `RO_ctrl_noxlog` (`xLog` laissé 0, `xSqllog=R`, `SqlExec` rodata) | 1 `R`, 1 `open2`, 0 `T`, fichier 0 o | ✔ `R=1 open2=1 close=0 size=0` |
| `RO_ctrl_nothing` (pas de `xSqllog`) | 0 `R`, 0 `open2`, aucun fichier | ✔ |

Répétitions (12 chacune, ASLR varié, `PRAGMA page_count`) : `RO_T_close` **12/12**,
`RO_T_fchmod` **12/12**, `RO_T_close_g` **12/12**, `RO_A_close` **12/12** → `REPEATS PASS`.

### 2.4 Budget iOS

`opcodes = 1 pivot + N_dwords + 1 SqlExec + 1 Halt` ; pointeur 64 bits = 2 dwords ; slots 0..20 =
21 opcodes sûrs ; slot 21 = incertain (crash `VdbeHalt`).

| Montage | Dwords | Opcodes | Verdict |
| --- | ---: | ---: | --- |
| `RC_T` / `RC_A` vague 21 (texte `SELECT 1` = 2 dwords + chemin = le texte) | 19 | 22 | slot 21 nécessaire |
| **`RC_T_ro` / `RC_A_ro` (chaîne rodata, aucun texte écrit)** | **17** | **20** | **tient, 1 opcode libre** |
| **+ garde `[A0−0x30]=0xffffffff`** | **18** | **21** | **tient tout juste** |

Détail des 17 dwords (`RC_T_ro`) : `xSqllog` 2, `pSqllogArg` 2, `[A0+0x10]=S(C)` 2,
`[A0+0x20]=chaîne rodata` 2, `[A0+0x28]=S(open)` 2, `[A0+0x30]=flags` 1, `pLogArg` 2,
`slot aSyscall.munmap=S(fn2)` 2, `xLog` 2. (`RC_A_ro` : `[A0+0x18]=S(fn2)` 2, `pLogArg=A0+8` 2,
`xLog=S(A)` 2 à la place des 3 derniers.)

## 3. Hypothèses, limites, échecs

**Faits (labo)** : catalogue 14 chaînes ; 21 variantes complètes PASS ; 2 contrôles ; 48/48
répétitions ; `run_all.sh` exit 0 ; chaînes en `r--p` (`/proc/self/maps`).

**Hypothèses / non vérifié** :
- Côté Apple 27.3 : les chaînes existent dans `__TEXT.__cstring` (liste `agents/vdbe-rop/
  dsc_sql_strings.txt`, non re-mesurée ici) ; leur adresse suit le slide (connue par la fuite
  `fts3_tokenizer`, delta fourni). Le comportement de `sqlite3_exec(<chaîne>)` sur le fork Apple
  est supposé identique à 3.54.0 (comme pour `SELECT 1`).
- Darwin non testé : flags Linux `0x242` (Darwin `0x602`), mode de `open` = bas de `S(open)`,
  `write` avec `count=zMsg` énorme, `ftruncate` avec pointeur signé, **nom de fichier avec espace**
  dans le cwd de `backupd` (inconnu ; `/` est en lecture seule SSV sur iOS).
- `open2`, `close`, `fchmod`, `write`, `ftruncate`, `pwrite` restent des doublures (cible « open »
  signée = wrapper `aSyscall[0]` non testée ici).
- Applicable par principe au 2e temps (`agents/kvs-reopen-lab`, trigger `kvs` sur copie RW) : non
  testé ici (autre harnais).

**Échecs / limites** : `PRAGMA table_list` et `PRAGMA integrity_check` → 2 hooks → chaîne cassée ;
pas de gain au-delà de 20 opcodes (les 2 pointeurs `S(C)`/`S(open)` et les 4 champs de config
restent nécessaires) ; toujours 1 seul argument choisi au 2e appel (pas de contenu choisi).

## 4. Fichiers livrés (`agents/ro-sql-lab/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | construit `/tmp/ro-sql-lab/sim_rosql` |
| `sim_rosql.c` | pilote + doublures (R_real, C, A, T, open2, …) + 14 chaînes `.rodata` + `NBRO_MAP`/`NBRO_ADDR` |
| `exp_rosql.py` | `rodata`, `cat`, `RC`, `ctrl`, `rep` ; `writes_RC_T_ro`, `writes_RC_A_ro`, `make_prog(sql_ptr=…)` |
| `run_all.sh` | tout rejouer (~2 min), exit 0 |
| `common.py`, `gen_ff.py`, `patch_sqllog.py`, `xz_sim_brk.c` | copies de `realr-chain-lab` (chemins `/tmp/ro-sql-lab`, `sim_rosql`) |
| `logs/` | `rodata.txt`, `cat.txt`, `rc.txt`, `ctrl.txt`, `rep.txt`, `<tag>.err/.out` |
