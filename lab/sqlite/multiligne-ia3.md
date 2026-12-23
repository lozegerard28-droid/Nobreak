# Lignes falsifiées multiples sous VACUUM INTO — campagne IA 3

Date : 23/12/2026. Périmètre : `lab/sqlite/multiligne-ia3.py` + présent note.
Question : la technique de falsification de `sqlite_schema` (Test B, prouvé sur
appareil avec **une** ligne) permet-elle d'injecter **plusieurs** statements, et
quels types de statements le mécanisme exécute-t-il ?

**Statut : résolu en labo sur SQLite 3.54.0 (version exacte de iOS 27.3).**
Chaîne complète labo : ligne falsifiée → `VACUUM INTO` → **heap-buffer-overflow
ASan (CVE-2026-154739)** dans `sqlite3Fts5GetVarint32` via `fts5ExprNearIsMatch`,
dans `sqlite3RunVacuum`. Aucun appareil touché par cette campagne.

---

## 1. Recette de fabrication (validée)

1. Structure : `victim` + `junk` (4×3 800 o supprimés → freelist) + `log`.
2. Pour **chaque** ligne falsifiée : créer d'abord une **vue du même nom**.
3. `PRAGMA writable_schema=ON ;` INSERT dans `sqlite_schema` :
   `type='table'`, `rootpage` = numéro d'une **page btree vivante** (2, 3, 4…).
   - `rootpage NULL` → `database disk image is malformed` ;
   - page morte (freelist) → idem ;
   - la collision de rootpage avec une table existante (2=victim) est tolérée.
4. SQL falsifié au format `CREATE ... IF NOT EXISTS <nom_de_la_vue> ...`.

> Fichier de référence : `lab/tests/benign_smuggle.db` (recette d'origine,
> une ligne, vue `pwn` homonyme + `rootpage=2` — on la réplique).

## 2. Matrice des résultats (SQLite 3.54.0, `multiligne-ia3.py`)

| # | Statement falsifié | Résultat | Détail |
|---|---|---|---|
| E1 | 2× `CREATE TABLE … AS SELECT` | ✅ OK | **multi-lignes confirmé** : 42 **et** 43 matérialisés |
| E2 | `CREATE TRIGGER …` | ✅ OK | trigger défini **et tiré 2 fois pendant le VACUUM** (re-INSERT de victim → `log`=999×2) |
| E3 | requête FTS5 `NEAR(aa aa, 2147483600)` (payload `lab/sqlite-prim/repro_fts5.sql`, CVE-2026-154739) | ✅ OK **ASan HIT** | `heap-buffer-overflow READ size 1` : `sqlite3Fts5GetVarint32 ← fts5ExprNearIsMatch ← execSql ← sqlite3RunVacuum` |
| E4 | `ATTACH DATABASE …` | ❌ rejet | VACUUM en échec, fichier attaché jamais créé (non-CREATE au chargement schéma) |
| E5 | `UPDATE victim SET …` | ❌ rejet | idem |
| E6 | `CREATE VIRTUAL TABLE … USING fts5` (smugglé) | ❌ rejet | `'ft' is not a function` — **inutile** : la table FTS5 peut être créée normalement dans le payload |
| E7 | `writefile()` dans un SELECT smugglé | ❌ absent (biblio) | présent dans le **shell** de test seulement ; la `libsqlite3` d'iOS ne l'a pas (confirmé `lab/sqlite-prim/RAPPORT.md` : pas de `load_extension`, `eval`, `writefile`, `readfile`) |
| E8 | 1 ligne invalide parmi 3 | ⚠️ échec signalé (rc≠0) **mais fichier partiel laissé** | question ouverte : que fait `backupd` d'un fichier de compaction raté ? (fallback ORIGINAL ? à tester sur appareil avec payload délibérément invalide) |

Exécution : `python3 lab/sqlite/multiligne-ia3.py <sqlite3> [<sqlite3_asan>]`
(dernier run : E1–E3 OK, E4–E7 rejets attendus, E8 noté).

## 3. Chaîne complète — état

| Étape | Statut | Où |
|---|---|---|
| Payload falsifié exécuté par le VACUUM **du système** (root) pendant une sauvegarde | ✅ **prouvé sur appareil** | Test B, `VERDICT: EXECUTED` (13 Pro, 27.3) |
| Plusieurs statements + triggers comme effets de bord | ✅ prouvé en labo | E1, E2 ci-dessus |
| Le SQL smugglé déclenche la corruption mémoire FTS5 (CVE-2026-154739) | ✅ prouvé en labo (ASan, 3.54.0) | E3 ci-dessus |
| Même déclenchement **dans backupd/BackupAgent2 sur l'appareil** | ⏳ non testé | nécessite : payload NEAR sur l'appareil + **accord humain** (impact = crash/DoS possible du processus de sauvegarde, non destructif) |
| Exploitation (READ OOB → primitive d'écriture → code exécuté) | ⏳ recherche | `lab/exploit/fts5/` (7 OOB writes, `sim_overflow.py`) ; travailler à partir de là |

## 4. Repro (labo)

```sh
# SQLite 3.54.0 + FTS5 (amalgamation, sans root — /tmp est éphémère)
curl -sLO https://www.sqlite.org/2026/sqlite-amalgamation-3540000.zip
unzip sqlite-amalgamation-3540000.zip && cd sqlite-amalgamation-3540000
gcc -O2 -DSQLITE_ENABLE_FTS5 -o sqlite3 shell.c sqlite3.c -lpthread -ldl -lm
gcc -O1 -g -fsanitize=address -DSQLITE_ENABLE_FTS5 -o sqlite3_asan shell.c sqlite3.c -lpthread -ldl -lm
# puis :
python3 lab/sqlite/multiligne-ia3.py ./sqlite3 ./sqlite3_asan
```

## 5. Limites

- Labo = amalgamation **vanille** ; `libsqlite3` d'Apple (fork `aapl`) a les
  mêmes bugs FTS5 (corrigés upstream seulement le 16/12/2026 → absents de 27.3
  et 27.3.1, cf. `lab/sqlite-prim/RAPPORT.md`) mais diffère ailleurs.
- Les rejets E4–E7 sont constants en 3.54.0 vanilla ; à revérifier sur le dylib
  Apple si une primitive y est cachée.
- Aucune exploitation : OOB **READ** de 1 o en l'état ; le passage à l'écriture
  est le travail ouvert de `lab/exploit/fts5/`.
