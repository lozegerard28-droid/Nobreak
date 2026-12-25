# gen-apple-nums — générateur VdbeOp bi-numérotation (vanilla 3.54.0 / Apple 27.3), inventaire des encodeurs, round-trip et test labo

Sous-agent « gen-apple-nums », 2026-12-25. Périmètre : `Nobreak/agents/gen-apple-nums/` et scratch
`/tmp/gen-apple-nums/`. **Aucun autre fichier du dépôt modifié, aucun commit/push, aucun test
iPhone** (directive humaine `COM.md` `d367d03` : labo Linux x86_64 + statique seulement).

**Statut** : statique sur `libsqlite3.dylib` arm64e d'iOS 27.3 (24C69, sha256 `9e269802…`, base
image `0x19e790000`, venv `/tmp/nb-ios-venv/bin/python` capstone 5.0.7 + LIEF) + labo Linux
(SQLite 3.54.0, `-no-pie`, XZone simulé, harnais `agents/xlog-lab`). Les autres dossiers
`agents/` n'ont été que lus (dont `blueprint-root` pour recoupement) ; le dossier voisin
`agents/stage2lab/` (autre sous-agent en cours) n'a pas été touché.

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Inventaire des assembleurs / encodeurs VdbeOp existants | **16 fichiers** codent ou appellent un encodage VdbeOp : un seul encodeur partagé (`mkprog.py`, dupliqué à l'identique, **vanilla**), un seul générateur Apple (`blueprint-root/scripts/gen_stage2_static.py`, dict de 13 noms, Apple seul), 3 encodeurs maison à nombres bruts (vdbe-target, vdbe-rop ×3, vanilla implicite), 13 scripts qui appellent `mkprog.op` (vanilla). Détail : `out/encoders_inventory.md`. | **Fait** |
| 2 | Table complète des noms Apple 27.3 et table vanilla 3.54.0 | **Apple 192 noms** (0..191), **vanilla 191 noms** (0..190) ; `IfNotOpen` inséré à 25 (Apple seul), **142 noms** ont un index différent ; premier écart : 25 (vanilla `IfNoHope` vs Apple `IfNotOpen`). Handlers `VdbeExec` recalculés depuis la table de dispatch (0..186) ; recoupement `Goto` 0x19e7c5adc, `Halt` 0x19e7c2200, `SetCookie` 0x19e7c0a0c : **OK**. | **Fait** (`extract_ops.py`, `out/*.tsv`, `out/ops_diff.txt`) |
| 3 | Assembleur paramétré `--nums vanilla|apple` + validateur | **Livré** : `vdbeop.py` (`op(tbl,…)`, `make_payload`, `decode_payload`, `validate_payload`, `check_framing`, tables lues depuis `out/*.tsv`), `validate_payload.py` (CLI + `--selftest`). | **Fait** |
| 4 | Payload `xlog_gadget` (12 opcodes) en version Apple | **Généré et validé** : 901 o, framing transparent, 12 slots décodés via `azName` (11 `SetCookie` op=102 + `Halt` op=72 p1=11 p2=2, handler 0x19e7c0a0c / 0x19e7c2200), `apCsr` 0 ; sha256 `8bdc5cac…` (slide 0). **Identique octet pour octet** au `xlog_gadget.bin` de `blueprint-root` avec le même slide (`--slide 0xa4c0000` → sha `40cf01ae…`) ; idem `xlog_unixclose` et `xlog_direct`. | **Fait** (statique) |
| 5 | La version vanilla du nouvel outil fonctionne-t-elle au labo ? | **Oui, 2/2 runs** : harnais `xlog-lab` compilé dans `/tmp/gen-apple-nums`, payload 901 o à 20 opcodes (8 `Goto(8)` + 1 pivot `SetCookie(p2=301)` + 10 `SetCookie` + `Halt p1=11 p2=2`), `NBXLOG_GADGET n=1 fn=0x407958 arg=0x1122334455667788`, `NBXLOG_TARGET big x=0x1122334455667788 hits_big=1`. | **Fait** (labo) |
| 6 | La version Apple est-elle exécutée ? | **Non** : pas d'émulateur arm64e ; la preuve est le round-trip (décodage octet par octet via `azName` + handlers + framing), pas une exécution. | Limite |

---

## 1. Inventaire des assembleurs / encodeurs (résumé)

Tableau complet : [`out/encoders_inventory.md`](out/encoders_inventory.md). Points saillants :

- **`agents/fce5-aop/mkprog.py`** et sa copie identique **`agents/arb-write/mkprog.py`**
  (sha256 `c1ca0d9f…80d`) : dict `OP` de 44 noms en **numérotation vanilla** (`Halt` 71,
  `SetCookie` 101, `Blob` 78, `Move` 80, `Concat` 112, `Once` 57, `SqlExec` 149, `Noop` 188…),
  `op()`, `make_payload(size=901)` (slot i à 40*i, dernier slot partiel tronqué, `apCsr`
  864..887 forcé à 0), `simulate_filter`/`check_framing`.
- **`agents/blueprint-root/scripts/gen_stage2_static.py`** : seul générateur **Apple**, dict
  `APPLE_OP` de **13 noms seulement** (Goto 9, Once 15, Halt 72, Integer 73, Null 77, Blob 79,
  Move 81, ResultRow 86, SetCookie 102, Concat 112, OpenRead 114, String8 118, SqlExec 150),
  `VANILLA_OP` présent mais **non utilisé** pour encoder ; valeurs/plans codés en dur
  (`XLOG` 0x1edec2378, `T_UNIXCLOSE` 0x19e7eb618, `GADGET` 0x19e913078, `F_WRITE8` 0x19e803ff8,
  `A0_DEFAULT` 0x1eba98800, `MUNMAP_SLOT` 0x1ef3aacd0, `W_G/W_T/W_F8` placeholders) ; pas de
  sortie vanilla.
- **Encodeurs maison à nombres bruts (vanilla implicite)** : `agents/vdbe-target/gen_vdbe.py`
  (`OP_NOOP = 188`, débordement 102 o), `agents/vdbe-rop/{demo,experiments,experiments2}.py`
  (`op_()`, nombres bruts 79=`Variable`, 188=`Noop`, 85=`ResultRow`).
- **Scripts qui appellent `mkprog.op` (vanilla)** : `arb-write/{gen_dyn_fce5,exp_dyn,exp_pivot1024,exp_pivot8}.py`,
  `fce5-aop/exps.py`, `jop-firstfree/{exp_ff,exp_v3ff}.py`, `xlog-lab/exp_xlog.py`,
  `write80-lab/{gen_w80,exp_*}.py`, `exploit-gen/gen_stage2.py`, `jop-lab/{exp_shape,exp_call}.py`,
  `jop-step2/scripts/{exp_far_p2,plan_stage2}.py`. Constantes codées en dur : trampoline
  `Goto(8)`×8, pivot `SetCookie(p1=2,p2=301)` (1024) ou 1069 (4096), ordre des dwords,
  `Halt p1=11` (p2 = 0 sauf `gen_stage2_static.py`/`exploit-gen` : p2 = 2/0).
- **`gen_ff.py`** (`jop-firstfree/` et copie `xlog-lab/`) : ne contient pas de numéro d'opcode ;
  montage dynamique avec liste de patchs SQL `(offset, taille, expr)` (4/8 o) depuis la fuite
  `bytecode()`.
- Aucun encodeur VdbeOp dans `lab/`, `tests/`, `src/`.

---

## 2. Tables d'opcodes (faits, décodés dans le binaire Apple 27.3)

`extract_ops.py` (venv) lit la table `sqlite3OpcodeName` (`azName[]`, 8 o par entrée à
`0x1e0d43d78`, mot bas = `VA − 0x180000000`) et la table de dispatch de `VdbeExec`
(`cmp x16,#0xba`, offsets int32 à `0x19e7c9de4` depuis `0x19e7bf2a8`, entrées 0..186).
Sha256 du dylib vérifié (`9e269802…`). Sorties : `out/apple_ops.tsv` (idx, nom, idx vanilla),
`out/vanilla_ops.tsv`, `out/apple_handlers.tsv`, `out/ops_diff.txt`.

- Apple : **192** noms (0..191) ; vanilla 3.54.0 : **191** (0..190).
- **`IfNotOpen` = 25, présent seulement chez Apple** → décalage +1 pour la suite, plus des
  permutations locales : **142 noms** ont un index différent. Premier écart : 25
  (vanilla `IfNoHope` vs Apple `IfNotOpen`).
- Noms utilisés par les payloads :

| Nom | Apple 27.3 | vanilla 3.54.0 | Remarque |
| --- | ---: | ---: | --- |
| Goto | 9 | 9 | |
| Once | 15 | 15 | |
| HaltIfNull | 71 | 70 | |
| Halt | **72** | **71** | |
| Integer | 73 | 72 | |
| Null | 77 | 76 | |
| Blob | 79 | 78 | (vanilla 79 = `Variable`) |
| Move | 81 | 80 | |
| ResultRow | 86 | 85 | |
| SetCookie | **102** | **101** | (vanilla 101 = `ReadCookie`) |
| Concat | 112 | 112 | |
| OpenRead | 114 | 113 | |
| String8 | 118 | 118 | |
| SqlExec | 150 | 149 | |
| Noop | 189 | 188 | |

- Handlers `VdbeExec` (Apple, table de dispatch) : `Goto` 0x19e7c5adc, `Once` 0x19e7c1e8c,
  `Halt` 0x19e7c2200, `Integer` 0x19e7c1cc0, `Null` 0x19e7bfa00, `Blob` 0x19e7c2334,
  `Move` 0x19e7c1698, `ResultRow` 0x19e7c9490, `SetCookie` 0x19e7c0a0c (`sqlite3BtreeUpdateMeta`),
  `Concat` 0x19e7c0464, `OpenRead` 0x19e7c0084, `String8` 0x19e7c0ecc, `SqlExec` 0x19e7c05f0.
  Recoupement avec `blueprint-root` (`Goto`/`Halt`/`SetCookie`) : **OK**.
- **Piège** : les noms et les index ne coïncident pas entre les deux tables ; un payload Apple
  ne se vérifie pas avec `mkprog.OP`, il faut la table Apple (c'est ce que fait `vdbeop.py`).

---

## 3. Outil livré

| Fichier | Rôle |
| --- | --- |
| `vdbeop.py` | assembleur / décodeur / validateur paramétré. `load_table('apple'|'vanilla')`, `op(tbl, name, p1, p2, p3, p4type, p4, p5)`, `make_payload(ops, size=901)` (même sémantique que `mkprog` : slot i à 40*i, `apCsr` 864..887 = 0), `decode_payload`, `validate_payload(payload, tbl, expected=None)` (taille, `apCsr`, noms, champs attendus), `simulate_filter`/`check_framing`, `fmt_slot`. Tables lues dans `out/*.tsv` (aucune dépendance externe à l'exécution). |
| `extract_ops.py` | (re)génère les tables depuis le dylib Apple + l'amalgame 3.54.0 ; vérifie sha256 et handlers ; à lancer avec `/tmp/nb-ios-venv/bin/python`. |
| `gen_stage2.py` | générateur des 3 plans (`xlog_gadget` 12 opcodes, `xlog_unixclose` 19, `xlog_direct` 13) en `--nums apple|vanilla` ; options `--slide`, `--pivot`, `--T` (fenêtre brute pour le labo), `--trampoline N` (montage dynamique pc=4 : 8), `--sgadget/--st/--sf/--sfn/--arg/--arg0/--arg1`, `--emit DIR`, `--out FILE`. Chaque sortie est validée (round-trip via la table) + framing, et accompagnée d'un JSON (opcodes attendus, sha256, taille). |
| `validate_payload.py` | CLI de validation d'un `.bin` : `--nums apple|vanilla`, `--expect sidecar.json`, `--selftest` (génère `xlog_gadget` apple+vanilla, valide les deux, vérifie que les seuls octets différents sont les 12 octets d'opcode). |
| `lab_test.py` | compile `xlog-lab` dans `$WORK` (défaut `/tmp/gen-apple-nums`), sonde les adresses, construit le payload `xlog_gadget` **vanilla** à 20 opcodes avec `gen_stage2.py`, l'insère dans la base piégée (`gen_pw.build` + `gen_ff.build`) et lance `sim_xlog run`. |
| `run_all.sh` | enchaîne tout (tables → selftest → 3 plans × 2 numérotations → validations → test labo). |

Exemples :

```sh
cd Nobreak/agents/gen-apple-nums
python3 gen_stage2.py xlog_gadget --nums apple --emit out/payloads
python3 validate_payload.py out/payloads/xlog_gadget_apple.bin --nums apple \
        --expect out/payloads/xlog_gadget_apple.json
python3 gen_stage2.py xlog_gadget --nums vanilla --T 0x533578 --sgadget 0x4079ce \
        --sfn 0x407958 --arg 0x1122334455667788 --trampoline 8 --out /tmp/lab_xg.bin
sh run_all.sh          # ~2 min à froid (build sim_xlog), quelques secondes ensuite
```

---

## 4. Round-trip Apple (`xlog_gadget`, 12 opcodes)

Sortie de `validate_payload.py out/payloads/xlog_gadget_apple.bin --nums apple --expect …`
(`logs/validate_xlog_gadget_apple.out`) :

```text
slot  0: op=102 SetCookie p1=2 p2=301 p3=0x5423eced  handler=0x19e7c0a0c   (pivot : low32(T−36))
slot  1: op=102 SetCookie p1=2 p2=8   p3=0x88776655  handler=0x19e7c0a0c   [T+0x20] = arg low
slot  2: op=102 SetCookie p1=2 p2=9   p3=0x44332211  handler=0x19e7c0a0c   [T+0x24] = arg high
slot  3: op=102 SetCookie p1=2 p2=6   p3=0x18b67e1e  handler=0x19e7c0a0c   [T+0x18] = S(fn) low
slot  4: op=102 SetCookie p1=2 p2=7   p3=0x00001080  handler=0x19e7c0a0c   [T+0x1c] = S(fn) high
slot  5: op=102 SetCookie p1=2 p2=4   p3=0x00000000  handler=0x19e7c0a0c   [T+0x10] = 0
slot  6: op=102 SetCookie p1=2 p2=5   p3=0x00000000  handler=0x19e7c0a0c   [T+0x14] = 0
slot  7: op=102 SetCookie p1=2 p2=2   p3=0x7823eced  handler=0x19e7c0a0c   [T+0x08] = T low (pLogArg)
slot  8: op=102 SetCookie p1=2 p2=3   p3=0x01000000  handler=0x19e7c0a0c   [T+0x0c] = T high
slot  9: op=102 SetCookie p1=2 p2=0   p3=0x7830911e  handler=0x19e7c0a0c   [T+0x00] = S(gadget) low
slot 10: op=102 SetCookie p1=2 p2=1   p3=0x00002080  handler=0x19e7c0a0c   [T+0x04] = S(gadget) high
slot 11: op= 72 Halt      p1=11 p2=2 p3=0            handler=0x19e7c2200
slots 12..21 : remplissage zéro (jamais exécuté après Halt)
apCsr bytes 864..887 non-zero: 0 ; framing: True ; RESULT: VALID
```

- Taille **901 o**, framing transparent (`est=1`).
- sha256 (slide 0) :
  - `xlog_gadget_apple` `8bdc5cace0a5cf51633817f7ec37f885929109c9f6fbd20cce2adc0b9e8120be`
  - `xlog_gadget_vanilla` `5e44c630505d458283e1c04570c7a21300feb188a80ba96588dbea2efe5fbaf1`
  - selftest : **12 octets différents**, tous aux offsets 40*i (octets d'opcode), **0** ailleurs.
- **Recoupement avec `blueprint-root`** : avec `--slide 0xa4c0000` (slide de leur démo),
  `xlog_gadget_apple.bin` est **identique octet pour octet** à
  `agents/blueprint-root/out/payload_demo/xlog_gadget.bin` (sha `40cf01ae…`);
  `xlog_unixclose_apple.bin` et `xlog_direct_apple.bin` sont également identiques aux leurs
  (sha `c6495f31…` et `0431d03c…`). → l'encodage Apple du nouvel outil reproduit la référence.
- Les 3 plans (12 / 19 / 13 opcodes) passent framing + validation dans les deux numérotations
  (`logs/gen_all_apple.out`, `logs/gen_all_vanilla.out`).

---

## 5. Test labo de la version vanilla (`lab_test.py`)

Harnais : `WORK=/tmp/gen-apple-nums sh agents/xlog-lab/build.sh` (chaîne de patchs
xzone-exploit → fts5-filter → fce5-aop → arb-write → jop-lab → xlog-lab, binaire
`sim_xlog`), puis 2 runs (`logs/lab_test.out`, `logs/lab_r0{0,1}.err`).

- Adresses du binaire de labo (`sim_xlog probe`) : `T = &sqlite3Config.xLog = 0x533578`,
  gadget simulé `0x4079ce`, cible de labo `0x407958` (high32 0, `-no-pie`).
- Payload produit par `gen_stage2.py --nums vanilla` (20 opcodes, 901 o) : 8×`Goto p2=8`
  (op=9), pivot `SetCookie p1=2 p2=301 p3=bswap32(T−36)` (op=101), 10 `SetCookie` (op=101),
  `Halt p1=11 p2=2` (op=71) — ordre des dwords : arg lo/hi, fn lo/hi, 0/0, T lo/hi,
  gadget lo/hi (xLog écrit en dernier). Framing OK, validation OK.
- Résultat des 2 runs : `exit=139` (SEGV attendu après l'appel), `NBXLOG_LOG rc=11`,
  `NBXLOG_GADGET n=1 p=0x533578 rc=11 fn=0x407958 arg=0x1122334455667788`,
  `NBXLOG_TARGET big x=0x1122334455667788 hits_big=1` → **PASS 2/2**.
  Les logs sont dans `logs/lab_r00.{err,out}` et `logs/lab_r01.{err,out}`.

**Observation à remonter (différence avec `agents/xlog-lab`) :** avec `Halt p1=11 p2=2`
(le choix du plan `blueprint-root`, vérifié dans le binaire Apple), le labo montre **deux**
appels à `sqlite3_log` donc **deux appels au gadget** : d'abord `statement aborts at 19: ; []`
(pendant le handler `OP_Halt`), puis, après le retour du gadget, `statement aborts at 192:
database disk image is malformed; [/* TRIGGER tr */ …]` (chemin d'erreur `abort_due_to_error`
du VDBE extérieur) → `NBXLOG_SUMMARY(segv) gadget_hits=2 fn_big=2`. Les runs `xlog-lab`
utilisaient `Halt p1=11` avec **p2=0** (défaut de `mkprog.op`) et n'avaient qu'un seul appel
puis un SEGV plus tôt (`releasePageNotNull`). Sur iOS, `fn(arg)` serait donc appelé deux fois
de suite avec le même argument dans la variante `p2=2` (idempotent pour un `write-8`, mais à
prendre en compte si `fn` a des effets de bord ou si l'on veut fixer un état).
Côté source 3.54.0 : `OP_Halt` appelle `sqlite3VdbeLogAbort` (l. 97650), puis
`sqlite3VdbeHalt(p)` avec `p->errorAction = p2` ; le chemin `abort_due_to_error`
(l. 105734) logge à nouveau. (Hypothèse : `p2=0` vs `2` change le déroulement du rollback.)

---

## 6. Limites / non fait

- **Version Apple non exécutée** : pas d'émulateur arm64e ; le round-trip garantit l'encodage
  (opcode + opérandes + handler + framing), pas le comportement runtime. Le plan `xlog_gadget`
  lui-même est démontré au labo par `agents/xlog-lab` (en numérotation vanilla).
- **Aucun fichier des autres agents n'a été modifié** (périmètre) : `mkprog.py` reste vanilla
  pour les 13 scripts labo ; pour l'appareil, passer par `gen_stage2.py --nums apple` (ou
  `blueprint-root/scripts/gen_stage2_static.py`). Le montage dynamique avec patchs SQL de
  `gen_ff.py` n'a pas été porté sur un gabarit Apple (les offsets de patchs dépendent du
  payload ; à faire si un jour on veut une sauvegarde 2 dynamique adressée Apple).
- `VANILLA_OP` de `blueprint-root` n'a pas été touché ; les payloads `out/payloads/*_vanilla.bin`
  générés ici sont nouveaux (l'outil `blueprint-root` ne produisait qu'Apple).
- Valeurs `S(...)` par défaut = mots bruts du fichier Apple (placeholders, pas les valeurs PAC
  runtime) : le générateur affiche un avertissement ; en réel, passer `--sgadget/--sfn/...`
  avec les valeurs lues par `dyn-read` (ou utiliser `--slide` + `S(...)`) .
- `xlog_unixclose` et `xlog_direct` : encodage + framing seulement (déjà « non exécuté » dans
  `blueprint-root`) ; le test labo ne couvre que `xlog_gadget`.
- Aucun test iPhone (directive `d367d03`).

---

## 7. Fichiers livrés et reproduction

```text
agents/gen-apple-nums/
├── RAPPORT.md
├── vdbeop.py                 assembleur/décodeur/validateur (tables apple|vanilla)
├── extract_ops.py            décodage azName + dispatch table -> out/*.tsv (venv requis)
├── gen_stage2.py             générateur 3 plans × 2 numérotations (+ JSON sidecar)
├── validate_payload.py       CLI de validation + --selftest
├── lab_test.py               test labo de la version vanilla (sim_xlog)
├── run_all.sh                tout rejouer
├── out/
│   ├── apple_ops.tsv, vanilla_ops.tsv, apple_handlers.tsv, ops_diff.txt
│   ├── encoders_inventory.md
│   └── payloads/{xlog_gadget,xlog_unixclose,xlog_direct}_{apple,vanilla}.{bin,json}
└── logs/                     extract_ops.out, selftest.out, gen_all_{apple,vanilla}.out,
                              validate_xlog_gadget_{apple,vanilla}.out, lab_build.out,
                              lab_test.out, lab_r0{0,1}.{err,out}
```

Reproduction complète (labo Linux, aucun iPhone) :

```sh
cd Nobreak/agents/gen-apple-nums
sh run_all.sh
# ou pas à pas :
/tmp/nb-ios-venv/bin/python extract_ops.py
python3 validate_payload.py --selftest
python3 gen_stage2.py all --nums apple --emit out/payloads
python3 gen_stage2.py all --nums vanilla --emit out/payloads
python3 lab_test.py
```

Scratch non versionné : `/tmp/gen-apple-nums/` (`sim_xlog`, `amal/`, bases `lab_r0*.db`).
