# Inventaire des assembleurs / encodeurs VdbeOp (relevé le 2026-12-25)

Périmètre : `agents/**/*.py` (les scripts `lab/`, `tests/`, `src/` n'en contiennent aucun :
grep `mkprog|VdbeOp|OP_SIZE` → 0 résultat).  Un **VdbeOp** = 40 octets :
`u8 opcode; i8 p4type; u16 p5; i32 p1; i32 p2; i32 p3; u64 p4; u64 nExec; u64 nCycle`.
Sauf mention contraire : **numérotation vanilla SQLite 3.54.0** (celle des amalgames
labo), payload 901 o, `apCsr` (octets 864..887) mis à zéro.

## 1. Encodeurs (écrivent des octets d'opcode)

| Fichier | Rôle | Numérotation | Ce qui est codé en dur |
| --- | --- | --- | --- |
| `agents/fce5-aop/mkprog.py` | assembleur historique : `OP` (44 noms), `op()`, `simulate_filter`, `check_framing`, `make_payload` | **vanilla** (`Goto` 9, `Halt` 71, `SetCookie` 101, `Blob` 78, `Move` 80, `Concat` 112, `Once` 57, `SqlExec` 149, `Noop` 188…) | dict `OP` 44 entrées ; layout 40 o ; `make_payload(size=901)` place slot i à 40*i, tronque le dernier slot partiel, force 864..887 = 0 ; constantes P4 |
| `agents/arb-write/mkprog.py` | copie **identique** de `fce5-aop/mkprog.py` (sha256 `c1ca0d9f…80d`) | vanilla | idem ; importé par tous les outils suivants via `sys.path` |
| `agents/vdbe-target/gen_vdbe.py` | encodeur brut pour le débordement de **102 o** (CVE-2026-154740, pas le payload 901 o) | vanilla implicite (nombres bruts) | `op(opcode, p4type, p5, p1, p2, p3, p4)`, `OP_NOOP = 188` |
| `agents/vdbe-rop/{demo,experiments,experiments2}.py` | `op_(opcode, …)` brut (dont `nExec`/`nCycle` non nuls pour forger un `Mem`) | vanilla implicite | nombres bruts : 79=`Variable`, 188=`Noop`, 85=`ResultRow` ; champs `Mem` forgés |
| `agents/blueprint-root/scripts/gen_stage2_static.py` | générateur étape 2 **Apple seul** : 3 plans (xlog_gadget / xlog_unixclose / xlog_direct) | **Apple** (`APPLE_OP` 13 noms : Goto 9, Once 15, Halt 72, Integer 73, Null 77, Blob 79, Move 81, ResultRow 86, SetCookie 102, Concat 112, OpenRead 114, String8 118, SqlExec 150) ; `VANILLA_OP` = simple référence non utilisée pour l'encodage | dict 13 noms ; `XLOG` 0x1edec2378, `T_UNIXCLOSE` 0x19e7eb618, `GADGET` 0x19e913078, `F_WRITE8` 0x19e803ff8, `A0_DEFAULT` 0x1eba98800, `MUNMAP_SLOT` 0x1ef3aacd0 ; `W_G/W_T/W_F8` (mots bruts placeholder) ; pivot 301 par défaut |
| `agents/gen-apple-nums/vdbeop.py` **(nouveau)** | assembleur/décodeur/validateur paramétré | **apple + vanilla** (tables complètes) | aucune table en dur dans le code : TSV `out/{apple,vanilla}_ops.tsv` + `out/apple_handlers.tsv` ; 40 o, 901 o, `apCsr` 864..887, 21 slots utiles |

## 2. Générateurs / scripts qui appellent un encodeur (sans nombre d'opcode propre)

| Fichier | Encodeur utilisé | Numérotation | Codé en dur / remarques |
| --- | --- | --- | --- |
| `agents/arb-write/gen_pw.py` | aucun (reçoit `payload` en octets) | — | base piégée (tx/ty FTS5, `tyr=42`, `npos=1016`, `SEGID=42`, `NROW=3`, page 1024) |
| `agents/arb-write/gen_dyn_fce5.py` | `mkprog.op` | vanilla | `PROG_SLOT=8`, `P3_OFFS`, trampoline `Goto(8)`×8, patchs SQL de 2 champs P3 depuis la fuite |
| `agents/arb-write/exp_dyn.py`, `exp_pivot1024.py`, `exp_pivot8.py` | `mkprog.op` | vanilla | pivot 301, `SetCookie`, `Halt` |
| `agents/fce5-aop/exps.py` | `mkprog.op` | vanilla | 5 expériences (`Halt`, `Integer`+`ResultRow`, `SqlExec`, 19 SetCookie, `Function`) |
| `agents/jop-firstfree/gen_ff.py` | aucun (reçoit le payload du caller) | — | montage dynamique général : `patches=[(offset, size, expr SQL)]` (4 ou 8 o), `PAY_ID = gen_dyn_fce5.PAY_ID`, helpers `dyn_low32_plus` / `dyn_ptr_le` / `fixed_hex` |
| `agents/jop-firstfree/exp_ff.py`, `exp_v3ff.py`, `exp_base.py` | `mkprog.op` / `make_payload` | vanilla | séquence 9 opcodes « 1er free contrôlé » (`Blob` 1250, `Concat`, `Move`, `Halt`) |
| `agents/xlog-lab/gen_ff.py` | aucun | — | copie de `jop-firstfree/gen_ff.py` (+ en-tête « COPY ») |
| `agents/xlog-lab/exp_xlog.py` | `mkprog.op` / `make_payload` / `check_framing` | vanilla | 8×`Goto p2=8`, pivot `SetCookie(p1=2,p2=301,p3=bswap32(T−36))`, ordre des dwords `[9,8,7,6,3,2,0]` (court, 17 slots) ou `[9..0]` (complet, 20 slots), `Halt p1=11` (**p2=0**) |
| `agents/write80-lab/gen_w80.py` | `OP = mkprog.op` | vanilla | `P2_PIVOT_LOW=301`, `P2_PIVOT_HI=302`, `PROG_SLOT=8`, `payload_static/payload_dyn`, trampoline `none`/`goto0` |
| `agents/write80-lab/exp_*.py` | `mkprog.op` | vanilla | `SetCookie`, `Halt`, `Goto` |
| `agents/exploit-gen/gen_stage2.py` | `mkprog.op` | vanilla | 3 opcodes : pivot (`p2_aData = (page_size+216−36)/4` → 301 en 1024, 1069 en 4096), `SetCookie`, `Halt` (p1=0, p2=0) ; choix auto de `p2w` 0..7 selon le framing |
| `agents/exploit-gen/gen_stage1.py` | — | — | base « sauvegarde 1 » (lecture), aucun VdbeOp |
| `agents/jop-lab/exp_shape.py`, `exp_call.py` | `mkprog.op` | vanilla | trampoline `Goto(8)`, `SetCookie`, `OpenRead`, `NotExists`, `Column`, `ResultRow`, `Halt` |
| `agents/jop-step2/scripts/{exp_far_p2,plan_stage2}.py` | `mkprog.op` | vanilla | pivot 301, `P2` signé 32 bits, plans étape 2 |
| `agents/dyn-payload/gen_dyn.py` | — | — | en-tête `Fts5Data` (pas un VdbeOp) |

## 3. Tables et outils de vérification (pas des encodeurs)

| Fichier | Rôle |
| --- | --- |
| `agents/blueprint-root/scripts/verify_apple.py` | décode `azName` (0x1e0d43d78) et la table de dispatch de `VdbeExec` ; écrit `blueprint-root/out/apple_ops.tsv` |
| `agents/gen-apple-nums/extract_ops.py` **(nouveau)** | même décodage, indépendant ; écrit `out/apple_ops.tsv`, `out/vanilla_ops.tsv`, `out/apple_handlers.tsv`, `out/ops_diff.txt` ; vérifie le sha256 du dylib et recoupe les handlers `Goto`/`Halt`/`SetCookie` |
| `agents/gen-apple-nums/validate_payload.py` **(nouveau)** | décode un payload slot par slot, vérifie taille / `apCsr` / noms / attendus (JSON) / framing / handler |
| `agents/ios-sqlite/tools/disasm_libsqlite.py` | boîte à outils Mach-O (lief + capstone) utilisée par `extract_ops.py` |

## 4. Constat

- Un seul code d'encodage 40 o partagé (`mkprog.py`, dupliqué à l'identique) : **vanilla**.
  Tous les outils labo (13 scripts ci-dessus) l'importent.
- Un seul générateur Apple : `blueprint-root/scripts/gen_stage2_static.py` (dict de 13 noms
  seulement, pas de table complète, pas de sortie vanilla).
- Trois encodeurs « maison » à nombres bruts (vdbe-target, vdbe-rop ×3) : vanilla implicite.
- `gen-apple-nums` comble le trou : une table complète par numérotation (192 / 191 noms),
  un seul `op(tbl, …)` pour les deux, et un validateur qui décode via la table Apple.
