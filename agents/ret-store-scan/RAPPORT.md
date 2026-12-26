# ret-store-scan — existe-t-il une cible signée qui appelle `[A0+off]` et **stocke la valeur de retour** de l'appel dans la structure ?

Sous-agent « ret-store-scan » (vague 20), 2026-12-26. Périmètre : `Nobreak/agents/ret-store-scan/` et
scratch `/tmp/ret-store-scan/` (non utilisé). **Analyse statique seule** (directive humaine `COM.md`
`d367d03` : aucun test iPhone, aucune consigne de test). Aucun autre dossier du dépôt modifié, aucun
commit/push.

**Statut** : **OUI, il existe** — une seule cible dans tout l'univers signé portable (4 361 cibles) :
`_ccrng_schedule_timer_notify_reseed` **0x1d5351ecc** (libcorecrypto.dylib, slot `0x1e8656958`), qui
appelle `fn = [A0+0x10]` avec les arguments reçus `(A0, db, zExpanded, 1)` puis exécute
**`str x0, [A0+0x20]`** (64 bits, valeur de retour complète de `fn`, pas un bit). Avec le
dispatcheur A (ImageIO `_Launch`) et le dispatcheur C (IOKit `___IOUSBDeviceDataRelease`), cela donne
`f(X0, X1, zExpanded, 1)` **avec capture du retour 64 bits de `f` à `[A0+0x20]`** (déduit du
désassemblage, non testé au labo).

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Une cible signée de l'univers appelle-t-elle `fn = [A0+off]` et **stocke le retour** (w0/x0 complet) dans une case dérivée de `A0` ? | **Oui, une seule** : `_ccrng_schedule_timer_notify_reseed` **0x1d5351ecc** (libcorecrypto) : `ldr x8,[x0,#0x10] ; blraaz x8 ; str x0,[x19,#0x20]` → `[A0+0x20] ← fn(A0, db, zExpanded, 1)` (64 bits). Slot `0x1e8656958` (`__AUTH_CONST.__const`), mot brut `0x8010000055351ecc`, `P2 = −0x161ae88` (`0xfe9e5178`). | **Fait** (scan + désassemblage) |
| 2 | Combien de cibles stockent le retour d'un appel **indirect** vers une case **non-pile** ? | 37 lignes `STORE_AFTER_IND_CALL` au total : 30 vers la pile (`SP`, simples spills), **7 hors pile** : la cible ci-dessus (`A0+0x20`) + 6 sans rapport (`formSchedule`/`formUnschedule` CFNetwork → `[x3=1]` = adresse 1 ; `CoreStream…_stream_open` ×2 → 1 octet dans `[STR]` ; `_sqlite3_rekey_v2` interne libsqlite3 → globales `0x1eba98200`/`0x1eba98278`, callee pris dans `sqlite3Config`, pas dans `A0`). | **Fait** (`out/retstore.tsv`) |
| 3 | Y a-t-il un stockage du retour d'un appel **indirect sans cible issue de `A0`** ? (a) | Oui mais inutiles : voir #2 (les 6 lignes hors pile). Les 30 autres sont des spills sur la pile. | **Fait** |
| 4 | `_Execute` 0x187e00cf4 (jumeau ImageIO) stocke-t-il autre chose que le bit ? (b) | **Non** : comme `_Launch` 0x187e00ca8, il ne stocke que le bit « `w0==0` » (`cmp w0,#0 ; cset w8,eq ; ldr w9,[x19,#0x28] ; orr ; str w8,[x19,#0x28]`). En revanche `_Launch`/`_Execute` **ne modifient pas x0/w0 après le `blraaz`** → ils **renvoient x0 du callee** intact. | **Fait** (désassemblage) |
| 5 | Verdict (c) | **Oui, un « dispatcher qui stocke le retour » existe** : `R = 0x1d5351ecc`. C'est la brique que la doublure `R` de `agents/fdcap-lab` simulait (elle stockait `w0` à `[p+0x28]` ; la vraie stocke `x0` 64 bits à `[A0+0x20]`). | **Fait** (statique) ; non testé au labo |
| 6 | Composition avec les dispatcheurs connus | `R` seul : `fn(A0, db, zExpanded, 1)` avec `fn=[A0+0x10]`, retour à `[A0+0x20]`. `R` + **ImageIO `_Launch`** (`[A0+0x10]=S(_Launch)`, `[A0+0x18]=B` struct) : `f([B+0x18], [B+0x20], zExpanded, 1)` + retour `f` à `[A0+0x20]` (+ bit succès à `[B+0x28]`). `R` + **IOKit C** (`[A0+0x10]=S(C)`) : `f([A0+0x20], [A0+0x30], f, 1)` + retour à `[A0+0x20]`. | **Déduit** (désassemblage) ; non mesuré |

**Ce que ça change** : la capture du `fd` renvoyé par `open()` (ou de tout retour 64 bits d'une cible
appelée avec 2 arguments choisis + `zExpanded`) n'est plus une hypothèse de doublure : une cible
signée réelle le fait. Ça ne change pas le plafond en soi : pas d'écriture de fichier root à contenu
choisi, pas d'exécution de code, pas de contournement de signature, pas de persistance (la suite est
un travail de mise en chaîne au labo : `R` + `_Launch` + `open`, puis réutilisation du `fd`).

---

## 1. Méthode (`scripts/scan_retstore.py`, 2,0 s)

- Traces linéaires d'entrée (220 instructions max) sur les **4 353 cibles** de
  `agents/universe2/out/auth_div0.tsv` (4 361 cibles ; 8 absentes des images `.text`, compte `no_img`)
  + les fonctions contenant les 38 sites « forme C » (`agents/x2-sites-scan/out/x2_formc.tsv`,
  toutes déjà dans l'univers : `formc_extra=0`). Images : `/tmp/sqllog-static/dsc` (39) +
  `libsqlite3.dylib` 27.3 ; capstone 5.0.7 ; `/tmp/nb-ios-venv/bin/python`.
- Modèle de taint : `x0=A0, x1=DB, x2=STR, x3=ONE` ; pointeurs calculés `('P', base, off)` ; valeurs
  chargées `('L', base, off)` (niveaux imbriqués possibles) ; après un appel `x0 = RET` (x19..x28
  conservés, ils sont callee-saved) ; `mov`/`add #imm` propagent le tag ; `cmp/cset` détruit `RET`
  (c'est le cas « bit de succès » d'ImageIO).
- On enregistre : (1) chaque appel indirect avec le tag de la cible (`out/indirect_calls.tsv`,
  972 appels dont 114 avec cible `L(A0+…)` sur 70 fonctions, 161 avec cible à deux niveaux `L(L…)`,
  502 `L(STATIC…)`) ; (2) chaque `str/stp` de `RET` vers la mémoire (`out/retstore.tsv`, 480 lignes :
  443 après appel direct, 37 après appel indirect).
- Limites : trace linéaire (pas de chemins, pas de boucles, 220 instructions), pas d'émulateur, pas de
  PAC simulé ; les 8 cibles sans image `.text` ne sont pas tracées ; un stockage conditionnel après
  branche non suivie pourrait échapper au filtre (les candidats trouvés sont vérifiés à la main).

## 2. Le candidat : `R` = `_ccrng_schedule_timer_notify_reseed` 0x1d5351ecc

```asm
; libcorecrypto.dylib, fonction 0x1d5351ecc..0x1d5351ef8, slot 0x1e8656958 (__AUTH_CONST.__const, raw 0x8010000055351ecc)
1d5351ecc:  pacibsp
1d5351ed0:  stp  x20, x19, [sp, #-0x20]!
1d5351ed4:  stp  x29, x30, [sp, #0x10]
1d5351ed8:  add  x29, sp, #0x10
1d5351edc:  mov  x19, x0
1d5351ee0:  ldr  x8, [x0, #0x10]      ; fn = [A0+0x10]  (aucun test de nullité)
1d5351ee4:  blraaz x8                 ; fn(A0, db, zExpanded, 1)  (x1,x2,x3 inchangés)
1d5351ee8:  str  x0, [x19, #0x20]     ; [A0+0x20] <- retour 64 bits de fn
1d5351eec:  ldp  x29, x30, [sp, #0x10]
1d5351ef0:  ldp  x20, x19, [sp], #0x20
1d5351ef4:  retab
```

- Appelée comme cible `xSqllog` (`xSqllog ← S(R)`, `pSqllogArg ← A0`) : reçoit
  `(x0=A0, x1=db, x2=zExpanded, x3=1)` ; appelle `[A0+0x10](A0, db, zExpanded, 1)` ; écrit son
  `x0` à `[A0+0x20]` ; **renvoie aussi x0 du callee** (x0 intact après le `str`).
- `[A0+0x10]` doit contenir un pointeur signé `S(fn)` copié d'un slot du dsc (même règle que les
  dispatcheurs A/B/C : `blraaz`, clé IA, div=0 ; ex. `S(IOKit C)` = mot brut `0x809000000f3b81c8`
  du slot `0x1e3257150`, `S(_Launch)` = `0x8010000007e00ca8` du slot `0x1ef19cac0`).
- Écriture du slot `xSqllog` par `OP_SetCookie` (fenêtre `T = &sqlite3Config.xLog = 0x1edec2378`) :
  `slot − T = −0x586ba20`, divisible par 4 → **`P2 = −0x161ae88` (u32 `0xfe9e5178`)**. `P2` est
  l'index signé 32 bits de `OP_SetCookie` (fenêtre ±8 GiB, cf. `agents/blueprint-root/RAPPORT.md` §3) ;
  à noter : c'est un `P2` **négatif** (les slots `aSyscall`/`xSqllog` utilisés jusqu'ici étaient
  au-dessus de `T`).
- Son voisin `_ccrng_schedule_timer_read` 0x1d53505e8 (slot `0x1e8656950`, déjà connu comme
  dispatcheur D) appelle la même `[A0+0x10](A0, db, zExpanded, 1)` mais ne stocke rien : il calcule
  `w0 = 3` ou `0` selon `(x0 − [A0+0x20])` comparé à `[A0+0x18]` (comparaison de deux horloges).

## 3. Composition avec les dispatcheurs connus (déduite du désassemblage)

| Montage | Contenu de `A0` / `B` | Appel effectif | Retour capturé |
| --- | --- | --- | --- |
| `R` seul | `[A0+0x10]=S(fn)` | `fn(A0, db, zExpanded, 1)` | `[A0+0x20] ← x0(fn)` |
| `R` + ImageIO `_Launch` (`[A0+0x10]=S(_Launch)`, `[A0+0x18]=B`) | `B+0x10=S(f)`, `B+0x18=Y0`, `B+0x20=Y1` | `f(Y0, Y1, zExpanded, 1)` (deux arguments 64 bits choisis + `zExpanded`) | `[A0+0x20] ← x0(f)` ; bit succès dans `[B+0x28]` et `[A0+0x28]` |
| `R` + IOKit C (`[A0+0x10]=S(C)`) | `[A0+0x20]=X0`, `[A0+0x28]=S(f)`, `[A0+0x30]=X1` | `f(X0, X1, f, 1)` (deux arguments 64 bits choisis, `x2` = adresse de `f`) | `[A0+0x20] ← x0(f)` (écrase `X0`) |

Détail du second montage : `R(A0)` → `_Launch(A0)` lit `fn=[A0+0x10]=S(_Launch)`,
`a0=[A0+0x18]=B`, `a1=[A0+0x20]` → `_Launch(B, a1, zExpanded, 1)` (2e niveau) → `fn=[B+0x10]=S(f)`,
`x0=[B+0x18]`, `x1=[B+0x20]` → `f(Y0, Y1, zExpanded, 1)` ; `_Launch` ne touche pas `w0/x0` après le
`blraaz` (vérifié : seuls `cmp w0,#0`, `cset w8`, `ldr w9`, `orr w8`, `str w8`), donc le `x0` de `f`
remonte intact jusqu'à `R` qui le stocke à `[A0+0x20]`.

## 4. Sémantique de retour des autres dispatcheurs (vérifiée, hors question)

| Cible | Renvoie-t-elle `x0` du callee ? | Preuve |
| --- | --- | --- |
| ImageIO `_Launch` 0x187e00ca8 / `_Execute` 0x187e00cf4 | **Oui** (x0/w0 non écrits après `blraaz`) ; stocke seulement le bit `w0==0` à `[A0+0x28]` | désassemblage (`check_all.py`) |
| IOKit `___IOUSBDeviceDataRelease` 0x18f3b81c8 | **Oui** (tail `braaz x2`) | désassemblage |
| Security `_tls_handshake_set_protocol_version_callback` 0x1895f4acc | **Oui** (tail `braaz x2` ; au passage `str w1,[x0,#0x58]`, `x0=[A0+0x30]`, `x1`=db, `fn=[[A0+0x28]+0x30]`) | désassemblage |
| IOKit `___IOHIDNotificationExtFinalize` 0x18f39a10c | Non (recharge `x0`, appelle retain/invalidate ensuite) | désassemblage |
| CF `___CFFileDescriptorCopyDescription` et jumeaux (dispatcheur B) | Non (renvoie une CFString) | désassemblage (`str` du retour direct sur pile seulement) |
| libsqlite3 0x19e912f98 (dispatcheur B) | Non (séquence `sqlite3…` interne, retour non conservé) | désassemblage |
| `_ccrng_schedule_timer_read` 0x1d53505e8 | Non (renvoie 0 ou 3) | désassemblage |

## 5. Les autres lignes « retour d'appel indirect » (hors pile)

| Cible | Site | Base / offset | Pourquoi ce n'est pas un dispatcheur utile |
| --- | --- | --- | --- |
| CFNetwork `formSchedule` 0x18d07b3e4 | 0x18d07b440 | `ONE` (x3=1) | `str x0,[x19]` avec `x19=x3=1` → écrirait à l'adresse 1 (défaut) |
| CFNetwork `formUnschedule` 0x18d117920 | 0x18d11797c | `ONE` | idem |
| CFNetwork `CoreStream…_stream_open` ×2 | 0x18d12b164, 0x18d216a7c | `STR` | `strb w0,[STR]` : 1 octet dans `zExpanded` (adresse tas non choisie) |
| libsqlite3 (fonction interne 0x19e8bacf0, symbole le plus proche `_sqlite3_rekey_v2`) | 0x19e8bad58, 0x19e8bad84 | `STATIC` (`0x1eba98200`, `0x1eba98278`) | callee pris dans `sqlite3Config` (`[0x1edec2270]`), pas dans `A0` ; globales internes de libsqlite3 |

Les 30 autres lignes `STORE_AFTER_IND_CALL` sont des spills sur la pile (`SP`) ; 443 lignes
concernent des retours d'appels **directs** (`bl`), dont 36 vers `[A0+off]` (hors sujet).

## 6. Fichiers et reproduction

```sh
cd Nobreak/agents/ret-store-scan
sh run_all.sh          # ~3 s : scan (4 353 cibles) + 14 vérifications, exit 0 (RS_DSC=/tmp/sqllog-static/dsc)
/tmp/nb-ios-venv/bin/python scripts/disva.py -f 0x1d5351ecc   # désassemblage
```

- `scripts/scan_retstore.py` : traceur + sorties ; `scripts/disva.py` : désassemblage d'une VA.
- `out/retstore.tsv` (480 lignes), `out/indirect_calls.tsv` (972 lignes), `out/summary.txt`.
- `check_all.py` : 14 assertions (R unique, site 0x1d5351ee8, `[A0+0x20]` 64 bits, callee
  `L(A0+0x10)` args `A0|DB|STR|ONE`, `_Launch` ne touche pas w0, `_Execute` idem, IOKit C, P2 négatif,
  slot dans `auth_div0.tsv`, etc.) ; `run_all.sh` : scan + check.

## 7. Reste à faire (hors périmètre statique)

1. Valider au labo (harnais `fdcap-lab`) le montage `R` + `_Launch` + `open` : le `fd` doit apparaître
   à `[A0+0x20]` ; puis la réutilisation du `fd` dans un 2e appel (`write`/`ftruncate`/`fchmod`/`close`).
2. Vérifier au labo que `OP_SetCookie` accepte un `P2` négatif (`0xfe9e5178`) pour écrire le slot
   `xSqllog` = `S(R)` (le slot est 88 Mo sous `T`).
3. `R` + `_tls_handshake_set_protocol_version_callback` (deux niveaux) : non détaillé (même principe,
   1 argument choisi + `db` en `x1`).
