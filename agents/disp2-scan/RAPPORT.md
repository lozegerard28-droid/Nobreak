# disp2-scan — sites d'appels indirects et dispatcheurs dans l'univers signé portable (statique, 27.3)

Sous-agent « disp2-scan » (vague 24), 2026-12-27. Périmètre : `Nobreak/agents/disp2-scan/` et
scratch `/tmp/disp2-scan/` (non utilisé). **Analyse statique seule** ; aucun test iPhone
(directive `COM.md` `d367d03`). Aucun commit/push ; aucun autre fichier du dépôt modifié.

**Statut** : statique sur 43 images arm64e iOS 27.3 (24C69) du cache partagé
(`/tmp/nb-wave24/dsc`, libsqlite3 sha256 `9e269802…`), entrée `agents/universe2/out/auth_div0.tsv`
(5 440 slots, 4 361 cibles uniques, 30 libs), `/tmp/nb-ios-venv` (capstone 5.0.7 + LIEF).

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Sites d'appel indirect dans les fonctions des 4 361 cibles ? | **1 587 sites** ; **353 lignes « dispatcheur »** (fn lue en mémoire via un registre d'entrée) : 25 connues (vagues 19–23), **328 nouvelles sur 180 cibles** | fait |
| 2 | Nouveau dispatcheur à **3 arguments choisis** (x1, x2, x3 champs de A0) ? | **NON — 0 cible** | négatif |
| 3 | Nouveau dispatcheur à **2 arguments 64 bits choisis** (a0 et a1 champs de A0) ? | **OUI, 1** : `0x19e7f6570` (libsqlite3) `fn=[[A0+0x40]+0x28]` appelé `fn([A0+0x40], [A0+0x48], A0, w:[A0+0x38]&0x01787f7f, 0)` — avec gardes et zéroïsation de `[A0..A0+0x4f]` autour de l'appel ; offsets nouveaux (+0x40/+0x48, fn via `[p+0x28]`) ; **non testé au labo** | fait (statique) |
| 4 | Autres formes neuves ? | `0x19e912f98` : `[A0+0x10]([A0+0x20], x1, x2, x3)` (a0 = champ du fd, x1..x3 passés) ; `0x180632984` / `0x18075f404` : `[[A0+0x30]+0x10/+0x18](A0, [A0+0x28], …)` ; `0x1806a3b98` : `[A0+0x20](A0, [A0+0x40])` ; `0x1895e28d0` : `[A0+0x208](A0, [A0+0x210], q[1], q[0])` ; 16 cibles CF/SC « `fn=[A0+X]([A0+Y], x1..x3)` » ; thunks Security `fn([A0+0x30], fn, x2, x3)` (a1 = fn, pas libre) | fait |
| 5 | Dispatcheurs connus retrouvés ? | **25 des 28 adresses de référence** sortent comme lignes « dispatcheur » ; `T` (unixClose 0x19e7eb618) sort avec fn **globale** (`[aSyscall+0xcd0]` = `aSyscall.munmap`, args `[A0+0x68]`, `[A0+0x58]`) ; `F` (write-8) et `___CFAllocatorCustomFree` n'ont pas d'appel indirect par champ | fait |

**Ce que ça change pour le mur actuel** (`a1` toujours `S(C)` ou `S(open)` au 2e appel) :
- le seul candidat « 2 args 64 bits choisis » est `0x19e7f6570` (a0=p et a1=q lus dans `[A0+0x40]`,
  `[A0+0x48]`) ; il lit encore `A0` en x2 et un drapeau masqué en x3, et il faut passer ses gardes ;
- aucun nouveau dispatcheur ne lit `a0=fd` (champ `[A0+0x20]`) **et** un `a1` libre : seul
  `0x19e912f98` lit `a0=[A0+0x20]` mais sa cible est `[A0+0x10]`, déjà pris par `S(C)` dans le
  montage `RC` ; pas de dispatcheur à 3 arguments choisis.

## 1. Méthode (`scan.py`)

- Pour chaque cible unique : fonction englobante par `LC_FUNCTION_STARTS` ; CFG sur ≤ 400
  instructions ; **dataflow avant** (état = descripteur de provenance par registre : `xi`,
  `[base+off]`, pointeur, constante, `adrp/add`, globale ; fusion aux jointures : identique sinon
  `unk` ; `x0..x18` écrasés après `bl`/`blraaz`).
- À chaque `blraaz`/`braaz`/`br`/`blr`/`braa`/`blraa`/`brab`/`blrab` : cible fn + `x0..x4`, origine
  (racine `argN` / `glob` / `unk`). À chaque `b` hors fonction : appel terminal (`tail_sites.tsv`).
- Un « dispatcheur » = site dont la fn est en mémoire et dont la **racine** est un registre d'entrée
  (`arg0`…`arg7`). Les appels via globale (`glob`, 813 sites) ne sont pas des dispatcheurs (ex. `T`).
- Sorties : `out/indirect_sites.tsv` (1 587), `out/dispatchers.tsv` (353), `out/tail_sites.tsv`
  (2 007), `out/summary.txt`, `out/new_dispatchers.txt` (16 entrées curées).
- Limites : 400 instructions max (65 fonctions tronquées) ; tables de saut (`br`) comptées comme
  sites indirects ; colonne `stores` = balayage linéaire (indicative) ; 8 cibles dans `__stubs` de
  libsystem_platform (pas du code) ; les noms de `auth_div0.tsv` sont parfois approximatifs
  (`gap>0`) : `0x19e7f6570` est nommé `_sqlite3_bind_text16` (gap 16) et les `0x19e8e…` sont nommés
  `_sqlite3_rekey_v2` (grand gap) — **l'adresse fait foi**.
- Note infra : `libcorecrypto.dylib` manquait dans `/tmp/nb-wave24/dsc` ; extraite par
  `ipsw dyld extract <IPSW> /usr/lib/system/libcorecrypto.dylib --arch arm64e` (1 007 616 o)
  → 43 images (dont `R` 0x1d5351ecc : `ldr x8,[x0,#0x10]; blraaz x8; str x0,[x19,#0x20]`).

## 2. Nouveaux dispatcheurs avec un argument lu dans un champ de A0 (17 cibles)

14 cibles avec `x1` = champ de A0, 3 avec seulement `x2`/`x3` : liste complète dans
`out/summary.txt` et `out/new_dispatchers.txt`. Extrait (fn / x0 / x1 / x2 / x3) :

| cible | image | fn | x0 | x1 | x2 | x3 |
| --- | --- | --- | --- | --- | --- | --- |
| 0x19e7f6570 | libsqlite3 | `[[A0+0x40]+0x28]` | `[A0+0x40]` | `[A0+0x48]` | A0 | `w:[A0+0x38]&0x01787f7f` |
| 0x180632984 | CoreFoundation | `[[A0+0x30]+0x10]` | A0 | `[A0+0x28]` | unk | unk |
| 0x18075f404 | CoreFoundation | `[[A0+0x30]+0x18]` | A0 | `[A0+0x28]` | x2 | x3 |
| 0x1806a3b98 | CoreFoundation | `[A0+0x20]` | A0 | `[A0+0x40]` | unk | unk |
| 0x1895e28d0 | Security | `[A0+0x208]` | A0 | `[A0+0x210]` | q[1] | q[0] |
| 0x1895e4404 / 0x18968a70c | Security | `[[A0+0x28]+0x28/+0x20]` | `[A0+0x30]` | fn | x2 | x3 |
| 0x1895e455c | Security | `[[A0+0x28]+0x18]` | `[A0+0x30]` | 0 | w2 | x3 |
| 0x1895b04f0 / 0x1896b70c4 | Security | `[[A0+0x10]+0x20/+0x60]` | A0 | fn | x2 | x3 |
| 0x1d5352c8c | libcorecrypto | `[[A0+8]]` | `[A0+8]` | x1 | x2 | fn |
| 0x19e835bb4 | libsqlite3 | `[[A0]+8]` | A0 | fn | x2 | x3 |
| 0x19e8e267c | libsqlite3 | `[[[A0]+0x18]+0x18]` | `[[A0]+0x20]` | `[A0+8]` | x4 | A0 |
| 0x19e8e44f0 | libsqlite3 | `[[[A0+0x40]+0x10]+0x10]` | `[A0+0x40]` | `[[A0+0x40]+0x10]` | 0 | 0 |
| 0x187e20248 | ImageIO | `[[A0+0x18]+0x60]` | `[A0+0x18]+0x40` | `[[A0+0xa0]+0x18]` | unk | unk |

## 3. Les formes neuves (désassemblage réel)

**a) `0x19e7f6570` — 2 args 64 bits choisis (site 0x19e7f66fc)** : gardes d'entrée (`ldr w28,[A0+0xc]` ;
`add x8,x3,w2,sxtw` ; `ccmp x8,x28,#4,ge` ; `b.gt 0x19e7f66a4` ; `cmp x22,#1` ; `[A0+0x18] > x3` ;
poursuite depuis `[A0+0x10]` stride `[A0+8]`), puis :
```
ldp x23,x1,[x19,#0x40]        ; p=[A0+0x40], q=[A0+0x48]
stp/str q0                    ; zeroïse [A0+0x00..0x4f] (sauvegarde ; restaure si w0!=0)
ldr x10,[x23,#0x28]           ; fn=[[A0+0x40]+0x28]
and w3,w8,w9                  ; w8=[A0+0x38], w9=0x01787f7f
mov x0,x23 ; mov x2,x19 ; mov x4,#0 ; blraaz x10   ; fn(p, q, A0, w3, 0)
```

**b) `0x19e912f98` — a0 = champ du fd, x1..x3 passés** : `cbz x0,out ; x19=x0 ;
ldr x0,[x0,#0x20] ; cbz x0,skip ; ldr x8,[x19,#0x10] ; blraaz x8` →
`[A0+0x10]([A0+0x20], x1, x2, x3)`, puis nettoyage `sqlite3Config.m` (drapeau 0x1edec21e8, mutex
0x1edec5bf0, xFree/xSize 0x1edec2218).

**c) `0x180632984` ___CFStreamDeallocate (site 0x1806329d4)** : `[[A0+0x30]+0x10](A0, [A0+0x28])` ;
gardes : `x1` entrée == 0, `[A0+0x30]` ≠ 0, `[[A0+0x30]]` ≠ 0, `[[A0+0x30]+0x10]` ≠ 0.

**d) `0x18075f404` ___CFStreamCopyDescription (site 0x18075f43c)** :
`[[A0+0x30]+0x18](A0, [A0+0x28], x2, x3)` ; gardes : `[A0+0x30]`, `[[A0+0x30]]`,
`[[A0+0x30]+0x18]` ≠ 0.

**e) `0x1806a3b98` ___CFMachPortDeallocate (site 0x1806a3c88)** : `ldr x20,[x19,#0x40] ;
str xzr,[x19,#0x40] ; … ; mov x0,x19 ; mov x1,x20 ; blraaz x23` (x23=[A0+0x20]) →
`[A0+0x20](A0, [A0+0x40])` ; puis site 0x1806a3cac : `[A0+0x70]([A0+0x40])` (si non nuls).

**f) `0x1895e28d0` _tls_handshake_message_callback (site 0x1895e29d0)** :
`ldr x8,[x19,#0x208] ; ldr x1,[x19,#0x210] ; ldp x3,x2,[x0] ; mov x0,x19 ; blraaz x8` (w1 entrée ==
0x43 ; q = retour d'un `bl`) → `[A0+0x208](A0, [A0+0x210], q[1], q[0])`.

**g) Thunks Security** : `0x1895e4404` / `0x18968a70c` : `ldp x8,x0,[x0,#0x28] ;
ldr x1,[x8,#0x28|+0x20] ; braaz x1` → `[[A0+0x28]+off]([A0+0x30], fn, x2, x3)` (`a1=fn`) ;
`0x1895e455c` : `[[A0+0x28]+0x48]([A0+0x30], 0, w2, x3)`.

**h) Famille CF/SC** (16 cibles, `out/summary.txt`) : `fn=[A0+X]` appelé `fn([A0+Y], x1, x2, x3)`
(p. ex. `0x180753154` : `fn=[A0+0x88]`, `x0=[A0+0x70]`).

## 4. Négatifs et limites

- **0 dispatcheur à 3 arguments choisis** ; aucun nouveau dispatcheur ne donne `a0=fd` **et** `a1` libre.
- `a1 = fn` (pas libre) dans : 0x1895e4404, 0x18968a70c, 0x1895b04f0, 0x1896b70c4, 0x19e835bb4,
  0x1d5352c8c (x3 = fn).
- `0x180632984`, `0x18075f404`, `0x1895e28d0`, `0x1806a3b98` : `a0=A0` (pas fd), un seul argument
  choisi, gardes à satisfaire.
- Les 328 lignes nouvelles sont surtout des méthodes internes (libcorecrypto 51 cibles,
  libsqlite3 22, libsystem_info 20, libMobileGestalt 18, Security 16, CF 14, ImageIO 11) ;
  aucune n'exécute de code, aucune n'écrit de fichier.
- `0x19e7f6570` : validité pratique (gardes, zéroïsation `[A0..A0+0x4f]`, restauration
  conditionnelle) **non testée** ; le labo doit modéliser ce dispatcheur pour conclure.
- `libsystem_info`, `libMobileGestalt`, `Foundation`, `AppSupport`, `libsystem_c`,
  `libsystem_kernel` : dispatcheurs non détaillés ici (formes `fn=[x1+off]`, `fn=[x2+off]` ou
  méthodes internes) — voir `out/dispatchers.tsv`.

## 5. Fichiers

- `scan.py` (scan + dataflow), `summarize.py` (résumé + liste curée), `run_all.sh` (exit 0, ~10 s).
- `out/indirect_sites.tsv` (1 587 lignes), `out/dispatchers.tsv` (353), `out/tail_sites.tsv` (2 007),
  `out/summary.txt`, `out/new_dispatchers.txt` ; `logs/scan.log`, `logs/scan.err`,
  `logs/summarize.log`.
- Repro : `/tmp/nb-ios-venv/bin/python scan.py && /tmp/nb-ios-venv/bin/python summarize.py`
  (nécessite `/tmp/nb-wave24/dsc` avec 43 images ; `DISP2_DSC`/`DISP2_AUTH` surchargeables).
