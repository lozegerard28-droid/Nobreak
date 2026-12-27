# fdwrite-scan — y a-t-il une cible signée portable `g(fd, buf, N)` qui écrive depuis `buf` (a1) vers `fd` (a0) avec une petite longueur ?

Sous-agent « fdwrite-scan » (vague 24), 2026-12-27. Périmètre : `Nobreak/agents/fdwrite-scan/` et
scratch `/tmp/fdwrite-scan/`. **Analyse statique seule** (directive humaine `COM.md` `d367d03` :
aucun test iPhone, aucune consigne de test). Aucun autre dossier du dépôt modifié, aucun commit.

**Statut** : statique sur 43 images arm64e d'iOS 27.3 (24C69) extraites du cache partagé
(`/tmp/nb-wave24/dsc`, dont `libsqlite3.dylib` sha256 `9e269802…`), venv capstone 5.0.7 + LIEF.

---

## 0. Réponse courte

| # | Question | Résultat | Statut |
| --- | --- | --- | --- |
| 1 | Une cible signée portable `g(a0=fd, a1=buf, …)` écrit-elle `buf` vers `fd` avec une longueur petite/fixe (≤ 4096) ? | **NON.** Aucune cible de l'univers (4 361 cibles portables) ne joue le rôle `write(fd, buf, N)`. | **Négatif** |
| 2 | Appels directs aux 24 exports write-family (`_write`, `_pwrite`, `_fwrite`, `_fprintf`…) ? | **0** (les appels inter-images passent par des îlots de stubs `bl 0x1a00…`/`0x1900…`). | Fait |
| 3 | Appels write confirmés (stubs d'îlot nommés) dans les fonctions des cibles ? | **4 sites** : `___swrite` → `_write@0x1900ce6b0` (`x0=[A0+0x12]`, `x1=A1`, `x2=A2`) ; `_sqlite3_config` → `_fprintf@0x1a00d90e0` ; `S(write)` `0x19e833368` → `_write@0x1a00d1370` ; `S(pwrite)` `0x19e833394` → `_pwrite@0x1a00d9440`. | Fait |
| 4 | Forme exacte `x0=A0, x1=A1, x2=const ≤ 4096` parmi les 383 candidats à callee non résolu ? | **3 sites** : `___CFCanonicalNameCompare` (bl `0x18813fb50`, `0x100`), `TXTDictionaryKeyEqual` (bl `0x1900cf1f0`, `1`), `0x19e839e5c` (b local `0x19e834038`, `1` ; le callee appelle `___error`/`0x1a00d95b0`/`___stack_chk_fail`, pas un write). Comparaisons/helper, aucun write. | Fait |
| 5 | Cibles portables au nom « write-like » (108) ? | 39 déréférencent `x0` tôt (pointeur exigé : `FILE*`, `CFWriteStream`, plugin ImageIO…) ; 69 ne touchent pas `x0` dans les 1res insns (callbacks/wrappers : `_fileWrite` utilise **x4**, `_dataWrite`, `KTX…WriteProc`, `ConsumerPutBytes`, `_finalizeWriter`, `_storePointerAt`). **Aucune** n'écrit avec `fd=a0`. | **Négatif** |

---

## 1. Méthode

- `lib.py` : lecture LIEF des 43 images (sections, `LC_FUNCTION_STARTS`, exports/symboles),
  désassemblage capstone (`skipdata`), table des exports write-family.
- `scan.py` : pour chacune des 4 361 cibles uniques de `agents/universe2/out/auth_div0.tsv`
  (5 440 slots), désassemble la fonction qui la contient (début = `LC_FUNCTION_STARTS`, plafond
  16 Ko), suit grossièrement les registres `x0..x28` (constantes, `ldr [reg+#off]`, `adrp/add`,
  `mov`, `adrp+ldr`→slot GOT, appels → `ret`) et note chaque appel sortant avec `x0..x3`.
- Classement du callee : `W-*` = export write-family ; `stub-W-*` = stub d'îlot nommé (table
  `agents/stubs-resolve/out/stub_symbols_all.tsv`, 169 stubs de la région `0x1a00c8000+`,
  complétée par une ancre de cette vague, ci-dessous) ; `local`/`ext` = cible dans un `__text`
  extrait ; `field` = pointeur de fonction lu dans une structure ; `got`/`island`/`indirect` =
  non résolu.
- Ancre write de la région `0x1900c…` : `___swrite` (`0x189533c0c`, libsystem_c) =
  `ldrsh w0,[x0,#0x12] ; sxtw x2,w2 ; bl 0x1900ce6b0` → **`0x1900ce6b0` = écriture (fd, buf, n)**
  (le fd est lu dans `FILE*+0x12`).
- `names.py` : filtre des cibles dont le symbole contient write/put/append/emit/dump/flush/send/
  store (108), avec la 1re instruction qui utilise `x0`.
- Reproduction : `sh run_all.sh` (exit 0 ; ~15 s ; nécessite `/tmp/nb-ios-venv` et
  `/tmp/nb-wave24/dsc`, variables `FDW_PY`/`FDW_DSC`).

## 2. Faits mesurés

- 4 361 cibles uniques, 29 bibliothèques (libcorecrypto incluse, 0 cible manquante ; 8 cibles ne
  sont pas un début de fonction, aucune fonction > 16 Ko, 0 échec).
- 17 146 appels sortants dans ces fonctions : `island` 5 544, `ext` 5 421, `local` 3 752,
  `field` 1 080, `indirect` 798, `stub-named` 547, `stub-W-fd` 3, `stub-W-fmt` 1.
- 24 exports write-family (`out/write_stubs.tsv`) : libsystem_kernel 13 (`_write` `0x23fd88028`,
  `_pwrite` `0x23fd89d58`, `_writev`, `_pwritev`, `___write_nocancel`, `_guarded_write_np`…),
  libsystem_c 11 (`_fwrite` `0x189533914`, `_fprintf`, `_fputs`, `_fputc`, `_puts`, `_printf`,
  `_dprintf`, `_send`…). **0 appel `bl` direct** à l'un d'eux.
- 4 sites write confirmés (`out/candidates.txt` §A) : les deux wrappers `aSyscall` (`S(write)`
  `0x19e833368` → `_write@0x1a00d1370` ; `S(pwrite)` `0x19e833394` → `_pwrite@0x1a00d9440`,
  avec `x0=A0, x1=A1, x2=A2`), `___swrite` (`x0=[A0+0x12], x1=A1, x2=A2`), `_sqlite3_config`
  → `_fprintf` (message d'erreur). Dans `out/write_calls.tsv`, la colonne `symbol` est le symbole
  le plus proche de `auth_div0.tsv` : les wrappers `aSyscall` y apparaissent `_sqlite3_rekey_v2`.
- 383 candidats « forme » (`out/shape_calls.tsv` : callee non résolu, `0 < x2 const ≤ 4096`),
  tous libs ; 3 seulement ont `x0=A0, x1=A1` (§0 q4) ; 119 ont `x0=A0` (dont `CFURL`/`MG…` avec
  d'autres `x1`).
- 108 cibles write-like (`out/write_named.txt`) : exemples — `___CPCGDestinationKTXDataConsumerPutBytes`
  (`ldr x8,[x0]`), `_finalizeWriter` (`ldr x0,[x0,#0x10]`), `_dataWrite` (`ldp x9,x10,[x0,#8]`),
  `_fileWrite` (`mov x20,x4 ; ldr w0,[x4,#8]`), `_boundPairWrite`, `CFNetworkWriteStream::httpStreamWrite`,
  `WriteStreamCallbacks::_write`, `CoreWriteStreamCFStreamSupport::_stream_write`,
  `PDFWritePlugin::ConsumerPutBytes` (tail `b 0x1879b3580`), `KTXWritePlugin::WriteProc`,
  `_ktxTexture1/2_WriteToNamedFile/Stream/Memory`, `___swrite`.

## 3. Hypothèses et limites

- **Îlots de stubs non nommés** : dans les images extraites, `__auth_got` est à zéro et les îlots
  vivent dans un sous-cache non extrait ; `ipsw dyld a2s` exige la dsc locale (absente). Seuls
  169 stubs (région `0x1a00…`) + 1 ancre (`0x1900ce6b0`) sont nommés. Donc 5 544 appels `island`
  restent anonymes : un appel `write` d'une cible vers un îlot d'une autre région (ex. `0x18813…`,
  `0x1900cf…`) ne serait pas compté. Atténuation : aucun nom write-like parmi les cibles, aucun
  export write-family appelé directement, et les candidats de forme `x0=A0, x1=A1` sont des
  comparaisons.
- **Suivi des registres approximatif** : les expressions au-delà d'un `ldr`/`mov` simple sont
  notées `op:…`/`?` ; `x0=A0` peut être perdu après un `bl` local. Les comptes `x1=A1` sont donc
  des minima. Les 383 candidats sont fournis pour vérification manuelle.
- `_fileWrite` ignore `x0` et lit `x4` (info) : avec 4 arguments seulement, `x4` n'est pas
  contrôlé. `_sqlite3_config` → `_fprintf` n'écrit pas sur un fd.
- **Hypothèse (non testée)** : aucune de ces cibles ne donne `write(fd, buf, petit N)`. La seule
  voie restante côté SQLite pour « tampon choisi » serait un autre dispatcheur donnant un 2e
  argument choisi (vague 24, agent `disp2-scan`), pas une cible write.
- Pas d'émulateur arm64e, pas d'appareil.

## 4. Fichiers

`lib.py`, `scan.py`, `names.py`, `cands.py`, `run_all.sh`, `RAPPORT.md`,
`out/write_stubs.tsv`, `out/write_calls.tsv`, `out/shape_calls.tsv`, `out/write_named.txt`,
`out/candidates.txt`, `out/summary.txt`, `logs/`.
