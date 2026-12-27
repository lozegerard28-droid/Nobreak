# C10 (sandbox __const), C4 (PF_KEY), C7 (VFS file-unencrypt) — passe du 27/12/2026

Agents de référence : `agents/kernel-274-diff/RAPPORT.md` (diff 27.3→27.4b1),
`agents/kernel-nday/RAPPORT.md` (atteignabilité C1–C10), `agents/hid-sep-reach/RAPPORT.md`
(C1/C2 clos). Statique uniquement, aucun appareil. Binaries frais re-téléchargés le
27/12 par plages HTTP (`remotezip`, script en §5) : kernelcache 27.4b1
`kernelcache.release.iphone14` (IPSW `iPhone14,2_27.4_24D5036h_Restore.ipsw`,
membre décompressé 68 419 584 o = taille du rapport de diff) et kext sandbox
extrait des deux versions (`lab/scripts/fileset_extract.py`,
`com.apple.security.sandbox`).

## 1. C10 — `com.apple.security.sandbox` : `__TEXT.__const` +8 208 o

### Faits mesurés

| Section | 27.3 (24C69) | 27.4b1 (24D5036h) |
|---|---|---|
| `__TEXT.__os_log` | 0x1d90 o, VA `0xfffffff007954a48` | 0x1d90 o |
| `__TEXT.__const` | **0x1f5989 o** (2 054 537 o), VA `0xfffffff0079567e0`, fichier `0x63c0` | **0x1f7999 o** (2 062 745 o), Δ = **+0x2010 = +8 208 o** |
| `__TEXT.__cstring` | 0x6f3e o | 0x6f3e o — **contenu octet-identique** (vérifié par comparaison directe) |
| `__TEXT_EXEC.__text` | 0x39ff8 o | 0x39ff8 o — même taille ; 14 617 octets diffèrent, uniquement par relocalisation (ADRP/ADRP+ADD vers les nouvelles VA de segments) |
| `__DATA_CONST.__const` | 0x3948 o | 0x3948 o — pointeurs décalés de `0x19950`/`0xa3f40` selon la zone (relocalisation) |

- Les **0x249c2 premiers octets** de `__const` sont **identiques** entre les deux
  versions. Premier octet différent à `const+0x249c2` ; aucun alignement franc
  ensuite (suffixe commun : 0x135 o seulement), ce qui indique que les valeurs
  suivantes sont des **indices/offsets absolus dans le blob** décalés par
  l’insertion, pas un simple append en fin de section. Exemple au premier diff
  (u16 LE) : 27.3 `…80 64 a0 cc 18…` → 27.4b1 `…80 39 a2 cc 81…` après le même
  littéral `…r-client-class\0` : les tokens d’index ont bougé de ±2 dans la
  zone, puis la dérive s’amplifie.
- Le code du kext référence directement `const+0x249c0` (site
  `0xfffffff009fd5d9c`, adrp+add brut vérifié) — exactement au bord du premier
  diff : la zone modifiée est donc un objet **consulté par le code** (table
  d’indexation des profils/opérations), pas un append de données inertes.
  Les autres xréfs directes vers `__const` sont des tables en tête de section
  (`+0xa0`, `+0xb0`, `+0xe8`, `+0x1a4`, `+0x1c0`, `+0x210` — tables d’indices
  u32 lues par 1–2 sites chacune) et deux zones en milieu de section :
  `+0xdc2e8/+0xdc2f0` (table u32 `…c8 c9 ca cb cc cd ce cf d1 d5 d7 d8…`) et
  `+0xdc87c` (table u16 identité `0,1,2,…,15…`). **Ces tables de tête et de
  milieu sont dans la zone identique (avant +0x249c2)** : les structures
  d’indexation globales n’ont pas changé ; seul le contenu à partir de
  +0x249c0 a bougé.
- Format observé dans le blob (à partir des dumps) : flux de jetons u16
  entrelacés de littéraux. Deux formes de littéraux vues : (a) préfixe u16
  longueur + octets (+ padding), p. ex. `21 00 "com.apple.developer.cs.allow-jit"`
  (33 o), `1f 00 "com.apple.private.cs.allow-jit"` (31 o) ; (b) octet préfixe
  `0x40+len` suivi du littéral, p. ex. à `const+0x1447a` :
  `49 "com.apple."`, `47 "cmphoto."`, `44 "dicom"`, `4b "videotoolbox"` —
  i. e. le premier octet lu par un regex est le préfixe du littéral suivant.
  Les jetons répétés (p. ex. `0x2813`, `0x1328`) sont des indices dans des
  tables de chaînes/opérations (noms d’opérations dans `__cstring`, inchangé).
- Différence de littéraux (méthode : runs imprimables ≥8 o dont le contenu
  nettoyé du préfixe n’existe **nulle part** comme sous-chaîne dans l’autre
  blob — pas un simple diff d’ensembles de regex) :
  - **Nouveaux en 27.4b1** (extraits) : `com.apple.internal.soundautoconfigservice`,
    `backgroundassets.bapoc.absent`, `/usr/local/bin/xcvmtouchid`,
    `com.apple.recap-services.service`, `catchingnow.madamada.keyboard`,
    `com.apple.TextInputUI.SystemKeyboard`, `com.apple.linkd.liveactivity`,
    `com.apple.siri.tether` (en forme pleine ; 27.3 n’avait que le suffixe
    `siri.tether`), `com.apple.Maps.MapsSync.shared`,
    `cascade.donationrequest.Siri.ConversationRecap`,
    `com.apple.siri.accessoryinteractions.announce`, `com.apple.healthchatd`,
    `com.apple.mobilerepair.shipmode`, `com.apple.musicd.NotifyMeService`,
    `com.apple.AuthenticationServices.AuthenticationServicesAgent.PhoneNumberVerification`,
    `anomaly.hex.mobile.keyboard`, `com.roeyaretzki.AK.EnglishKeyboard`,
    `ScreenTimeAgent.accessresponder`, keyboards divers, `/private/var/db/datadetectors/sys…`,
    `/private/var/MobileAsset/PreinstalledAssetsV2/InstallWithOs…` (déjà présent
    en 27.3 sous une autre forme tronquée au regex près).
  - **Présents en 27.3, absents en 27.4b1** : `com.apple.ThreadNetwork.xpc`,
    `com.apple.developer.networking.manage-thread-network-credentials`,
    `com.apple.siri.attendingstates.xpc` (forme pleine),
    `com.apple.assistant.device-context` (forme pleine),
    `com.apple.dt.backgroundassets.developmentoverride` (forme pleine),
    `mailq.sync.xpc` (forme pleine), `com.apple.agentmanager.server.itemStatus`,
    `com.apple.eyereliefd`, `bin/mkdir`, `usr/bin/cksum`.

### Lecture

La quasi-totalité des littéraux nouveaux/disparus sont des **noms de services
Mach/XPC de démons système** (siri.*, healthchatd, musicd, mobilerepair,
linkd, MapsSync…) ou des extensions de clavier — exactement ce qu’on attend
d’une mise à jour des **profils builtin des démons plateforme** entre 27.3 et
27.4b1 (nouveaux démons, services renommés). Plusieurs « disparitions » sont
des changements de forme (pleine ↔ suffixe) liés à la déduplication du pool
de littéraux après insertion, pas des suppressions de règles démontrées.

**Aucun élément ne montre un assouplissement du profil d’application** :
- `__cstring` (noms d’opérations, messages) est identique ;
- les tables d’indexation globales en tête de `__const` (< +0x249c2) sont
  identiques ;
- le profil d’une app sandboxée est assemblé côté userland (sandboxd/
  containermanagerd) et passé au noyau ; les blobs de ce kext sont la
  collection builtin des profils système/démons.

**Verdict C10 : non concluant sur le plan sémantique fin, mais aucune piste
d’assouplissement sandbox-app démontrée.** Le décodage sémantique complet
(jeton par jeton, par profil) reste à faire si on veut prouver qu’aucune
règle d’un profil partagé n’a été relâchée entre 27.3 et 27.4b1. Ce n’est
**pas** un candidat d’entrée depuis hotd0g en l’état.

## 2. C4 — PF_KEY : entitlement ajouté en 27.4b1, absent en 27.3

Fonction d’attachement PF_KEY (protosw `pr_attach` du domaine AF_KEY),
27.3 : `0xfffffff00a729358` (284 o) ; 27.4b1 : `0xfffffff00a7db95c` (336 o).
Vérifié par désassemblage direct des deux binaires frais.

**27.4b1 ajoute, avant l’allocation du socket keycb** :
```
ldrh w8, [x0, #0x16]        ; flags du socket
tbnz w8, #7, -> allocation  ; bit7 = socket interne/privilégié : pas de contrôle
mrs  x0, tpidr_el1          ; processus courant
bl   proc_get_pid/task …    ; (0xa39d130 puis 0xa39c6e8)
cmp  x0, [global]           ; processus système (initproc) ?
b.eq -> erreur 1            ; (branche erreur : w0=1)
… blraa (GOT+0x1c8, disc 0xe4fe) avec x1 = "com.apple.private.network.pfkey"
cbz  w0, -> allocation      ; entitlement présent : on continue
mov  w0, #1                 ; sinon erreur
```
Le reste de la fonction est inchangé (allocation 0x8004, installation des
pointeurs protosw `+0x18`, compteurs, retour 0).

**27.3 : aucun de ces contrôles.** La fonction enchaîne directement
allocation `bl 0xa271cf8` (type `0x8004`), callbacks, compteurs. La chaîne
`com.apple.private.network.pfkey` est absente du KC 27.3 (0 occurrence,
vérifié sur le binaire frais).

### Atteignabilité

- Contexte **root dans BackupAgent2** (profil `(allow default)` d’après
  `agents/backupd-flow-static`) : `socket(AF_KEY, …)` + envoi de messages
  SADB sont atteignables en 27.3 sans entitlement. C’est une **surface
  post-RCE backupd** : aucune faille mémoire n’est démontrée ici ; c’est le
  parseur (voir ci-dessous) qu’il faudrait auditer pour un primitif noyau.
- Contexte **app sandboxée uid 501 (hotd0g)** : non déterminé dans cette
  passe. Le profil par défaut d’application est assemblé par sandboxd en
  userland (pas dans le KC) ; le KC ne permet pas de trancher si
  `system-socket` y est refusé pour AF_KEY. À ne pas affirmer.
- Parseur : `key_parse` est localisé (xréf du littéral
  `key_parse: invalid message length.` à `0xfffffff00a7181bc`, fonction
  commençant vers `0xfffffff00a718074`, ~0x800+ o ; `key_msg2sp` xréf à
  `0xfffffff00a716954` ; `key_getsaddbaddr` a 8 sites de littéral d’erreur
  (`ext_len < sizeof(sadb_address)+…`) entre `0xa7190e4` et `0xa725d2c`).
  Les chaînes d’erreur montrent que les contrôles de longueur d’extensions
  existent déjà en 27.3 (`key_parse: invalid message length`,
  `PF_KEY version mismatched`, `invalid address extension`,
  `ext_len < sizeof(struct sadb_address) + sa_len`, `PFKEY_UNIT64(len) <=
  UINT16_MAX` à plusieurs endroits). **Audit instruction par instruction
  du parseur non fait dans cette passe** — c’est le travail restant, pas
  un verdict.

**Verdict C4 : gate d’entitlement confirmé ajouté en 27.4b1 ; en 27.3 la
surface PF_KEY est ouverte sans entitlement (au moins pour un processus
root non sandbox-restrictif). Aucun bug mémoire démontré.**

## 3. C7 — VFS : `com.apple.private.security.file-unencrypt-access`

- Fonction cible : `vn_open_auth_retry`, 27.3 `0xfffffff00a469d44`
  (3 032 o ; seule xréf du littéral `vn_open_auth_retry` dans le KC, site
  `0xfffffff00a46a734`, vérifié par scan brut adrp+add).
- Le rapport de diff 27.4b1 (`agents/kernel-274-diff` §C7) décrit un nouveau
  chemin : si le processus n’est pas autorisé, appel `blraa` avec
  `com.apple.private.security.file-unencrypt-access`, erreur `0x16` sinon.
  La chaîne est absente du KC 27.3 (0 occurrence, vérifié).
- Lecture du corps 27.3 (début) : logique de retry d’autorisation
  d’ouverture (`VNOP_OPEN` via callback authentifié `autda` disc `0xd6ef`,
  flags `w27` construits depuis `x22+0xc`/`+0x13c`, bascules `O_RDONLY`-like
  `w20 = flags & 0x40000003`). Le site exact du nouveau contrôle 27.4b1
  (quelle branche `VA_DP_RAWUNENCRYPTED`-like) n’a pas été isolé au niveau
  instruction dans cette passe — **ne pas affirmer la sémantique exacte**
  (accès « raw unencrypted » aux fichiers chiffrés par classe de protection).
- Atteignabilité : comme C4, c’est une surface **root/backupd** en pratique
  (il faut déjà pouvoir ouvrir le fichier et passer l’auth retry) ; pas un
  point d’entrée sandbox démontré. Pas un bug mémoire identifié : un
  contrôle d’accès rétabli en 27.4b1.

**Verdict C7 : restriction d’accès ajoutée en 27.4b1, absente en 27.3 ;
impact = contournement possible d’une protection de fichiers chiffrés pour
un processus déjà privilégié. Aucun primitif mémoire.**

## 4. Limites de cette passe

1. **C10** : pas de décodeur sémantique jeton-par-jeton écrit ; la
  classification « profils de démons » repose sur la nature des littéraux
   diffés et sur l’identité des tables d’indexation/`__cstring`, pas sur une
   reconstruction règle par règle. Un relâchement dans un profil partagé ne
   peut pas être exclu formellement sans ce décodeur.
2. **C4** : parseur PF_KEY (`key_parse`, `key_msg2sp`, `key_getsaddbaddr`,
   handlers SADB_*) non audité instruction par instruction ; seuls les
   sites de chaînes de validation et le gate d’attachement sont établis.
3. **C7** : site exact du contrôle 27.4b1 non isolé en 27.3 ; sémantique
   `RAWUNENCRYPTED` déduite du nom d’entitlement et du rapport de diff.
4. Aucun des trois candidats n’est un point d’entrée depuis une app
   sandboxée ; C4/C7 ne sont utiles qu’après un premier accès privilégié
   (chaîne backupd).

## 5. Reproduction

```sh
# 27.4b1 kernelcache par plages HTTP (remotezip) — ~20 Mo téléchargés
python3 - <<'PY'
from remotezip import RemoteZip
url="https://updates.cdn-apple.com/2026WinterSeed/53988e74-0291-4f2e-89ef-ac4f9144203e/iPhone14,2_27.4_24D5036h_Restore.ipsw"
with RemoteZip(url) as z, z.open("kernelcache.release.iphone14") as s, open("/tmp/kernelcache.release.iphone14","wb") as d:
    while b:=s.read(1<<20): d.write(b)
PY
python3 lab/scripts/im4p_extract.py /tmp/kernelcache.release.iphone14 /tmp/kernelcache274.bin
python3 lab/scripts/fileset_extract.py /tmp/kernelcache274.bin com.apple.security.sandbox /tmp/sandbox_274.macho
python3 lab/scripts/fileset_extract.py /tmp/ct/extracted/27.3_24C69/kernelcache.bin com.apple.security.sandbox /tmp/sandbox_273.macho
# sections : __const fichier 0x63c0 dans les deux machines extraites ;
# 27.3 taille 0x1f5989, 27.4b1 taille 0x1f7999 — voir agents/kernel-274-c10-c4-c7/ (scripts de cette passe)
python3 /tmp/work/mydis.py  0xfffffff00a729358 0x130   # C4 27.3 (pas de gate)
python3 /tmp/work/mydis274.py 0xfffffff00a7db95c 0x180 # C4 27.4b1 (gate pfkey)
python3 /tmp/work/mydis.py  0xfffffff00a469d44 900     # C7 27.3 vn_open_auth_retry
```

## Prochaines passes suggérées (sans appareil)

1. **C4 parseur** : lire `key_parse` (`0xa718074`…) et `key_msg2sp`
   (`0xa716954`…) instruction par instruction en 27.3, en comparant avec
   les contrôles déjà présents dans les chaînes d’erreur ; chercher un
   chemin d’extension SADB dont la longueur n’est pas bornée avant copie.
   Contexte d’emploi réaliste : après RCE backupd (root), pas depuis l’app.
2. **C10 décodeur** : écrire le désassembleur du flux de jetons à partir
   du code d’évaluation du kext (`evaluate.c` d’après `__cstring`), puis
   diff sémantique par profil 27.3↔27.4b1 pour clore formellement
   « aucun relâchement partagé ».
3. **C7** : isoler la branche exacte du contrôle 27.4b1 par diff
   instructionnel de `vn_open_auth_retry` (27.3 `0xa469d44` vs 27.4b1
   `0xa51c0d4`) pour nommer le flag d’ouverture concerné.
