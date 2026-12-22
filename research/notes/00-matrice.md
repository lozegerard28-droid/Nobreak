# 00 — Matrice des appareils et des protections

## 1. Nos appareils aujourd'hui

| Appareil | Puce | Dernière iOS possible | Notre iOS | Jailbreak public |
| --- | --- | --- | --- | --- |
| iPhone 7 / 7 Plus | A10 | 15.8.x | 15.8.6 et 15.8.8 | Oui : Dopamine 3 (kfd `landa` jusqu'à 15.8.6, support A10 15.8.7–15.8.8) et palera1n (checkm8, A8–A11). |
| iPhone 11 | A13 | 27.x | 27.0 (capture du 21/12 ; build 24A437 à confirmer) | Oui jusqu'à 18.7.1 et 26.0–26.0.1 (Dopamine 3). Non sur 27.x. |
| iPhone 13 Pro | A15 | 27.x | 27.3 (24C69) | Oui jusqu'à 17.3.1 (Dopamine 3, bypass Titan). Non au-delà. |

Conséquence : l'iPhone 7 est déjà fait. La cible principale est **l'iPhone 13
Pro en 27.3**. L'iPhone 11 en 27.0 n'est qu'un banc secondaire (l'utilisateur
ne l'a pas souvent avec lui).

## 2. Ce qui protège le code sur chaque puce

D'après Apple (Platform Security) et The Apple Wiki :

| Puce | iOS ≤ 26 | iOS 27 |
| --- | --- | --- |
| A10 (iPhone 7) | pas de PPL ni SPTM | n'ira jamais (arrêté à iOS 15) |
| A11 | PPL (pas de SPTM) | arrêté à iOS 16 |
| A12 | PPL | PPL |
| A13 (iPhone 11) | PPL | **SPTM + TXM** (depuis iOS 27.0) |
| A14 (iPhone 12) | PPL | **SPTM + TXM** (depuis iOS 27.0) |
| A15+ (iPhone 13 Pro) | SPTM + TXM depuis iOS 17.0 | SPTM + TXM |

- **PPL** : couche qui protège les tables de pages et la signature du code.
  Contournements publics connus : Rocket / Titan (≤ 17.3.1), dmaFail (≤ 16.5.1),
  Momentarius (A12/A13, non corrigeable par logiciel).
- **SPTM + TXM** : remplaçant de PPL depuis iOS 17 sur A15+, étendu à A13/A14
  et M1 dans iOS 27.0. SPTM tourne à un niveau plus privilégié que le noyau
  (GL1/GL2) ; TXM (GL0) décide quel code a le droit de s'exécuter. Un accès
  lecture/écriture noyau ne suffit plus.
- **PAC** : signature des pointeurs. Une faille permettait de contourner PAC
  avec un accès lecture/écriture noyau (CVE-2026-113926). Elle est corrigée
  dans 27.3.
- **MIE (A19+)** : pas concerné par nos appareils.

## 3. Contournements PPL/SPTM publics par version

D'après The Apple Wiki (page « PPL/SPTM Bypasses », 23/09/2026) :

| iOS | Bypass publics |
| --- | --- |
| 15 | tlbFail, gallium, dmaFail |
| 16 | gallium, Rocket, Titan, dmaFail |
| 17 | Rocket, Titan, sparrow, **Momentarius** |
| 18 | **Momentarius** |
| 26 | **Momentarius** |
| 27 | **Momentarius** (A12/A13 uniquement) |

Momentarius est un défaut du matériel (co-processeur graphique) trouvé par
staturnz et TheRealClarity. Il est « quasi impossible à corriger », mais
seulement pour A12 et A13. Le code source (MIT) est dans `upstream/momentarius`.

Titan (A14–A17, iOS 16.1–17.3.1) a été corrigé en iOS 17.4 bêta 4. Depuis,
aucun contournement SPTM public sur A14/A15.

## 4. Ce qui manque, cible par cible

| Cible | Entrée bac à sable | Faille noyau | Contournement SPTM/PPL | Reste (userland) |
| --- | --- | --- | --- | --- |
| iPhone 7, 15.8.6 / 15.8.8 | kfd (public) | kfd (public) | PPL : Rocket/Titan (public) | Dopamine 3 existe déjà |
| iPhone 11, 27.0 (secondaire) | hotd0g (listé 15.0–27.3 RC) | à faire (failles corrigées en 27.3 ouvertes ; Terminus 27.0–27.2.1 non publié) | **Momentarius** (public, A13 ; démo Slopamine sur iOS 27) | Dopamine 3 |
| **iPhone 13 Pro, 27.3** | **hotd0g confirmé sur 24C69** (22/12) : conteneurs + Media en lecture-écriture, Library/Mobile Documents en lecture ; Library pas encore atteint | **à faire** (aucun public) | **à faire sur A15** (aucun public depuis 17.3.1) | offsets 27.3 (Dopamine 3 déjà écrit pour SPTM) ; piste CVE-2026-145459 (backupd, root) ouverte sur 27.3 : au labo, SQL smuggling par VACUUM confirmé sur SQLite 3.54.0 et crash ASan FTS5 reproduit ; pas d'exploit iPhone |

L'option « redescendre le 13 Pro en 27.2.1 » a été étudiée puis **écartée le
21/12/2026** : le 13 Pro reste en 27.3 (voir section 6).

## 5. Contexte : les failles corrigées en 27.3

Sur notre iPhone 13 Pro en 27.3, ces failles sont **corrigées** : elles ne
sont pas utilisables. Elles restent ouvertes sur 27.2.1 et 27.0 (iPhone 11,
et tout 13 Pro qui redescendrait en 27.2.1).

Les notes Apple de 27.3 listent des failles noyau (UAF, course, double free,
etc.), un contournement PAC et deux contournements des protections mémoire
(« Secure Exclaves »). Elles sont « Available for: iPhone 11 and later ».
Comparer le noyau 27.2.1 et le noyau 27.3 montre où Apple a corrigé (voir
`02-correctifs-27.3.md`).

Une analyse tierce `[non vérifié]` du diff 27.2 → 27.3 (`Ping-2o/duper-cves`)
rattache CVE-2026-145402 / 145396 à une validation `phystokv_reason` côté
noyau (`arm_init_sptm.c`) et au retypage des pages partagées avec les
Exclaves. Les UAF, courses et le contournement PAC n'ont pas été localisés
par cette analyse.

## 6. Décision du 21/12/2026 : rester en 27.3

- L'utilisateur a choisi de **rester en iOS 27.3** et de chercher nous-mêmes
  les deux briques manquantes (faille noyau, contournement SPTM sur A15).
- Le downgrade vers 27.2.1 (encore signé le 21/12) est donc écarté.
- Conséquence : les failles corrigées en 27.3 (section 5) ne servent plus de
  base de travail. On cherche des failles encore ouvertes en 27.3, en
  priorité par comparaison avec les versions suivantes (27.4 bêta 1 sorti
  le 15/12 ; 27.3.1, sorti le 21/12, n'apporte rien côté noyau : voir
  `02-correctifs-27.3.md`, section 5).
- Pas de Mac : travail depuis Windows/Linux + sideload (voir `04-sans-mac.md`).
  Linux : `xtool-beta` 2.0.0-beta.5 installé et connecté (compte Apple
  gratuit secondaire) ; hotd0g compilé et **testé sur le 13 Pro (24C69) le
  22/12** : conteneurs d'apps et `Media` en lecture-écriture,
  `Library/Mobile Documents` en lecture ; `Library` pas encore atteint
  (voir `03-pistes.md` § 6). Windows : sauvegarde et secours sideload.
- Piste ouverte sur 27.3 : CVE-2026-145459 (MobileBackup/backupd), corrigée
  dans 27.3.1 par restriction de dossiers ; le code SQLite n'est pas changé
  (voir `05-cve-2026-145459.md`). Au labo (22/12) : SQL smuggling par
  `VACUUM` confirmé sur SQLite 3.54.0 et crash ASan FTS5 reproduit via
  `VACUUM INTO` ; `backupd` et `BackupAgent2` tournent en root ; aucune
  exploitation sur iPhone à ce jour.
