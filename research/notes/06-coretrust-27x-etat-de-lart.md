# Note 06 — CoreTrust 27.x : état de l'art externe + pistes (IA 3, 24/12/2026)

> Mode : **recherche seule, aucun test device** (directive humaine 24/12).

## Source principale (externe, à crédit)

`jaycetheog081-ux/coretrust-extraction` (GitHub) — extraction statique de
`com.apple.kext.CoreTrust` depuis les kernelcaches iPhone14,5 (notre cible :
13 Pro), diff 27.0 → 27.3, scripts + CI (fetch par HTTP range sur l'IPSW via
ipsw.me, décodage lzfse, diff capstone au niveau fonction).

### Faits établis par ce diff

| iOS | Build | CoreTrust `__text` | Note |
|---|---|---|---|
| 27.0 / 27.0.1 | 24A437 / 24A446 | `77a8010d071f4128` | identiques entre eux |
| 27.2 | 24B119 | `0397fd24029b8f3c` | **seul changement de code** |
| 27.2.1 | 24B156 | idem 27.2 | — |
| **27.3** | **24C69** | `d3857572813cf48d` | **code normalisé identique à 27.2.1** (relocalisations seules) |

Changements 27.0 → 27.2 (uniquement) :
1. **Clamp `basicConstraints.pathLenConstraint` ≤ 15** (`text+0x746c`) stocké
   `path_len_plus_1` ∈ 1..16 ; consommé par le validateur de chaîne
   (`text+0x9b48`) — sur 27.0 tout pathLen positif géant était accepté ;
2. **Cap du builder de chaîne à 16 itérations** (`text+0x97d8`, retour
   `0x8000b`) + détection de cycle (`0x80009`) déjà présente ;
3. **OID data** : ajout DER `1.2.840.113635.100.8.7` dans `__TEXT.__const`.

Évaluation du repo externe (à confirmer/infirmer par notre propre pipeline) :
- **durcissement policy/DoS**, pas une fix de corruption mémoire ;
- **pas un contournement de confiance** (racine Apple toujours exigée) ;
- **aucun CVE public CoreTrust 27.x** ; les advisories 27.2/27.3 ne listent pas
  CoreTrust.

## Lecture croisée avec nos connaissances (Nobreak)

- Bugs historiques du composant : **CVE-2022-26766** (ancre racine non vérifiée,
  fix 15.5) et **CVE-2023-41991** (multi-SignerInfo : SHA1 CD = App Store /
  SHA256 CD = réel, fix 16.7/17.0.1, exploit = TrollStore 2 / fastPathSign).
  Le diff 27.x ne montre **aucune réouverture** de ces classes, mais le validateur
  CMS/X.509 de 27.3 n'a jamais été revu publiquement en profondeur.
- Surface d'attaque : tout blob CMS fourni par une app (signature d'installation)
  est du ASN.1 attaquant avant la décision d'ancre — parser + builder de chaîne =
  cibles légitimes d'analyse statique (c'est ce que fait le repo externe).
- Lien P3 : la chaîne d'install = signature acceptée (CoreTrust) **puis**
  enregistrement lsd (erreur 181 / PR967 sur iOS 27). Deux portes distinctes.
- **coretrust_cli (alfiecg24)** : `CTEvaluate*` en userland via
  `MobileInBoxUpdate.framework` = harness de test du validateur — mais
  exécution **device-only** → **bloqué par la directive « stop téléphone »**
  (à réactiver uniquement si l'humain rouvre le device).

## Ce que je lance ensuite (100 % local, Linux)

1. **Cloner `coretrust-extraction` + rejouer ses scripts** en local :
   - valider leur pipeline (fetch_coretrust.py / diff_coretrust.py) ;
   - **étendre le diff au-delà de 27.x** : 27.3 vs **16.6.1 / 17.0** (régions
     autour des bugs connus : gestion multi-signer, ancre racine, classification
     signataires) pour chercher des régressions incomplètes ou différences
     subies ;
2. Diffuser les résultats dans `docs/` + COM, croiser avec notre audit
   `audit_codesign.py` (règles CS_EXECSEG) pour la chaîne d'install P3 ;
3. Tenir à jour `docs/sources.md` (sigreturn.com pipeline AMFI/CoreTrust/TXM =
   bonne référence pédagogique, sept. 2026).

## Sources

- https://github.com/jaycetheog081-ux/coretrust-extraction (FINDINGS.md, scripts, CI)
- https://sigreturn.com/blog/ios-code-signing-pipeline/ (AMFI, CoreTrust, trust cache, TXM)
- https://theapplewiki.com/wiki/CoreTrust_Multiple_Signer_Validation_Vulnerability (CVE-2023-41991)
- https://deepwiki.com/opa334/TrollStore/4-coretrust-bypass (fastPathSign détaillé)
- https://github.com/opa334/TrollStore/pull/967 (lsd error 181 — déjà documenté en P3)
