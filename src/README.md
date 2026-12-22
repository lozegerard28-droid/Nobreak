# src/ — Code source de Nobreak

**Aucun code fonctionnel à ce jour.** Nobreak n'existe pas encore comme
logiciel : la condition préalable (faille de signature ou chaîne d'accès
équivalente sur iOS 27.3) n'est pas résolue (cf. `docs/03-pistes.md`).

## Ce qui y sera construit (phases P3+ de `docs/00-matrice.md`)

```
src/
  installer/     — l'installateur d'apps IPA permanent (cœur « TrollStore-like »)
  helper/        — composant privilégié installé une fois (mécanisme selon la faille)
  coretrust/     — couche de signature (ChOma ou équivalent, port iOS 26+ :
                   CS_EXECSEG_MAIN_BINARY, erreur 181 / PR #967 à résoudre)
  ui/            — interface simple (objectif 9) : liste d'apps, installation
                   d'IPA depuis Files/Safari, gestion
  cli/           — outil de ligne de commande pour tests (xtool-compatible)
```

## Règles

- Ne jamais commiter de binaire signé, de provisionning profile, de certificat.
- Chaque composant documenté dans `docs/` (prérequis, build, limites).
- Un prototype n'est « fonctionnel » qu'après test concluant sur appareil
  (règle projet : jamais de revendication sans preuve).
