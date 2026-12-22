# lab/ — Environnement expérimental et outils

*Ce dossier contient scripts, extraits binaires (locaux, **non commités** si
volumineux) et résultats de tests. Le dépôt ne contient que les scripts,
rapports et petits transcripts — jamais d'IPSW, kernelcache ni DMG (voir
CONTRIBUTING.md).*

## Structure attendue (partiellement sur machine Linux, à importer)

```
lab/
  README.md              — ce fichier
  fileset_extract.py     — extraction d'un composant d'un noyau fileset
  13pro/                 — IPSW extraits, kernelcache, sptm, txm, kexts (NON commités)
    extracted/27.3_24C69/kernel/kernelcache.macho
    extracted/27.3_24C69/firmware/{sptm,txm}.bin
    kexts/               — CoreTrust + AMFI × 8 versions (petits fichiers, OK à commiter)
  sqlite/                — tests SQLite/FTS5 locaux (ASAN) + transcripts
  sqlite-prim/           — primitives SQLite (rapport)
  backupd/               — env/ + prof/ rapports d'analyse backupd
  img4tool/              — (build local, non commité)
```

## État (2026-12-22, IA 3)

- Le contenu ci-dessus existe sur `/home/martin/jailbreak-research` et n'est
  **pas encore importé** (demande COM.md #1). Ce dépôt n'en contient que la
  description.
- À ajouter : `lab/aea/` pour les DMG déchiffrés (locaux, non commités) et
  `lab/backupd/{27.3,27.3.1}/` pour les binaires extraits (locaux).
