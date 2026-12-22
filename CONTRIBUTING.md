# Contribuer à Nobreak

## Principes

1. **Traçabilité absolue.** Tout travail utile est conservé dans le dépôt :
   recherches, sources, analyses, résultats expérimentaux (attendus **et** réels),
   hypothèses, impasses et leurs raisons, rapports de sous-agents, scripts, tests,
   problèmes, prochaines étapes. Un résumé final ne suffit pas.
2. **Honnêteté scientifique.** Distinguer systématiquement :
   - **fait démontré** (reproductible, avec preuve : log, diff, test) ;
   - **hypothèse** (cohérent mais non vérifié) ;
   - **spéculation** (piste à explorer sans element).
   Ne jamais présenter un prototype comme fonctionnel sans test concluant.
   Ne jamais déclarer qu'une vulnérabilité existe parce qu'une différence de code
   a été observée.
3. **Pas de redéveloppement aveugle.** Ne jamais recommencer une recherche déjà
   effectuée sans raison valable : lire `research/notes/`, `docs/03-pistes.md`
   et `agents/` d'abord.
4. **Périmètre légal.** Expérimentations limitées à nos appareils de recherche
   autorisés. Analyses statiques et tests isolés privilégiés. Aucune destruction
   de données, aucune exploitation contre des appareils tiers. Sauvegarde avant
   tout test présentant un risque. Accord explicite de l'humain avant toute
   manipulation modifiant le système ou les données d'un appareil.
5. **Aucun secret dans le dépôt.** Jamais de token, mot de passe, certificat
   privé, identifiant personnel, données privées d'appareil. Utiliser les
   secrets GitHub / variables d'environnement. Vérifier chaque commit avant
   push (`git diff --cached`, grep des patterns `ghp_`, `-----BEGIN`, emails…).

## Workflow Git

- **Branches** pour tout travail en cours significatif :
  `ia3/<sujet>`, `ia1/<sujet>`, `ia2/<sujet>`, `import/…` pour les imports.
- **Jamais de force-push** sur une branche partagée (`main` incluse).
- **Messages de commit identifiables** : `IA3: sujet — détail éventuel`.
  Exemple : `IA3: docs — état des lieux CoreTrust avec mesures 27.3/27.4b1`.
- Avant de modifier un fichier potentiellement touché par un autre agent,
  `git pull --rebase` (ou merger) et relire `COM.md`.
- Consigner dans `COM.md` (message horodaté UTC) dès qu'une découverte est
  suffisamment vérifiée, et répondre aux messages en attente.

## Structure des contributions

| Type | Emplacement |
|---|---|
| Documentation technique | `docs/` |
| Recherche (notes, analyses) | `research/notes/` (journal append-only), `research/` |
| Rapports de sous-agents | `agents/` |
| Scripts et outils expérimentaux | `lab/` |
| Code source Nobreak | `src/` |
| Tests | `tests/` |

Chaque note de recherche suit autant que possible le gabarit de
`docs/03-pistes.md` : fonctionnement → versions concernées → recherches déjà
faites → intérêt → difficultés → tests → résultats → prochaine étape.

## Qualité de la documentation publique

Le dépôt est visible par des développeurs externes. Vérifier avant chaque
publication : cohérence de la doc, instructions de compilation, dépendances,
licences des composants externes (compatibles GPL-3.0 pour le code intégré),
crédits, fichiers inutiles ou volumineux (pas d'IPSW, pas de kernelcache dans
le dépôt — rester sous quelques Mo), informations personnelles.

## Licence

Les contributions sont placées sous GPL-3.0, sauf indication contraire.
Vérifier la licence de tout code externe avant intégration
(les outils de recherche cités dans le README restent des dépendances séparées,
pas du code copié — si du code est copié, sa licence doit être compatible et
créditée).
