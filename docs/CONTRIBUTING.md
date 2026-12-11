# Guide de contribution — EN-TAS

Merci de contribuer à EN-TAS (*La puissance du collectif*).

## Règles de base

1. **Aucune dépendance propriétaire cachée** : privilégier les standards ouverts et le code autonome.
2. **Vérité technique** : ne jamais afficher de données simulées comme réelles ; toute donnée d'exemple doit être marquée comme telle.
3. **Sécurité d'abord** : ne jamais commiter de fichier `.env`, clé privée ou jeton.
4. **Tests obligatoires** : toute modification doit passer la suite CI (`.github/workflows/ci.yml`).

## Workflow Git recommandé (compatible mobile / GitHub)

1. Créez une branche dédiée (`feat/nom-fonctionnalite` ou `fix/nom-correctif`).
2. Vérifiez vos changements localement si possible (`npm test`, `npm run lint`, `npm run test:py`).
3. Ouvrez une Pull Request vers `main` et vérifiez que tous les jobs GitHub Actions (`web-and-shared-types`, `api-backend`, `desktop-agent-matrix`) sont verts avant fusion.
