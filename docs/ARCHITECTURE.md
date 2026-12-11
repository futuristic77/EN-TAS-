# Architecture générale — EN-TAS (Foundation 01)

## 1. Rôle définitif des composants

1. **`apps/web` (Application web Next.js de production)** : console d'administration et de supervision, authentifiée via jeton Bearer en mémoire (`Authorization: Bearer`), communiquant avec FastAPI via le Route Handler dynamique `/api/v1/[...path]` (`apps/web/src/app/api/v1/[...path]/route.ts`) qui résout `ENTAS_API_INTERNAL_URL` au runtime (ou URL HTTPS dédiée `NEXT_PUBLIC_API_URL`).
2. **`services/api` (Backend FastAPI de production)** : source de vérité métier, authentification JWT HS256, RBAC strict, gestion des jetons d'agents révocables, inventaire et journal d'audit.
3. **PostgreSQL 16 + Alembic** : stockage persistant de production (11 tables métier + `alembic_version`), migré automatiquement au démarrage du conteneur API (`docker-entrypoint.sh` -> `python -m app.cli migrate`).
4. **`agents/desktop` (Agent contributeur Windows & Linux)** : logiciel exécuté **sur les machines contributrices** (jamais sur le serveur cloud pour inspecter le visiteur). Supporte le diagnostic hors ligne (`--diagnostic --json`), le consentement explicite (`--grant-consent`) et l'arrêt d'urgence (`--emergency-stop`).
5. **`services/scheduler` (Évaluateur de veille standby)** : évalue fraîcheur des heartbeats, statut, mode de permission, limites de ressources et exclusion des nœuds suspendus/révoqués. **`dispatch_enabled = False` strictement en Foundation 01.**
6. **Racine Vite + Express (`server.ts`, `src/`, `vite.config.ts`)** : pont **uniquement destiné à l'aperçu de développement** sur le port `3000` (pour tester l'interface en mémoire sans PostgreSQL externe). L'application Next.js `apps/web` ne dépend pas de `server.ts`.

## 2. Flux de communication de production

```text
[Navigateur opérateur / contributeur]
   │  HTTPS + JWT en mémoire (Authorization: Bearer)
   ▼
[apps/web — Next.js (:3001 / Vercel)]
   │  Route Handler runtime /api/v1/[...path] -> ENTAS_API_INTERNAL_URL (aucun secret NEXT_PUBLIC_*)
   ▼
[services/api — FastAPI (:8000)] ◄────► [PostgreSQL 16 + Alembic]
   ▲
   │  HTTPS + Bearer agent_token révocable (consentement explicite)
[Machine Contributrice : agents/desktop (Windows / Linux)]
```
