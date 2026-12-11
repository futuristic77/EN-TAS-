# Guide de déploiement — EN-TAS

## Option A : Développement gratuit local / VPS modeste (Docker Compose)

```bash
cp .env.example .env
# Éditer .env : définir POSTGRES_PASSWORD, ENTAS_SECRET_KEY (>=32 chars aléatoires) et ENTAS_BOOTSTRAP_TOKEN (>=16 chars)
docker compose -f infrastructure/docker/docker-compose.yml up --build -d

# Initialiser le premier administrateur côté serveur (atomique) :
docker compose -f infrastructure/docker/docker-compose.yml exec api \
  python -m app.cli bootstrap-admin \
  --email admin@votre-domaine.org \
  --display-name "Admin EN-TAS" \
  --password "MotDePasseRobuste12+"
```

Note : le conteneur `api` exécute automatiquement `python -m app.cli migrate` (attente PostgreSQL + `alembic upgrade head`) avant le démarrage d'Uvicorn. En développement local SQLite hors Docker, lancez `cd services/api && python -m app.cli migrate` avant de démarrer l'API.

Services exposés :
- PostgreSQL : `localhost:5432`
- API FastAPI : `http://localhost:8000/api/v1/docs`
- Web Next.js : `http://localhost:3001` (relaye `/api/v1/*` au runtime vers `ENTAS_API_INTERNAL_URL`, soit `http://api:8000` dans Docker)

## Option B : Frontend sur Vercel + Backend séparé

- **`apps/web`** peut être déployé gratuitement sur Vercel en configurant le *Root Directory* sur `apps/web` et :
  - soit `ENTAS_API_INTERNAL_URL` (côté serveur Next.js, recommandé pour garder les requêtes en same-origin `/api/v1/*`),
  - soit `NEXT_PUBLIC_API_URL` vers votre instance FastAPI HTTPS (dans ce cas, ajouter l'URL Vercel exacte dans `ENTAS_CORS_ORIGINS` sur FastAPI).
- Ne jamais placer `ENTAS_SECRET_KEY`, `ENTAS_BOOTSTRAP_TOKEN` ou `DATABASE_URL` dans une variable `NEXT_PUBLIC_*`.
- **Important** : Vercel ne doit pas héberger PostgreSQL ni les tâches de calcul longues. `services/api` et PostgreSQL doivent être hébergés séparément (VPS Linux, Fly.io, Railway ou serveur communautaire auto-hébergé).

## Option C : Développement piloté depuis Android

Lorsque vous travaillez depuis un smartphone Android :
- Modifiez et poussez vos branches sur GitHub.
- Laissez `.github/workflows/ci.yml` exécuter automatiquement TypeScript, Vitest, Pytest, les migrations PostgreSQL et les tests Windows/Linux de l'agent.
