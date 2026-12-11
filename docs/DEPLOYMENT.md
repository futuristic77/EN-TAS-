# Guide de déploiement — EN-TAS

## Option A : Développement gratuit local / VPS modeste (Docker Compose)

```bash
cp .env.example .env
# Éditer .env et définir des mots de passe et ENTAS_SECRET_KEY aléatoires
docker compose -f infrastructure/docker/docker-compose.yml up --build
```

Services exposés :
- PostgreSQL : `localhost:5432`
- API FastAPI : `http://localhost:8000/api/v1/docs`
- Web Next.js : `http://localhost:3001`

## Option B : Frontend sur Vercel + Backend séparé

- **`apps/web`** peut être déployé gratuitement sur Vercel en configurant le *Root Directory* sur `apps/web` et la variable `NEXT_PUBLIC_API_URL` vers votre instance FastAPI HTTPS.
- **Important** : Vercel ne doit pas héberger PostgreSQL ni les tâches de calcul longues. `services/api` et PostgreSQL doivent être hébergés séparément (VPS Linux, Fly.io, Railway ou serveur communautaire auto-hébergé).

## Option C : Développement piloté depuis Android

Lorsque vous travaillez depuis un smartphone Android :
- Modifiez et poussez vos branches sur GitHub.
- Laissez `.github/workflows/ci.yml` exécuter automatiquement TypeScript, Vitest, Pytest, les migrations PostgreSQL et les tests Windows/Linux de l'agent.
