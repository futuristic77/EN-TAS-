# EN-TAS — Distributed Computing Network

> **La puissance du collectif.**

EN-TAS (du nouchi ivoirien *« en tas »* : nombreux, en grand nombre) est un projet d'infrastructure informatique distribuée conçu pour connecter progressivement des ordinateurs appartenant à des particuliers, étudiants, cybercafés et entreprises.

Ce dépôt correspond à **Foundation 01** : la mise en place de l'architecture logicielle indépendante, des modèles de base de données, de l'API backend, de l'agent desktop Windows/Linux (diagnostic matériel et télémétrie sécurisée) et de la console d'administration web.

> **Périmètre Foundation 01** : Aucune exécution de tâche cliente distribuée, aucun minage de cryptomonnaies et aucun système de paiement réel ne sont actifs dans cette phase.

## Structure du monorepo

```text
EN-TAS/
├── apps/web/                 # Application web Next.js (App Router, TypeScript, Tailwind CSS)
├── services/api/             # API backend FastAPI, SQLAlchemy 2.0, Pydantic, Alembic
├── services/scheduler/       # Évaluateur de disponibilité des nœuds (Foundation 01 standby)
├── agents/desktop/           # Agent desktop modulaire Windows & Linux (Python 3.11 stdlib)
├── agents/shared/            # Constantes de protocole partagées entre agents
├── packages/shared-types/    # Contrats TypeScript partagés
├── infrastructure/           # Schéma SQL PostgreSQL et fichiers Docker Compose
├── docs/                     # Documentation technique complète
├── .github/workflows/        # Intégration continue GitHub Actions
├── server.ts                 # Pont Express + Vite pour l'aperçu local immédiat (port 3000)
└── src/                      # Point d'entrée Vite pour l'aperçu web local
```

> **Note d'architecture** : La racine du dépôt (`server.ts`, `vite.config.ts`, `src/`) sert uniquement d'**aperçu de développement** sur le port `3000`. En production, `apps/web` (Next.js) communique directement avec `services/api` (FastAPI) via le proxy `/api/v1` (`ENTAS_API_INTERNAL_URL`) et PostgreSQL 16.

## Démarrage rapide

### 1. Prérequis

- Node.js 22+ et npm 10+
- Python 3.11+
- PostgreSQL 16 (requis en production ; SQLite possible en tests locaux)

### 2. Aperçu web de développement (port 3000)

```bash
npm install
npm run dev
```

Ouvrez ensuite `http://localhost:3000` puis initialisez le compte administrateur d'aperçu ou connectez-vous. Le diagnostic matériel s'effectue toujours depuis la machine du contributeur avec l'agent Python ci-dessous (jamais en sondant le serveur distant).

### 3. Agent desktop sur la machine contributrice (mode diagnostic hors ligne)

```bash
python3 agents/desktop/src/main.py --diagnostic --json
```

### 4. Backend FastAPI & migrations Alembic

```bash
cd services/api
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

## Tests

```bash
# Tests TypeScript (Vitest)
npm test

# Vérification TypeScript
npm run lint

# Tests Python stdlib (Agent desktop + Scheduler)
npm run test:py

# Tests FastAPI (après installation de requirements.txt)
pytest services/api/tests -v
```

## Documentation

- [Architecture générale](docs/ARCHITECTURE.md)
- [Sécurité](docs/SECURITY.md)
- [API REST](docs/API.md)
- [Base de données](docs/DATABASE.md)
- [Agent desktop](docs/AGENT.md)
- [Feuille de route](docs/ROADMAP.md)
- [Déploiement](docs/DEPLOYMENT.md)
- [Contribution](docs/CONTRIBUTING.md)

## Licence

Apache-2.0 — voir [LICENSE](LICENSE).
