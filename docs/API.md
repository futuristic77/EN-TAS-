# Documentation API REST — EN-TAS (Foundation 01)

Base URL par défaut (FastAPI) : `http://localhost:8000/api/v1`  
Proxy runtime Next.js (`apps/web`) : `/api/v1/*` (`src/app/api/v1/[...path]/route.ts`) -> `${ENTAS_API_INTERNAL_URL}/api/v1/*`  
Documentation OpenAPI interactive : `http://localhost:8000/api/v1/docs`

## Authentification, Bootstrap & Matrice RBAC

| Endpoint | Public | `viewer` / `contributor` | `operator` | `admin` | Agent (`agent_token`) |
|---|---:|---:|---:|---:|---:|
| `GET /api/v1/health` | Oui | Oui | Oui | Oui | — |
| `GET /api/v1/auth/bootstrap-status` | Oui | Oui | Oui | Oui | — |
| `POST /api/v1/auth/bootstrap-admin` | Jeton serveur `ENTAS_BOOTSTRAP_TOKEN` + verrou unique | — | — | — | — |
| `POST /api/v1/auth/register` (`contributor`/`viewer` uniquement) | Oui | — | — | — | — |
| `POST /api/v1/auth/login` | Oui | — | — | — | — |
| `GET /api/v1/auth/me` | Non (`401`) | Oui | Oui | Oui | — |
| `POST /api/v1/admin/users` | Non (`401`) | Non (`403`) | Non (`403`) | Oui | — |
| `GET /api/v1/dashboard` | Non (`401`) | Oui (sessions & logs masqués) | Oui | Oui | — |
| `GET /api/v1/overview`, `/devices`, `/hardware`, `/tasks`, `/contributions`, `/ledger`, `/settings` | Non (`401`) | Oui | Oui | Oui | — |
| `GET /api/v1/audit-logs` | Non (`401`) | Non (`403`) | Oui | Oui | — |
| `POST /api/v1/devices/{id}/toggle-pause` | Non (`401`) | Non (`403`) | Oui | Oui | — |
| `POST /api/v1/devices/{id}/revoke` | Non (`401`) | Non (`403`) | Oui | Oui | — |
| `POST /api/v1/demo/clear`, `/demo/restore` | Non (`401`) | Non (`403`) | Oui | Oui | — |
| `PUT /api/v1/settings` | Non (`401`) | Non (`403`) | Oui | Oui | — |
| `POST /api/v1/devices/register` | Consentement explicite requis | — | — | — | Oui |
| `POST /api/v1/agents/heartbeat` | Non (`401`) | — | — | — | Oui |

## Initialisation du premier administrateur

L'inscription publique (`POST /api/v1/auth/register`) refuse systématiquement les rôles `admin` et `operator` (`403 Forbidden`).

Deux voies atomiques sécurisées existent lors du premier déploiement :

1. **Via CLI serveur (recommandé en production / SSH / Docker)** :
   ```bash
   cd services/api
   python -m app.cli bootstrap-admin --email admin@exemple.org --display-name "Admin EN-TAS" --password "<mot-de-passe-12+-chars>"
   ```
2. **Via HTTP protégé par secret serveur** (`POST /api/v1/auth/bootstrap-admin`) :
   - Exige que `ENTAS_BOOTSTRAP_TOKEN` (>= 16 caractères) soit configuré côté serveur (sinon `503 Service Unavailable`).
   - Exige l'en-tête `X-Bootstrap-Token` correspondant (`hmac.compare_digest`, sinon `403 Forbidden`).
   - Verrouillé en base par la table `bootstrap_locks` (`id='primary_admin'`).

## Endpoints agents (machines contributrices)

### `POST /api/v1/devices/register`
Enregistre une machine contributrice et son inventaire matériel vérifié localement par l'agent desktop.
- **Condition obligatoire** : `"explicit_consent_granted": true` (sinon HTTP `400`).
- **Protection** : bloque avec `403` toute machine au statut `revoked`.

### `POST /api/v1/agents/heartbeat`
Enregistre un point de télémétrie en mode veille (`assigned_task_id: null` obligatoire en Foundation 01).
- **Authentification** : `Authorization: Bearer <agent_token>` non révoqué et non expiré (`401` sinon).
