# Documentation API REST — EN-TAS (Foundation 01 & Foundation 02)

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
| `GET /api/v1/overview`, `/devices`, `/hardware`, `/tasks`, `/contributions`, `/ledger`, `/settings`, `/benchmarks` | Non (`401`) | Oui | Oui | Oui | — |
| `GET /api/v1/security/trust-keys` | Non (`401`) | Oui (clés publiques uniquement) | Oui | Oui | — |
| `POST /api/v1/security/trust-keys/rotate` | Non (`401`) | Non (`403`) | Non (`403`) | Oui | — |
| `POST /api/v1/security/trust-keys/{key_id}/revoke` | Non (`401`) | Non (`403`) | Non (`403`) | Oui | — |
| `POST /api/v1/security/demo-envelopes` | Non (`401`) | Non (`403`) | Oui | Oui | — |
| `GET /api/v1/audit-logs` | Non (`401`) | Non (`403`) | Oui | Oui | — |
| `POST /api/v1/devices/{id}/toggle-pause` | Non (`401`) | Non (`403`) | Oui | Oui | — |
| `POST /api/v1/devices/{id}/revoke` | Non (`401`) | Non (`403`) | Oui | Oui | — |
| `POST /api/v1/demo/clear`, `/demo/restore` | Non (`401`) | Non (`403`) | Oui | Oui | — |
| `PUT /api/v1/settings` | Non (`401`) | Non (`403`) | Oui | Oui | — |
| `POST /api/v1/devices/register` | Consentement explicite requis | — | — | — | Oui |
| `POST /api/v1/agents/heartbeat` | Non (`401`) | — | — | — | Oui |
| `GET /api/v1/agents/trust-keys` | Non (`401`) | — | — | — | Oui |
| `POST /api/v1/agents/benchmarks` | Non (`401`) | — | — | — | Oui |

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

## Endpoints Foundation 02 — Trust Store, Enveloppes de démo & Benchmarks

### `GET /api/v1/agents/trust-keys?device_id=<id>`
Synchronise la liste des clés publiques Ed25519 (`active`, `grace_rotated`, `revoked`). Ne contient **jamais** de clé privée.
- **Authentification** : `Authorization: Bearer <agent_token>` valide et non révoqué.

### `POST /api/v1/security/trust-keys/rotate` (Admin) et `POST /api/v1/security/trust-keys/{key_id}/revoke` (Admin)
Effectue la rotation vers une nouvelle paire Ed25519 serveur ou révoque immédiatement un `key_id`.

### `POST /api/v1/security/demo-envelopes` (Operator / Admin)
Génère et signe une enveloppe de démonstration inoffensive (`sandbox_demo_probe` ou `hardware_verification_demo`) avec `execution_requires_sandbox: true` et `dispatch_enabled: false`. Contrôle SQL `CHECK (is_harmless_demo = TRUE)`.

### `POST /api/v1/agents/benchmarks` (Agent) & `GET /api/v1/benchmarks` (Authentifié)
Enregistre les rapports de benchmark Niveau A (`light_diagnostic`) ou Niveau B (`deep_benchmark`).
- Un `deep_benchmark` sans `explicit_consent_granted: true` est rejeté (`403`).
- Tout plafond CPU ou RAM supérieur à `90 %` est rejeté (`422` Pydantic + contrainte SQL `CHECK`).
