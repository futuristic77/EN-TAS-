# Documentation API REST — EN-TAS (Foundation 01)

Base URL par défaut (FastAPI) : `http://localhost:8000/api/v1`  
Documentation OpenAPI interactive : `http://localhost:8000/api/v1/docs`

## Authentification & RBAC

- `POST /api/v1/auth/register` : crée un compte (`admin` uniquement lors de l'initialisation du premier utilisateur, puis `contributor` par défaut) et retourne un jeton JWT HS256.
- `POST /api/v1/auth/login` : vérifie l'email et le mot de passe PBKDF2-HMAC-SHA256 et retourne un jeton JWT.
- `GET /api/v1/auth/me` : retourne le profil de l'utilisateur authentifié (`Authorization: Bearer <access_token>`).

Les opérations administratives (`POST /devices/{id}/toggle-pause`, `POST /devices/{id}/revoke`, `PUT /settings`) exigent un jeton utilisateur avec rôle `admin` ou `operator` dans FastAPI (`401` si absent, `403` si rôle insuffisant).

## Endpoints principaux

### `GET /api/v1/health`
Vérifie l'état du service backend.

### `GET /api/v1/dashboard`
Retourne l'instantané complet `DashboardSnapshot` aligné avec `@entas/shared-types` et `apps/web`.

### `GET /api/v1/overview`
Retourne les compteurs agrégés : machines enregistrées, connectées, hors ligne, threads CPU, RAM totale, GPU détectés, état du réseau et indicateur `demo_mode_active`.

### `GET /api/v1/devices`
Liste les machines enregistrées avec leur OS, statut (`online`, `offline`, `paused`, `revoked`), mode de permission et dernier heartbeat.

### `POST /api/v1/devices/register`
Enregistre une machine et son inventaire matériel vérifié.

- **Condition obligatoire** : `"explicit_consent_granted": true` (sinon HTTP `400`).
- **Réponse (`201`)** : `device_id`, `session_id`, `agent_token` (affiché une seule fois), `token_prefix`, `permission_mode`.

### `POST /api/v1/agents/heartbeat`
Enregistre un point de télémétrie (`cpu_usage_percent`, `ram_usage_percent`, `gpu_usage_percent`, `uptime_seconds`).

- **Authentification** : en-tête `Authorization: Bearer <agent_token>` (vérifie la non-révocation et la non-expiration).
- **Réponse (`200`)** : `acknowledged: true`, `assigned_task_id: null` (dispatch désactivé en Foundation 01).
- **Erreur (`401`)** : jeton absent, invalide, expiré ou révoqué.

### `POST /api/v1/devices/{device_id}/toggle-pause` *(Rôle admin/operator)*
Bascule l'état d'une machine non révoquée entre `online` et `paused`.

### `POST /api/v1/devices/{device_id}/revoke` *(Rôle admin/operator)*
Révoque immédiatement toutes les sessions actives d'une machine et passe son statut à `revoked`.

### `GET /api/v1/hardware`, `GET /api/v1/tasks`, `GET /api/v1/contributions`, `GET /api/v1/ledger`, `GET /api/v1/audit-logs`
Endpoints de lecture pour l'inventaire matériel, les tâches préparatoires, les contributions, le journal comptable (`payouts_enabled: false`) et les journaux d'audit.

### `GET /api/v1/settings` & `PUT /api/v1/settings` *(PUT : rôle admin/operator)*
Lit ou met à jour les paramètres réseau et plafonds par défaut persistés dans `network_settings`.
