# Base de données — EN-TAS (Foundation 01)

Moteur cible : **PostgreSQL 16**  
ORM & Migrations : **SQLAlchemy 2.0 + Alembic** (`services/api/migrations/versions/0001_initial_schema.py`)  
Schéma SQL de référence : `infrastructure/database/schema.sql`

> Tous les identifiants primaires et clés étrangères utilisent `VARCHAR(36)` (chaînes UUID v4) afin de garantir une parité stricte entre `schema.sql`, SQLAlchemy et SQLite en test.

## Modèles relationnels

1. **`users`** : comptes utilisateurs, rôles (`admin`, `operator`, `contributor`, `viewer`), mot de passe haché (`password_hash`).
2. **`devices`** : machines contributrices identifiées par `device_fingerprint` unique, liées optionnellement à `users.id` (`ON DELETE SET NULL`), statut (`online`, `offline`, `paused`, `revoked`), `is_demo`.
3. **`hardware_inventory`** : relation 1-à-1 avec `devices` (`device_id` unique, `ON DELETE CASCADE`). Stocke CPU, architecture, cœurs/threads, RAM, JSON des GPU vérifiés et plafonds autorisés (`allowed_cpu_percent`, `allowed_ram_percent`, `allowed_gpu_percent`).
4. **`agent_sessions`** : jetons Bearer révocables liés à `devices` (`token_hash` unique, `token_prefix`, `expires_at`, `revoked_at`, `last_ip_hash`).
5. **`resource_metrics`** : séries temporelles de télémétrie (`cpu_usage_percent`, `ram_usage_percent`, `gpu_usage_percent`, `temperature_celsius`), indexées sur `(device_id, recorded_at)`.
6. **`tasks`** : structure préparée des tâches distribuées (`task_code` unique, `task_type`, `status`, `assigned_device_id`, `duration_seconds`).
7. **`contributions`** : suivi des fenêtres de disponibilité (`period_start`, `period_end`, `uptime_minutes`, plafonds autorisés).
8. **`wallet_ledger`** : structure comptable future protégée par `CHECK (is_real_financial_value = FALSE)` tant que les paiements ne sont pas activés.
9. **`audit_logs`** : journal horodaté des événements système, utilisateur et agent.
10. **`network_settings`** : paramètres réseau persistants (intervalles de heartbeat, délais d'inactivité, consentement explicite, plafonds CPU/RAM/GPU par défaut).
11. **`bootstrap_locks`** : verrou atomique à ligne unique (`id = 'primary_admin'`) empêchant toute course critique lors de la création du premier administrateur.

## Exécuter les migrations

```bash
cd services/api
alembic upgrade head
```
