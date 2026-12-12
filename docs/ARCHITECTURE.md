# Architecture générale — EN-TAS (Foundation 01 & Foundation 02)

## 1. Rôle définitif des composants

1. **`apps/web` (Application web Next.js de production)** : console d'administration et de supervision, authentifiée via jeton Bearer en mémoire (`Authorization: Bearer`), communiquant avec FastAPI via le Route Handler dynamique `/api/v1/[...path]` (`apps/web/src/app/api/v1/[...path]/route.ts`) qui résout `ENTAS_API_INTERNAL_URL` au runtime (ou URL HTTPS dédiée `NEXT_PUBLIC_API_URL`).
2. **`services/api` (Backend FastAPI de production)** : source de vérité métier, authentification JWT HS256, RBAC strict, gestion des jetons d'agents révocables, registre public de clés Ed25519 (`signing_service.py`), signature d'enveloppes de démonstration inoffensives, collecte de benchmarks, inventaire et journal d'audit.
3. **PostgreSQL 16 + Alembic** : stockage persistant de production (14 tables métier + `alembic_version` sous la révision `0002_foundation_02_security`), migré au démarrage du conteneur API (`docker-entrypoint.sh` -> `python -m app.cli migrate`).
4. **`agents/shared` (Noyau partagé de protocole et sécurité)** :
   - `protocol.py` : versions de protocole, constantes `DISPATCH_ENABLED = False`, `PAYOUTS_ENABLED = False`, plafond `MAX_SAFE_RESOURCE_PERCENT = 90`.
   - `sandbox_spec.py` : `SandboxPolicy`, confinement strict de chemins et validation zéro montage hôte.
   - `crypto_ed25519.py` : implémentation RFC 8032 Ed25519 (accélération `cryptography` côté API ou Python pur stdlib côté agent).
   - `task_envelope.py` : enveloppes signées, `TrustKeyStore` (rotation/révocation), et `ReplayGuard` persistant.
5. **`agents/desktop` (Agent contributeur Windows & Linux)** : exécuté uniquement sur les machines contributrices. Ajoute en Foundation 02 `sandbox.py` (détection honnête des capacités d'isolation par OS, exécution isolée stricte de sondes inoffensives avec refus si aucun runtime n'est disponible) et `benchmark.py` (Niveau A passif et Niveau B borné sur consentement explicite).
6. **`services/scheduler` (Évaluateur de veille standby)** : évalue fraîcheur des heartbeats, statut, mode de permission, limites de ressources, disponibilité d'un sandbox (`sandbox_available`) et synchronisation du trust store (`trust_store_synced`). **`dispatch_enabled = False` strictement maintenu.**
7. **Racine Vite + Express (`server.ts`, `src/`, `vite.config.ts`)** : pont uniquement destiné à l'aperçu de développement sur le port `3000` (sans dépendance PostgreSQL). L'application Next.js `apps/web` ne dépend pas de `server.ts`.

## 2. Flux de communication et de confiance

```text
[Navigateur opérateur / contributeur]
   │  HTTPS + JWT en mémoire (Authorization: Bearer)
   ▼
[apps/web — Next.js (:3001 / Vercel)]
   │  Route Handler runtime /api/v1/[...path] -> ENTAS_API_INTERNAL_URL (aucun secret NEXT_PUBLIC_*)
   ▼
[services/api — FastAPI (:8000)] ◄────► [PostgreSQL 16 + Alembic (0002)]
   ▲                                         │ (clés publiques uniquement + audit)
   │  HTTPS + Bearer agent_token révocable   ▼
   │  + sync TrustKeyStore (Ed25519 public) + soumission DeviceBenchmark
[Machine Contributrice : agents/desktop (Windows / Linux)]
   ├── Vérification locale Ed25519 + ReplayGuard + SandboxPolicy
   └── SandboxManager (refus strict sans runtime OS vérifié ; zéro fallback hôte)
```
