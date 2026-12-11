# Architecture générale — EN-TAS (Foundation 01)

## 1. Principes directeurs

1. **Indépendance plateforme** : aucune dépendance à un fournisseur cloud propriétaire ou à une plateforme d'IA générative.
2. **Coût initial nul** : technologies open source gratuites (Next.js, React, FastAPI, PostgreSQL, Python 3.11, GitHub Actions).
3. **Séparation claire des responsabilités** :
   - **Frontend (`apps/web`)** : interface d'administration et de supervision.
   - **Backend (`services/api`)** : source de vérité métier, authentification des agents, inventaire et audit.
   - **Ordonnanceur (`services/scheduler`)** : évaluation de fraîcheur et d'éligibilité des nœuds (sans dispatch en Foundation 01).
   - **Agent desktop (`agents/desktop`)** : logiciel autonome exécuté chez le contributeur volontaire.
   - **Contrats partagés (`packages/shared-types`)** : types TypeScript canoniques alignés sur Pydantic et PostgreSQL.

## 2. Flux d'architecture Foundation 01

```text
[Machine Contributeur]
   └── Agent Python (diagnostic local / mode connecté avec consentement)
          │  HTTPS + Bearer Token révocable
          ▼
[services/api — FastAPI] ◄────► [PostgreSQL + Alembic]
          │
          ├──► [services/scheduler] (lecture seule / évaluation de veille)
          └──► [apps/web — Next.js] (supervision administrateur)
```

## 3. Justification de l'ajustement structurel (aperçu racine)

Pour permettre un lancement instantané en environnement léger (ou preview sur port `3000`) sans nécessiter Docker ni PostgreSQL installé localement :

- `src/App.tsx` importe directement `EnTasConsole` depuis `apps/web/src/features/dashboard/EnTasConsole.tsx`, évitant toute duplication des composants UI.
- `server.ts` implémente un pont Express exposant les routes `/api/v1/*` et capable d'invoquer `agents/desktop/src/main.py --diagnostic --json`.
- Ce pont n'altère en rien l'autonomie de `apps/web` (Next.js) ni celle de `services/api` (FastAPI), qui restent les composants cibles pour le déploiement de production.
