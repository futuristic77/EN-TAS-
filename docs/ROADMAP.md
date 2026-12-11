# Feuille de route — EN-TAS

## Phase 1 : Foundation 01 (Livrée)
- Monorepo indépendant et CI GitHub Actions.
- Console d'administration web (`apps/web` + aperçu local).
- API FastAPI + modèles PostgreSQL + migrations Alembic.
- Agent desktop Windows & Linux : diagnostic local et télémétrie sécurisée.

## Phase 2 : Isolation & Sandboxing (Prochaine étape)
- Conception de l'exécution isolée (Docker rootless / Firecracker / gVisor selon OS).
- Signatures cryptographiques des tâches et vérification d'intégrité.
- Tests de charge et benchmark matériel automatisé.

## Phase 3 : Ordonnanceur distribué
- File d'attente asynchrone, appariement matériel (VRAM, architecture, disponibilité).
- Tolérance aux pannes, réassignation de tâches et contrôle de qualité des résultats.

## Phase 4 : Marketplace & Rétribution
- Étude juridique, réglementaire et économique par zone géographique.
- Comptabilisation vérifiable des unités de calcul et paiements transparents.
