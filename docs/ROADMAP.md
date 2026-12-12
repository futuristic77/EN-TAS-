# Feuille de route — EN-TAS

## Phase 1 : Foundation 01 (Validée)
- Monorepo indépendant et CI GitHub Actions.
- Console d'administration web (`apps/web` + aperçu local).
- API FastAPI + modèles PostgreSQL + migrations Alembic (`0001_initial_schema`).
- Agent desktop Windows & Linux : diagnostic local et télémétrie sécurisée.

## Phase 2 : Foundation 02 — Isolation, Sandboxing & Sécurité (Implémentation technique en cours de validation CI)
- Spécification stricte d'isolation (`agents/shared/sandbox_spec.py`) et gestionnaire sandbox (`agents/desktop/src/sandbox.py`) avec **refus strict sans contournement hôte** lorsqu'aucun runtime vérifié n'est disponible.
- Vérification cryptographique Ed25519 RFC 8032 (`agents/shared/crypto_ed25519.py`, `agents/shared/task_envelope.py`), registre de confiance (`signing_keys`), rotation, révocation immédiate et anti-rejeu persistant (`ReplayGuard`).
- Benchmark matériel à deux niveaux : Niveau A (`light_diagnostic` passif) et Niveau B (`deep_benchmark` sur consentement explicite avec plafond ≤ 90 % et arrêt d'urgence).
- Migration Alembic `0002_foundation_02_security`, endpoints de registre de clés / enveloppes de démonstration inoffensives / benchmarks, et prérequis scheduler `sandbox_available` + `trust_store_synced`.
- **Garde-fou maintenu** : `dispatch_enabled = False` et `allow_payouts = False` ; aucune exécution de tâche client distribuée.

## Phase 3 : Ordonnanceur distribué (Non démarrée)
- File d'attente asynchrone, appariement matériel (VRAM, architecture, disponibilité).
- Tolérance aux pannes, réassignation de tâches et contrôle de qualité des résultats.

## Phase 4 : Marketplace & Rétribution (Non démarrée)
- Étude juridique, réglementaire et économique par zone géographique.
- Comptabilisation vérifiable des unités de calcul et paiements transparents.
