# Sécurité — EN-TAS (Foundation 01 & Foundation 02)

La sécurité d'une infrastructure distribuée repose sur un principe fondamental : **aucun nœud contributeur et aucun serveur central ne doit accorder une confiance aveugle**.

## 1. Garanties côté machine contributrice (Agent desktop)

- **Consentement explicite obligatoire** : par défaut, l'agent démarre en mode `diagnostic_only` sans aucune communication réseau. L'enregistrement (`explicit_consent_granted`) et le benchmark approfondi (`deep_benchmark_consent`) exigent chacun un consentement explicite.
- **Zéro accès aux fichiers personnels et confinement des chemins** : `validate_requested_mounts` interdit tout montage hôte (`allow_host_mounts = False`) et `validate_confined_sandbox_path` rejette chemins absolus POSIX/Windows, lettres de lecteur, traversées `..` et liens symboliques sortant du bac à sable.
- **Refus strict sans runtime d'isolation vérifié (zéro fallback hôte)** : `SandboxManager` refuse catégoriquement d'exécuter une sonde sandbox (`SandboxUnavailableError`) lorsqu'aucun runtime OS vérifié n'est disponible. Aucune exécution directe non isolée sur l'hôte n'est tolérée.
- **Isolation réseau et privilèges nuls** : `network_mode = "none"`, `allow_privileged = False`, `allow_privilege_escalation = False`, rootfs lecture seule, utilisateur non-privilégié et nettoyage vérifié (`SandboxCleanupError` si le répertoire éphémère subsiste).
- **Limitation matérielle configurable** : plafonds CPU, RAM et GPU bornés à `90 %` maximum (`MAX_SAFE_RESOURCE_PERCENT`), y compris pour le benchmark Niveau B qui s'interrompt si la charge hôte dépasse la marge de sécurité.
- **Arrêt d'urgence (`EMERGENCY_STOP`)** : la présence du fichier `~/.entas/EMERGENCY_STOP` coupe immédiatement toute communication réseau, interrompt tout benchmark en cours et tue tout processus sandbox actif.
- **Protection des jetons locaux et anti-rejeu** : sur Linux/POSIX, `agent_config.json`, `trust_store.json` et `replay_cache.json` sont protégés (`0o600`), les logs filtrent `entas_ag_*`, et `TrustKeyStore` rejette explicitement toute clé privée.

## 2. Garanties cryptographiques Ed25519 (Foundation 02)

- **Clés privées exclusivement côté serveur** : `services/api/app/services/signing_service.py` conserve les graines privées Ed25519 en mémoire serveur (ou via `ENTAS_SIGNING_PRIVATE_KEY_B64`), tandis que la base PostgreSQL (`signing_keys`) et les endpoints `/security/trust-keys` et `/agents/trust-keys` n'exposent que les clés publiques.
- **Vérification stricte côté agent** : `verify_task_envelope` contrôle la version du protocole (`entas-ed25519-v1`), l'algorithme `Ed25519`, l'autorisation du `task_type` (démos inoffensives uniquement), `execution_requires_sandbox = True`, la fenêtre temporelle `issued_at`/`expires_at`, l'empreinte `SHA-256` du payload canonique, l'état non révoqué de la clé dans `TrustKeyStore`, la signature avec séparateur de domaine `ENTAS-TASK-V1\x00`, et l'unicité `(task_id, nonce)` via `ReplayGuard`.
- **Rotation et révocation immédiate** : un administrateur peut faire tourner la clé active (`POST /api/v1/security/trust-keys/rotate`) ou révoquer une clé compromise (`POST /api/v1/security/trust-keys/{key_id}/revoke`), invalidant immédiatement sa vérification après synchronisation.

## 3. Garanties côté API backend (`services/api`) & Frontend (`apps/web`)

- **Authentification & RBAC strict** : routes privées protégées par Bearer JWT HS256 ; rotation/révocation des clés réservées à `admin`, signature d'enveloppes de démonstration réservée à `operator`/`admin`, consultation des logs/sessions restreinte à `operator`/`admin`.
- **Contrainte de périmètre en base** :
  - `wallet_ledger` : `CHECK (is_real_financial_value = FALSE)` (`allow_payouts = False`).
  - `signed_task_envelopes` : `CHECK (is_harmless_demo = TRUE)` et liste blanche fermée de types de démo (`dispatch_enabled = False`).
  - `device_benchmarks` : `CHECK (max_cpu_percent_used BETWEEN 0 AND 90)` et `CHECK (max_ram_percent_used BETWEEN 0 AND 90)`.
- **Aucun secret dans Git** : toutes les variables sensibles (`ENTAS_SECRET_KEY`, `ENTAS_BOOTSTRAP_TOKEN`, `ENTAS_SIGNING_PRIVATE_KEY_B64`) sont externalisées hors du dépôt.

## 4. Documents complémentaires Foundation 02

- [`docs/SANDBOX.md`](./SANDBOX.md) : matrice d'isolation par OS, limitations honnêtes Linux vs Windows, et procédure de test réel.
- [`docs/CRYPTOGRAPHY.md`](./CRYPTOGRAPHY.md) : protocole Ed25519 RFC 8032, format d'enveloppe, rotation/révocation et anti-rejeu.
- [`docs/BENCHMARKS.md`](./BENCHMARKS.md) : spécification Niveau A / Niveau B et garanties d'innocuité.
