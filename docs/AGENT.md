# Architecture de l'agent desktop — EN-TAS (Foundation 01 & Foundation 02)

L'agent desktop (`agents/desktop/`) est écrit en Python 3.11 en s'appuyant sur la bibliothèque standard afin de s'exécuter sur **Windows** et **Linux** sans dépendances obligatoires côté machine contributrice.

## Modules partagés (`agents/shared/`)

| Module | Rôle |
| --- | --- |
| `protocol.py` | Constantes de protocole (`0.2.0`), verrous `DISPATCH_ENABLED = False` / `PAYOUTS_ENABLED = False`, plafond 90 %. |
| `sandbox_spec.py` | Spécification `SandboxPolicy` (réseau désactivé, zéro montage hôte) et confinement des chemins. |
| `crypto_ed25519.py` | Primitives Ed25519 RFC 8032 (Python pur stdlib ou accélération `cryptography`). |
| `task_envelope.py` | Enveloppes signées, `TrustKeyStore` public (rotation/révocation) et `ReplayGuard` persistant. |

## Modules internes (`agents/desktop/src/`)

| Module | Rôle |
| --- | --- |
| `hardware_detector.py` | Détection OS, CPU, RAM (`/proc` sous Linux, `GlobalMemoryStatusEx` sous Windows) et GPU vérifiés (`nvidia-smi`, `lspci`). |
| `system_monitor.py` | Relevé de la charge CPU, utilisation RAM et temps de fonctionnement. |
| `agent_identity.py` | Empreinte machine SHA-256 déterministe sans exposer les données personnelles. |
| `config_manager.py` | Stockage local dans `~/.entas/` (`agent_config.json`, `trust_store.json`, `replay_cache.json`) et désinstallation propre. |
| `permission_manager.py` | Vérification du consentement explicite, consentement deep benchmark et mode (`diagnostic_only`, `connected_idle`, `suspended`). |
| `resource_limiter.py` | Plafonds configurables CPU/RAM/GPU bornés à 90 % maximum. |
| `emergency_stop.py` | Interrupteur matériel local via le fichier `~/.entas/EMERGENCY_STOP`. |
| `sandbox.py` | Détection des capacités d'isolation par OS (`assess_sandbox_capabilities`) et `SandboxManager` (refus strict sans runtime vérifié). |
| `benchmark.py` | Diagnostic léger Niveau A (`run_light_diagnostic`) et benchmark approfondi Niveau B (`run_deep_benchmark`). |
| `network_client.py` | Client HTTPS/HTTP imposant TLS hors `localhost` (registration, heartbeat, sync trust store, upload benchmark). |
| `logging_setup.py` | Journalisation filtrant automatiquement les jetons `entas_ag_*`. |

## Commandes CLI principales

1. **Diagnostic local (par défaut, sans réseau)** :
   ```bash
   python3 agents/desktop/src/main.py --diagnostic --json
   ```
2. **Audit des capacités d'isolation OS** :
   ```bash
   python3 agents/desktop/src/main.py --sandbox-check
   ```
3. **Exécution d'une sonde sandbox de démonstration (nécessite `--grant-consent` + runtime d'isolation réel)** :
   ```bash
   python3 agents/desktop/src/main.py --sandbox-demo
   ```
4. **Benchmark Niveau A (passif)** et **Niveau B (consentement explicite)** :
   ```bash
   python3 agents/desktop/src/main.py --benchmark-light
   python3 agents/desktop/src/main.py --confirm-deep-benchmark --benchmark-deep
   ```
5. **Vérification locale d'une enveloppe Ed25519 signée** :
   ```bash
   python3 agents/desktop/src/main.py --verify-envelope chemin/enveloppe.json
   ```
6. **Désinstallation propre** : `python3 agents/desktop/src/main.py --uninstall` supprime `~/.entas` (configuration, trust store et cache anti-rejeu inclus).
