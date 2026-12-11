# Architecture de l'agent desktop — EN-TAS (Foundation 01)

L'agent desktop (`agents/desktop/`) est écrit en Python 3.11 en s'appuyant uniquement sur la bibliothèque standard afin de s'exécuter sur **Windows** et **Linux** sans dépendances complexes.

## Modules internes (`agents/desktop/src/`)

| Module | Rôle |
| --- | --- |
| `hardware_detector.py` | Détection OS, CPU, RAM (`/proc` sous Linux, `GlobalMemoryStatusEx` sous Windows) et GPU vérifiés (`nvidia-smi`, `lspci`). |
| `system_monitor.py` | Relevé de la charge CPU, utilisation RAM et temps de fonctionnement. |
| `agent_identity.py` | Empreinte machine SHA-256 déterministe sans exposer les données personnelles. |
| `config_manager.py` | Stockage local dans `~/.entas/agent_config.json` (permissions `0600` sous POSIX) et désinstallation propre. |
| `permission_manager.py` | Vérification du consentement explicite et du mode (`diagnostic_only`, `connected_idle`, `suspended`). |
| `resource_limiter.py` | Plafonds configurables CPU/RAM/GPU bornés à 90% maximum. |
| `emergency_stop.py` | Interrupteur matériel local via le fichier `~/.entas/EMERGENCY_STOP`. |
| `network_client.py` | Client HTTPS/HTTP imposant TLS hors `localhost`. |
| `logging_setup.py` | Journalisation filtrant automatiquement les jetons `entas_ag_*`. |

## Modes de fonctionnement

1. **Diagnostic local (par défaut)** : aucun appel réseau.
   ```bash
   python3 agents/desktop/src/main.py --diagnostic --json
   ```
2. **Mode connecté** : nécessite `--grant-consent` puis `--connect-once`.
3. **Désinstallation propre** : `python3 agents/desktop/src/main.py --uninstall` supprime `~/.entas`.
