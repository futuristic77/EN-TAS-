# EN-TAS Desktop Agent (Foundation 01)

Agent modulaire multiplateforme (Windows & Linux) écrit en Python 3.11 standard library.

## Commandes

- Diagnostic local hors ligne (aucun appel réseau) :
  ```bash
  python3 agents/desktop/src/main.py --diagnostic --json
  ```
- Enregistrer le consentement explicite local :
  ```bash
  python3 agents/desktop/src/main.py --grant-consent --api-url http://localhost:8000/api/v1
  ```
- Envoyer un enregistrement et un heartbeat unique :
  ```bash
  python3 agents/desktop/src/main.py --connect-once
  ```
- Armer l'arrêt d'urgence local :
  ```bash
  python3 agents/desktop/src/main.py --emergency-stop
  ```
- Désinstallation propre :
  ```bash
  python3 agents/desktop/src/main.py --uninstall
  ```
