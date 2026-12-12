# Isolation & Sandboxing — EN-TAS (Foundation 02)

## 1. Principe fondamental : zéro contournement hôte

Dans Foundation 02, **aucune tâche ou sonde marquée pour exécution isolée ne peut basculer silencieusement vers une exécution directe sur l'hôte** (`allow_host_fallback = False`).
Si aucun backend d'isolation vérifié par l'OS n'est disponible sur la machine contributrice, `SandboxManager.execute_harmless_demo()` lève `SandboxUnavailableError` et refuse l'exécution.

## 2. Runtimes évalués et réalisme par système d'exploitation

La fonction `assess_sandbox_capabilities()` (`agents/desktop/src/sandbox.py`) inspecte uniquement des mécanismes réels du système courant :

| Système | Runtime détecté | Niveau d'isolation réel | Statut Foundation 02 |
| --- | --- | --- | --- |
| **Linux** | `docker_rootless` (`docker` rootless/non-root + daemon joignable) | Conteneur namespaces + cgroups + `--network=none` + `--read-only` + `--cap-drop=ALL` | Supporté (recommandé par défaut) |
| **Linux** | `gvisor_runsc` (`docker` + runtime `runsc`) | Conteneur avec noyau applicatif gVisor (`--runtime=runsc`) | Supporté |
| **Linux** | `bubblewrap` (`bwrap`) | Namespaces Linux (`--unshare-all`, `--unshare-net`, `--ro-bind`, `--tmpfs`) | Supporté pour binaires statiques/locaux compatibles |
| **Linux** | `firecracker` (`firecracker` + `/dev/kvm`) | Micro-VM KVM dédiée (noyau + rootfs ext4 isolés) | Détecté comme éligible ; nécessite image noyau/rootfs dédiée pour l'orchestration complète |
| **Windows** | `windows_hyperv_docker` (Docker Desktop / isolation Hyper-V) | Conteneur isolé par hyperviseur Hyper-V + `--network=none` | Supporté sous Windows avec Docker actif |
| **Windows** | `windows_job_sandbox` (Job Objects Win32 sans Hyper-V) | Limites processus/mémoire/UI uniquement (pas d'isolation réseau/FS de niveau VM) | Signalé comme **isolation partielle insuffisante** — refusé comme backend autonome sûr |

> **Honnêteté technique** : les outils exclusivement Linux (`docker_rootless`, `gvisor_runsc`, `bubblewrap`, `firecracker`) sont explicitement marqués non disponibles sous Windows (`available = False`).

## 3. Contraintes imposées par `SandboxPolicy`

Définies dans `agents/shared/sandbox_spec.py` :
- `network_mode == "none"` obligatoire.
- `allow_host_mounts == False` et validation par `validate_requested_mounts()` (tout montage hôte est rejeté).
- `allow_privileged == False` et `allow_privilege_escalation == False`.
- `read_only_root == True` et utilisateur non-privilégié (`65534:65534`).
- Plafonds CPU, RAM et GPU strictement bornés entre `1 %` et `90 %`.
- Confinement des chemins (`validate_confined_sandbox_path`) : rejet des chemins absolus POSIX/Windows, lettres de lecteur, `..` et échappement par liens symboliques.
- Délai d'exécution borné (`max_runtime_seconds`, max `60s` en Foundation 02) et surveillance active de `EMERGENCY_STOP`.
- Nettoyage vérifié après exécution : si le répertoire temporaire du bac à sable subsiste après suppression, `SandboxCleanupError` est levée.

## 4. Tests de validation réelle

1. **Tests automatisés dans le dépôt** :
   - `agents/desktop/tests/test_foundation02_security.py` : vérifie l'audit de politique, le confinement de chemins, le refus strict sans runtime, le nettoyage et l'arrêt d'urgence (avec mocks de subprocess pour la portabilité CI).
   - `agents/desktop/tests/test_real_isolation.py` : tente une **vraie** exécution isolée sous `bwrap` ou `docker` si présent sur l'hôte (et ignore proprement le test avec statut `SKIP` sinon).
2. **Test manuel sur machine Linux équipée de Docker rootless ou Bubblewrap** :
   ```bash
   python3 agents/desktop/src/main.py --sandbox-check
   python3 agents/desktop/src/main.py --grant-consent
   python3 agents/desktop/src/main.py --sandbox-demo
   ```
