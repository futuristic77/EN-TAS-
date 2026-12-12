# Benchmark Matériel à Deux Niveaux — EN-TAS (Foundation 02)

Le module `agents/desktop/src/benchmark.py` mesure honnêtement la capacité et la disponibilité d'une machine contributrice sans jamais saturer l'ordinateur ni fabriquer de métriques absentes.

## Niveau A : Diagnostic léger (`light_diagnostic`)

- **Déclenchement** : sûr par défaut (`--benchmark-light`), aucune charge artificielle appliquée (`max_cpu_percent_used = 0`, `max_ram_percent_used = 0`).
- **Mesures collectées** :
  - Système d'exploitation, architecture, cœurs/threads CPU, RAM totale et RAM disponible réelle.
  - Charge CPU et RAM instantanées.
  - GPU réellement détectés (`nvidia-smi`, `lspci`).
  - Capacités d'isolation sandbox (`assess_sandbox_capabilities`).
- **Honnêteté** : les débits de calcul (`cpu_single_thread_ops_per_sec`, `cpu_multi_thread_ops_per_sec`, `memory_bandwidth_mb_s`) valent `None` car aucun test intensif n'a été exécuté.

## Niveau B : Benchmark approfondi (`deep_benchmark`)

- **Consentement explicite dédié** : refusé si `explicit_consent_granted` ou `deep_benchmark_consent` est faux (`PermissionError` côté agent, `403 Forbidden` côté API `/api/v1/agents/benchmarks`).
- **Plafonds stricts** :
  - `max_cpu_percent` et `max_ram_percent` plafonnés à **90 % maximum** (validés côté agent, Pydantic `422` et contrainte SQL `CHECK`).
  - Threads de calcul limités selon `allowed_cpu_percent` et vérification préalable que la charge hôte actuelle laisse une marge suffisante.
  - Allocation mémoire temporaire bornée (≤ 32 MiB ou 50 % de la RAM libre disponible), libérée systématiquement dans un bloc `finally`.
  - Durée bornée (entre `0.2s` et `10.0s`) et interruption immédiate si `~/.entas/EMERGENCY_STOP` apparaît.
- **Mesures produites** :
  - `cpu_single_thread_ops_per_sec` (hachage SHA-256 itératif mono-thread).
  - `cpu_multi_thread_ops_per_sec` (exécution parallèle bornée par `ThreadPoolExecutor`).
  - `memory_bandwidth_mb_s` (copie séquentielle vérifiée en MiB/s).
  - Les champs GPU non mesurés restent `None` (aucune fabrication de TFLOPS synthétiques).
