# Sécurité — EN-TAS (Foundation 01)

La sécurité d'une infrastructure distribuée repose sur un principe fondamental : **aucun nœud contributeur et aucun serveur central ne doit accorder une confiance aveugle**.

## 1. Garanties côté machine contributrice (Agent desktop)

- **Consentement explicite obligatoire** : par défaut, l'agent démarre en mode `diagnostic_only` sans aucune communication réseau. L'enregistrement auprès de l'API échoue si `explicit_consent_granted` vaut `false`.
- **Aucun accès aux fichiers personnels** : l'agent n'inspecte que les interfaces système standard (`/proc`, APIs mémoire OS, `nvidia-smi`/`lspci`) et son répertoire de configuration dédié (`~/.entas`).
- **Aucune exécution de code arbitraire** : dans Foundation 01, aucun téléchargement de binaire ou script client n'existe. Toute exécution future exigera une isolation forte (conteneurs sans privilèges / micro-VM / signatures cryptographiques).
- **Limitation matérielle configurable** : plafonds CPU, RAM et GPU bornés via `ResourceLimits` (maximum 90% par sécurité).
- **Arrêt d'urgence (`EMERGENCY_STOP`)** : la présence du fichier `~/.entas/EMERGENCY_STOP` coupe immédiatement toute communication réseau.
- **Protection des jetons locaux** : sur Linux/POSIX, `~/.entas/agent_config.json` est écrit avec les permissions `0o600` et les logs filtrent automatiquement tout motif `entas_ag_*`.

## 2. Garanties côté API backend (`services/api`) & Frontend (`apps/web`)

- **Authentification obligatoire sur toutes les routes privées et administratives** : seul `GET /api/v1/health` (infrastructure) et `/api/v1/auth/*` (connexion, inscription restreinte, statut d'initialisation) sont accessibles sans jeton utilisateur. Toutes les vues d'inventaire, de télémétrie, de paramètres et d'audit exigent `Authorization: Bearer <access_token>`.
- **RBAC strict et séparation des données sensibles** : les rôles `viewer` et `contributor` ne peuvent ni consulter `/api/v1/audit-logs`, ni voir les préfixes de sessions dans `/dashboard`, ni suspendre/révoquer des nœuds ou modifier `/settings` (`403 Forbidden`).
- **Bootstrap administrateur protégé** : l'inscription publique (`POST /api/v1/auth/register`) rejette `admin` et `operator` (`403`). L'initialisation du premier administrateur passe par le CLI serveur (`python -m app.cli bootstrap-admin`) ou par `POST /api/v1/auth/bootstrap-admin` protégé par `ENTAS_BOOTSTRAP_TOKEN` + verrou atomique `bootstrap_locks`.
- **Aucun secret dans `NEXT_PUBLIC_*` ni en `localStorage`** : le jeton JWT du frontend est conservé uniquement en mémoire JS/React et transmis en en-tête `Authorization: Bearer`.
- **Hachage robuste des mots de passe** : PBKDF2-HMAC-SHA256 (`200 000` itérations) avec sel aléatoire et comparaison en temps constant (`hmac.compare_digest`).
- **Jetons d'agents révocables** : le serveur ne stocke jamais le jeton Bearer en clair, uniquement son empreinte SHA-256 (`token_hash`) et un préfixe d'affichage (`token_prefix`). La révocation (`POST /api/v1/devices/{id}/revoke`) invalide immédiatement toutes les sessions actives de la machine.
- **Empreinte machine non réversible** : l'identifiant matériel (`device_fingerprint`) est un condensat SHA-256 tronqué ; les adresses IP enregistrées sur les sessions sont également hachées (`last_ip_hash`).
- **Transport chiffré** : le client réseau de l'agent refuse le HTTP non chiffré vers toute adresse autre que `localhost` / `127.0.0.1`. La production impose HTTPS/TLS.
- **Validation stricte des entrées** : schémas Pydantic v2 avec bornes numériques et énumérations fermées (`Literal`), doublés de contraintes `CHECK` en base PostgreSQL.
- **Journalisation d'audit (`audit_logs`)** : chaque enregistrement, révocation, tentative de bootstrap rejetée et changement de permission est tracé.
- **Clé secrète et CORS stricts en production** : si `ENTAS_ENV` vaut `production` ou `staging`, le serveur refuse de démarrer sans `ENTAS_SECRET_KEY` (>= 32 caractères) ou si `ENTAS_CORS_ORIGINS` contient `*`.

## 3. Contrôles de périmètre Foundation 01

- Contrainte SQL `CHECK (is_real_financial_value = FALSE)` sur `wallet_ledger` pour interdire toute écriture financière réelle prématurée.
- Aucune confusion serveur/contributeur : le serveur web n'inspecte jamais sa propre machine hôte pour simuler le matériel d'un visiteur.
- Aucun secret dans Git : toutes les variables sensibles sont externalisées via `.env` (modèle dans `.env.example`).
