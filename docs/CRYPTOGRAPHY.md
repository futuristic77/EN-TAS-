# Cryptographie & Enveloppes de Tâches — EN-TAS (Foundation 02)

## 1. Algorithme et interopérabilité RFC 8032

EN-TAS Foundation 02 utilise **Ed25519 (RFC 8032)** sous l'identifiant de protocole `entas-ed25519-v1` :
- **Côté serveur (`services/api`)** : signature via `cryptography` (`Ed25519PrivateKey`).
- **Côté agent (`agents/shared/crypto_ed25519.py`)** : utilise `cryptography` si disponible, sinon bascule automatiquement sur l'implémentation Python pur conforme RFC 8032 (testée sur les vecteurs officiels RFC 8032 Section 7.1 et validée par OpenSSL).
- **Séparation de domaine** : toutes les signatures préfixent le JSON canonique trié par `b"ENTAS-TASK-V1\x00"`.

## 2. Séparation stricte des clés

- Les **graines privées** restent exclusivement côté serveur (`_SERVER_PRIVATE_SEEDS` / `ENTAS_SIGNING_PRIVATE_KEY_B64`).
- La table `signing_keys` et les endpoints `/api/v1/security/trust-keys` et `/api/v1/agents/trust-keys` ne stockent et ne transmettent **que** la clé publique Base64URL (`public_key_b64`), le `key_id` dérivé (`entas-k-<sha256[:16]>`), l'algorithme et le statut.
- `TrustKeyStore` côté agent rejette explicitement toute entrée contenant un champ de clé privée ou de graine secrète.

## 3. Contrôles effectués avant toute acceptation d'enveloppe

`verify_task_envelope()` (`agents/shared/task_envelope.py`) impose toutes les vérifications suivantes avant d'accepter une enveloppe :
1. Présence et correspondance de `protocol_version == "entas-ed25519-v1"` et `algorithm == "Ed25519"`.
2. `task_type` autorisé (en Foundation 02 : uniquement `sandbox_demo_probe` ou `hardware_verification_demo`).
3. `execution_requires_sandbox is True` et `dispatch_enabled is False`.
4. Validité temporelle stricte : `issued_at <= now + 30s` et `expires_at > now`, durée maximale bornée (`<= 86400s`).
5. Intégrité du payload : `payload_sha256` égal au SHA-256 du JSON canonique de `payload`.
6. Confiance dans la clé : `key_id` présent dans `TrustKeyStore`, statut dans `("active", "grace_rotated")`, **jamais `revoked`**, et non expiré.
7. Vérification cryptographique Ed25519 sur `b"ENTAS-TASK-V1\x00" + canonical_json(signed_fields)`.
8. Anti-rejeu persistant (`ReplayGuard` sur `~/.entas/replay_cache.json`) : enregistrement de `(task_id, nonce)` uniquement **après** vérification réussie de la signature afin qu'un paquet falsifié ne puisse pas polluer le cache.

## 4. Rotation et révocation

- `POST /api/v1/security/trust-keys/rotate` (admin) génère une nouvelle clé `active` et passe la précédente en `grace_rotated` (ou `revoked` si compromise).
- `POST /api/v1/security/trust-keys/{key_id}/revoke` (admin) marque la clé `revoked` et supprime la graine privée serveur. Dès que l'agent synchronise `GET /api/v1/agents/trust-keys`, toute enveloppe signée par la clé révoquée est rejetée.

## 5. Limite fondamentale de la signature

Une signature Ed25519 valide prouve l'authenticité et l'intégrité du message émis par le contrôleur, **elle ne prouve pas l'innocuité intrinsèque du code**. C'est pourquoi l'exécution future de toute tâche (Phase 3) dépendra toujours cumulativement de la signature Ed25519 **et** du confinement sandbox vérifié.
