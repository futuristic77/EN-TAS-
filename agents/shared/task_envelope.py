"""Signed task envelopes, public trust store (rotation + revocation), and anti-replay protection (Foundation 02)."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

try:
    from .crypto_ed25519 import canonical_json_bytes, sign_ed25519, verify_ed25519
    from .protocol import (
        ALLOWED_SANDBOX_DEMO_TASK_TYPES,
        CRYPTO_PROTOCOL_VERSION,
        DISPATCH_ENABLED,
    )
except ImportError:
    from agents.shared.crypto_ed25519 import canonical_json_bytes, sign_ed25519, verify_ed25519
    from agents.shared.protocol import (
        ALLOWED_SANDBOX_DEMO_TASK_TYPES,
        CRYPTO_PROTOCOL_VERSION,
        DISPATCH_ENABLED,
    )


DOMAIN_SEPARATOR = b"ENTAS-TASK-V1\x00"
ALLOWED_KEY_STATUSES = ("active", "grace_rotated", "revoked")


class TaskVerificationError(PermissionError):
    """Raised when a signed task envelope fails cryptographic, freshness, or trust checks."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_utc(iso_str: str) -> datetime:
    dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError(f"Timestamp must include timezone: {iso_str!r}")
    return dt.astimezone(timezone.utc)


@dataclass(frozen=True)
class TrustedPublicKey:
    key_id: str
    public_key_b64: str
    algorithm: str = "Ed25519"
    status: str = "active"
    activated_at: str = ""
    expires_at: str | None = None
    revoked_at: str | None = None
    revocation_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class TrustKeyStore:
    """
    Agent & verifier public trust store.
    NEVER stores or accepts private keys. Supports rotation and immediate revocation.
    """

    def __init__(self, keys: list[TrustedPublicKey] | None = None) -> None:
        self._keys: dict[str, TrustedPublicKey] = {}
        for k in keys or []:
            self.add_key(k)

    def add_key(self, record: TrustedPublicKey) -> None:
        if record.algorithm != "Ed25519":
            raise ValueError(f"Unsupported signing key algorithm: {record.algorithm}")
        if record.status not in ALLOWED_KEY_STATUSES:
            raise ValueError(f"Invalid trust key status: {record.status}")
        if not record.key_id or not record.public_key_b64:
            raise ValueError("key_id and public_key_b64 are required.")
        self._keys[record.key_id] = record

    def sync_from_api_payload(self, records: list[dict[str, Any]]) -> None:
        for item in records:
            if any(bad in item for bad in ("private_key", "private_seed", "private_key_b64", "seed")):
                raise PermissionError("Security violation: private key material must never enter agent trust store.")
            self.add_key(
                TrustedPublicKey(
                    key_id=str(item["key_id"]),
                    public_key_b64=str(item["public_key_b64"]),
                    algorithm=str(item.get("algorithm", "Ed25519")),
                    status=str(item.get("status", "active")),
                    activated_at=str(item.get("activated_at", _utcnow().isoformat())),
                    expires_at=item.get("expires_at"),
                    revoked_at=item.get("revoked_at"),
                    revocation_reason=item.get("revocation_reason"),
                )
            )

    def rotate_key(
        self,
        *,
        new_key: TrustedPublicKey,
        retire_previous_as: str = "grace_rotated",
    ) -> None:
        if retire_previous_as not in ("grace_rotated", "revoked"):
            raise ValueError("retire_previous_as must be 'grace_rotated' or 'revoked'.")
        now_iso = _utcnow().isoformat()
        for kid, existing in list(self._keys.items()):
            if existing.status == "active" and kid != new_key.key_id:
                self._keys[kid] = TrustedPublicKey(
                    key_id=existing.key_id,
                    public_key_b64=existing.public_key_b64,
                    algorithm=existing.algorithm,
                    status=retire_previous_as,
                    activated_at=existing.activated_at,
                    expires_at=existing.expires_at,
                    revoked_at=now_iso if retire_previous_as == "revoked" else existing.revoked_at,
                    revocation_reason="Superseded by key rotation"
                    if retire_previous_as == "revoked"
                    else existing.revocation_reason,
                )
        self.add_key(new_key)

    def revoke_key(self, key_id: str, reason: str = "Revoked by security policy") -> None:
        existing = self._keys.get(key_id)
        if existing is None:
            raise KeyError(f"Unknown key_id: {key_id}")
        self._keys[key_id] = TrustedPublicKey(
            key_id=existing.key_id,
            public_key_b64=existing.public_key_b64,
            algorithm=existing.algorithm,
            status="revoked",
            activated_at=existing.activated_at,
            expires_at=existing.expires_at,
            revoked_at=_utcnow().isoformat(),
            revocation_reason=reason,
        )

    def get_trusted_key(self, key_id: str, *, now: datetime | None = None) -> TrustedPublicKey:
        ref = now or _utcnow()
        record = self._keys.get(key_id)
        if record is None:
            raise TaskVerificationError("unknown_key", f"Signing key {key_id!r} is not in the trust store.")
        if record.status == "revoked" or record.revoked_at is not None:
            raise TaskVerificationError("revoked_key", f"Signing key {key_id!r} has been revoked.")
        if record.status not in ("active", "grace_rotated"):
            raise TaskVerificationError("untrusted_key_status", f"Signing key {key_id!r} status is {record.status!r}.")
        if record.expires_at:
            exp = _parse_utc(record.expires_at)
            if ref > exp:
                raise TaskVerificationError("expired_signing_key", f"Signing key {key_id!r} has expired.")
        return record

    def list_keys(self) -> list[TrustedPublicKey]:
        return list(self._keys.values())

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps([k.to_dict() for k in self._keys.values()], indent=2),
            encoding="utf-8",
        )
        if os.name == "posix":
            os.chmod(path, 0o600)

    @classmethod
    def load(cls, path: Path) -> "TrustKeyStore":
        if not path.exists():
            return cls()
        raw = json.loads(path.read_text(encoding="utf-8"))
        store = cls()
        if isinstance(raw, list):
            store.sync_from_api_payload(raw)
        return store


class ReplayGuard:
    """
    Bounded anti-replay tracker keyed by task_id and cryptographic nonce.
    Persists across agent restarts when a cache_path is configured.
    """

    def __init__(self, cache_path: Path | None = None, skew_grace_seconds: int = 60) -> None:
        self.cache_path = cache_path
        self.skew_grace_seconds = max(0, int(skew_grace_seconds))
        self._seen_tasks: dict[str, str] = {}
        self._seen_nonces: dict[str, str] = {}
        if self.cache_path and self.cache_path.exists():
            self._load()

    def _load(self) -> None:
        if not self.cache_path or not self.cache_path.exists():
            return
        try:
            raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._seen_tasks = {str(k): str(v) for k, v in raw.get("tasks", {}).items()}
                self._seen_nonces = {str(k): str(v) for k, v in raw.get("nonces", {}).items()}
        except (OSError, ValueError, TypeError):
            self._seen_tasks = {}
            self._seen_nonces = {}

    def _persist(self) -> None:
        if not self.cache_path:
            return
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(
            json.dumps({"tasks": self._seen_tasks, "nonces": self._seen_nonces}, indent=2),
            encoding="utf-8",
        )
        if os.name == "posix":
            os.chmod(self.cache_path, 0o600)

    def prune_expired(self, *, now: datetime | None = None) -> None:
        cutoff = (now or _utcnow()) - timedelta(seconds=self.skew_grace_seconds)
        self._seen_tasks = {
            k: v for k, v in self._seen_tasks.items() if _parse_utc(v) >= cutoff
        }
        self._seen_nonces = {
            k: v for k, v in self._seen_nonces.items() if _parse_utc(v) >= cutoff
        }

    def check_not_replayed(self, *, task_id: str, nonce: str, now: datetime | None = None) -> None:
        self.prune_expired(now=now)
        if task_id in self._seen_tasks:
            raise TaskVerificationError("replay_detected", f"Duplicate task_id replay rejected: {task_id}")
        if nonce in self._seen_nonces:
            raise TaskVerificationError("replay_detected", f"Duplicate nonce replay rejected: {nonce}")

    def mark_seen(self, *, task_id: str, nonce: str, expires_at: str) -> None:
        self._seen_tasks[task_id] = expires_at
        self._seen_nonces[nonce] = expires_at
        self._persist()


def build_signing_message(envelope_body: dict[str, Any]) -> bytes:
    """Construct the exact domain-separated canonical byte string signed by Ed25519."""
    signed_fields = {
        "protocol_version": envelope_body["protocol_version"],
        "task_id": envelope_body["task_id"],
        "task_type": envelope_body["task_type"],
        "key_id": envelope_body["key_id"],
        "issued_at": envelope_body["issued_at"],
        "expires_at": envelope_body["expires_at"],
        "nonce": envelope_body["nonce"],
        "payload_sha256": envelope_body["payload_sha256"],
        "payload": envelope_body["payload"],
        "execution_requires_sandbox": bool(envelope_body.get("execution_requires_sandbox", True)),
        "dispatch_enabled": bool(envelope_body.get("dispatch_enabled", DISPATCH_ENABLED)),
    }
    return DOMAIN_SEPARATOR + canonical_json_bytes(signed_fields)


def compute_payload_sha256(payload: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()


def sign_task_envelope(
    *,
    task_id: str,
    task_type: str,
    payload: dict[str, Any],
    key_id: str,
    private_seed_b64: str,
    ttl_seconds: int = 300,
    issued_at: datetime | None = None,
    nonce: str | None = None,
) -> dict[str, Any]:
    """
    Server-side signing helper for Foundation 02 harmless demo envelopes.
    Never call this inside the desktop agent or frontend.
    """
    if task_type not in ALLOWED_SANDBOX_DEMO_TASK_TYPES:
        raise ValueError(
            f"Task type {task_type!r} is forbidden in Foundation 02; only harmless demo probes are allowed."
        )
    if ttl_seconds < 1 or ttl_seconds > 86400:
        raise ValueError("Task TTL must be between 1 and 86400 seconds.")

    iss = (issued_at or _utcnow()).astimezone(timezone.utc)
    exp = iss + timedelta(seconds=ttl_seconds)
    payload_digest = compute_payload_sha256(payload)
    body: dict[str, Any] = {
        "protocol_version": CRYPTO_PROTOCOL_VERSION,
        "algorithm": "Ed25519",
        "task_id": task_id,
        "task_type": task_type,
        "key_id": key_id,
        "issued_at": iss.isoformat(),
        "expires_at": exp.isoformat(),
        "nonce": nonce or secrets.token_urlsafe(24),
        "payload_sha256": payload_digest,
        "payload": payload,
        "execution_requires_sandbox": True,
        "dispatch_enabled": False,
    }
    signing_bytes = build_signing_message(body)
    body["signature_b64"] = sign_ed25519(private_seed_b64, signing_bytes)
    return body


@dataclass(frozen=True)
class TaskVerificationResult:
    valid: bool
    task_id: str
    task_type: str
    key_id: str
    protocol_version: str
    execution_requires_sandbox: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def verify_task_envelope(
    envelope: dict[str, Any],
    *,
    trust_store: TrustKeyStore,
    replay_guard: ReplayGuard,
    now: datetime | None = None,
    max_clock_skew_seconds: int = 300,
) -> TaskVerificationResult:
    """
    Verify protocol version, timestamps, payload SHA-256 integrity, trust key state
    (active / non-revoked), anti-replay uniqueness, and Ed25519 signature.

    Remember: a valid signature NEVER authorizes bypassing sandbox isolation.
    """
    ref = (now or _utcnow()).astimezone(timezone.utc)

    proto = envelope.get("protocol_version")
    if proto != CRYPTO_PROTOCOL_VERSION:
        raise TaskVerificationError(
            "unsupported_protocol_version",
            f"Expected protocol_version={CRYPTO_PROTOCOL_VERSION!r}, got {proto!r}.",
        )

    if envelope.get("algorithm") != "Ed25519":
        raise TaskVerificationError("unsupported_algorithm", "Only Ed25519 signatures are accepted.")

    task_id = str(envelope.get("task_id", "")).strip()
    nonce = str(envelope.get("nonce", "")).strip()
    task_type = str(envelope.get("task_type", "")).strip()
    key_id = str(envelope.get("key_id", "")).strip()
    signature_b64 = str(envelope.get("signature_b64", "")).strip()

    if not task_id or len(nonce) < 16 or not key_id or not signature_b64:
        raise TaskVerificationError("malformed_envelope", "Missing task_id, nonce, key_id, or signature_b64.")

    if task_type not in ALLOWED_SANDBOX_DEMO_TASK_TYPES:
        raise TaskVerificationError(
            "disallowed_task_type",
            f"Task type {task_type!r} is rejected in Foundation 02.",
        )

    if envelope.get("execution_requires_sandbox") is not True:
        raise TaskVerificationError(
            "sandbox_bypass_attempt",
            "Signed task envelope must strictly require sandbox isolation.",
        )

    try:
        issued_at = _parse_utc(str(envelope["issued_at"]))
        expires_at = _parse_utc(str(envelope["expires_at"]))
    except (KeyError, ValueError) as exc:
        raise TaskVerificationError("invalid_timestamps", f"Malformed timestamps: {exc}") from exc

    if expires_at <= issued_at:
        raise TaskVerificationError("invalid_timestamps", "expires_at must be strictly after issued_at.")
    if issued_at > ref + timedelta(seconds=max_clock_skew_seconds):
        raise TaskVerificationError("future_issued_at", "Task issued_at exceeds allowed clock skew.")
    if ref > expires_at:
        raise TaskVerificationError("expired_task", f"Task {task_id} expired at {expires_at.isoformat()}.")

    payload = envelope.get("payload")
    if not isinstance(payload, dict):
        raise TaskVerificationError("malformed_payload", "Task payload must be a JSON object.")

    expected_sha256 = compute_payload_sha256(payload)
    if envelope.get("payload_sha256") != expected_sha256:
        raise TaskVerificationError(
            "payload_integrity_mismatch",
            "Payload SHA-256 digest does not match signed payload_sha256.",
        )

    # Check trust store before replay-marking so revoked/unknown keys cannot pollute cache
    trusted_key = trust_store.get_trusted_key(key_id, now=ref)

    # Reject replay before signature verification or right alongside it
    replay_guard.check_not_replayed(task_id=task_id, nonce=nonce, now=ref)

    signing_bytes = build_signing_message(envelope)
    if not verify_ed25519(trusted_key.public_key_b64, signing_bytes, signature_b64):
        raise TaskVerificationError(
            "invalid_signature",
            f"Ed25519 signature verification failed for task {task_id}.",
        )

    replay_guard.mark_seen(task_id=task_id, nonce=nonce, expires_at=expires_at.isoformat())
    return TaskVerificationResult(
        valid=True,
        task_id=task_id,
        task_type=task_type,
        key_id=key_id,
        protocol_version=CRYPTO_PROTOCOL_VERSION,
        execution_requires_sandbox=True,
        reason="verified_ed25519_fresh_sandbox_required",
    )
