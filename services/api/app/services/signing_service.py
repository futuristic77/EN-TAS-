"""Server-side Ed25519 task signing, key rotation, and revocation service (Foundation 02)."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
import secrets
import threading
import uuid
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import SignedTaskEnvelopeRecord, SigningKey
from app.services.network_service import record_audit_log

CRYPTO_PROTOCOL_VERSION = "entas-ed25519-v1"
DOMAIN_SEPARATOR = b"ENTAS-TASK-V1\x00"
ALLOWED_DEMO_TASK_TYPES = ("sandbox_demo_probe", "hardware_verification_demo")

_VAULT_LOCK = threading.Lock()
_SERVER_PRIVATE_SEEDS: dict[str, bytes] = {}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(encoded: str) -> bytes:
    clean = encoded.strip()
    padding = "=" * (-len(clean) % 4)
    return base64.urlsafe_b64decode(clean + padding)


def _canonical_json_bytes(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode(
        "utf-8"
    )


def _derive_key_id(raw_public: bytes) -> str:
    return f"entas-k-{hashlib.sha256(raw_public).hexdigest()[:16]}"


def _generate_seed_and_public() -> tuple[str, bytes, str]:
    seed = secrets.token_bytes(32)
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return _derive_key_id(pub), seed, _b64u_encode(pub)


def _load_env_seed_if_configured() -> tuple[str, bytes, str] | None:
    raw = os.getenv("ENTAS_SIGNING_PRIVATE_KEY_B64", "").strip()
    if not raw or raw.upper().startswith("CHANGE_ME"):
        return None
    seed = _b64u_decode(raw)
    if len(seed) != 32:
        raise RuntimeError("ENTAS_SIGNING_PRIVATE_KEY_B64 must decode to a 32-byte Ed25519 seed.")
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return _derive_key_id(pub), seed, _b64u_encode(pub)


def _serialize_public_key(row: SigningKey) -> dict[str, Any]:
    return {
        "key_id": row.key_id,
        "algorithm": row.algorithm,
        "public_key_b64": row.public_key_b64,
        "status": row.status,
        "activated_at": row.activated_at.isoformat(),
        "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        "revoked_at": row.revoked_at.isoformat() if row.revoked_at else None,
        "revocation_reason": row.revocation_reason,
    }


def ensure_active_signing_key(db: Session, *, actor_label: str = "system") -> SigningKey:
    """Return the active signing key whose private seed is available on this server."""
    with _VAULT_LOCK:
        active_rows = db.scalars(
            select(SigningKey).where(SigningKey.status == "active").order_by(SigningKey.created_at.desc())
        ).all()

        for row in active_rows:
            if row.key_id in _SERVER_PRIVATE_SEEDS:
                return row

        env_pair = _load_env_seed_if_configured()
        if env_pair is not None:
            key_id, seed, pub_b64 = env_pair
            existing = db.scalar(select(SigningKey).where(SigningKey.key_id == key_id))
            if existing is not None:
                if existing.status == "revoked":
                    raise RuntimeError("Configured ENTAS_SIGNING_PRIVATE_KEY_B64 has been revoked in the database.")
                _SERVER_PRIVATE_SEEDS[key_id] = seed
                return existing
            for prev in active_rows:
                prev.status = "grace_rotated"
            created = SigningKey(
                key_id=key_id,
                algorithm="Ed25519",
                public_key_b64=pub_b64,
                status="active",
                activated_at=_utcnow(),
                created_by=actor_label,
            )
            _SERVER_PRIVATE_SEEDS[key_id] = seed
            db.add(created)
            db.commit()
            db.refresh(created)
            return created

        # Ephemeral server key for dev/CI when no persistent env seed is configured
        for prev in active_rows:
            prev.status = "grace_rotated"
        key_id, seed, pub_b64 = _generate_seed_and_public()
        created = SigningKey(
            key_id=key_id,
            algorithm="Ed25519",
            public_key_b64=pub_b64,
            status="active",
            activated_at=_utcnow(),
            created_by=actor_label,
        )
        _SERVER_PRIVATE_SEEDS[key_id] = seed
        db.add(created)
        record_audit_log(
            db,
            actor_type="system",
            actor_label=actor_label,
            action="security.signing_key_initialized",
            target_resource=f"signing_key:{key_id}",
            severity="security",
            detail="Initialized server-side Ed25519 signing key (public key stored in trust registry).",
        )
        db.commit()
        db.refresh(created)
        return created


def list_trust_keys(db: Session) -> list[dict[str, Any]]:
    rows = db.scalars(select(SigningKey).order_by(SigningKey.created_at.desc())).all()
    if not rows:
        ensure_active_signing_key(db)
        rows = db.scalars(select(SigningKey).order_by(SigningKey.created_at.desc())).all()
    return [_serialize_public_key(row) for row in rows]


def rotate_signing_key(
    db: Session,
    *,
    actor_label: str,
    retire_previous_as: str = "grace_rotated",
) -> dict[str, Any]:
    if retire_previous_as not in ("grace_rotated", "revoked"):
        raise ValueError("retire_previous_as must be 'grace_rotated' or 'revoked'.")

    now = _utcnow()
    with _VAULT_LOCK:
        active_rows = db.scalars(select(SigningKey).where(SigningKey.status == "active")).all()
        for prev in active_rows:
            prev.status = retire_previous_as
            if retire_previous_as == "revoked":
                prev.revoked_at = now
                prev.revocation_reason = "Revoked during key rotation"
                _SERVER_PRIVATE_SEEDS.pop(prev.key_id, None)

        key_id, seed, pub_b64 = _generate_seed_and_public()
        new_row = SigningKey(
            key_id=key_id,
            algorithm="Ed25519",
            public_key_b64=pub_b64,
            status="active",
            activated_at=now,
            created_by=actor_label,
        )
        _SERVER_PRIVATE_SEEDS[key_id] = seed
        db.add(new_row)
        record_audit_log(
            db,
            actor_type="user",
            actor_label=actor_label,
            action="security.signing_key_rotated",
            target_resource=f"signing_key:{key_id}",
            severity="security",
            detail=f"Rotated Ed25519 signing key (previous active keys marked {retire_previous_as}).",
        )
        db.commit()
        db.refresh(new_row)
        return _serialize_public_key(new_row)


def revoke_signing_key(
    db: Session,
    *,
    key_id: str,
    reason: str,
    actor_label: str,
) -> dict[str, Any]:
    with _VAULT_LOCK:
        row = db.scalar(select(SigningKey).where(SigningKey.key_id == key_id))
        if row is None:
            raise LookupError(f"Signing key {key_id!r} not found.")
        row.status = "revoked"
        row.revoked_at = _utcnow()
        row.revocation_reason = reason.strip() or "Revoked by administrator"
        _SERVER_PRIVATE_SEEDS.pop(row.key_id, None)

        record_audit_log(
            db,
            actor_type="user",
            actor_label=actor_label,
            action="security.signing_key_revoked",
            target_resource=f"signing_key:{row.key_id}",
            severity="security",
            detail=f"Revoked Ed25519 signing key: {row.revocation_reason}",
        )
        db.commit()
        db.refresh(row)
        return _serialize_public_key(row)


def create_signed_demo_envelope(
    db: Session,
    *,
    task_type: str,
    payload: dict[str, Any],
    ttl_seconds: int,
    actor_label: str,
) -> dict[str, Any]:
    if task_type not in ALLOWED_DEMO_TASK_TYPES:
        raise ValueError(
            f"Task type {task_type!r} is forbidden in Foundation 02; only harmless sandbox demos are permitted."
        )
    if ttl_seconds < 10 or ttl_seconds > 3600:
        raise ValueError("Demo envelope TTL must be between 10 and 3600 seconds.")

    active_key = ensure_active_signing_key(db, actor_label=actor_label)
    with _VAULT_LOCK:
        seed = _SERVER_PRIVATE_SEEDS.get(active_key.key_id)
    if seed is None:
        raise RuntimeError("Active server signing private key is unavailable.")

    now = _utcnow()
    exp = now + timedelta(seconds=ttl_seconds)
    task_id = f"f02-demo-{uuid.uuid4()}"
    nonce = secrets.token_urlsafe(24)
    payload_sha256 = hashlib.sha256(_canonical_json_bytes(payload)).hexdigest()

    body: dict[str, Any] = {
        "protocol_version": CRYPTO_PROTOCOL_VERSION,
        "algorithm": "Ed25519",
        "task_id": task_id,
        "task_type": task_type,
        "key_id": active_key.key_id,
        "issued_at": now.isoformat(),
        "expires_at": exp.isoformat(),
        "nonce": nonce,
        "payload_sha256": payload_sha256,
        "payload": payload,
        "execution_requires_sandbox": True,
        "dispatch_enabled": False,
    }
    signed_fields = {
        "protocol_version": body["protocol_version"],
        "task_id": body["task_id"],
        "task_type": body["task_type"],
        "key_id": body["key_id"],
        "issued_at": body["issued_at"],
        "expires_at": body["expires_at"],
        "nonce": body["nonce"],
        "payload_sha256": body["payload_sha256"],
        "payload": body["payload"],
        "execution_requires_sandbox": True,
        "dispatch_enabled": False,
    }
    signing_bytes = DOMAIN_SEPARATOR + _canonical_json_bytes(signed_fields)
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    body["signature_b64"] = _b64u_encode(priv.sign(signing_bytes))

    record = SignedTaskEnvelopeRecord(
        task_id=task_id,
        task_type=task_type,
        protocol_version=CRYPTO_PROTOCOL_VERSION,
        key_id=active_key.key_id,
        nonce=nonce,
        payload_sha256=payload_sha256,
        envelope_json=body,
        issued_at=now,
        expires_at=exp,
        is_harmless_demo=True,
    )
    db.add(record)
    record_audit_log(
        db,
        actor_type="user",
        actor_label=actor_label,
        action="security.demo_envelope_signed",
        target_resource=f"envelope:{task_id}",
        severity="info",
        detail=f"Signed harmless Foundation 02 demo envelope ({task_type}) with key {active_key.key_id}; dispatch_enabled=False.",
    )
    db.commit()
    return body
