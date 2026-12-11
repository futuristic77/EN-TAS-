from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///./test_api.db")

API_ROOT = Path(__file__).resolve().parents[1]
if str(API_ROOT) not in sys.path:
    sys.path.insert(0, str(API_ROOT))

from concurrent.futures import ThreadPoolExecutor
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.core.config import _load_cors_origins, _load_secret_key
from app.core.database import Base, SessionLocal, engine
from app.core.security import create_access_token, hash_password, verify_access_token, verify_password
from app.main import app
from app.models.entities import AgentSession, BootstrapLock, User, WalletLedger


@pytest.fixture(autouse=True)
def reset_database():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


def test_production_secret_key_and_cors_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ENTAS_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError):
        _load_secret_key("production")

    monkeypatch.setenv("ENTAS_SECRET_KEY", "CHANGE_ME_USE_A_CRYPTOGRAPHICALLY_RANDOM_64_CHAR_HEX_STRING")
    with pytest.raises(RuntimeError):
        _load_secret_key("production")

    monkeypatch.setenv("ENTAS_SECRET_KEY", "a" * 64)
    assert _load_secret_key("production") == "a" * 64

    monkeypatch.setenv("ENTAS_CORS_ORIGINS", "*")
    with pytest.raises(RuntimeError):
        _load_cors_origins("production")

    monkeypatch.setenv("ENTAS_CORS_ORIGINS", "https://console.entas.org")
    assert _load_cors_origins("production") == ("https://console.entas.org",)


def test_password_hashing_and_jwt_verification() -> None:
    hashed = hash_password("EnTasSecure!2026")
    assert hashed.startswith("pbkdf2_sha256$")
    assert verify_password("EnTasSecure!2026", hashed) is True
    assert verify_password("WrongPassword", hashed) is False

    token = create_access_token(subject="user-1", role="admin", secret_key="unit-test-secret", expires_minutes=15)
    claims = verify_access_token(token, "unit-test-secret")
    assert claims is not None
    assert claims["sub"] == "user-1"
    assert claims["role"] == "admin"
    assert verify_access_token(token, "wrong-secret") is None


def test_health_endpoint() -> None:
    client = TestClient(app)
    res = client.get("/api/v1/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["service"] == "EN-TAS API"


def test_device_registration_requires_explicit_consent() -> None:
    client = TestClient(app)
    res = client.post(
        "/api/v1/devices/register",
        json={
            "device_fingerprint": "fp-node-abidjan-01",
            "hostname": "lab-pc-01",
            "os_family": "linux",
            "os_version": "Ubuntu 24.04",
            "explicit_consent_granted": False,
            "hardware": {
                "cpu_model": "AMD Ryzen 5 5600",
                "cpu_architecture": "x86_64",
                "cpu_threads_logical": 12,
                "ram_total_mb": 16384,
                "gpus": [],
            },
        },
    )
    assert res.status_code == 400


def test_atomic_admin_bootstrap_rbac_heartbeat_pause_settings_and_revocation() -> None:
    client = TestClient(app)

    # First admin bootstrap succeeds once
    admin_reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "admin@entas.local",
            "display_name": "Admin EN-TAS",
            "password": "AdminPassword!2026",
            "role": "admin",
        },
    )
    assert admin_reg.status_code == 201
    admin_token = admin_reg.json()["access_token"]
    assert admin_reg.json()["user"]["role"] == "admin"

    # Second admin or operator self-assignment must be rejected with 403 Forbidden
    second_admin = client.post(
        "/api/v1/auth/register",
        json={
            "email": "attacker-admin@entas.local",
            "display_name": "Attacker",
            "password": "AttackerPassword!2026",
            "role": "admin",
        },
    )
    assert second_admin.status_code == 403

    operator_escalation = client.post(
        "/api/v1/auth/register",
        json={
            "email": "attacker-op@entas.local",
            "display_name": "Attacker Op",
            "password": "AttackerPassword!2026",
            "role": "operator",
        },
    )
    assert operator_escalation.status_code == 403

    # Standard contributor registration succeeds
    contrib_reg = client.post(
        "/api/v1/auth/register",
        json={
            "email": "contrib@entas.local",
            "display_name": "Contributeur",
            "password": "ContribPassword!2026",
            "role": "contributor",
        },
    )
    assert contrib_reg.status_code == 201
    contrib_token = contrib_reg.json()["access_token"]
    assert contrib_reg.json()["user"]["role"] == "contributor"

    # Login endpoint check
    login_res = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@entas.local", "password": "AdminPassword!2026"},
    )
    assert login_res.status_code == 200
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {admin_token}"}).status_code == 200

    reg = client.post(
        "/api/v1/devices/register",
        json={
            "device_fingerprint": "fp-node-abidjan-02",
            "hostname": "workstation-02",
            "os_family": "windows",
            "os_version": "Windows 11",
            "explicit_consent_granted": True,
            "hardware": {
                "cpu_model": "Intel Core i7-12700",
                "cpu_architecture": "AMD64",
                "cpu_cores_physical": 12,
                "cpu_threads_logical": 20,
                "ram_total_mb": 32768,
                "gpus": [
                    {
                        "index": 0,
                        "name": "NVIDIA GeForce RTX 3060",
                        "vendor": "NVIDIA",
                        "vram_mb": 12288,
                        "driver_version": "550.54",
                        "verified": True,
                    }
                ],
                "allowed_cpu_percent": 60,
                "allowed_ram_percent": 50,
                "allowed_gpu_percent": 70,
            },
        },
    )
    assert reg.status_code == 201
    reg_data = reg.json()
    device_id = reg_data["device_id"]
    agent_token = reg_data["agent_token"]

    hb = client.post(
        "/api/v1/agents/heartbeat",
        headers={"Authorization": f"Bearer {agent_token}"},
        json={
            "device_id": device_id,
            "cpu_usage_percent": 22.5,
            "ram_usage_percent": 41.0,
            "gpu_usage_percent": 5.0,
            "uptime_seconds": 180,
            "permission_mode": "connected_idle",
        },
    )
    assert hb.status_code == 200
    assert hb.json()["assigned_task_id"] is None

    # Dashboard snapshot parity endpoint
    dash = client.get("/api/v1/dashboard")
    assert dash.status_code == 200
    assert dash.json()["overview"]["registeredDevices"] == 1

    # Unauthenticated and contributor attempts to revoke or mutate settings must fail
    assert client.post(f"/api/v1/devices/{device_id}/revoke").status_code == 401
    assert (
        client.post(
            f"/api/v1/devices/{device_id}/revoke",
            headers={"Authorization": f"Bearer {contrib_token}"},
        ).status_code
        == 403
    )

    # Admin pause toggle & settings update succeed
    paused = client.post(
        f"/api/v1/devices/{device_id}/toggle-pause",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert paused.status_code == 200
    assert paused.json()["status"] == "paused"

    updated_settings = client.put(
        "/api/v1/settings",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={"defaultMaxCpuPercent": 45},
    )
    assert updated_settings.status_code == 200
    assert updated_settings.json()["settings"]["defaultMaxCpuPercent"] == 45

    # Admin revokes agent session
    revoked = client.post(
        f"/api/v1/devices/{device_id}/revoke",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert revoked.status_code == 200
    assert revoked.json()["revoked_sessions"] == 1

    hb_after_revoke = client.post(
        "/api/v1/agents/heartbeat",
        headers={"Authorization": f"Bearer {agent_token}"},
        json={
            "device_id": device_id,
            "cpu_usage_percent": 12.0,
            "ram_usage_percent": 40.0,
            "uptime_seconds": 210,
        },
    )
    assert hb_after_revoke.status_code == 401


def test_expired_agent_session_is_rejected() -> None:
    client = TestClient(app)
    reg = client.post(
        "/api/v1/devices/register",
        json={
            "device_fingerprint": "fp-node-expiry-check",
            "hostname": "expiry-pc",
            "os_family": "linux",
            "os_version": "Debian 12",
            "explicit_consent_granted": True,
            "hardware": {
                "cpu_model": "AMD EPYC",
                "cpu_architecture": "x86_64",
                "cpu_threads_logical": 4,
                "ram_total_mb": 8192,
                "gpus": [],
            },
        },
    ).json()

    with SessionLocal() as db:
        session = db.get(AgentSession, reg["session_id"])
        assert session is not None
        session.expires_at = datetime.now(timezone.utc) - timedelta(minutes=5)
        db.commit()

    hb = client.post(
        "/api/v1/agents/heartbeat",
        headers={"Authorization": f"Bearer {reg['agent_token']}"},
        json={
            "device_id": reg["device_id"],
            "cpu_usage_percent": 10.0,
            "ram_usage_percent": 20.0,
            "uptime_seconds": 60,
        },
    )
    assert hb.status_code == 401


def test_revoked_device_cannot_reregister() -> None:
    client = TestClient(app)
    admin = client.post(
        "/api/v1/auth/register",
        json={
            "email": "admin-rev@entas.local",
            "display_name": "Admin",
            "password": "AdminPassword!2026",
            "role": "admin",
        },
    ).json()
    payload = {
        "device_fingerprint": "fp-node-revoked-check",
        "hostname": "rev-pc",
        "os_family": "linux",
        "os_version": "Ubuntu 24.04",
        "explicit_consent_granted": True,
        "hardware": {
            "cpu_model": "AMD Ryzen 5",
            "cpu_architecture": "x86_64",
            "cpu_threads_logical": 8,
            "ram_total_mb": 16384,
            "gpus": [],
        },
    }
    reg = client.post("/api/v1/devices/register", json=payload)
    assert reg.status_code == 201
    device_id = reg.json()["device_id"]

    rev = client.post(
        f"/api/v1/devices/{device_id}/revoke",
        headers={"Authorization": f"Bearer {admin['access_token']}"},
    )
    assert rev.status_code == 200

    rereg = client.post("/api/v1/devices/register", json=payload)
    assert rereg.status_code == 403


def test_concurrent_admin_bootstrap_allows_only_one_admin() -> None:
    def attempt_register(idx: int) -> int:
        with TestClient(app) as local_client:
            res = local_client.post(
                "/api/v1/auth/register",
                json={
                    "email": f"race-admin-{idx}@entas.local",
                    "display_name": f"Race Admin {idx}",
                    "password": "RacePassword!2026",
                    "role": "admin",
                },
            )
            return res.status_code

    with ThreadPoolExecutor(max_workers=5) as pool:
        statuses = list(pool.map(attempt_register, range(5)))

    assert statuses.count(201) == 1
    assert statuses.count(403) == 4

    with SessionLocal() as db:
        admins = db.scalars(select(User).where(User.role == "admin")).all()
        locks = db.scalars(select(BootstrapLock)).all()
        assert len(admins) == 1
        assert len(locks) == 1


def test_wallet_ledger_forbids_real_financial_value() -> None:
    with SessionLocal() as db:
        db.add(
            WalletLedger(
                entry_type="payout_disabled",
                amount_minor_units=100,
                currency_code="USD",
                is_real_financial_value=True,
                description="Must fail CHECK constraint",
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()

