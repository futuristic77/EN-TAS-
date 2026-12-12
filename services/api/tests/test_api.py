from __future__ import annotations

import os
import sys
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite:///./test_api.db")

API_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[3]
for _p in (str(API_ROOT), str(REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import pytest
from alembic import command
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from agents.shared.task_envelope import ReplayGuard, TrustKeyStore, verify_task_envelope
from app.core.config import _load_bootstrap_token, _load_cors_origins, _load_secret_key
from app.core.database import Base, SessionLocal, engine
from app.core.security import create_access_token, hash_password, verify_access_token, verify_password
from app.core.startup import (
    FOUNDATION_01_TABLES,
    REQUIRED_TABLES,
    _build_alembic_config,
    run_migrations,
    verify_database_ready,
)
from app.main import app
from app.models.entities import AgentSession, BootstrapLock, DeviceBenchmark, SignedTaskEnvelopeRecord, SigningKey, User, WalletLedger
from app.services import signing_service

TEST_BOOTSTRAP_TOKEN = "entas-ci-bootstrap-token-0123456789abcdef"


@pytest.fixture(autouse=True)
def reset_database(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("ENTAS_BOOTSTRAP_TOKEN", TEST_BOOTSTRAP_TOKEN)
    signing_service._SERVER_PRIVATE_SEEDS.clear()
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    signing_service._SERVER_PRIVATE_SEEDS.clear()
    Base.metadata.drop_all(bind=engine)


def test_production_secret_key_bootstrap_and_cors_validation(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ENTAS_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError):
        _load_secret_key("production")

    monkeypatch.setenv("ENTAS_SECRET_KEY", "CHANGE_ME_USE_A_CRYPTOGRAPHICALLY_RANDOM_64_CHAR_HEX_STRING")
    with pytest.raises(RuntimeError):
        _load_secret_key("production")

    monkeypatch.setenv("ENTAS_SECRET_KEY", "a" * 64)
    assert _load_secret_key("production") == "a" * 64

    monkeypatch.setenv("ENTAS_SECRET_KEY", "short-weak-key")
    with pytest.raises(RuntimeError):
        _load_secret_key("development")

    monkeypatch.setenv("ENTAS_SECRET_KEY", "CHANGE_ME_PLACEHOLDER")
    dev_generated = _load_secret_key("development")
    assert len(dev_generated) == 64
    assert not dev_generated.startswith("CHANGE_ME")

    monkeypatch.delenv("ENTAS_BOOTSTRAP_TOKEN", raising=False)
    assert _load_bootstrap_token("production") is None
    monkeypatch.setenv("ENTAS_BOOTSTRAP_TOKEN", "CHANGE_ME_BOOTSTRAP_ADMIN_TOKEN")
    assert _load_bootstrap_token("production") is None
    monkeypatch.setenv("ENTAS_BOOTSTRAP_TOKEN", TEST_BOOTSTRAP_TOKEN)
    assert _load_bootstrap_token("production") == TEST_BOOTSTRAP_TOKEN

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


def test_public_health_and_unauthenticated_access_blocked() -> None:
    client = TestClient(app)

    health = client.get("/api/v1/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    boot_status = client.get("/api/v1/auth/bootstrap-status")
    assert boot_status.status_code == 200
    assert boot_status.json()["admin_bootstrapped"] is False

    for path in (
        "/api/v1/auth/me",
        "/api/v1/dashboard",
        "/api/v1/overview",
        "/api/v1/devices",
        "/api/v1/hardware",
        "/api/v1/tasks",
        "/api/v1/contributions",
        "/api/v1/ledger",
        "/api/v1/audit-logs",
        "/api/v1/settings",
    ):
        assert client.get(path).status_code == 401, f"Expected 401 on {path}"

    assert client.put("/api/v1/settings", json={"defaultMaxCpuPercent": 40}).status_code == 401
    assert client.post("/api/v1/devices/some-id/toggle-pause").status_code == 401
    assert client.post("/api/v1/devices/some-id/revoke").status_code == 401
    assert (
        client.post(
            "/api/v1/admin/users",
            json={
                "email": "op@entas.local",
                "display_name": "Op",
                "password": "OperatorPassword!2026",
                "role": "operator",
            },
        ).status_code
        == 401
    )


def test_public_registration_cannot_create_admin_or_operator(monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(app)

    res_admin = client.post(
        "/api/v1/auth/register",
        json={
            "email": "attacker-admin@entas.local",
            "display_name": "Attacker Admin",
            "password": "AttackerPassword!2026",
            "role": "admin",
        },
    )
    assert res_admin.status_code == 403

    res_op = client.post(
        "/api/v1/auth/register",
        json={
            "email": "attacker-op@entas.local",
            "display_name": "Attacker Op",
            "password": "AttackerPassword!2026",
            "role": "operator",
        },
    )
    assert res_op.status_code == 403

    # Bootstrap without server token configured fails with 503
    monkeypatch.delenv("ENTAS_BOOTSTRAP_TOKEN", raising=False)
    no_cfg = client.post(
        "/api/v1/auth/bootstrap-admin",
        json={
            "email": "admin@entas.local",
            "display_name": "Admin",
            "password": "AdminPassword!2026",
            "bootstrap_token": "some-invalid-token-1234",
        },
    )
    assert no_cfg.status_code == 503

    # Bootstrap with wrong token fails with 403
    monkeypatch.setenv("ENTAS_BOOTSTRAP_TOKEN", TEST_BOOTSTRAP_TOKEN)
    wrong_tok = client.post(
        "/api/v1/auth/bootstrap-admin",
        headers={"X-Bootstrap-Token": "wrong-bootstrap-token-1234"},
        json={
            "email": "admin@entas.local",
            "display_name": "Admin",
            "password": "AdminPassword!2026",
        },
    )
    assert wrong_tok.status_code == 403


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


def _bootstrap_admin(client: TestClient, email: str = "admin@entas.local") -> str:
    res = client.post(
        "/api/v1/auth/bootstrap-admin",
        headers={"X-Bootstrap-Token": TEST_BOOTSTRAP_TOKEN},
        json={
            "email": email,
            "display_name": "Admin EN-TAS",
            "password": "AdminPassword!2026",
        },
    )
    assert res.status_code == 201
    assert res.json()["user"]["role"] == "admin"
    return res.json()["access_token"]


def test_rbac_permissions_for_all_roles_and_device_lifecycle() -> None:
    client = TestClient(app)
    admin_token = _bootstrap_admin(client)

    # Second bootstrap attempt fails even with valid token
    second_boot = client.post(
        "/api/v1/auth/bootstrap-admin",
        headers={"X-Bootstrap-Token": TEST_BOOTSTRAP_TOKEN},
        json={
            "email": "second-admin@entas.local",
            "display_name": "Second Admin",
            "password": "AdminPassword!2026",
        },
    )
    assert second_boot.status_code == 403

    # Admin provisions an operator account
    op_create = client.post(
        "/api/v1/admin/users",
        headers={"Authorization": f"Bearer {admin_token}"},
        json={
            "email": "operator@entas.local",
            "display_name": "Operateur EN-TAS",
            "password": "OperatorPassword!2026",
            "role": "operator",
        },
    )
    assert op_create.status_code == 201
    assert op_create.json()["role"] == "operator"

    op_token = client.post(
        "/api/v1/auth/login",
        json={"email": "operator@entas.local", "password": "OperatorPassword!2026"},
    ).json()["access_token"]

    # Public registrations for contributor and viewer
    contrib_token = client.post(
        "/api/v1/auth/register",
        json={
            "email": "contrib@entas.local",
            "display_name": "Contributeur",
            "password": "ContribPassword!2026",
            "role": "contributor",
        },
    ).json()["access_token"]

    viewer_token = client.post(
        "/api/v1/auth/register",
        json={
            "email": "viewer@entas.local",
            "display_name": "Lecteur",
            "password": "ViewerPassword!2026",
            "role": "viewer",
        },
    ).json()["access_token"]

    # Register a consented device + submit heartbeat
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
    device_id = reg.json()["device_id"]
    agent_token = reg.json()["agent_token"]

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

    # Viewer and contributor can read operational views, but security logs & sessions are redacted/blocked
    for low_priv_token in (viewer_token, contrib_token):
        headers = {"Authorization": f"Bearer {low_priv_token}"}
        assert client.get("/api/v1/overview", headers=headers).status_code == 200
        assert client.get("/api/v1/devices", headers=headers).status_code == 200
        assert client.get("/api/v1/hardware", headers=headers).status_code == 200
        assert client.get("/api/v1/tasks", headers=headers).status_code == 200
        assert client.get("/api/v1/contributions", headers=headers).status_code == 200
        assert client.get("/api/v1/ledger", headers=headers).status_code == 200
        assert client.get("/api/v1/settings", headers=headers).status_code == 200

        dash = client.get("/api/v1/dashboard", headers=headers)
        assert dash.status_code == 200
        assert dash.json()["sessions"] == []
        assert dash.json()["auditLogs"] == []
        assert dash.json()["overview"]["recentAuditLogs"] == []

        assert client.get("/api/v1/audit-logs", headers=headers).status_code == 403
        assert client.post(f"/api/v1/devices/{device_id}/toggle-pause", headers=headers).status_code == 403
        assert client.post(f"/api/v1/devices/{device_id}/revoke", headers=headers).status_code == 403
        assert client.put("/api/v1/settings", headers=headers, json={"defaultMaxCpuPercent": 45}).status_code == 403
        assert (
            client.post(
                "/api/v1/admin/users",
                headers=headers,
                json={
                    "email": "unauth-op@entas.local",
                    "display_name": "Nope",
                    "password": "Password!2026",
                    "role": "operator",
                },
            ).status_code
            == 403
        )

    # Operator can read audit logs, see sessions, pause/resume, update settings, and revoke; cannot create admins/users
    op_headers = {"Authorization": f"Bearer {op_token}"}
    assert client.get("/api/v1/audit-logs", headers=op_headers).status_code == 200
    op_dash = client.get("/api/v1/dashboard", headers=op_headers)
    assert op_dash.status_code == 200
    assert len(op_dash.json()["sessions"]) == 1
    assert len(op_dash.json()["auditLogs"]) >= 1

    assert (
        client.post(
            "/api/v1/admin/users",
            headers=op_headers,
            json={
                "email": "op2@entas.local",
                "display_name": "Op2",
                "password": "OperatorPassword!2026",
                "role": "operator",
            },
        ).status_code
        == 403
    )

    paused = client.post(f"/api/v1/devices/{device_id}/toggle-pause", headers=op_headers)
    assert paused.status_code == 200
    assert paused.json()["status"] == "paused"

    updated_settings = client.put(
        "/api/v1/settings",
        headers=op_headers,
        json={"defaultMaxCpuPercent": 45},
    )
    assert updated_settings.status_code == 200
    assert updated_settings.json()["settings"]["defaultMaxCpuPercent"] == 45

    revoked = client.post(f"/api/v1/devices/{device_id}/revoke", headers=op_headers)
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
    admin_token = _bootstrap_admin(client, email="admin-rev@entas.local")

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
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert rev.status_code == 200

    rereg = client.post("/api/v1/devices/register", json=payload)
    assert rereg.status_code == 403


def test_concurrent_admin_bootstrap_allows_only_one_admin() -> None:
    def attempt_bootstrap(idx: int) -> int:
        with TestClient(app) as local_client:
            res = local_client.post(
                "/api/v1/auth/bootstrap-admin",
                headers={"X-Bootstrap-Token": TEST_BOOTSTRAP_TOKEN},
                json={
                    "email": f"race-admin-{idx}@entas.local",
                    "display_name": f"Race Admin {idx}",
                    "password": "RacePassword!2026",
                },
            )
            return res.status_code

    with ThreadPoolExecutor(max_workers=5) as pool:
        statuses = list(pool.map(attempt_bootstrap, range(5)))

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


def test_demo_restore_and_clear_preserve_real_devices_and_enforce_rbac() -> None:
    client = TestClient(app)
    assert client.post("/api/v1/demo/restore").status_code == 401
    assert client.post("/api/v1/demo/clear").status_code == 401

    admin_token = _bootstrap_admin(client, email="admin-demo@entas.local")
    contrib_token = client.post(
        "/api/v1/auth/register",
        json={
            "email": "contrib-demo@entas.local",
            "display_name": "Contrib Demo",
            "password": "ContribPassword!2026",
            "role": "contributor",
        },
    ).json()["access_token"]

    assert client.post("/api/v1/demo/restore", headers={"Authorization": f"Bearer {contrib_token}"}).status_code == 403
    assert client.post("/api/v1/demo/clear", headers={"Authorization": f"Bearer {contrib_token}"}).status_code == 403

    real_reg = client.post(
        "/api/v1/devices/register",
        json={
            "device_fingerprint": "fp-real-node-preserved-01",
            "hostname": "real-node-01",
            "os_family": "linux",
            "os_version": "Ubuntu 24.04",
            "explicit_consent_granted": True,
            "hardware": {
                "cpu_model": "AMD Ryzen 9",
                "cpu_architecture": "x86_64",
                "cpu_threads_logical": 16,
                "ram_total_mb": 32768,
                "gpus": [],
            },
        },
    )
    assert real_reg.status_code == 201
    real_device_id = real_reg.json()["device_id"]

    restored = client.post("/api/v1/demo/restore", headers={"Authorization": f"Bearer {admin_token}"})
    assert restored.status_code == 200
    restored_snap = restored.json()
    assert restored_snap["overview"]["demoModeActive"] is True
    assert any(d["id"] == real_device_id for d in restored_snap["devices"])
    assert any(d["origin"] == "demo" for d in restored_snap["devices"])

    cleared = client.post("/api/v1/demo/clear", headers={"Authorization": f"Bearer {admin_token}"})
    assert cleared.status_code == 200
    cleared_snap = cleared.json()
    assert cleared_snap["overview"]["demoModeActive"] is False
    assert all(d["origin"] != "demo" for d in cleared_snap["devices"])
    assert any(d["id"] == real_device_id for d in cleared_snap["devices"])


def test_alembic_migrations_and_baseline_stamping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sqlalchemy import create_engine, inspect, text

    # Explicit PostgreSQL DATABASE_URL must NOT hijack an explicit SQLite run_migrations() target
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql+psycopg://entas_user:unused@127.0.0.1:59999/entas_isolated_guard",
    )

    fresh_url = f"sqlite+pysqlite:///{tmp_path / 'fresh.db'}"
    run_migrations(fresh_url)
    verify_database_ready(fresh_url)

    fresh_engine = create_engine(fresh_url, future=True)
    try:
        sqlite_tables = set(inspect(fresh_engine).get_table_names())
        assert REQUIRED_TABLES.issubset(sqlite_tables)
        assert "alembic_version" in sqlite_tables
        with fresh_engine.connect() as conn:
            rev = conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).scalar()
            assert rev == "0002_foundation_02_security"
    finally:
        fresh_engine.dispose()

    # Upgrading from a Foundation 01 database (0001_initial_schema) must preserve rows and add F02 tables
    f01_url = f"sqlite+pysqlite:///{tmp_path / 'f01_upgrade.db'}"
    cfg_f01 = _build_alembic_config(f01_url)
    command.upgrade(cfg_f01, "0001_initial_schema")
    f01_engine = create_engine(f01_url, future=True)
    try:
        assert FOUNDATION_01_TABLES.issubset(set(inspect(f01_engine).get_table_names()))
        with f01_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO users (id, email, display_name, password_hash, role, is_active, created_at, updated_at) "
                    "VALUES ('u-f01', 'f01@entas.local', 'F01 User', 'pbkdf2_sha256$1$s$h', 'contributor', 1, '2026-12-11T00:00:00Z', '2026-12-11T00:00:00Z')"
                )
            )
    finally:
        f01_engine.dispose()

    run_migrations(f01_url)
    verify_database_ready(f01_url)
    f02_engine = create_engine(f01_url, future=True)
    try:
        with f02_engine.connect() as conn:
            email = conn.execute(text("SELECT email FROM users WHERE id = 'u-f01'")).scalar()
            rev = conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).scalar()
            assert email == "f01@entas.local"
            assert rev == "0002_foundation_02_security"
    finally:
        f02_engine.dispose()

    # Pre-existing full schema without alembic_version should stamp cleanly and preserve data
    pre_url = f"sqlite+pysqlite:///{tmp_path / 'preexisting.db'}"
    pre_engine = create_engine(pre_url, future=True)
    try:
        Base.metadata.create_all(bind=pre_engine)
        with pre_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO users (id, email, display_name, password_hash, role, is_active, created_at, updated_at) "
                    "VALUES ('u-pre', 'pre@entas.local', 'Pre', 'pbkdf2_sha256$1$s$h', 'viewer', 1, '2026-12-11T00:00:00Z', '2026-12-11T00:00:00Z')"
                )
            )
    finally:
        pre_engine.dispose()

    run_migrations(pre_url)
    verify_database_ready(pre_url)

    check_engine = create_engine(pre_url, future=True)
    try:
        with check_engine.connect() as conn:
            email = conn.execute(text("SELECT email FROM users WHERE id = 'u-pre'")).scalar()
            rev = conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).scalar()
            assert email == "pre@entas.local"
            assert rev == "0002_foundation_02_security"
    finally:
        check_engine.dispose()


def test_run_migrations_sqlite_does_not_alter_active_database_url() -> None:
    """When DATABASE_URL is configured (e.g. PostgreSQL 16 in CI), SQLite migration stays isolated."""
    from tempfile import TemporaryDirectory
    from sqlalchemy import create_engine, inspect, text

    active_database_url = os.environ["DATABASE_URL"]
    sentinel_id = "sentinel-isolation-user"
    with SessionLocal() as db:
        db.add(
            User(
                id=sentinel_id,
                email="sentinel@entas.local",
                display_name="Sentinel",
                password_hash=hash_password("SentinelPass!2026"),
                role="viewer",
                is_active=True,
            )
        )
        db.commit()

    with TemporaryDirectory() as tmpdir:
        isolated_url = f"sqlite+pysqlite:///{Path(tmpdir) / 'isolated.db'}"
        run_migrations(isolated_url)
        verify_database_ready(isolated_url)

        isolated_engine = create_engine(isolated_url, future=True)
        try:
            tables = set(inspect(isolated_engine).get_table_names())
            assert REQUIRED_TABLES.issubset(tables)
            assert "alembic_version" in tables
            with isolated_engine.connect() as conn:
                rev = conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).scalar()
                isolated_users = conn.execute(text("SELECT COUNT(*) FROM users")).scalar()
                assert rev == "0002_foundation_02_security"
                assert isolated_users == 0
        finally:
            isolated_engine.dispose()

    assert os.environ["DATABASE_URL"] == active_database_url
    with engine.connect() as conn:
        preserved = conn.execute(
            text("SELECT email FROM users WHERE id = :id"),
            {"id": sentinel_id},
        ).scalar()
        assert preserved == "sentinel@entas.local"


def test_foundation_02_ed25519_trust_keys_rotation_revocation_and_agent_verification(tmp_path: Path) -> None:
    client = TestClient(app)
    assert client.get("/api/v1/security/trust-keys").status_code == 401
    assert client.get("/api/v1/agents/trust-keys", params={"device_id": "unknown"}).status_code == 401

    admin_token = _bootstrap_admin(client, email="f02-admin@entas.local")
    contrib_token = client.post(
        "/api/v1/auth/register",
        json={
            "email": "f02-contrib@entas.local",
            "display_name": "Contrib F02",
            "password": "ContribPassword!2026",
            "role": "contributor",
        },
    ).json()["access_token"]

    # Contributor cannot rotate keys, revoke keys, or sign demo envelopes
    contrib_headers = {"Authorization": f"Bearer {contrib_token}"}
    assert client.post("/api/v1/security/trust-keys/rotate", headers=contrib_headers, json={}).status_code == 403
    assert client.post("/api/v1/security/trust-keys/any/revoke", headers=contrib_headers, json={}).status_code == 403
    assert client.post("/api/v1/security/demo-envelopes", headers=contrib_headers, json={}).status_code == 403

    # Register an agent device to fetch /agents/trust-keys with Bearer token
    reg = client.post(
        "/api/v1/devices/register",
        json={
            "device_fingerprint": "fp-f02-crypto-agent-01",
            "hostname": "f02-agent-node",
            "os_family": "linux",
            "os_version": "Ubuntu 24.04",
            "explicit_consent_granted": True,
            "hardware": {
                "cpu_model": "AMD Ryzen 7",
                "cpu_architecture": "x86_64",
                "cpu_threads_logical": 16,
                "ram_total_mb": 32768,
                "gpus": [],
            },
        },
    ).json()
    device_id = reg["device_id"]
    agent_token = reg["agent_token"]

    admin_headers = {"Authorization": f"Bearer {admin_token}"}
    trust_res = client.get(
        "/api/v1/agents/trust-keys",
        params={"device_id": device_id},
        headers={"Authorization": f"Bearer {agent_token}"},
    )
    assert trust_res.status_code == 200
    trust_data = trust_res.json()
    assert trust_data["algorithm"] == "Ed25519"
    assert trust_data["dispatch_enabled"] is False
    assert len(trust_data["keys"]) >= 1
    for key_entry in trust_data["keys"]:
        assert "private" not in " ".join(key_entry.keys()).lower()
        assert "seed" not in " ".join(key_entry.keys()).lower()

    # Sign harmless demo envelope on server
    signed_res = client.post(
        "/api/v1/security/demo-envelopes",
        headers=admin_headers,
        json={
            "task_type": "sandbox_demo_probe",
            "ttl_seconds": 300,
            "payload": {"probe": "ci-ed25519-check"},
        },
    )
    assert signed_res.status_code == 201
    signed_body = signed_res.json()
    assert signed_body["dispatch_enabled"] is False
    envelope = signed_body["envelope"]
    assert envelope["execution_requires_sandbox"] is True
    assert envelope["dispatch_enabled"] is False

    # Verify on the agent side using shared TrustKeyStore + ReplayGuard
    store = TrustKeyStore()
    store.sync_from_api_payload(trust_data["keys"])
    replay = ReplayGuard(tmp_path / "replay_cache.json")
    verified = verify_task_envelope(envelope, trust_store=store, replay_guard=replay)
    assert verified.task_id == envelope["task_id"]

    # Replay must be rejected
    with pytest.raises(Exception, match="replay rejected"):
        verify_task_envelope(envelope, trust_store=store, replay_guard=replay)

    # Tampered payload must be rejected
    tampered = dict(envelope)
    tampered["payload"] = {"probe": "tampered"}
    with pytest.raises(Exception):
        verify_task_envelope(tampered, trust_store=store, replay_guard=ReplayGuard(tmp_path / "r2.json"))

    # Rotate key with grace_rotated -> old envelope still verifies with fresh replay guard
    rot = client.post(
        "/api/v1/security/trust-keys/rotate",
        headers=admin_headers,
        json={"retire_previous_as": "grace_rotated"},
    )
    assert rot.status_code == 200
    rotated_key_id = rot.json()["rotated_key"]["key_id"]
    assert rotated_key_id != envelope["key_id"]

    # Revoke original key -> syncing trust store immediately rejects envelopes signed by that key
    rev = client.post(
        f"/api/v1/security/trust-keys/{envelope['key_id']}/revoke",
        headers=admin_headers,
        json={"reason": "CI rotation verification"},
    )
    assert rev.status_code == 200
    updated_store = TrustKeyStore()
    updated_store.sync_from_api_payload(rev.json()["keys"])
    with pytest.raises(Exception, match="revoked"):
        verify_task_envelope(envelope, trust_store=updated_store, replay_guard=ReplayGuard(tmp_path / "r3.json"))

    # Verify DB CHECK constraint forbids non-demo envelopes
    with SessionLocal() as db:
        db.add(
            SignedTaskEnvelopeRecord(
                task_id="bad-non-demo-task",
                task_type="sandbox_demo_probe",
                protocol_version="entas-ed25519-v1",
                key_id=rotated_key_id,
                nonce="non-demo-nonce-1",
                payload_sha256="0" * 64,
                envelope_json={},
                issued_at=datetime.now(timezone.utc),
                expires_at=datetime.now(timezone.utc) + timedelta(minutes=5),
                is_harmless_demo=False,
            )
        )
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()


def test_foundation_02_benchmarks_consent_cap_and_settings_safety() -> None:
    client = TestClient(app)
    admin_token = _bootstrap_admin(client, email="bench-admin@entas.local")
    reg = client.post(
        "/api/v1/devices/register",
        json={
            "device_fingerprint": "fp-f02-bench-agent-01",
            "hostname": "bench-node-01",
            "os_family": "windows",
            "os_version": "Windows 11",
            "explicit_consent_granted": True,
            "hardware": {
                "cpu_model": "Intel Core i5",
                "cpu_architecture": "AMD64",
                "cpu_threads_logical": 8,
                "ram_total_mb": 16384,
                "gpus": [],
            },
        },
    ).json()
    device_id = reg["device_id"]
    agent_headers = {"Authorization": f"Bearer {reg['agent_token']}"}

    # Deep benchmark without explicit consent -> 403
    no_consent = client.post(
        "/api/v1/agents/benchmarks",
        headers=agent_headers,
        json={
            "device_id": device_id,
            "benchmark_level": "deep_benchmark",
            "explicit_consent_granted": False,
            "max_cpu_percent_used": 50,
            "max_ram_percent_used": 50,
        },
    )
    assert no_consent.status_code == 403

    # Resource ceiling > 90% -> 422
    over_cap = client.post(
        "/api/v1/agents/benchmarks",
        headers=agent_headers,
        json={
            "device_id": device_id,
            "benchmark_level": "deep_benchmark",
            "explicit_consent_granted": True,
            "max_cpu_percent_used": 95,
            "max_ram_percent_used": 50,
        },
    )
    assert over_cap.status_code == 422

    # Valid light diagnostic and deep benchmark reports
    light = client.post(
        "/api/v1/agents/benchmarks",
        headers=agent_headers,
        json={
            "device_id": device_id,
            "benchmark_level": "light_diagnostic",
            "explicit_consent_granted": False,
            "sandbox_backend": None,
            "sandbox_available": False,
            "sandbox_isolated_verified": False,
            "ram_available_mb": 9000,
            "max_cpu_percent_used": 0,
            "max_ram_percent_used": 0,
            "duration_ms": 4,
            "report_json": {"level": "light_diagnostic"},
        },
    )
    assert light.status_code == 201

    deep = client.post(
        "/api/v1/agents/benchmarks",
        headers=agent_headers,
        json={
            "device_id": device_id,
            "benchmark_level": "deep_benchmark",
            "explicit_consent_granted": True,
            "sandbox_backend": "docker_rootless",
            "sandbox_available": True,
            "sandbox_isolated_verified": True,
            "cpu_single_thread_ops_per_sec": 120000.5,
            "cpu_multi_thread_ops_per_sec": 450000.25,
            "memory_bandwidth_mb_s": 8192.0,
            "ram_available_mb": 8800,
            "max_cpu_percent_used": 75,
            "max_ram_percent_used": 60,
            "duration_ms": 620,
            "report_json": {"level": "deep_benchmark"},
        },
    )
    assert deep.status_code == 201

    listed = client.get("/api/v1/benchmarks", headers={"Authorization": f"Bearer {admin_token}"})
    assert listed.status_code == 200
    items = listed.json()["items"]
    assert len(items) == 2
    assert {item["benchmark_level"] for item in items} == {"light_diagnostic", "deep_benchmark"}

    settings_res = client.get("/api/v1/settings", headers={"Authorization": f"Bearer {admin_token}"})
    assert settings_res.status_code == 200
    assert settings_res.json()["allow_task_dispatch"] is False
    assert settings_res.json()["allow_payouts"] is False


