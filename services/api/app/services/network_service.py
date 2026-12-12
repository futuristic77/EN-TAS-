from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hmac
import secrets
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import _load_bootstrap_token, settings
from app.core.security import (
    create_access_token,
    generate_agent_token,
    hash_agent_token,
    hash_ip_address,
    hash_password,
    verify_password,
)
from app.models.entities import (
    AgentSession,
    AuditLog,
    BootstrapLock,
    Contribution,
    Device,
    HardwareInventory,
    NetworkSetting,
    ResourceMetric,
    Task,
    User,
    WalletLedger,
)
from app.schemas.contracts import (
    AdminCreateUserRequest,
    AgentHeartbeatRequest,
    AgentHeartbeatResponse,
    DeviceRegisterRequest,
    DeviceRegisterResponse,
    NetworkSettingsUpdateRequest,
    OverviewResponse,
    UserRegisterRequest,
)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def record_audit_log(
    db: Session,
    *,
    actor_type: str,
    actor_label: str,
    action: str,
    target_resource: str,
    severity: str = "info",
    detail: str = "",
    is_demo: bool = False,
) -> AuditLog:
    entry = AuditLog(
        actor_type=actor_type,
        actor_label=actor_label,
        action=action,
        target_resource=target_resource,
        severity=severity,
        detail=detail,
        is_demo=is_demo,
    )
    db.add(entry)
    return entry


def register_user(db: Session, payload: UserRegisterRequest) -> tuple[User, str]:
    normalized_email = payload.email.strip().lower()
    if "@" not in normalized_email:
        raise ValueError("Invalid email address.")

    if payload.role in ("admin", "operator"):
        raise PermissionError("Privileged roles (admin, operator) cannot be assigned via public registration.")

    existing = db.scalar(select(User).where(User.email == normalized_email))
    if existing is not None:
        raise ValueError("Email is already registered.")

    assigned_role = "viewer" if payload.role == "viewer" else "contributor"
    user = User(
        email=normalized_email,
        display_name=payload.display_name.strip(),
        password_hash=hash_password(payload.password),
        role=assigned_role,
        is_active=True,
    )
    db.add(user)
    db.flush()

    record_audit_log(
        db,
        actor_type="user",
        actor_label=user.email,
        action="user.registered",
        target_resource=f"user:{user.id}",
        severity="info",
        detail=f"Public registration completed with role {user.role}.",
    )
    db.commit()
    token = create_access_token(subject=user.id, role=user.role, secret_key=settings.secret_key)
    return user, token


def get_bootstrap_status(db: Session) -> dict[str, bool]:
    lock = db.get(BootstrapLock, "primary_admin")
    configured_token = _load_bootstrap_token(settings.environment)
    return {
        "admin_bootstrapped": lock is not None,
        "http_bootstrap_configured": configured_token is not None,
    }


def bootstrap_primary_admin(
    db: Session,
    *,
    email: str,
    display_name: str,
    password: str,
    provided_token: str | None = None,
    require_token: bool = True,
) -> tuple[User, str]:
    if require_token:
        configured_token = _load_bootstrap_token(settings.environment)
        if configured_token is None:
            raise RuntimeError(
                "HTTP admin bootstrap is disabled: configure ENTAS_BOOTSTRAP_TOKEN (>= 16 chars) or use the server CLI."
            )
        if not provided_token or not hmac.compare_digest(provided_token.strip(), configured_token):
            record_audit_log(
                db,
                actor_type="system",
                actor_label="bootstrap-guard",
                action="admin.bootstrap_rejected_invalid_token",
                target_resource="bootstrap:primary_admin",
                severity="security",
                detail="Rejected primary admin bootstrap attempt with missing or invalid bootstrap token.",
            )
            db.commit()
            raise PermissionError("Invalid bootstrap token.")

    normalized_email = email.strip().lower()
    if "@" not in normalized_email:
        raise ValueError("Invalid email address.")
    if len(password) < 12:
        raise ValueError("Administrator password must contain at least 12 characters.")

    existing = db.scalar(select(User).where(User.email == normalized_email))
    if existing is not None:
        raise ValueError("Email is already registered.")

    user = User(
        email=normalized_email,
        display_name=display_name.strip(),
        password_hash=hash_password(password),
        role="admin",
        is_active=True,
    )
    db.add(user)
    db.flush()

    try:
        with db.begin_nested():
            db.add(BootstrapLock(id="primary_admin", admin_user_id=user.id))
            db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise PermissionError("Primary administrator has already been bootstrapped.") from exc

    record_audit_log(
        db,
        actor_type="user",
        actor_label=user.email,
        action="admin.bootstrapped",
        target_resource=f"user:{user.id}",
        severity="security",
        detail="Primary administrator account bootstrapped atomically.",
    )
    db.commit()
    token = create_access_token(subject=user.id, role=user.role, secret_key=settings.secret_key)
    return user, token


def admin_create_user(db: Session, payload: AdminCreateUserRequest, *, actor_label: str) -> User:
    normalized_email = payload.email.strip().lower()
    if "@" not in normalized_email:
        raise ValueError("Invalid email address.")

    existing = db.scalar(select(User).where(User.email == normalized_email))
    if existing is not None:
        raise ValueError("Email is already registered.")

    user = User(
        email=normalized_email,
        display_name=payload.display_name.strip(),
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(user)
    db.flush()

    record_audit_log(
        db,
        actor_type="user",
        actor_label=actor_label,
        action="admin.user_provisioned",
        target_resource=f"user:{user.id}",
        severity="security",
        detail=f"Provisioned account {user.email} with role {user.role}.",
    )
    db.commit()
    db.refresh(user)
    return user


def authenticate_user(db: Session, email: str, password: str) -> tuple[User, str]:
    normalized_email = email.strip().lower()
    user = db.scalar(select(User).where(User.email == normalized_email))
    if user is None or not user.is_active or not verify_password(password, user.password_hash):
        raise PermissionError("Invalid email or password.")

    token = create_access_token(subject=user.id, role=user.role, secret_key=settings.secret_key)
    return user, token


def register_device(
    db: Session,
    payload: DeviceRegisterRequest,
    client_ip: str | None = None,
) -> DeviceRegisterResponse:
    if not payload.explicit_consent_granted:
        raise ValueError("Explicit contributor consent is required before device registration.")

    device = db.scalar(select(Device).where(Device.device_fingerprint == payload.device_fingerprint))
    now = _utcnow()

    if device is None:
        device = Device(
            device_fingerprint=payload.device_fingerprint,
            hostname=payload.hostname,
            display_name=payload.display_name or payload.hostname,
            os_family=payload.os_family,
            os_version=payload.os_version,
            agent_version=payload.agent_version,
            status="online",
            permission_mode="connected_idle",
            is_demo=False,
            last_heartbeat_at=now,
        )
        db.add(device)
        db.flush()
    else:
        if device.status == "revoked":
            record_audit_log(
                db,
                actor_type="agent",
                actor_label=device.display_name,
                action="device.revoked_reregistration_blocked",
                target_resource=f"device:{device.id}",
                severity="security",
                detail="Blocked registration attempt for a previously revoked device fingerprint.",
            )
            db.commit()
            raise PermissionError("Device is revoked and cannot re-register without operator authorization.")
        device.hostname = payload.hostname
        device.display_name = payload.display_name or device.display_name
        device.os_family = payload.os_family
        device.os_version = payload.os_version
        device.agent_version = payload.agent_version
        device.status = "online"
        device.permission_mode = "connected_idle"
        device.last_heartbeat_at = now

    hw = db.scalar(select(HardwareInventory).where(HardwareInventory.device_id == device.id))
    gpu_dicts = [gpu.model_dump() for gpu in payload.hardware.gpus]
    if hw is None:
        hw = HardwareInventory(
            device_id=device.id,
            cpu_model=payload.hardware.cpu_model,
            cpu_architecture=payload.hardware.cpu_architecture,
            cpu_cores_physical=payload.hardware.cpu_cores_physical,
            cpu_threads_logical=payload.hardware.cpu_threads_logical,
            ram_total_mb=payload.hardware.ram_total_mb,
            ram_available_mb=payload.hardware.ram_available_mb,
            gpus_json=gpu_dicts,
            allowed_cpu_percent=payload.hardware.allowed_cpu_percent,
            allowed_ram_percent=payload.hardware.allowed_ram_percent,
            allowed_gpu_percent=payload.hardware.allowed_gpu_percent,
            verified_at=now,
        )
        db.add(hw)
    else:
        hw.cpu_model = payload.hardware.cpu_model
        hw.cpu_architecture = payload.hardware.cpu_architecture
        hw.cpu_cores_physical = payload.hardware.cpu_cores_physical
        hw.cpu_threads_logical = payload.hardware.cpu_threads_logical
        hw.ram_total_mb = payload.hardware.ram_total_mb
        hw.ram_available_mb = payload.hardware.ram_available_mb
        hw.gpus_json = gpu_dicts
        hw.allowed_cpu_percent = payload.hardware.allowed_cpu_percent
        hw.allowed_ram_percent = payload.hardware.allowed_ram_percent
        hw.allowed_gpu_percent = payload.hardware.allowed_gpu_percent
        hw.verified_at = now

    plaintext_token, token_hash, token_prefix = generate_agent_token()
    session = AgentSession(
        device_id=device.id,
        token_hash=token_hash,
        token_prefix=token_prefix,
        issued_at=now,
        last_ip_hash=hash_ip_address(client_ip),
    )
    db.add(session)
    db.flush()

    record_audit_log(
        db,
        actor_type="agent",
        actor_label=device.display_name,
        action="device.registered",
        target_resource=f"device:{device.id}",
        severity="info",
        detail=f"Session {token_prefix} issued with explicit consent.",
    )
    db.commit()

    return DeviceRegisterResponse(
        device_id=device.id,
        session_id=session.id,
        agent_token=plaintext_token,
        token_prefix=token_prefix,
        permission_mode=device.permission_mode,
        notice="Foundation 01: device registered in standby mode; client workload execution is disabled.",
    )


def authenticate_agent_token(db: Session, bearer_token: str, device_id: str) -> AgentSession | None:
    token_hash = hash_agent_token(bearer_token)
    session = db.scalar(
        select(AgentSession).where(
            AgentSession.token_hash == token_hash,
            AgentSession.device_id == device_id,
            AgentSession.revoked_at.is_(None),
        )
    )
    if session is None:
        return None
    expires_at = _as_utc(session.expires_at)
    if expires_at is not None and expires_at <= _utcnow():
        return None
    return session


def process_heartbeat(
    db: Session,
    payload: AgentHeartbeatRequest,
    bearer_token: str,
    client_ip: str | None = None,
) -> AgentHeartbeatResponse:
    session = authenticate_agent_token(db, bearer_token, payload.device_id)
    if session is None:
        raise PermissionError("Invalid, expired, or revoked agent session token.")

    device = db.get(Device, payload.device_id)
    if device is None or device.status == "revoked":
        raise PermissionError("Device is unknown or revoked.")

    now = _utcnow()
    device.status = "paused" if payload.permission_mode == "suspended" else "online"
    device.permission_mode = payload.permission_mode
    device.last_heartbeat_at = now
    device.uptime_seconds = payload.uptime_seconds
    session.last_ip_hash = hash_ip_address(client_ip)

    metric = ResourceMetric(
        device_id=device.id,
        recorded_at=now,
        cpu_usage_percent=payload.cpu_usage_percent,
        ram_usage_percent=payload.ram_usage_percent,
        gpu_usage_percent=payload.gpu_usage_percent,
        temperature_celsius=payload.temperature_celsius,
        is_demo=False,
    )
    db.add(metric)
    db.commit()

    return AgentHeartbeatResponse(
        acknowledged=True,
        device_id=device.id,
        status=device.status,
        server_time=now,
        assigned_task_id=None,
        foundation_notice="Standby telemetry recorded. Distributed task dispatch is not enabled in Foundation 01.",
    )


def toggle_device_pause(db: Session, device_id: str, actor_label: str = "operator") -> dict[str, Any]:
    device = db.get(Device, device_id)
    if device is None:
        raise LookupError("Device not found.")
    if device.status == "revoked":
        raise ValueError("Cannot pause or resume a revoked device.")

    if device.status == "online":
        device.status = "paused"
        device.permission_mode = "suspended"
    else:
        device.status = "online"
        device.permission_mode = "connected_idle"
        device.last_heartbeat_at = _utcnow()

    record_audit_log(
        db,
        actor_type="user",
        actor_label=actor_label,
        action="device.paused" if device.status == "paused" else "device.resumed",
        target_resource=f"device:{device.id}",
        severity="info",
        detail=f"Device transitioned to {device.status} ({device.permission_mode}).",
    )
    db.commit()
    return {"device_id": device.id, "status": device.status, "permission_mode": device.permission_mode}


def revoke_device_sessions(db: Session, device_id: str, actor_label: str = "operator") -> dict[str, Any]:
    device = db.get(Device, device_id)
    if device is None:
        raise LookupError("Device not found.")

    now = _utcnow()
    active_sessions = db.scalars(
        select(AgentSession).where(
            AgentSession.device_id == device_id,
            AgentSession.revoked_at.is_(None),
        )
    ).all()

    for session in active_sessions:
        session.revoked_at = now

    device.status = "revoked"
    device.permission_mode = "suspended"

    record_audit_log(
        db,
        actor_type="user",
        actor_label=actor_label,
        action="device.sessions_revoked",
        target_resource=f"device:{device.id}",
        severity="security",
        detail=f"Revoked {len(active_sessions)} active agent session(s).",
    )
    db.commit()
    return {"device_id": device.id, "revoked_sessions": len(active_sessions), "status": device.status}


def clear_demo_data(db: Session, *, actor_label: str = "operator") -> dict[str, Any]:
    """Remove only demo rows (is_demo=True) while preserving all real devices and records."""
    demo_device_ids = db.scalars(select(Device.id).where(Device.is_demo.is_(True))).all()

    db.execute(delete(ResourceMetric).where(ResourceMetric.is_demo.is_(True)))
    db.execute(delete(Contribution).where(Contribution.is_demo.is_(True)))
    db.execute(delete(Task).where(Task.is_demo.is_(True)))
    db.execute(delete(AuditLog).where(AuditLog.is_demo.is_(True)))

    if demo_device_ids:
        db.execute(delete(WalletLedger).where(WalletLedger.device_id.in_(demo_device_ids)))
        db.execute(delete(AgentSession).where(AgentSession.device_id.in_(demo_device_ids)))
        db.execute(delete(HardwareInventory).where(HardwareInventory.device_id.in_(demo_device_ids)))
        db.execute(delete(Device).where(Device.id.in_(demo_device_ids)))

    db.execute(delete(WalletLedger).where(WalletLedger.id.like("demo-%")))

    record_audit_log(
        db,
        actor_type="user",
        actor_label=actor_label,
        action="demo.cleared",
        target_resource="cluster:en-tas",
        severity="info",
        detail="Données de démonstration retirées.",
        is_demo=False,
    )
    db.commit()
    return {"cleared_demo_devices": len(demo_device_ids)}


def restore_demo_data(db: Session, *, actor_label: str = "operator") -> dict[str, Any]:
    """Idempotently seed Foundation 01 demo example records without altering real data."""
    now = _utcnow()

    demo_specs = [
        {
            "id": "demo-dev-abj-01",
            "fp": "entas-fp-demo-abidjan-lab-01",
            "host": "abj-campus-node-01",
            "name": "Abidjan Lab Workstation 01 (Démo)",
            "os_family": "linux",
            "os_version": "Ubuntu 24.04 LTS",
            "status": "online",
            "mode": "connected_idle",
            "hb": now - timedelta(minutes=1),
            "uptime": 14820,
            "hw": {
                "id": "demo-hw-01",
                "cpu_model": "AMD Ryzen 7 5700X",
                "arch": "x86_64",
                "phys": 8,
                "threads": 16,
                "ram_total": 32768,
                "ram_avail": 22400,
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
                "cpu_pct": 50,
                "ram_pct": 50,
                "gpu_pct": 60,
            },
        },
        {
            "id": "demo-dev-abj-02",
            "fp": "entas-fp-demo-yopougon-cyber-02",
            "host": "cyber-station-04",
            "name": "Station Cybercafé 04 (Démo)",
            "os_family": "windows",
            "os_version": "Windows 11 Pro 23H2",
            "status": "online",
            "mode": "connected_idle",
            "hb": now - timedelta(minutes=2),
            "uptime": 7340,
            "hw": {
                "id": "demo-hw-02",
                "cpu_model": "Intel Core i5-12400F",
                "arch": "AMD64",
                "phys": 6,
                "threads": 12,
                "ram_total": 16384,
                "ram_avail": 9800,
                "gpus": [
                    {
                        "index": 0,
                        "name": "NVIDIA GeForce GTX 1660 Super",
                        "vendor": "NVIDIA",
                        "vram_mb": 6144,
                        "driver_version": "546.33",
                        "verified": True,
                    }
                ],
                "cpu_pct": 40,
                "ram_pct": 45,
                "gpu_pct": 50,
            },
        },
        {
            "id": "demo-dev-dkr-03",
            "fp": "entas-fp-demo-student-laptop-03",
            "host": "etudiant-laptop-03",
            "name": "Laptop Étudiant 03 (Démo)",
            "os_family": "linux",
            "os_version": "Debian 12 Bookworm",
            "status": "offline",
            "mode": "diagnostic_only",
            "hb": now - timedelta(minutes=95),
            "uptime": 0,
            "hw": {
                "id": "demo-hw-03",
                "cpu_model": "Intel Core i5-1135G7",
                "arch": "x86_64",
                "phys": 4,
                "threads": 8,
                "ram_total": 16384,
                "ram_avail": 10200,
                "gpus": [],
                "cpu_pct": 30,
                "ram_pct": 40,
                "gpu_pct": 0,
            },
        },
    ]

    for spec in demo_specs:
        existing_dev = db.get(Device, spec["id"]) or db.scalar(
            select(Device).where(Device.device_fingerprint == spec["fp"])
        )
        if existing_dev is None:
            dev = Device(
                id=spec["id"],
                device_fingerprint=spec["fp"],
                hostname=spec["host"],
                display_name=spec["name"],
                os_family=spec["os_family"],
                os_version=spec["os_version"],
                status=spec["status"],
                permission_mode=spec["mode"],
                agent_version="0.1.0",
                is_demo=True,
                last_heartbeat_at=spec["hb"],
                uptime_seconds=spec["uptime"],
            )
            db.add(dev)
            db.flush()
            hw = spec["hw"]
            db.add(
                HardwareInventory(
                    id=hw["id"],
                    device_id=dev.id,
                    cpu_model=hw["cpu_model"],
                    cpu_architecture=hw["arch"],
                    cpu_cores_physical=hw["phys"],
                    cpu_threads_logical=hw["threads"],
                    ram_total_mb=hw["ram_total"],
                    ram_available_mb=hw["ram_avail"],
                    gpus_json=hw["gpus"],
                    allowed_cpu_percent=hw["cpu_pct"],
                    allowed_ram_percent=hw["ram_pct"],
                    allowed_gpu_percent=hw["gpu_pct"],
                    verified_at=spec["hb"],
                )
            )

    if db.get(ResourceMetric, "demo-met-01") is None and db.get(Device, "demo-dev-abj-01") is not None:
        db.add(
            ResourceMetric(
                id="demo-met-01",
                device_id="demo-dev-abj-01",
                recorded_at=now - timedelta(minutes=1),
                cpu_usage_percent=18.4,
                ram_usage_percent=31.6,
                gpu_usage_percent=4.0,
                temperature_celsius=48.0,
                is_demo=True,
            )
        )

    if db.get(Task, "demo-task-01") is None:
        db.add(
            Task(
                id="demo-task-01",
                task_code="TASK-F01-0001",
                task_type="diagnostic_probe",
                status="draft",
                note="Modèle préparatoire Foundation 01 — aucune exécution distante active.",
                is_demo=True,
            )
        )

    if db.get(Contribution, "demo-contrib-01") is None and db.get(Device, "demo-dev-abj-01") is not None:
        db.add(
            Contribution(
                id="demo-contrib-01",
                device_id="demo-dev-abj-01",
                period_start=now - timedelta(hours=4),
                period_end=now - timedelta(minutes=1),
                uptime_minutes=239,
                authorized_cpu_percent=50,
                authorized_ram_percent=50,
                authorized_gpu_percent=60,
                status="recorded_demo",
                is_demo=True,
            )
        )

    if db.get(WalletLedger, "demo-ledger-01") is None:
        db.add(
            WalletLedger(
                id="demo-ledger-01",
                device_id="demo-dev-abj-01" if db.get(Device, "demo-dev-abj-01") else None,
                entry_type="payout_disabled",
                amount_minor_units=0,
                currency_code="NONE",
                is_real_financial_value=False,
                description="Structure comptable préparée (Foundation 01). Paiements et gains désactivés.",
            )
        )

    if db.get(AgentSession, "demo-sess-01") is None and db.get(Device, "demo-dev-abj-01") is not None:
        db.add(
            AgentSession(
                id="demo-sess-01",
                device_id="demo-dev-abj-01",
                token_hash=hash_agent_token(secrets.token_urlsafe(32)),
                token_prefix="demo_preview",
                issued_at=now - timedelta(hours=4),
                expires_at=now - timedelta(minutes=1),
            )
        )

    record_audit_log(
        db,
        actor_type="user",
        actor_label=actor_label,
        action="demo.restored",
        target_resource="cluster:en-tas",
        severity="info",
        detail="Exemple de démonstration Foundation 01 restauré.",
        is_demo=False,
    )
    db.commit()
    return {"restored": True}


def get_or_create_settings(db: Session) -> NetworkSetting:
    row = db.get(NetworkSetting, "default")
    if row is None:
        row = NetworkSetting(
            id="default",
            stale_device_timeout_seconds=settings.stale_device_timeout_seconds,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
    return row


def update_settings(
    db: Session,
    payload: NetworkSettingsUpdateRequest,
    actor_label: str = "operator",
) -> NetworkSetting:
    row = get_or_create_settings(db)
    if payload.heartbeatIntervalSeconds is not None:
        row.heartbeat_interval_seconds = payload.heartbeatIntervalSeconds
    if payload.staleDeviceTimeoutSeconds is not None:
        row.stale_device_timeout_seconds = payload.staleDeviceTimeoutSeconds
    if payload.requireExplicitConsent is not None:
        row.require_explicit_consent = payload.requireExplicitConsent
    if payload.defaultMaxCpuPercent is not None:
        row.default_max_cpu_percent = payload.defaultMaxCpuPercent
    if payload.defaultMaxRamPercent is not None:
        row.default_max_ram_percent = payload.defaultMaxRamPercent
    if payload.defaultMaxGpuPercent is not None:
        row.default_max_gpu_percent = payload.defaultMaxGpuPercent

    record_audit_log(
        db,
        actor_type="user",
        actor_label=actor_label,
        action="settings.updated",
        target_resource="settings:network",
        severity="info",
        detail="Network settings updated.",
    )
    db.commit()
    db.refresh(row)
    return row


def build_overview(db: Session) -> OverviewResponse:
    devices = db.scalars(select(Device)).all()
    inventories = db.scalars(select(HardwareInventory)).all()

    connected = sum(1 for d in devices if d.status == "online")
    offline = sum(1 for d in devices if d.status in ("offline", "paused", "revoked"))
    total_threads = sum(hw.cpu_threads_logical for hw in inventories)
    total_ram_gb = round(sum(hw.ram_total_mb for hw in inventories) / 1024.0, 2)

    detected_gpus = 0
    total_vram_mb = 0
    for hw in inventories:
        for gpu in hw.gpus_json or []:
            detected_gpus += 1
            if isinstance(gpu.get("vram_mb"), int):
                total_vram_mb += gpu["vram_mb"]

    demo_mode_active = any(d.is_demo for d in devices)
    return OverviewResponse(
        registered_devices=len(devices),
        connected_devices=connected,
        offline_devices=offline,
        total_cpu_threads=total_threads,
        total_ram_gb=total_ram_gb,
        detected_gpus=detected_gpus,
        total_vram_gb=round(total_vram_mb / 1024.0, 2),
        network_state="foundation_standby" if len(devices) > 0 else "local_only",
        demo_mode_active=demo_mode_active,
    )


def build_dashboard_snapshot(db: Session, *, viewer_role: str = "viewer") -> dict[str, Any]:
    """Build camelCase DashboardSnapshot compatible with @entas/shared-types and apps/web."""
    can_view_security_data = viewer_role in ("admin", "operator")
    overview = build_overview(db)
    devices = db.scalars(select(Device).order_by(Device.created_at.desc())).all()
    inventories = {hw.device_id: hw for hw in db.scalars(select(HardwareInventory)).all()}
    metrics = db.scalars(select(ResourceMetric).order_by(ResourceMetric.recorded_at.desc()).limit(100)).all()
    tasks = db.scalars(select(Task).order_by(Task.created_at.desc())).all()
    contributions = db.scalars(select(Contribution).order_by(Contribution.created_at.desc())).all()
    ledger = db.scalars(select(WalletLedger).order_by(WalletLedger.created_at.desc())).all()
    sessions = (
        db.scalars(select(AgentSession).order_by(AgentSession.issued_at.desc())).all()
        if can_view_security_data
        else []
    )
    audits = (
        db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(50)).all()
        if can_view_security_data
        else []
    )
    cfg = get_or_create_settings(db)

    device_names = {d.id: d.display_name for d in devices}

    audit_items = [
        {
            "id": a.id,
            "actorType": a.actor_type,
            "actorLabel": a.actor_label,
            "action": a.action,
            "targetResource": a.target_resource,
            "severity": a.severity,
            "createdAt": a.created_at.isoformat(),
            "detail": a.detail,
            "origin": "demo" if a.is_demo else "live_agent",
        }
        for a in audits
    ]

    device_items = []
    for d in devices:
        hw = inventories.get(d.id)
        hw_dict = None
        if hw is not None:
            hw_dict = {
                "id": hw.id,
                "deviceId": hw.device_id,
                "cpuModel": hw.cpu_model,
                "cpuArchitecture": hw.cpu_architecture,
                "cpuCoresPhysical": hw.cpu_cores_physical,
                "cpuThreadsLogical": hw.cpu_threads_logical,
                "ramTotalMb": hw.ram_total_mb,
                "ramAvailableMb": hw.ram_available_mb,
                "gpus": [
                    {
                        "index": g.get("index", 0),
                        "name": g.get("name", "GPU"),
                        "vendor": g.get("vendor", "Unknown"),
                        "vramMb": g.get("vram_mb"),
                        "driverVersion": g.get("driver_version"),
                        "verified": bool(g.get("verified", True)),
                    }
                    for g in (hw.gpus_json or [])
                ],
                "osName": d.os_family,
                "osVersion": d.os_version,
                "allowedCpuPercent": hw.allowed_cpu_percent,
                "allowedRamPercent": hw.allowed_ram_percent,
                "allowedGpuPercent": hw.allowed_gpu_percent,
                "verifiedAt": hw.verified_at.isoformat(),
            }

        device_items.append(
            {
                "id": d.id,
                "deviceFingerprint": d.device_fingerprint,
                "hostname": d.hostname,
                "displayName": d.display_name,
                "ownerId": d.owner_id,
                "osFamily": d.os_family,
                "osVersion": d.os_version,
                "status": d.status,
                "agentVersion": d.agent_version,
                "permissionMode": d.permission_mode,
                "lastHeartbeatAt": d.last_heartbeat_at.isoformat() if d.last_heartbeat_at else None,
                "uptimeSeconds": d.uptime_seconds,
                "origin": "demo" if d.is_demo else "live_agent",
                "hardware": hw_dict,
            }
        )

    return {
        "overview": {
            "registeredDevices": overview.registered_devices,
            "connectedDevices": overview.connected_devices,
            "offlineDevices": overview.offline_devices,
            "totalCpuThreads": overview.total_cpu_threads,
            "totalRamGb": overview.total_ram_gb,
            "detectedGpus": overview.detected_gpus,
            "totalVramGb": overview.total_vram_gb,
            "networkState": overview.network_state,
            "demoModeActive": overview.demo_mode_active,
            "recentAuditLogs": audit_items[:6],
        },
        "devices": device_items,
        "metrics": [
            {
                "id": m.id,
                "deviceId": m.device_id,
                "recordedAt": m.recorded_at.isoformat(),
                "cpuUsagePercent": float(m.cpu_usage_percent),
                "ramUsagePercent": float(m.ram_usage_percent),
                "gpuUsagePercent": float(m.gpu_usage_percent) if m.gpu_usage_percent is not None else None,
                "temperatureCelsius": float(m.temperature_celsius) if m.temperature_celsius is not None else None,
                "origin": "demo" if m.is_demo else "live_agent",
            }
            for m in metrics
        ],
        "tasks": [
            {
                "id": t.id,
                "taskCode": t.task_code,
                "taskType": t.task_type,
                "status": t.status,
                "createdAt": t.created_at.isoformat(),
                "assignedDeviceId": t.assigned_device_id,
                "assignedDeviceName": device_names.get(t.assigned_device_id) if t.assigned_device_id else None,
                "durationSeconds": t.duration_seconds,
                "note": t.note,
                "origin": "demo" if t.is_demo else "live_agent",
            }
            for t in tasks
        ],
        "contributions": [
            {
                "id": c.id,
                "deviceId": c.device_id,
                "deviceName": device_names.get(c.device_id, c.device_id),
                "periodStart": c.period_start.isoformat(),
                "periodEnd": c.period_end.isoformat(),
                "uptimeMinutes": c.uptime_minutes,
                "authorizedCpuPercent": c.authorized_cpu_percent,
                "authorizedRamPercent": c.authorized_ram_percent,
                "authorizedGpuPercent": c.authorized_gpu_percent,
                "status": c.status,
                "origin": "demo" if c.is_demo else "live_agent",
            }
            for c in contributions
        ],
        "ledgerEntries": [
            {
                "id": row.id,
                "userId": row.user_id,
                "deviceId": row.device_id,
                "entryType": row.entry_type,
                "amountDisplay": "0,00",
                "currencyCode": row.currency_code,
                "createdAt": row.created_at.isoformat(),
                "description": row.description,
                "isRealFinancialValue": False,
            }
            for row in ledger
        ],
        "sessions": [
            {
                "id": s.id,
                "deviceId": s.device_id,
                "tokenPrefix": s.token_prefix,
                "issuedAt": s.issued_at.isoformat(),
                "expiresAt": s.expires_at.isoformat() if s.expires_at else None,
                "revokedAt": s.revoked_at.isoformat() if s.revoked_at else None,
                "lastIpHash": s.last_ip_hash,
                "isActive": s.revoked_at is None,
            }
            for s in sessions
        ],
        "auditLogs": audit_items,
        "settings": {
            "networkName": cfg.network_name,
            "slogan": cfg.slogan,
            "heartbeatIntervalSeconds": cfg.heartbeat_interval_seconds,
            "staleDeviceTimeoutSeconds": cfg.stale_device_timeout_seconds,
            "requireExplicitConsent": cfg.require_explicit_consent,
            "allowTaskDispatch": False,
            "allowPayouts": False,
            "defaultMaxCpuPercent": cfg.default_max_cpu_percent,
            "defaultMaxRamPercent": cfg.default_max_ram_percent,
            "defaultMaxGpuPercent": cfg.default_max_gpu_percent,
        },
        "foundationNotices": {
            "phase": "Foundation 01",
            "demoDisclaimer": "Les machines préchargées marquées « Démo » illustrent le modèle de données.",
            "tasksDisclaimer": "Aucune exécution de tâche client réelle n’est active dans Foundation 01.",
            "earningsDisclaimer": "Les paiements, retraits et gains financiers ne sont pas encore disponibles.",
        },
    }


def list_hardware_rows(db: Session) -> list[dict[str, Any]]:
    rows = db.scalars(select(HardwareInventory)).all()
    return [
        {
            "id": hw.id,
            "device_id": hw.device_id,
            "cpu_model": hw.cpu_model,
            "cpu_architecture": hw.cpu_architecture,
            "cpu_cores_physical": hw.cpu_cores_physical,
            "cpu_threads_logical": hw.cpu_threads_logical,
            "ram_total_mb": hw.ram_total_mb,
            "ram_available_mb": hw.ram_available_mb,
            "gpus": hw.gpus_json,
            "allowed_cpu_percent": hw.allowed_cpu_percent,
            "allowed_ram_percent": hw.allowed_ram_percent,
            "allowed_gpu_percent": hw.allowed_gpu_percent,
            "verified_at": hw.verified_at.isoformat(),
        }
        for hw in rows
    ]


def list_tasks(db: Session) -> list[dict[str, Any]]:
    tasks = db.scalars(select(Task).order_by(Task.created_at.desc())).all()
    return [
        {
            "id": t.id,
            "task_code": t.task_code,
            "task_type": t.task_type,
            "status": t.status,
            "assigned_device_id": t.assigned_device_id,
            "duration_seconds": t.duration_seconds,
            "note": t.note,
            "is_demo": t.is_demo,
            "created_at": t.created_at.isoformat(),
        }
        for t in tasks
    ]


def list_contributions(db: Session) -> list[dict[str, Any]]:
    rows = db.scalars(select(Contribution).order_by(Contribution.created_at.desc())).all()
    return [
        {
            "id": c.id,
            "device_id": c.device_id,
            "period_start": c.period_start.isoformat(),
            "period_end": c.period_end.isoformat(),
            "uptime_minutes": c.uptime_minutes,
            "authorized_cpu_percent": c.authorized_cpu_percent,
            "authorized_ram_percent": c.authorized_ram_percent,
            "authorized_gpu_percent": c.authorized_gpu_percent,
            "status": c.status,
            "is_demo": c.is_demo,
        }
        for c in rows
    ]


def list_ledger_entries(db: Session) -> list[dict[str, Any]]:
    rows = db.scalars(select(WalletLedger).order_by(WalletLedger.created_at.desc())).all()
    return [
        {
            "id": entry.id,
            "user_id": entry.user_id,
            "device_id": entry.device_id,
            "entry_type": entry.entry_type,
            "amount_minor_units": entry.amount_minor_units,
            "currency_code": entry.currency_code,
            "is_real_financial_value": False,
            "description": entry.description,
            "created_at": entry.created_at.isoformat(),
        }
        for entry in rows
    ]


def list_audit_logs(db: Session, limit: int = 50) -> list[dict[str, Any]]:
    rows = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)).all()
    return [
        {
            "id": log.id,
            "actor_type": log.actor_type,
            "actor_label": log.actor_label,
            "action": log.action,
            "target_resource": log.target_resource,
            "severity": log.severity,
            "detail": log.detail,
            "is_demo": log.is_demo,
            "created_at": log.created_at.isoformat(),
        }
        for log in rows
    ]


def record_device_benchmark(
    db: Session,
    *,
    device_id: str,
    benchmark_level: str,
    explicit_consent_granted: bool,
    sandbox_backend: str | None,
    sandbox_available: bool,
    sandbox_isolated_verified: bool,
    cpu_single_thread_ops_per_sec: float | None,
    cpu_multi_thread_ops_per_sec: float | None,
    memory_bandwidth_mb_s: float | None,
    ram_available_mb: int | None,
    max_cpu_percent_used: int,
    max_ram_percent_used: int,
    duration_ms: int,
    report_json: dict[str, Any],
    bearer_token: str,
) -> dict[str, Any]:
    session = authenticate_agent_token(db, bearer_token, device_id)
    if session is None:
        raise PermissionError("Invalid, expired, or revoked agent session token.")
    device = db.get(Device, device_id)
    if device is None or device.status == "revoked":
        raise PermissionError("Device is unknown or revoked.")
    if benchmark_level == "deep_benchmark" and not explicit_consent_granted:
        raise PermissionError("Explicit contributor consent is required for deep benchmarks.")

    from app.models.entities import DeviceBenchmark

    row = DeviceBenchmark(
        device_id=device.id,
        benchmark_level=benchmark_level,
        explicit_consent_granted=explicit_consent_granted,
        sandbox_backend=sandbox_backend,
        sandbox_available=sandbox_available,
        sandbox_isolated_verified=sandbox_isolated_verified,
        cpu_single_thread_ops_per_sec=cpu_single_thread_ops_per_sec,
        cpu_multi_thread_ops_per_sec=cpu_multi_thread_ops_per_sec,
        memory_bandwidth_mb_s=memory_bandwidth_mb_s,
        ram_available_mb=ram_available_mb,
        max_cpu_percent_used=max_cpu_percent_used,
        max_ram_percent_used=max_ram_percent_used,
        duration_ms=duration_ms,
        report_json=report_json,
    )
    db.add(row)
    record_audit_log(
        db,
        actor_type="agent",
        actor_label=device.display_name,
        action="agent.benchmark_recorded",
        target_resource=f"device:{device.id}",
        severity="info",
        detail=f"Recorded {benchmark_level} report (sandbox={sandbox_backend or 'unavailable'}, verified={sandbox_isolated_verified}).",
    )
    db.commit()
    db.refresh(row)
    return {
        "id": row.id,
        "device_id": row.device_id,
        "benchmark_level": row.benchmark_level,
        "sandbox_backend": row.sandbox_backend,
        "sandbox_available": row.sandbox_available,
        "sandbox_isolated_verified": row.sandbox_isolated_verified,
        "recorded_at": row.recorded_at.isoformat(),
    }


def list_device_benchmarks(db: Session, limit: int = 50) -> list[dict[str, Any]]:
    from app.models.entities import DeviceBenchmark

    rows = db.scalars(select(DeviceBenchmark).order_by(DeviceBenchmark.recorded_at.desc()).limit(limit)).all()
    return [
        {
            "id": r.id,
            "device_id": r.device_id,
            "benchmark_level": r.benchmark_level,
            "explicit_consent_granted": r.explicit_consent_granted,
            "sandbox_backend": r.sandbox_backend,
            "sandbox_available": r.sandbox_available,
            "sandbox_isolated_verified": r.sandbox_isolated_verified,
            "cpu_single_thread_ops_per_sec": float(r.cpu_single_thread_ops_per_sec)
            if r.cpu_single_thread_ops_per_sec is not None
            else None,
            "cpu_multi_thread_ops_per_sec": float(r.cpu_multi_thread_ops_per_sec)
            if r.cpu_multi_thread_ops_per_sec is not None
            else None,
            "memory_bandwidth_mb_s": float(r.memory_bandwidth_mb_s)
            if r.memory_bandwidth_mb_s is not None
            else None,
            "ram_available_mb": r.ram_available_mb,
            "max_cpu_percent_used": r.max_cpu_percent_used,
            "max_ram_percent_used": r.max_ram_percent_used,
            "duration_ms": r.duration_ms,
            "recorded_at": r.recorded_at.isoformat(),
        }
        for r in rows
    ]
