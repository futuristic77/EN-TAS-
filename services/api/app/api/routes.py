from __future__ import annotations

from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.core.security import verify_access_token
from app.models.entities import Device, User
from app.schemas.contracts import (
    AdminBootstrapRequest,
    AdminCreateUserRequest,
    AgentBenchmarkSubmitRequest,
    AgentHeartbeatRequest,
    AgentHeartbeatResponse,
    AuthTokenResponse,
    BootstrapStatusResponse,
    DemoEnvelopeSignRequest,
    DeviceRegisterRequest,
    DeviceRegisterResponse,
    DeviceSummary,
    NetworkSettingsUpdateRequest,
    OverviewResponse,
    TrustKeyRevokeRequest,
    TrustKeyRotateRequest,
    UserLoginRequest,
    UserProfileResponse,
    UserRegisterRequest,
)
from app.services import network_service, signing_service

router = APIRouter()


def _extract_bearer_token(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer token.",
        )
    return authorization.split(" ", 1)[1].strip()


def get_current_user(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> User:
    token = _extract_bearer_token(authorization)
    payload = verify_access_token(token, settings.secret_key)
    if payload is None or not isinstance(payload.get("sub"), str):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired user access token.",
        )
    user = db.get(User, payload["sub"])
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or inactive.",
        )
    return user


def require_operator_or_admin(user: User = Depends(get_current_user)) -> User:
    if user.role not in ("admin", "operator"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Operator or administrator role required.",
        )
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator role required.",
        )
    return user


@router.get("/health", tags=["System"])
def health_check() -> dict[str, str]:
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
        "environment": settings.environment,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@router.post("/auth/register", response_model=AuthTokenResponse, status_code=status.HTTP_201_CREATED, tags=["Auth"])
def register_user(payload: UserRegisterRequest, db: Session = Depends(get_db)) -> AuthTokenResponse:
    try:
        user, token = network_service.register_user(db, payload)
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return AuthTokenResponse(
        access_token=token,
        user=UserProfileResponse(
            id=user.id,
            email=user.email,
            display_name=user.display_name,
            role=user.role,
            is_active=user.is_active,
            created_at=user.created_at,
        ),
    )


@router.get("/auth/bootstrap-status", response_model=BootstrapStatusResponse, tags=["Auth"])
def bootstrap_status(db: Session = Depends(get_db)) -> BootstrapStatusResponse:
    return BootstrapStatusResponse(**network_service.get_bootstrap_status(db))


@router.post(
    "/auth/bootstrap-admin",
    response_model=AuthTokenResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Auth"],
)
def bootstrap_admin(
    payload: AdminBootstrapRequest,
    x_bootstrap_token: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> AuthTokenResponse:
    token_candidate = x_bootstrap_token or payload.bootstrap_token
    try:
        user, token = network_service.bootstrap_primary_admin(
            db,
            email=payload.email,
            display_name=payload.display_name,
            password=payload.password,
            provided_token=token_candidate,
            require_token=True,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return AuthTokenResponse(
        access_token=token,
        user=UserProfileResponse(
            id=user.id,
            email=user.email,
            display_name=user.display_name,
            role=user.role,
            is_active=user.is_active,
            created_at=user.created_at,
        ),
    )


@router.post(
    "/admin/users",
    response_model=UserProfileResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Auth", "Security"],
)
def create_privileged_user(
    payload: AdminCreateUserRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> UserProfileResponse:
    try:
        created = network_service.admin_create_user(db, payload, actor_label=admin_user.email)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return UserProfileResponse(
        id=created.id,
        email=created.email,
        display_name=created.display_name,
        role=created.role,
        is_active=created.is_active,
        created_at=created.created_at,
    )


@router.post("/auth/login", response_model=AuthTokenResponse, tags=["Auth"])
def login_user(payload: UserLoginRequest, db: Session = Depends(get_db)) -> AuthTokenResponse:
    try:
        user, token = network_service.authenticate_user(db, payload.email, payload.password)
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc
    return AuthTokenResponse(
        access_token=token,
        user=UserProfileResponse(
            id=user.id,
            email=user.email,
            display_name=user.display_name,
            role=user.role,
            is_active=user.is_active,
            created_at=user.created_at,
        ),
    )


@router.get("/auth/me", response_model=UserProfileResponse, tags=["Auth"])
def get_me(user: User = Depends(get_current_user)) -> UserProfileResponse:
    return UserProfileResponse(
        id=user.id,
        email=user.email,
        display_name=user.display_name,
        role=user.role,
        is_active=user.is_active,
        created_at=user.created_at,
    )


@router.get("/dashboard", tags=["Overview"])
def get_dashboard_snapshot(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    return network_service.build_dashboard_snapshot(db, viewer_role=current_user.role)


@router.get("/overview", response_model=OverviewResponse, tags=["Overview"])
def get_overview(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> OverviewResponse:
    return network_service.build_overview(db)


@router.get("/devices", response_model=list[DeviceSummary], tags=["Devices"])
def get_devices(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[DeviceSummary]:
    devices = db.scalars(select(Device).order_by(Device.created_at.desc())).all()
    return [
        DeviceSummary(
            id=d.id,
            device_fingerprint=d.device_fingerprint,
            hostname=d.hostname,
            display_name=d.display_name,
            os_family=d.os_family,
            os_version=d.os_version,
            status=d.status,
            permission_mode=d.permission_mode,
            agent_version=d.agent_version,
            is_demo=d.is_demo,
            last_heartbeat_at=d.last_heartbeat_at,
            uptime_seconds=d.uptime_seconds,
        )
        for d in devices
    ]


@router.post(
    "/devices/register",
    response_model=DeviceRegisterResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Devices", "Agents"],
)
def register_device(
    payload: DeviceRegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> DeviceRegisterResponse:
    try:
        client_ip = request.client.host if request.client else None
        return network_service.register_device(db, payload, client_ip=client_ip)
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/devices/{device_id}/toggle-pause", tags=["Devices", "Security"])
def toggle_pause(
    device_id: str,
    operator: User = Depends(require_operator_or_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        result = network_service.toggle_device_pause(db, device_id, actor_label=operator.email)
        return {**result, "snapshot": network_service.build_dashboard_snapshot(db, viewer_role=operator.role)}
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.post("/devices/{device_id}/revoke", tags=["Devices", "Security"])
def revoke_device(
    device_id: str,
    operator: User = Depends(require_operator_or_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        result = network_service.revoke_device_sessions(db, device_id, actor_label=operator.email)
        return {**result, "snapshot": network_service.build_dashboard_snapshot(db, viewer_role=operator.role)}
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post("/agents/heartbeat", response_model=AgentHeartbeatResponse, tags=["Agents"])
def submit_heartbeat(
    payload: AgentHeartbeatRequest,
    request: Request,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> AgentHeartbeatResponse:
    token = _extract_bearer_token(authorization)
    try:
        client_ip = request.client.host if request.client else None
        return network_service.process_heartbeat(db, payload, bearer_token=token, client_ip=client_ip)
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc


@router.get("/hardware", tags=["Hardware"])
def get_hardware(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    return {"items": network_service.list_hardware_rows(db)}


@router.get("/tasks", tags=["Tasks"])
def get_tasks(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    return {
        "foundation_notice": "Client workload execution is disabled in Foundation 01.",
        "items": network_service.list_tasks(db),
    }


@router.get("/contributions", tags=["Contributions"])
def get_contributions(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    return {"items": network_service.list_contributions(db)}


@router.get("/ledger", tags=["Earnings"])
def get_ledger(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    return {
        "payouts_enabled": False,
        "foundation_notice": "No real financial payouts or balances exist in Foundation 01.",
        "items": network_service.list_ledger_entries(db),
    }


@router.get("/audit-logs", tags=["Security"])
def get_audit_logs(
    limit: int = 50,
    _operator: User = Depends(require_operator_or_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    safe_limit = max(1, min(limit, 200))
    return {"items": network_service.list_audit_logs(db, limit=safe_limit)}


@router.get("/settings", tags=["Settings"])
def get_network_settings(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    cfg = network_service.get_or_create_settings(db)
    return {
        "network_name": cfg.network_name,
        "slogan": cfg.slogan,
        "foundation_phase": "Foundation 01",
        "heartbeat_interval_seconds": cfg.heartbeat_interval_seconds,
        "stale_device_timeout_seconds": cfg.stale_device_timeout_seconds,
        "default_max_cpu_percent": cfg.default_max_cpu_percent,
        "default_max_ram_percent": cfg.default_max_ram_percent,
        "default_max_gpu_percent": cfg.default_max_gpu_percent,
        "allow_task_dispatch": False,
        "allow_payouts": False,
        "require_explicit_consent": cfg.require_explicit_consent,
    }


@router.post("/demo/clear", tags=["Demo", "Security"])
def clear_demo(
    operator: User = Depends(require_operator_or_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    network_service.clear_demo_data(db, actor_label=operator.email)
    return network_service.build_dashboard_snapshot(db, viewer_role=operator.role)


@router.post("/demo/restore", tags=["Demo", "Security"])
def restore_demo(
    operator: User = Depends(require_operator_or_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    network_service.restore_demo_data(db, actor_label=operator.email)
    return network_service.build_dashboard_snapshot(db, viewer_role=operator.role)


@router.put("/settings", tags=["Settings", "Security"])
def update_network_settings(
    payload: NetworkSettingsUpdateRequest,
    operator: User = Depends(require_operator_or_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    network_service.update_settings(db, payload, actor_label=operator.email)
    return network_service.build_dashboard_snapshot(db, viewer_role=operator.role)


# --- Foundation 02: Ed25519 Trust Store, Demo Envelope Signing & Benchmarks ---


@router.get("/security/trust-keys", tags=["Security"])
def get_security_trust_keys(
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    return {
        "algorithm": "Ed25519",
        "dispatch_enabled": False,
        "keys": signing_service.list_trust_keys(db),
    }


@router.get("/agents/trust-keys", tags=["Agents", "Security"])
def get_agent_trust_keys(
    device_id: str,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    token = _extract_bearer_token(authorization)
    if network_service.authenticate_agent_token(db, token, device_id) is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or revoked agent session token.",
        )
    return {
        "algorithm": "Ed25519",
        "dispatch_enabled": False,
        "keys": signing_service.list_trust_keys(db),
    }


@router.post("/security/trust-keys/rotate", tags=["Security"])
def rotate_trust_key(
    payload: TrustKeyRotateRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    rotated = signing_service.rotate_signing_key(
        db,
        actor_label=admin_user.email,
        retire_previous_as=payload.retire_previous_as,
    )
    return {"rotated_key": rotated, "keys": signing_service.list_trust_keys(db)}


@router.post("/security/trust-keys/{key_id}/revoke", tags=["Security"])
def revoke_trust_key(
    key_id: str,
    payload: TrustKeyRevokeRequest,
    admin_user: User = Depends(require_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        revoked = signing_service.revoke_signing_key(
            db,
            key_id=key_id,
            reason=payload.reason,
            actor_label=admin_user.email,
        )
        return {"revoked_key": revoked, "keys": signing_service.list_trust_keys(db)}
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post("/security/demo-envelopes", status_code=status.HTTP_201_CREATED, tags=["Security", "Tasks"])
def sign_demo_task_envelope(
    payload: DemoEnvelopeSignRequest,
    operator: User = Depends(require_operator_or_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    try:
        envelope = signing_service.create_signed_demo_envelope(
            db,
            task_type=payload.task_type,
            payload=dict(payload.payload),
            ttl_seconds=payload.ttl_seconds,
            actor_label=operator.email,
        )
        return {"dispatch_enabled": False, "envelope": envelope}
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.post("/agents/benchmarks", status_code=status.HTTP_201_CREATED, tags=["Agents", "Hardware"])
def submit_agent_benchmark(
    payload: AgentBenchmarkSubmitRequest,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    token = _extract_bearer_token(authorization)
    try:
        return network_service.record_device_benchmark(
            db,
            device_id=payload.device_id,
            benchmark_level=payload.benchmark_level,
            explicit_consent_granted=payload.explicit_consent_granted,
            sandbox_backend=payload.sandbox_backend,
            sandbox_available=payload.sandbox_available,
            sandbox_isolated_verified=payload.sandbox_isolated_verified,
            cpu_single_thread_ops_per_sec=payload.cpu_single_thread_ops_per_sec,
            cpu_multi_thread_ops_per_sec=payload.cpu_multi_thread_ops_per_sec,
            memory_bandwidth_mb_s=payload.memory_bandwidth_mb_s,
            ram_available_mb=payload.ram_available_mb,
            max_cpu_percent_used=payload.max_cpu_percent_used,
            max_ram_percent_used=payload.max_ram_percent_used,
            duration_ms=payload.duration_ms,
            report_json=dict(payload.report_json),
            bearer_token=token,
        )
    except PermissionError as exc:
        code = (
            status.HTTP_403_FORBIDDEN
            if "consent" in str(exc).lower()
            else status.HTTP_401_UNAUTHORIZED
        )
        raise HTTPException(status_code=code, detail=str(exc)) from exc


@router.get("/benchmarks", tags=["Hardware"])
def get_benchmarks(
    limit: int = 50,
    _current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    safe_limit = max(1, min(limit, 200))
    return {"items": network_service.list_device_benchmarks(db, limit=safe_limit)}
