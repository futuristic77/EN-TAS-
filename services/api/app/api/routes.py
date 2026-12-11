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
    AgentHeartbeatRequest,
    AgentHeartbeatResponse,
    AuthTokenResponse,
    DeviceRegisterRequest,
    DeviceRegisterResponse,
    DeviceSummary,
    NetworkSettingsUpdateRequest,
    OverviewResponse,
    UserLoginRequest,
    UserProfileResponse,
    UserRegisterRequest,
)
from app.services import network_service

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
def get_dashboard_snapshot(db: Session = Depends(get_db)) -> dict[str, object]:
    return network_service.build_dashboard_snapshot(db)


@router.get("/overview", response_model=OverviewResponse, tags=["Overview"])
def get_overview(db: Session = Depends(get_db)) -> OverviewResponse:
    return network_service.build_overview(db)


@router.get("/devices", response_model=list[DeviceSummary], tags=["Devices"])
def get_devices(db: Session = Depends(get_db)) -> list[DeviceSummary]:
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
        return {**result, "snapshot": network_service.build_dashboard_snapshot(db)}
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
        return {**result, "snapshot": network_service.build_dashboard_snapshot(db)}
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
def get_hardware(db: Session = Depends(get_db)) -> dict[str, object]:
    return {"items": network_service.list_hardware_rows(db)}


@router.get("/tasks", tags=["Tasks"])
def get_tasks(db: Session = Depends(get_db)) -> dict[str, object]:
    return {
        "foundation_notice": "Client workload execution is disabled in Foundation 01.",
        "items": network_service.list_tasks(db),
    }


@router.get("/contributions", tags=["Contributions"])
def get_contributions(db: Session = Depends(get_db)) -> dict[str, object]:
    return {"items": network_service.list_contributions(db)}


@router.get("/ledger", tags=["Earnings"])
def get_ledger(db: Session = Depends(get_db)) -> dict[str, object]:
    return {
        "payouts_enabled": False,
        "foundation_notice": "No real financial payouts or balances exist in Foundation 01.",
        "items": network_service.list_ledger_entries(db),
    }


@router.get("/audit-logs", tags=["Security"])
def get_audit_logs(limit: int = 50, db: Session = Depends(get_db)) -> dict[str, object]:
    safe_limit = max(1, min(limit, 200))
    return {"items": network_service.list_audit_logs(db, limit=safe_limit)}


@router.get("/settings", tags=["Settings"])
def get_network_settings(db: Session = Depends(get_db)) -> dict[str, object]:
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


@router.put("/settings", tags=["Settings", "Security"])
def update_network_settings(
    payload: NetworkSettingsUpdateRequest,
    operator: User = Depends(require_operator_or_admin),
    db: Session = Depends(get_db),
) -> dict[str, object]:
    network_service.update_settings(db, payload, actor_label=operator.email)
    return network_service.build_dashboard_snapshot(db)
