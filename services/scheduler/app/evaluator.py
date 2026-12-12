from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone


MAX_SAFE_RESOURCE_PERCENT = 90


@dataclass(frozen=True)
class NodeSnapshot:
    device_id: str
    status: str
    permission_mode: str
    last_heartbeat_at: datetime | None
    allowed_cpu_percent: int
    allowed_ram_percent: int
    allowed_gpu_percent: int = 0
    sandbox_available: bool | None = None
    trust_store_synced: bool = True


@dataclass(frozen=True)
class ReadinessEvaluation:
    device_id: str
    is_stale: bool
    eligible_for_future_dispatch: bool
    reason: str
    dispatch_enabled: bool = False


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def evaluate_node_readiness(
    node: NodeSnapshot,
    *,
    now: datetime | None = None,
    stale_timeout_seconds: int = 120,
) -> ReadinessEvaluation:
    """
    Evaluate node heartbeat freshness, status, permission mode, resource limits,
    and Foundation 02 sandbox/trust readiness.

    Foundation 01 & 02 never dispatch client workloads (`dispatch_enabled = False`).
    """
    ref_time = _as_utc(now or datetime.now(timezone.utc))

    if node.status == "revoked":
        return ReadinessEvaluation(
            device_id=node.device_id,
            is_stale=True,
            eligible_for_future_dispatch=False,
            reason="device_revoked",
            dispatch_enabled=False,
        )

    if node.status == "paused" or node.permission_mode == "suspended":
        return ReadinessEvaluation(
            device_id=node.device_id,
            is_stale=False,
            eligible_for_future_dispatch=False,
            reason="device_suspended",
            dispatch_enabled=False,
        )

    if node.last_heartbeat_at is None:
        return ReadinessEvaluation(
            device_id=node.device_id,
            is_stale=True,
            eligible_for_future_dispatch=False,
            reason="no_heartbeat_received",
            dispatch_enabled=False,
        )

    hb_utc = _as_utc(node.last_heartbeat_at)
    is_stale = (ref_time - hb_utc) > timedelta(seconds=max(1, stale_timeout_seconds))
    if is_stale:
        return ReadinessEvaluation(
            device_id=node.device_id,
            is_stale=True,
            eligible_for_future_dispatch=False,
            reason="heartbeat_timeout",
            dispatch_enabled=False,
        )

    if node.status != "online":
        return ReadinessEvaluation(
            device_id=node.device_id,
            is_stale=False,
            eligible_for_future_dispatch=False,
            reason="device_offline",
            dispatch_enabled=False,
        )

    if node.permission_mode == "diagnostic_only":
        return ReadinessEvaluation(
            device_id=node.device_id,
            is_stale=False,
            eligible_for_future_dispatch=False,
            reason="permission_diagnostic_only",
            dispatch_enabled=False,
        )

    if node.permission_mode != "connected_idle":
        return ReadinessEvaluation(
            device_id=node.device_id,
            is_stale=False,
            eligible_for_future_dispatch=False,
            reason="permission_not_connected_idle",
            dispatch_enabled=False,
        )

    if node.allowed_cpu_percent <= 0 or node.allowed_ram_percent <= 0:
        return ReadinessEvaluation(
            device_id=node.device_id,
            is_stale=False,
            eligible_for_future_dispatch=False,
            reason="zero_resource_allowance",
            dispatch_enabled=False,
        )

    if (
        node.allowed_cpu_percent > MAX_SAFE_RESOURCE_PERCENT
        or node.allowed_ram_percent > MAX_SAFE_RESOURCE_PERCENT
        or node.allowed_gpu_percent < 0
        or node.allowed_gpu_percent > MAX_SAFE_RESOURCE_PERCENT
    ):
        return ReadinessEvaluation(
            device_id=node.device_id,
            is_stale=False,
            eligible_for_future_dispatch=False,
            reason="invalid_resource_limits",
            dispatch_enabled=False,
        )

    if node.sandbox_available is False:
        return ReadinessEvaluation(
            device_id=node.device_id,
            is_stale=False,
            eligible_for_future_dispatch=False,
            reason="sandbox_runtime_unavailable",
            dispatch_enabled=False,
        )

    if not node.trust_store_synced:
        return ReadinessEvaluation(
            device_id=node.device_id,
            is_stale=False,
            eligible_for_future_dispatch=False,
            reason="trust_store_out_of_sync",
            dispatch_enabled=False,
        )

    return ReadinessEvaluation(
        device_id=node.device_id,
        is_stale=False,
        eligible_for_future_dispatch=True,
        reason="standby_ready_phase_01_dispatch_disabled",
        dispatch_enabled=False,
    )
