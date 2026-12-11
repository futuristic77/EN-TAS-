from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone


@dataclass(frozen=True)
class NodeSnapshot:
    device_id: str
    status: str
    permission_mode: str
    last_heartbeat_at: datetime | None
    allowed_cpu_percent: int
    allowed_ram_percent: int


@dataclass(frozen=True)
class ReadinessEvaluation:
    device_id: str
    is_stale: bool
    eligible_for_future_dispatch: bool
    reason: str
    dispatch_enabled: bool = False


def evaluate_node_readiness(
    node: NodeSnapshot,
    *,
    now: datetime | None = None,
    stale_timeout_seconds: int = 120,
) -> ReadinessEvaluation:
    """
    Evaluate node heartbeat freshness and permission boundaries.

    Foundation 01 never dispatches client workloads (`dispatch_enabled = False`).
    """
    ref_time = now or datetime.now(timezone.utc)
    if node.last_heartbeat_at is None:
        return ReadinessEvaluation(
            device_id=node.device_id,
            is_stale=True,
            eligible_for_future_dispatch=False,
            reason="no_heartbeat_received",
            dispatch_enabled=False,
        )

    is_stale = (ref_time - node.last_heartbeat_at) > timedelta(seconds=stale_timeout_seconds)
    if is_stale:
        return ReadinessEvaluation(
            device_id=node.device_id,
            is_stale=True,
            eligible_for_future_dispatch=False,
            reason="heartbeat_timeout",
            dispatch_enabled=False,
        )

    if node.status != "online" or node.permission_mode != "connected_idle":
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

    return ReadinessEvaluation(
        device_id=node.device_id,
        is_stale=False,
        eligible_for_future_dispatch=True,
        reason="standby_ready_phase_01_dispatch_disabled",
        dispatch_enabled=False,
    )
