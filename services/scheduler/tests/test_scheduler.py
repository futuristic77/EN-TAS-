from __future__ import annotations

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

SCHEDULER_ROOT = Path(__file__).resolve().parents[1]
if str(SCHEDULER_ROOT) not in sys.path:
    sys.path.insert(0, str(SCHEDULER_ROOT))

from app.evaluator import NodeSnapshot, evaluate_node_readiness


class TestSchedulerEvaluator(unittest.TestCase):
    def test_fresh_online_node_is_standby_ready_without_dispatch(self) -> None:
        now = datetime.now(timezone.utc)
        snap = NodeSnapshot(
            device_id="node-1",
            status="online",
            permission_mode="connected_idle",
            last_heartbeat_at=now - timedelta(seconds=20),
            allowed_cpu_percent=50,
            allowed_ram_percent=50,
            allowed_gpu_percent=60,
        )
        result = evaluate_node_readiness(snap, now=now)
        self.assertFalse(result.is_stale)
        self.assertTrue(result.eligible_for_future_dispatch)
        self.assertFalse(result.dispatch_enabled)
        self.assertEqual(result.reason, "standby_ready_phase_01_dispatch_disabled")

    def test_stale_and_missing_heartbeat_are_rejected(self) -> None:
        now = datetime.now(timezone.utc)
        stale = NodeSnapshot(
            device_id="node-2",
            status="online",
            permission_mode="connected_idle",
            last_heartbeat_at=now - timedelta(seconds=300),
            allowed_cpu_percent=50,
            allowed_ram_percent=50,
        )
        res_stale = evaluate_node_readiness(stale, now=now, stale_timeout_seconds=120)
        self.assertTrue(res_stale.is_stale)
        self.assertFalse(res_stale.eligible_for_future_dispatch)
        self.assertFalse(res_stale.dispatch_enabled)
        self.assertEqual(res_stale.reason, "heartbeat_timeout")

        missing = NodeSnapshot(
            device_id="node-missing",
            status="online",
            permission_mode="connected_idle",
            last_heartbeat_at=None,
            allowed_cpu_percent=50,
            allowed_ram_percent=50,
        )
        res_missing = evaluate_node_readiness(missing, now=now)
        self.assertTrue(res_missing.is_stale)
        self.assertFalse(res_missing.eligible_for_future_dispatch)
        self.assertEqual(res_missing.reason, "no_heartbeat_received")

    def test_revoked_and_suspended_devices_are_explicitly_rejected(self) -> None:
        now = datetime.now(timezone.utc)
        revoked = NodeSnapshot(
            device_id="node-rev",
            status="revoked",
            permission_mode="connected_idle",
            last_heartbeat_at=now - timedelta(seconds=5),
            allowed_cpu_percent=50,
            allowed_ram_percent=50,
        )
        res_rev = evaluate_node_readiness(revoked, now=now)
        self.assertFalse(res_rev.eligible_for_future_dispatch)
        self.assertFalse(res_rev.dispatch_enabled)
        self.assertEqual(res_rev.reason, "device_revoked")

        paused = NodeSnapshot(
            device_id="node-paused",
            status="paused",
            permission_mode="suspended",
            last_heartbeat_at=now - timedelta(seconds=5),
            allowed_cpu_percent=50,
            allowed_ram_percent=50,
        )
        res_paused = evaluate_node_readiness(paused, now=now)
        self.assertFalse(res_paused.eligible_for_future_dispatch)
        self.assertFalse(res_paused.dispatch_enabled)
        self.assertEqual(res_paused.reason, "device_suspended")

    def test_offline_diagnostic_only_and_resource_limits_are_enforced(self) -> None:
        now = datetime.now(timezone.utc)
        offline = NodeSnapshot(
            device_id="node-off",
            status="offline",
            permission_mode="connected_idle",
            last_heartbeat_at=now - timedelta(seconds=10),
            allowed_cpu_percent=50,
            allowed_ram_percent=50,
        )
        self.assertEqual(evaluate_node_readiness(offline, now=now).reason, "device_offline")

        diag = NodeSnapshot(
            device_id="node-diag",
            status="online",
            permission_mode="diagnostic_only",
            last_heartbeat_at=now - timedelta(seconds=10),
            allowed_cpu_percent=50,
            allowed_ram_percent=50,
        )
        self.assertEqual(evaluate_node_readiness(diag, now=now).reason, "permission_diagnostic_only")

        zero_res = NodeSnapshot(
            device_id="node-zero",
            status="online",
            permission_mode="connected_idle",
            last_heartbeat_at=now - timedelta(seconds=10),
            allowed_cpu_percent=0,
            allowed_ram_percent=50,
        )
        self.assertEqual(evaluate_node_readiness(zero_res, now=now).reason, "zero_resource_allowance")

        unsafe_res = NodeSnapshot(
            device_id="node-unsafe",
            status="online",
            permission_mode="connected_idle",
            last_heartbeat_at=now - timedelta(seconds=10),
            allowed_cpu_percent=95,
            allowed_ram_percent=50,
            allowed_gpu_percent=50,
        )
        res_unsafe = evaluate_node_readiness(unsafe_res, now=now)
        self.assertFalse(res_unsafe.eligible_for_future_dispatch)
        self.assertFalse(res_unsafe.dispatch_enabled)
        self.assertEqual(res_unsafe.reason, "invalid_resource_limits")

    def test_foundation_02_sandbox_and_trust_readiness_gates(self) -> None:
        now = datetime.now(timezone.utc)
        no_sandbox = NodeSnapshot(
            device_id="node-no-sbx",
            status="online",
            permission_mode="connected_idle",
            last_heartbeat_at=now - timedelta(seconds=10),
            allowed_cpu_percent=50,
            allowed_ram_percent=50,
            sandbox_available=False,
            trust_store_synced=True,
        )
        res_sbx = evaluate_node_readiness(no_sandbox, now=now)
        self.assertFalse(res_sbx.eligible_for_future_dispatch)
        self.assertFalse(res_sbx.dispatch_enabled)
        self.assertEqual(res_sbx.reason, "sandbox_runtime_unavailable")

        unsynced = NodeSnapshot(
            device_id="node-unsynced",
            status="online",
            permission_mode="connected_idle",
            last_heartbeat_at=now - timedelta(seconds=10),
            allowed_cpu_percent=50,
            allowed_ram_percent=50,
            sandbox_available=True,
            trust_store_synced=False,
        )
        res_trust = evaluate_node_readiness(unsynced, now=now)
        self.assertFalse(res_trust.eligible_for_future_dispatch)
        self.assertFalse(res_trust.dispatch_enabled)
        self.assertEqual(res_trust.reason, "trust_store_out_of_sync")


if __name__ == "__main__":
    unittest.main()
