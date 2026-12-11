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
        )
        result = evaluate_node_readiness(snap, now=now)
        self.assertFalse(result.is_stale)
        self.assertTrue(result.eligible_for_future_dispatch)
        self.assertFalse(result.dispatch_enabled)
        self.assertEqual(result.reason, "standby_ready_phase_01_dispatch_disabled")

    def test_stale_node_is_rejected(self) -> None:
        now = datetime.now(timezone.utc)
        snap = NodeSnapshot(
            device_id="node-2",
            status="online",
            permission_mode="connected_idle",
            last_heartbeat_at=now - timedelta(seconds=300),
            allowed_cpu_percent=50,
            allowed_ram_percent=50,
        )
        result = evaluate_node_readiness(snap, now=now, stale_timeout_seconds=120)
        self.assertTrue(result.is_stale)
        self.assertFalse(result.eligible_for_future_dispatch)
        self.assertEqual(result.reason, "heartbeat_timeout")


if __name__ == "__main__":
    unittest.main()
