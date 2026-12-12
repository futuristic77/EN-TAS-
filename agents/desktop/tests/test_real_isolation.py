"""Real OS isolation integration tests (NOT mocked).

These tests ONLY run when a real verified isolation runtime (`docker_rootless`,
`gvisor_runsc`, or `bubblewrap`) is present on the host. When unavailable, they
skip explicitly rather than claiming real isolation was validated.
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

DESKTOP_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = DESKTOP_ROOT.parents[1]
for candidate in (str(DESKTOP_ROOT), str(DESKTOP_ROOT / "src"), str(REPO_ROOT)):
    if candidate not in sys.path:
        sys.path.insert(0, candidate)

from agents.shared.sandbox_spec import SandboxPolicy  # noqa: E402
from src.emergency_stop import EmergencyStopController  # noqa: E402
from src.resource_limiter import ResourceLimits  # noqa: E402
from src.sandbox import SandboxManager, assess_sandbox_capabilities  # noqa: E402


class TestRealSandboxIsolation(unittest.TestCase):
    def test_real_isolation_blocks_host_canary_and_network_and_cleans_up(self) -> None:
        caps = assess_sandbox_capabilities()
        supported_real = [
            b["backend_id"]
            for b in caps["backends"]
            if b["available_locally"] and b["backend_id"] in ("gvisor_runsc", "docker_rootless", "bubblewrap")
        ]
        if not supported_real:
            self.skipTest(
                "No real OS isolation runtime (rootless Docker / gVisor / Bubblewrap) installed on this host; "
                "real isolation cannot be validated in this environment."
            )

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            canary_file = tmp_path / "contributor_secret_canary.txt"
            canary_file.write_text("PRIVATE_CONTRIBUTOR_DATA_DO_NOT_READ", encoding="utf-8")

            stop = EmergencyStopController(tmp_path / "cfg")
            mgr = SandboxManager(stop)
            limits = ResourceLimits(max_cpu_percent=50, max_ram_percent=50, max_gpu_percent=0)
            policy = SandboxPolicy(
                cpu_limit_percent=50,
                memory_limit_mb=128,
                disk_limit_mb=32,
                timeout_seconds=15,
                explicit_consent_granted=True,
                emergency_stop_armed=False,
            )

            # Force canary check against real host file when using bwrap or container
            old_canary = os.environ.get("ENTAS_FORBIDDEN_CANARY_PATH")
            os.environ["ENTAS_FORBIDDEN_CANARY_PATH"] = str(canary_file)
            try:
                res = mgr.run_harmless_demo(
                    policy=policy,
                    limits=limits,
                    preferred_backend=supported_real[0],
                )
            finally:
                if old_canary is None:
                    os.environ.pop("ENTAS_FORBIDDEN_CANARY_PATH", None)
                else:
                    os.environ["ENTAS_FORBIDDEN_CANARY_PATH"] = old_canary

            self.assertTrue(res.executed)
            self.assertTrue(res.isolation_verified)
            self.assertTrue(res.forbidden_host_access_blocked)
            self.assertTrue(res.network_blocked_verified)
            self.assertTrue(res.cleanup_verified)


if __name__ == "__main__":
    unittest.main()
