from __future__ import annotations

import logging
import sys
import tempfile
import unittest
from pathlib import Path

DESKTOP_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = DESKTOP_ROOT.parents[1]
for candidate in (str(DESKTOP_ROOT), str(DESKTOP_ROOT / "src"), str(REPO_ROOT)):
    if candidate not in sys.path:
        sys.path.insert(0, candidate)

from src.agent_identity import compute_device_fingerprint  # noqa: E402
from src.config_manager import AgentConfig, ConfigManager  # noqa: E402
from src.emergency_stop import EmergencyStopController  # noqa: E402
from src.hardware_detector import collect_hardware_profile  # noqa: E402
from src.logging_setup import RedactingFilter  # noqa: E402
from src.main import build_local_diagnostic_report  # noqa: E402
from src.network_client import validate_api_url  # noqa: E402
from src.permission_manager import PermissionState  # noqa: E402
from src.resource_limiter import ResourceLimits  # noqa: E402


class TestDesktopAgent(unittest.TestCase):
    def test_fingerprint_is_deterministic_and_hashed(self) -> None:
        fp1 = compute_device_fingerprint()
        fp2 = compute_device_fingerprint()
        self.assertEqual(fp1, fp2)
        self.assertTrue(fp1.startswith("entas-fp-"))
        self.assertEqual(len(fp1), len("entas-fp-") + 32)

    def test_hardware_detection_returns_verified_basics(self) -> None:
        hw = collect_hardware_profile()
        self.assertIn(hw.os_family, ("linux", "windows", "macos", "other"))
        self.assertGreaterEqual(hw.cpu_threads_logical, 1)
        self.assertGreater(hw.ram_total_mb, 0)

    def test_permission_and_emergency_stop_blocking(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            stop = EmergencyStopController(Path(tmpdir))
            perm_no_consent = PermissionState(explicit_consent_granted=False, mode="connected_idle")
            self.assertFalse(perm_no_consent.allow_network_communication(stop.is_armed()))

            perm_ok = PermissionState(explicit_consent_granted=True, mode="connected_idle")
            self.assertTrue(perm_ok.allow_network_communication(stop.is_armed()))

            stop.arm("Unit test stop")
            self.assertFalse(perm_ok.allow_network_communication(stop.is_armed()))

            stop.clear()
            self.assertTrue(perm_ok.allow_network_communication(stop.is_armed()))

    def test_resource_limiter_clamping(self) -> None:
        limits = ResourceLimits(max_cpu_percent=150, max_ram_percent=-10, max_gpu_percent=60).clamped()
        self.assertEqual(limits.max_cpu_percent, 90)
        self.assertEqual(limits.max_ram_percent, 0)
        self.assertEqual(limits.max_gpu_percent, 60)
        self.assertTrue(limits.can_accept_load(30.0, 0.0) is False)

    def test_config_manager_save_load_and_clean_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cm = ConfigManager(Path(tmpdir) / ".entas")
            cfg = AgentConfig(explicit_consent_granted=True, permission_mode="connected_idle", max_cpu_percent=40)
            cm.save(cfg)
            loaded = cm.load()
            self.assertTrue(loaded.explicit_consent_granted)
            self.assertEqual(loaded.max_cpu_percent, 40)
            self.assertTrue(cm.uninstall_clean())
            self.assertFalse(cm.config_dir.exists())

    def test_network_client_rejects_remote_plaintext_http(self) -> None:
        self.assertEqual(validate_api_url("http://localhost:8000/api/v1"), "http://localhost:8000/api/v1")
        self.assertEqual(validate_api_url("https://api.entas.example/api/v1"), "https://api.entas.example/api/v1")
        with self.assertRaises(ValueError):
            validate_api_url("http://api.entas.example/api/v1")

    def test_log_filter_redacts_agent_tokens(self) -> None:
        f = RedactingFilter()
        rec = logging.LogRecord("entas.agent", logging.INFO, __file__, 1, "Token entas_ag_secret123456 leaked", (), None)
        f.filter(rec)
        self.assertNotIn("entas_ag_secret123456", str(rec.msg))
        self.assertIn("[REDACTED_AGENT_TOKEN]", str(rec.msg))

    def test_local_diagnostic_report_structure(self) -> None:
        report = build_local_diagnostic_report(AgentConfig(), emergency_armed=False)
        self.assertEqual(report["mode"], "local_diagnostic")
        self.assertGreaterEqual(len(report["privacyGuarantees"]), 3)

    def test_cli_emergency_stop_blocks_connect_once(self) -> None:
        import os
        import subprocess

        with tempfile.TemporaryDirectory() as tmpdir:
            env = {**os.environ, "ENTAS_AGENT_CONFIG_DIR": tmpdir}
            main_py = str(DESKTOP_ROOT / "src" / "main.py")

            diag = subprocess.run(
                [sys.executable, main_py, "--diagnostic", "--json"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(diag.returncode, 0)
            self.assertIn('"mode": "local_diagnostic"', diag.stdout)

            grant = subprocess.run(
                [sys.executable, main_py, "--grant-consent"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(grant.returncode, 0)

            stop = subprocess.run(
                [sys.executable, main_py, "--emergency-stop"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(stop.returncode, 0)

            conn = subprocess.run(
                [sys.executable, main_py, "--connect-once"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(conn.returncode, 1)
            self.assertIn("Connection error:", conn.stderr)

            uninstall = subprocess.run(
                [sys.executable, main_py, "--uninstall"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(uninstall.returncode, 0)
            self.assertFalse((Path(tmpdir) / "agent_config.json").exists())


if __name__ == "__main__":
    unittest.main()
