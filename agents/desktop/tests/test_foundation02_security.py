"""Unit and deterministic security-policy tests for EN-TAS Foundation 02 (desktop + shared crypto/sandbox/benchmark)."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

DESKTOP_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = DESKTOP_ROOT.parents[1]
for candidate in (str(DESKTOP_ROOT), str(DESKTOP_ROOT / "src"), str(REPO_ROOT)):
    if candidate not in sys.path:
        sys.path.insert(0, candidate)

from agents.shared.crypto_ed25519 import (  # noqa: E402
    _py_public_from_seed,
    _py_sign,
    _py_verify,
    b64u_decode,
    generate_ed25519_keypair,
    spki_der_from_raw_public,
)
from agents.shared.sandbox_spec import (  # noqa: E402
    SandboxPolicy,
    validate_confined_sandbox_path,
    validate_requested_mounts,
)
from agents.shared.task_envelope import (  # noqa: E402
    ReplayGuard,
    TaskVerificationError,
    TrustKeyStore,
    TrustedPublicKey,
    sign_task_envelope,
    verify_task_envelope,
)
from src.benchmark import run_deep_benchmark, run_light_diagnostic  # noqa: E402
from src.emergency_stop import EmergencyStopController  # noqa: E402
from src.hardware_detector import HardwareProfile  # noqa: E402
from src.resource_limiter import ResourceLimits  # noqa: E402
from src.sandbox import (  # noqa: E402
    SandboxCleanupError,
    SandboxExecutionError,
    SandboxManager,
    SandboxUnavailableError,
    assess_sandbox_capabilities,
    build_bubblewrap_command,
    build_docker_rootless_command,
)
from src.system_monitor import SystemTelemetry  # noqa: E402


class _FakePopen:
    def __init__(self, rc: int = 0, stdout: str = "", stderr: str = "", delay_polls: int = 0) -> None:
        self._rc = rc
        self._stdout = stdout
        self._stderr = stderr
        self._polls = 0
        self._delay_polls = delay_polls
        self.killed = False

    def poll(self) -> int | None:
        if self.killed:
            return -9
        self._polls += 1
        if self._polls <= self._delay_polls:
            return None
        return self._rc

    def kill(self) -> None:
        self.killed = True
        self._rc = -9

    def communicate(self) -> tuple[str, str]:
        return self._stdout, self._stderr


class TestFoundation02CryptoAndTrust(unittest.TestCase):
    def test_rfc8032_test_vectors_and_openssl_interop(self) -> None:
        sk1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pk1 = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig1 = bytes.fromhex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        )
        self.assertEqual(_py_public_from_seed(sk1), pk1)
        self.assertEqual(_py_sign(sk1, b""), sig1)
        self.assertTrue(_py_verify(pk1, b"", sig1))

        if shutil.which("openssl"):
            _, seed_b64, pub_b64 = generate_ed25519_keypair()
            msg = b"ENTAS-TASK-V1\x00openssl-cross-verify"
            sig_raw = _py_sign(b64u_decode(seed_b64), msg)
            with tempfile.TemporaryDirectory() as tmpdir:
                p = Path(tmpdir)
                (p / "pub.der").write_bytes(spki_der_from_raw_public(b64u_decode(pub_b64)))
                (p / "msg.bin").write_bytes(msg)
                (p / "sig.bin").write_bytes(sig_raw)
                proc = subprocess.run(
                    [
                        "openssl",
                        "pkeyutl",
                        "-verify",
                        "-pubin",
                        "-keyform",
                        "DER",
                        "-inkey",
                        str(p / "pub.der"),
                        "-rawin",
                        "-in",
                        str(p / "msg.bin"),
                        "-sigfile",
                        str(p / "sig.bin"),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_valid_signed_envelope_and_private_key_isolation(self) -> None:
        key_id, seed_b64, pub_b64 = generate_ed25519_keypair()
        store = TrustKeyStore([TrustedPublicKey(key_id=key_id, public_key_b64=pub_b64)])
        replay = ReplayGuard()

        with self.assertRaises(PermissionError):
            store.sync_from_api_payload([{"key_id": "bad", "public_key_b64": pub_b64, "private_seed": seed_b64}])

        env = sign_task_envelope(
            task_id="task-valid-01",
            task_type="sandbox_demo_probe",
            payload={"probe": "integrity_check", "step": 1},
            key_id=key_id,
            private_seed_b64=seed_b64,
            ttl_seconds=120,
        )
        self.assertFalse(env["dispatch_enabled"])
        self.assertTrue(env["execution_requires_sandbox"])

        ver = verify_task_envelope(env, trust_store=store, replay_guard=replay)
        self.assertTrue(ver.valid)
        self.assertTrue(ver.execution_requires_sandbox)
        self.assertEqual(ver.task_id, "task-valid-01")

    def test_invalid_signature_tampered_payload_and_disallowed_type(self) -> None:
        key_id, seed_b64, pub_b64 = generate_ed25519_keypair()
        store = TrustKeyStore([TrustedPublicKey(key_id=key_id, public_key_b64=pub_b64)])

        env = sign_task_envelope(
            task_id="task-tamper-01",
            task_type="sandbox_demo_probe",
            payload={"probe": "original"},
            key_id=key_id,
            private_seed_b64=seed_b64,
        )

        # Invalid signature
        bad_sig = dict(env)
        bad_sig["signature_b64"] = "A" * 86
        with self.assertRaises(TaskVerificationError) as ctx_sig:
            verify_task_envelope(bad_sig, trust_store=store, replay_guard=ReplayGuard())
        self.assertEqual(ctx_sig.exception.code, "invalid_signature")

        # Tampered signed data (payload modified after signing)
        tampered = dict(env)
        tampered["payload"] = {"probe": "tampered"}
        with self.assertRaises(TaskVerificationError) as ctx_tamper:
            verify_task_envelope(tampered, trust_store=store, replay_guard=ReplayGuard())
        self.assertEqual(ctx_tamper.exception.code, "payload_integrity_mismatch")

        # Tampered sandbox flag (trying to disable sandbox)
        bypass = dict(env)
        bypass["execution_requires_sandbox"] = False
        with self.assertRaises(TaskVerificationError) as ctx_bypass:
            verify_task_envelope(bypass, trust_store=store, replay_guard=ReplayGuard())
        self.assertEqual(ctx_bypass.exception.code, "sandbox_bypass_attempt")

        # Disallowed non-demo task type rejected
        with self.assertRaises(ValueError):
            sign_task_envelope(
                task_id="task-bad-type",
                task_type="arbitrary_shell_exec",
                payload={},
                key_id=key_id,
                private_seed_b64=seed_b64,
            )

    def test_expired_task_and_replay_attack_rejected(self) -> None:
        key_id, seed_b64, pub_b64 = generate_ed25519_keypair()
        store = TrustKeyStore([TrustedPublicKey(key_id=key_id, public_key_b64=pub_b64)])

        old_time = datetime.now(timezone.utc) - timedelta(minutes=20)
        expired_env = sign_task_envelope(
            task_id="task-expired-01",
            task_type="hardware_verification_demo",
            payload={"probe": "expired"},
            key_id=key_id,
            private_seed_b64=seed_b64,
            ttl_seconds=60,
            issued_at=old_time,
        )
        with self.assertRaises(TaskVerificationError) as ctx_exp:
            verify_task_envelope(expired_env, trust_store=store, replay_guard=ReplayGuard())
        self.assertEqual(ctx_exp.exception.code, "expired_task")

        # Persistent anti-replay across reload
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_file = Path(tmpdir) / "replay_cache.json"
            replay1 = ReplayGuard(cache_path=cache_file)
            fresh_env = sign_task_envelope(
                task_id="task-replay-01",
                task_type="sandbox_demo_probe",
                payload={"probe": "once"},
                key_id=key_id,
                private_seed_b64=seed_b64,
            )
            verify_task_envelope(fresh_env, trust_store=store, replay_guard=replay1)

            replay2 = ReplayGuard(cache_path=cache_file)
            with self.assertRaises(TaskVerificationError) as ctx_rep:
                verify_task_envelope(fresh_env, trust_store=store, replay_guard=replay2)
            self.assertEqual(ctx_rep.exception.code, "replay_detected")

    def test_key_rotation_and_revocation(self) -> None:
        kid1, seed1, pub1 = generate_ed25519_keypair()
        kid2, seed2, pub2 = generate_ed25519_keypair()
        store = TrustKeyStore([TrustedPublicKey(key_id=kid1, public_key_b64=pub1)])

        env_k1 = sign_task_envelope(
            task_id="task-rot-1",
            task_type="sandbox_demo_probe",
            payload={"v": 1},
            key_id=kid1,
            private_seed_b64=seed1,
        )
        store.rotate_key(new_key=TrustedPublicKey(key_id=kid2, public_key_b64=pub2), retire_previous_as="grace_rotated")
        # Grace-rotated key remains temporarily valid while new key is active
        self.assertTrue(verify_task_envelope(env_k1, trust_store=store, replay_guard=ReplayGuard()).valid)

        env_k2 = sign_task_envelope(
            task_id="task-rot-2",
            task_type="sandbox_demo_probe",
            payload={"v": 2},
            key_id=kid2,
            private_seed_b64=seed2,
        )
        self.assertTrue(verify_task_envelope(env_k2, trust_store=store, replay_guard=ReplayGuard()).valid)

        # Revocation immediately invalidates previously signed task
        store.revoke_key(kid1, reason="Compromised key test")
        with self.assertRaises(TaskVerificationError) as ctx_rev:
            verify_task_envelope(env_k1, trust_store=store, replay_guard=ReplayGuard())
        self.assertEqual(ctx_rev.exception.code, "revoked_key")


class TestFoundation02SandboxAndBenchmark(unittest.TestCase):
    def test_sandbox_capability_assessment_is_os_honest(self) -> None:
        caps = assess_sandbox_capabilities()
        self.assertFalse(caps["hostFallbackAllowed"])
        by_id = {b["backend_id"]: b for b in caps["backends"]}
        if caps["osFamily"] == "linux":
            self.assertFalse(by_id["windows_job_sandbox"]["supported_on_current_os"])
            self.assertTrue(by_id["docker_rootless"]["enforces_no_network"])
        elif caps["osFamily"] == "windows":
            self.assertFalse(by_id["docker_rootless"]["supported_on_current_os"])
            self.assertFalse(by_id["firecracker"]["supported_on_current_os"])

    def test_sandbox_refuses_missing_runtime_missing_consent_and_forbidden_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            stop = EmergencyStopController(tmp_path)
            no_runtime_caps = lambda: {  # noqa: E731
                "osFamily": "linux",
                "hostFallbackAllowed": False,
                "recommendedBackend": None,
                "isolationAvailable": False,
                "backends": [],
            }
            mgr = SandboxManager(stop, capability_assessor=no_runtime_caps)
            limits = ResourceLimits(max_cpu_percent=50, max_ram_percent=50, max_gpu_percent=50)

            # 1. No consent -> refused
            with self.assertRaises(PermissionError):
                mgr.run_harmless_demo(
                    policy=SandboxPolicy(explicit_consent_granted=False),
                    limits=limits,
                )

            # 2. Runtime unavailable -> strictly refused (NEVER executes on host)
            with self.assertRaises(SandboxUnavailableError):
                mgr.run_harmless_demo(
                    policy=SandboxPolicy(explicit_consent_granted=True, memory_limit_mb=64),
                    limits=limits,
                )

            # 3. Forbidden host mounts / path traversal / non-none network / privilege escalation
            with self.assertRaises(PermissionError):
                validate_requested_mounts(["/home/user:/host"])
            with self.assertRaises(PermissionError):
                validate_confined_sandbox_path(tmp_path, "../../etc/passwd")
            with self.assertRaises(PermissionError):
                validate_confined_sandbox_path(tmp_path, "/etc/shadow")
            with self.assertRaises(PermissionError):
                validate_confined_sandbox_path(tmp_path, "C:\\Users\\Alice\\secret.txt")
            with self.assertRaises(PermissionError):
                SandboxPolicy(explicit_consent_granted=True, network_mode="bridge").validate(
                    host_ram_total_mb=4096, allowed_ram_percent=50, allowed_cpu_percent=50
                )
            with self.assertRaises(PermissionError):
                SandboxPolicy(explicit_consent_granted=True, allow_privileged=True).validate(
                    host_ram_total_mb=4096, allowed_ram_percent=50, allowed_cpu_percent=50
                )

            # 4. Exceeding resource ceiling -> refused
            with self.assertRaises(ValueError):
                SandboxPolicy(
                    explicit_consent_granted=True,
                    cpu_limit_percent=95,
                    memory_limit_mb=64,
                ).validate(host_ram_total_mb=4096, allowed_ram_percent=50, allowed_cpu_percent=90)

    def test_sandbox_driver_emergency_stop_network_failure_and_incomplete_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            stop = EmergencyStopController(Path(tmpdir))
            fake_caps = lambda: {  # noqa: E731
                "osFamily": "linux",
                "hostFallbackAllowed": False,
                "recommendedBackend": "docker_rootless",
                "isolationAvailable": True,
                "backends": [
                    {
                        "backend_id": "docker_rootless",
                        "available_locally": True,
                        "enforces_no_network": True,
                    }
                ],
            }
            limits = ResourceLimits(max_cpu_percent=50, max_ram_percent=50, max_gpu_percent=50)
            policy = SandboxPolicy(explicit_consent_granted=True, memory_limit_mb=64, timeout_seconds=5)

            # Verify hardened Docker command builder has network=none, cap-drop=ALL, read-only, no mounts
            cmd = build_docker_rootless_command(
                policy=policy, image="python:3.11-alpine", script="print(1)", use_gvisor=True, container_name="c1"
            )
            self.assertIn("--network=none", cmd)
            self.assertIn("--read-only", cmd)
            self.assertIn("--cap-drop=ALL", cmd)
            self.assertIn("--security-opt=no-new-privileges:true", cmd)
            self.assertIn("--runtime=runsc", cmd)
            self.assertNotIn("-v", cmd)
            self.assertNotIn("--privileged", cmd)

            # Verify Bubblewrap command builder includes --unshare-all and confines path
            bwrap_cmd = build_bubblewrap_command(
                policy=policy, workdir=Path(tmpdir), script_rel_name="probe.py"
            )
            self.assertIn("--unshare-all", bwrap_cmd)
            self.assertNotIn("/home", bwrap_cmd)

            # Emergency stop aborts sandbox execution immediately
            stop.arm("Kill switch test")
            mgr_stop = SandboxManager(stop, capability_assessor=fake_caps)
            with self.assertRaises(PermissionError):
                mgr_stop.run_harmless_demo(policy=policy, limits=limits)
            stop.clear()

            # Network breach detected inside sandbox triggers failure
            leaked_net_out = json.dumps({"forbidden_path_blocked": True, "network_blocked": False})
            mgr_net = SandboxManager(
                stop,
                capability_assessor=fake_caps,
                command_runner=lambda *_a, **_kw: _FakePopen(rc=0, stdout=leaked_net_out),
            )
            with self.assertRaises(SandboxExecutionError):
                mgr_net.run_harmless_demo(policy=policy, limits=limits)

            # Incomplete cleanup is caught explicitly (never silently ignored)
            valid_out = json.dumps({"forbidden_path_blocked": True, "network_blocked": True})
            mgr_cleanup = SandboxManager(
                stop,
                capability_assessor=fake_caps,
                command_runner=lambda *_a, **_kw: _FakePopen(rc=0, stdout=valid_out),
            )
            with self.assertRaises(SandboxCleanupError):
                mgr_cleanup.run_harmless_demo(
                    policy=policy,
                    limits=limits,
                    cleanup_override=lambda _workdir: None,  # intentionally leave dir behind
                )

    def test_two_level_benchmark_consent_and_90_percent_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            stop = EmergencyStopController(Path(tmpdir))
            limits = ResourceLimits(max_cpu_percent=120, max_ram_percent=110, max_gpu_percent=95).clamped()
            self.assertEqual(limits.max_cpu_percent, 90)
            self.assertEqual(limits.max_ram_percent, 90)

            # Level A runs passively without synthetic load and leaves ops/sec null
            light = run_light_diagnostic(
                limits=limits,
                explicit_consent_granted=False,
                emergency=stop,
            )
            self.assertEqual(light.benchmark_level, "light_diagnostic")
            self.assertIsNone(light.cpu_single_thread_ops_per_sec)
            self.assertIsNone(light.memory_bandwidth_mb_s)

            # Level B blocked without explicit consent
            with self.assertRaises(PermissionError):
                run_deep_benchmark(
                    limits=limits,
                    explicit_consent_granted=False,
                    deep_benchmark_consent=True,
                    emergency=stop,
                )

            # Level B blocked when host load already exceeds contributor limit
            overloaded = lambda: SystemTelemetry(  # noqa: E731
                cpu_usage_percent=92.0, ram_usage_percent=40.0, gpu_usage_percent=None, temperature_celsius=None, uptime_seconds=10
            )
            with self.assertRaises(RuntimeError):
                run_deep_benchmark(
                    limits=limits,
                    explicit_consent_granted=True,
                    deep_benchmark_consent=True,
                    emergency=stop,
                    telemetry_sampler=overloaded,
                )

            # Level B succeeds cleanly within bounds when consented and idle
            fake_hw = HardwareProfile(
                os_family="linux",
                os_name="Linux",
                os_version="6.x",
                hostname="bench-node",
                cpu_model="Test CPU",
                cpu_architecture="x86_64",
                cpu_cores_physical=2,
                cpu_threads_logical=2,
                ram_total_mb=4096,
                ram_available_mb=2048,
                gpus=[],
            )
            idle_tel = lambda: SystemTelemetry(  # noqa: E731
                cpu_usage_percent=12.0, ram_usage_percent=25.0, gpu_usage_percent=None, temperature_celsius=None, uptime_seconds=10
            )
            deep = run_deep_benchmark(
                limits=ResourceLimits(50, 50, 50),
                explicit_consent_granted=True,
                deep_benchmark_consent=True,
                emergency=stop,
                duration_seconds=0.5,
                hw=fake_hw,
                telemetry_sampler=idle_tel,
            )
            self.assertEqual(deep.benchmark_level, "deep_benchmark")
            self.assertEqual(deep.allowed_cpu_percent, 50)
            self.assertEqual(deep.threads_used, 1)
            self.assertGreater(deep.cpu_single_thread_ops_per_sec or 0, 0)
            self.assertGreater(deep.cpu_multi_thread_ops_per_sec or 0, 0)
            self.assertGreater(deep.memory_bandwidth_mb_s or 0, 0)

            # Level B blocked immediately if emergency stop armed
            stop.arm("Stop benchmark")
            with self.assertRaises(PermissionError):
                run_deep_benchmark(
                    limits=limits,
                    explicit_consent_granted=True,
                    deep_benchmark_consent=True,
                    emergency=stop,
                )


if __name__ == "__main__":
    unittest.main()
