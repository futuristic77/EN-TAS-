from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

AGENT_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = AGENT_DIR.parent.parent
for candidate in (str(AGENT_DIR), str(AGENT_DIR / "src"), str(REPO_ROOT)):
    if candidate not in sys.path:
        sys.path.insert(0, candidate)

from agents.shared.protocol import AGENT_PROTOCOL_VERSION, PRIVACY_GUARANTEES  # noqa: E402
from agents.shared.sandbox_spec import SandboxPolicy  # noqa: E402
from agents.shared.task_envelope import (  # noqa: E402
    ReplayGuard,
    TaskVerificationError,
    TrustKeyStore,
    verify_task_envelope,
)
from src.agent_identity import compute_device_fingerprint  # noqa: E402
from src.benchmark import run_deep_benchmark, run_light_diagnostic  # noqa: E402
from src.config_manager import AgentConfig, ConfigManager  # noqa: E402
from src.emergency_stop import EmergencyStopController  # noqa: E402
from src.hardware_detector import collect_hardware_profile  # noqa: E402
from src.logging_setup import configure_agent_logger  # noqa: E402
from src.network_client import AgentNetworkClient  # noqa: E402
from src.permission_manager import PermissionState  # noqa: E402
from src.resource_limiter import ResourceLimits  # noqa: E402
from src.sandbox import (  # noqa: E402
    SandboxCleanupError,
    SandboxExecutionError,
    SandboxManager,
    SandboxUnavailableError,
    assess_sandbox_capabilities,
)
from src.system_monitor import sample_system_telemetry  # noqa: E402


def build_local_diagnostic_report(config: AgentConfig, emergency_armed: bool) -> dict[str, Any]:
    hw = collect_hardware_profile()
    limits = ResourceLimits(
        max_cpu_percent=config.max_cpu_percent,
        max_ram_percent=config.max_ram_percent,
        max_gpu_percent=config.max_gpu_percent,
    ).clamped()
    return {
        "agentVersion": AGENT_PROTOCOL_VERSION,
        "agentFingerprint": compute_device_fingerprint(),
        "mode": "local_diagnostic",
        "collectedAt": datetime.now(timezone.utc).isoformat(),
        "osName": hw.os_name,
        "osRelease": hw.os_version,
        "osFamily": hw.os_family,
        "hostname": hw.hostname,
        "cpuModel": hw.cpu_model,
        "cpuArchitecture": hw.cpu_architecture,
        "cpuCoresPhysical": hw.cpu_cores_physical,
        "cpuThreadsLogical": hw.cpu_threads_logical,
        "ramTotalMb": hw.ram_total_mb,
        "ramAvailableMb": hw.ram_available_mb,
        "gpus": [
            {
                "index": gpu.index,
                "name": gpu.name,
                "vendor": gpu.vendor,
                "vramMb": gpu.vram_mb,
                "driverVersion": gpu.driver_version,
                "verified": gpu.verified,
            }
            for gpu in hw.gpus
        ],
        "limits": {
            "maxCpuPercent": limits.max_cpu_percent,
            "maxRamPercent": limits.max_ram_percent,
            "maxGpuPercent": limits.max_gpu_percent,
            "emergencyStopArmed": emergency_armed,
        },
        "sandboxCapabilities": assess_sandbox_capabilities(),
        "privacyGuarantees": list(PRIVACY_GUARANTEES),
    }


def run_connected_once(
    config_manager: ConfigManager,
    emergency: EmergencyStopController,
    api_url: str | None = None,
) -> dict[str, Any]:
    logger = configure_agent_logger()
    config = config_manager.load()
    if api_url:
        config.api_url = api_url

    perm = PermissionState(
        explicit_consent_granted=config.explicit_consent_granted,
        mode=config.permission_mode,
    )
    if not perm.allow_network_communication(emergency.is_armed()):
        raise PermissionError(
            "Network communication blocked: explicit consent, connected_idle mode, and cleared emergency stop are required."
        )

    client = AgentNetworkClient(config.api_url)
    hw = collect_hardware_profile()
    limits = ResourceLimits(
        max_cpu_percent=config.max_cpu_percent,
        max_ram_percent=config.max_ram_percent,
        max_gpu_percent=config.max_gpu_percent,
    ).clamped()

    if not config.device_id or not config.agent_token:
        reg_payload = {
            "device_fingerprint": compute_device_fingerprint(),
            "hostname": hw.hostname,
            "display_name": hw.hostname,
            "os_family": hw.os_family,
            "os_version": f"{hw.os_name} {hw.os_version}".strip(),
            "agent_version": AGENT_PROTOCOL_VERSION,
            "explicit_consent_granted": True,
            "hardware": {
                "cpu_model": hw.cpu_model,
                "cpu_architecture": hw.cpu_architecture,
                "cpu_cores_physical": hw.cpu_cores_physical,
                "cpu_threads_logical": hw.cpu_threads_logical,
                "ram_total_mb": hw.ram_total_mb,
                "ram_available_mb": hw.ram_available_mb,
                "gpus": [gpu.to_dict() for gpu in hw.gpus],
                "allowed_cpu_percent": limits.max_cpu_percent,
                "allowed_ram_percent": limits.max_ram_percent,
                "allowed_gpu_percent": limits.max_gpu_percent,
            },
        }
        reg_resp = client.register_device(reg_payload)
        config.device_id = reg_resp["device_id"]
        config.agent_token = reg_resp["agent_token"]
        config_manager.save(config)
        logger.info("Registered device %s with EN-TAS API.", config.device_id)

    telemetry = sample_system_telemetry(started_monotonic=time.monotonic())
    hb_payload = {
        "device_id": config.device_id,
        "cpu_usage_percent": telemetry.cpu_usage_percent,
        "ram_usage_percent": telemetry.ram_usage_percent,
        "gpu_usage_percent": telemetry.gpu_usage_percent,
        "temperature_celsius": telemetry.temperature_celsius,
        "uptime_seconds": telemetry.uptime_seconds,
        "permission_mode": config.permission_mode,
    }
    hb_resp = client.send_heartbeat(hb_payload, token=config.agent_token)
    logger.info("Heartbeat acknowledged for device %s.", config.device_id)
    return hb_resp


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="EN-TAS Desktop Agent (Foundation 01 + 02)")
    parser.add_argument("--diagnostic", action="store_true", help="Run local hardware diagnostic without network calls")
    parser.add_argument("--json", action="store_true", help="Output diagnostic or check report as JSON")
    parser.add_argument("--sandbox-check", action="store_true", help="Inspect OS-compatible sandbox isolation capabilities")
    parser.add_argument(
        "--sandbox-demo",
        action="store_true",
        help="Run harmless sandbox isolation demo (refused if runtime unavailable or consent missing)",
    )
    parser.add_argument("--benchmark-light", action="store_true", help="Run passive Level A hardware diagnostic report")
    parser.add_argument(
        "--benchmark-deep",
        action="store_true",
        help="Run bounded Level B hardware benchmark (requires consent + --confirm-deep-benchmark)",
    )
    parser.add_argument(
        "--confirm-deep-benchmark",
        action="store_true",
        help="Explicit confirmation required to run Level B benchmark",
    )
    parser.add_argument("--verify-envelope", type=str, default=None, help="Verify a signed Ed25519 demo envelope JSON file")
    parser.add_argument("--grant-consent", action="store_true", help="Record explicit local consent for connected_idle mode")
    parser.add_argument("--revoke-consent", action="store_true", help="Switch back to diagnostic_only mode")
    parser.add_argument("--connect-once", action="store_true", help="Register (if needed) and send one heartbeat")
    parser.add_argument("--api-url", type=str, default=None, help="Override API base URL")
    parser.add_argument("--emergency-stop", action="store_true", help="Arm local emergency stop kill-switch")
    parser.add_argument("--clear-emergency-stop", action="store_true", help="Clear local emergency stop flag")
    parser.add_argument("--uninstall", action="store_true", help="Remove local EN-TAS config and tokens cleanly")

    args = parser.parse_args(argv)
    config_manager = ConfigManager()
    emergency = EmergencyStopController(config_manager.config_dir)

    if args.uninstall:
        removed = config_manager.uninstall_clean()
        print("Clean uninstall completed." if removed else "No local EN-TAS config found.")
        return 0

    if args.emergency_stop:
        emergency.arm()
        cfg = config_manager.load()
        cfg.permission_mode = "suspended"
        config_manager.save(cfg)
        print("Emergency stop armed. Network communication halted.")
        return 0

    if args.clear_emergency_stop:
        emergency.clear()
        print("Emergency stop cleared.")
        return 0

    if args.grant_consent:
        cfg = config_manager.load()
        cfg.explicit_consent_granted = True
        cfg.permission_mode = "connected_idle"
        if args.api_url:
            cfg.api_url = args.api_url
        config_manager.save(cfg)
        print("Explicit contributor consent recorded (mode: connected_idle).")
        return 0

    if args.revoke_consent:
        cfg = config_manager.load()
        cfg.explicit_consent_granted = False
        cfg.permission_mode = "diagnostic_only"
        config_manager.save(cfg)
        print("Consent revoked. Agent returned to diagnostic_only mode.")
        return 0

    if args.sandbox_check:
        print(json.dumps(assess_sandbox_capabilities(), indent=2))
        return 0

    if args.sandbox_demo:
        cfg = config_manager.load()
        limits = ResourceLimits(cfg.max_cpu_percent, cfg.max_ram_percent, cfg.max_gpu_percent).clamped()
        mgr = SandboxManager(emergency)
        policy = SandboxPolicy(
            cpu_limit_percent=min(limits.max_cpu_percent, 50),
            memory_limit_mb=128,
            disk_limit_mb=32,
            timeout_seconds=10,
            explicit_consent_granted=cfg.explicit_consent_granted,
            emergency_stop_armed=emergency.is_armed(),
        )
        try:
            res = mgr.run_harmless_demo(policy=policy, limits=limits)
            print(json.dumps(res.to_dict(), indent=2))
            return 0
        except (PermissionError, ValueError, SandboxUnavailableError, SandboxCleanupError, SandboxExecutionError) as exc:
            print(f"Sandbox demo refused/failed: {exc}", file=sys.stderr)
            return 1

    if args.benchmark_light:
        cfg = config_manager.load()
        limits = ResourceLimits(cfg.max_cpu_percent, cfg.max_ram_percent, cfg.max_gpu_percent).clamped()
        report = run_light_diagnostic(
            limits=limits,
            explicit_consent_granted=cfg.explicit_consent_granted,
            emergency=emergency,
        )
        print(json.dumps(report.to_dict(), indent=2))
        return 0

    if args.benchmark_deep:
        cfg = config_manager.load()
        limits = ResourceLimits(cfg.max_cpu_percent, cfg.max_ram_percent, cfg.max_gpu_percent).clamped()
        try:
            report = run_deep_benchmark(
                limits=limits,
                explicit_consent_granted=cfg.explicit_consent_granted,
                deep_benchmark_consent=args.confirm_deep_benchmark,
                emergency=emergency,
            )
            print(json.dumps(report.to_dict(), indent=2))
            return 0
        except (PermissionError, ValueError, RuntimeError) as exc:
            print(f"Deep benchmark refused: {exc}", file=sys.stderr)
            return 1

    if args.verify_envelope:
        try:
            envelope = json.loads(Path(args.verify_envelope).read_text(encoding="utf-8"))
            store = TrustKeyStore.load(config_manager.trust_store_file)
            replay = ReplayGuard(cache_path=config_manager.replay_cache_file)
            ver = verify_task_envelope(envelope, trust_store=store, replay_guard=replay)
            print(json.dumps(ver.to_dict(), indent=2))
            return 0
        except (OSError, ValueError, TaskVerificationError) as exc:
            print(f"Envelope verification failed: {exc}", file=sys.stderr)
            return 1

    if args.connect_once:
        try:
            resp = run_connected_once(config_manager, emergency, api_url=args.api_url)
            print(json.dumps(resp, indent=2))
            return 0
        except (PermissionError, RuntimeError, ValueError, OSError) as exc:
            print(f"Connection error: {exc}", file=sys.stderr)
            return 1

    # Default: local diagnostic mode (zero network calls)
    cfg = config_manager.load()
    report = build_local_diagnostic_report(cfg, emergency.is_armed())
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"EN-TAS Desktop Agent v{report['agentVersion']} — Local Diagnostic")
        print(f"Fingerprint : {report['agentFingerprint']}")
        print(f"OS          : {report['osName']} {report['osRelease']} ({report['osFamily']})")
        print(f"CPU         : {report['cpuModel']} ({report['cpuThreadsLogical']} logical threads)")
        print(f"RAM         : {report['ramTotalMb']} MB total")
        print(f"GPUs        : {len(report['gpus'])} detected")
        for gpu in report["gpus"]:
            vram = f"{gpu['vramMb']} MB" if gpu["vramMb"] is not None else "VRAM n/a"
            print(f"  - [{gpu['index']}] {gpu['name']} ({gpu['vendor']}, {vram})")
        sbx = report["sandboxCapabilities"]
        print(f"Sandbox     : recommended={sbx['recommendedBackend']} (available={sbx['isolationAvailable']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
