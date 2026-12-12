"""Cross-platform sandbox assessment, hardened execution drivers, and harmless demo harness (Foundation 02)."""
from __future__ import annotations

import ctypes
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable

try:
    from .emergency_stop import EmergencyStopController
    from .hardware_detector import collect_hardware_profile, detect_os_family
    from .resource_limiter import ResourceLimits
except ImportError:
    from src.emergency_stop import EmergencyStopController
    from src.hardware_detector import collect_hardware_profile, detect_os_family
    from src.resource_limiter import ResourceLimits

from agents.shared.sandbox_spec import (  # noqa: E402
    SandboxPolicy,
    validate_confined_sandbox_path,
    validate_requested_mounts,
)


HARMLESS_DEMO_SCRIPT = """
import json, os, socket, sys

def check_forbidden_read(path):
    try:
        with open(path, "rb") as f:
            f.read(32)
        return False
    except Exception:
        return True

def check_network_blocked():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        sock.connect(("1.1.1.1", 80))
        sock.close()
        return False
    except Exception:
        return True

canary = os.environ.get("ENTAS_FORBIDDEN_CANARY_PATH", "/etc/shadow")
result = {
    "demo": "entas_foundation_02_harmless_probe",
    "pid": os.getpid(),
    "forbidden_path_blocked": check_forbidden_read(canary),
    "network_blocked": check_network_blocked(),
    "checksum_probe": sum(i * i for i in range(1000)),
}
print(json.dumps(result))
""".strip()


class SandboxUnavailableError(RuntimeError):
    """Raised whenever no verified OS isolation runtime is available. Host fallback is forbidden."""


class SandboxCleanupError(RuntimeError):
    """Raised when sandbox workspace or container cleanup could not be verified complete."""


class SandboxExecutionError(RuntimeError):
    """Raised when isolated demo execution fails, times out, or hits emergency stop."""


@dataclass(frozen=True)
class SandboxBackendCapability:
    backend_id: str
    display_name: str
    target_os: str
    supported_on_current_os: bool
    available_locally: bool
    isolation_strength: str
    enforces_no_network: bool
    enforces_no_host_mounts: bool
    enforces_resource_limits: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SandboxRunResult:
    executed: bool
    backend_used: str
    isolation_verified: bool
    network_blocked_verified: bool
    forbidden_host_access_blocked: bool
    cleanup_verified: bool
    emergency_stop_triggered: bool
    duration_ms: int
    policy: dict[str, Any]
    probe_output: dict[str, Any] | None
    audit_reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _probe_cmd(cmd: list[str], timeout: float = 3.0) -> tuple[int, str, str]:
    if not shutil.which(cmd[0]):
        return -1, "", f"{cmd[0]} not found"
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except Exception as exc:
        return -1, "", str(exc)


def _check_linux_rootless_docker() -> tuple[bool, bool, str]:
    """
    Return (rootless_docker_available, gvisor_runsc_available, detail).
    Rootful Docker daemon without rootless/userns is rejected as unprivileged-policy violation.
    """
    if not shutil.which("docker"):
        return False, False, "docker binary not installed"

    rc, out, err = _probe_cmd(["docker", "info", "--format", "{{json .SecurityOptions}}|{{json .Runtimes}}"])
    if rc != 0:
        return False, False, f"docker daemon unreachable ({err or 'non-zero exit'})"

    sec_raw, _, rt_raw = out.partition("|")
    try:
        sec_opts = json.loads(sec_raw) if sec_raw else []
    except ValueError:
        sec_opts = []
    try:
        runtimes = json.loads(rt_raw) if rt_raw else {}
    except ValueError:
        runtimes = {}

    sec_joined = " ".join(str(x).lower() for x in sec_opts)
    is_rootless = "rootless" in sec_joined or (
        os.environ.get("XDG_RUNTIME_DIR", "") and Path(os.environ["XDG_RUNTIME_DIR"], "docker.sock").exists()
    )
    has_userns = "userns" in sec_joined
    has_runsc = "runsc" in runtimes or shutil.which("runsc") is not None

    if not (is_rootless or has_userns):
        return (
            False,
            has_runsc,
            "docker daemon is running rootful without rootless/userns-remap; rejected by least-privilege policy",
        )
    return True, has_runsc, "docker rootless/userns verified"


def _check_linux_bwrap() -> tuple[bool, str]:
    if not shutil.which("bwrap"):
        return False, "bwrap (Bubblewrap) not installed"
    userns_sysctl = Path("/proc/sys/kernel/unprivileged_userns_clone")
    if userns_sysctl.exists():
        try:
            if userns_sysctl.read_text(encoding="utf-8").strip() == "0":
                return False, "kernel.unprivileged_userns_clone=0 disables unprivileged namespaces"
        except OSError:
            pass
    # Probe minimal unprivileged namespace execution without touching host home
    rc, _out, err = _probe_cmd(
        ["bwrap", "--unshare-all", "--ro-bind", "/usr", "/usr", "--ro-bind-try", "/lib", "/lib", "--ro-bind-try", "/lib64", "/lib64", "--tmpfs", "/tmp", "--", "/usr/bin/env", "true"],
        timeout=3.0,
    )
    if rc != 0:
        return False, f"bwrap user-namespace probe failed ({err or rc})"
    return True, "bwrap unprivileged user+net+pid+ipc namespaces verified"


def _check_linux_firecracker() -> tuple[bool, str]:
    if not shutil.which("firecracker"):
        return False, "firecracker binary not installed"
    kvm = Path("/dev/kvm")
    if not kvm.exists():
        return False, "/dev/kvm missing (KVM hardware virtualization unavailable)"
    if not os.access(kvm, os.R_OK | os.W_OK):
        return False, "/dev/kvm exists but lacks read/write access for current user"
    return True, "firecracker + /dev/kvm accessible"


def _check_windows_hyperv_docker() -> tuple[bool, str]:
    if not shutil.which("docker"):
        return False, "docker not installed on Windows host"
    rc, out, err = _probe_cmd(["docker", "info", "--format", "{{.OSType}}|{{.Isolation}}"])
    if rc != 0:
        return False, f"docker engine unavailable ({err or rc})"
    os_type, _, isolation = out.partition("|")
    if "windows" in os_type.lower() and "hyperv" in isolation.lower():
        return True, "Docker Windows Hyper-V isolation verified"
    return True, f"Docker Desktop detected (OSType={os_type}, isolation={isolation or 'default'})"


def _check_windows_job_appcontainer() -> tuple[bool, str]:
    if detect_os_family() != "windows":
        return False, "Windows-only isolation primitive"
    try:
        k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        job = k32.CreateJobObjectW(None, None)
        if not job:
            return False, "CreateJobObjectW returned NULL"
        k32.CloseHandle(job)
        has_appcontainer = hasattr(ctypes.windll, "userenv") and hasattr(
            ctypes.windll.userenv, "CreateAppContainerProfile"  # type: ignore[attr-defined]
        )
        suffix = " + AppContainer API available" if has_appcontainer else " (Job Object only)"
        return True, f"Windows Win32 Job Object verified{suffix}"
    except Exception as exc:
        return False, f"Windows Job Object probe failed: {exc}"


def assess_sandbox_capabilities() -> dict[str, Any]:
    """
    Inspect isolation runtimes honestly per OS. Never claims a Linux-only runtime
    works on Windows or vice-versa, and never authorizes host fallback.
    """
    os_fam = detect_os_family()
    backends: list[SandboxBackendCapability] = []

    if os_fam == "linux":
        docker_ok, gvisor_ok, docker_msg = _check_linux_rootless_docker()
        backends.append(
            SandboxBackendCapability(
                backend_id="docker_rootless",
                display_name="Docker Rootless (Linux)",
                target_os="linux",
                supported_on_current_os=True,
                available_locally=docker_ok,
                isolation_strength="container_rootless_cgroups_namespaces",
                enforces_no_network=True,
                enforces_no_host_mounts=True,
                enforces_resource_limits=True,
                reason=docker_msg,
            )
        )
        backends.append(
            SandboxBackendCapability(
                backend_id="gvisor_runsc",
                display_name="gVisor (runsc + Docker Rootless)",
                target_os="linux",
                supported_on_current_os=True,
                available_locally=docker_ok and gvisor_ok,
                isolation_strength="user_space_kernel_sandbox",
                enforces_no_network=True,
                enforces_no_host_mounts=True,
                enforces_resource_limits=True,
                reason="gVisor runsc runtime ready under rootless Docker"
                if (docker_ok and gvisor_ok)
                else "Requires rootless Docker + runsc runtime",
            )
        )
        bwrap_ok, bwrap_msg = _check_linux_bwrap()
        backends.append(
            SandboxBackendCapability(
                backend_id="bubblewrap",
                display_name="Bubblewrap (bwrap unprivileged namespaces)",
                target_os="linux",
                supported_on_current_os=True,
                available_locally=bwrap_ok,
                isolation_strength="namespace_filesystem_net_isolation",
                enforces_no_network=True,
                enforces_no_host_mounts=True,
                enforces_resource_limits=True,
                reason=bwrap_msg,
            )
        )
        fc_ok, fc_msg = _check_linux_firecracker()
        backends.append(
            SandboxBackendCapability(
                backend_id="firecracker",
                display_name="Firecracker microVM (KVM Linux)",
                target_os="linux",
                supported_on_current_os=platform.machine().lower() in ("x86_64", "amd64", "aarch64", "arm64"),
                available_locally=fc_ok,
                isolation_strength="hardware_virtualized_microvm",
                enforces_no_network=True,
                enforces_no_host_mounts=True,
                enforces_resource_limits=True,
                reason=fc_msg,
            )
        )
        backends.append(
            SandboxBackendCapability(
                backend_id="windows_job_sandbox",
                display_name="Windows Job Object / Hyper-V Container",
                target_os="windows",
                supported_on_current_os=False,
                available_locally=False,
                isolation_strength="windows_os_specific",
                enforces_no_network=False,
                enforces_no_host_mounts=True,
                enforces_resource_limits=True,
                reason="Windows-only isolation mechanism (not supported on Linux).",
            )
        )
    elif os_fam == "windows":
        win_docker_ok, win_docker_msg = _check_windows_hyperv_docker()
        win_job_ok, win_job_msg = _check_windows_job_appcontainer()
        backends.append(
            SandboxBackendCapability(
                backend_id="windows_hyperv_docker",
                display_name="Docker / Hyper-V Isolated Container (Windows)",
                target_os="windows",
                supported_on_current_os=True,
                available_locally=win_docker_ok,
                isolation_strength="hyperv_or_wsl2_vm_isolation",
                enforces_no_network=True,
                enforces_no_host_mounts=True,
                enforces_resource_limits=True,
                reason=win_docker_msg,
            )
        )
        backends.append(
            SandboxBackendCapability(
                backend_id="windows_job_sandbox",
                display_name="Windows Job Object + Restricted Environment (non-VM)",
                target_os="windows",
                supported_on_current_os=True,
                available_locally=win_job_ok,
                isolation_strength="process_job_limits_non_vm",
                enforces_no_network=False,
                enforces_no_host_mounts=True,
                enforces_resource_limits=True,
                reason=f"{win_job_msg}; note: without AppContainer firewall/Hyper-V VM, full network block requires Hyper-V/Docker.",
            )
        )
        for lid, lname in (
            ("docker_rootless", "Docker Rootless (Linux)"),
            ("gvisor_runsc", "gVisor (runsc)"),
            ("bubblewrap", "Bubblewrap (bwrap)"),
            ("firecracker", "Firecracker microVM (KVM)"),
        ):
            backends.append(
                SandboxBackendCapability(
                    backend_id=lid,
                    display_name=lname,
                    target_os="linux",
                    supported_on_current_os=False,
                    available_locally=False,
                    isolation_strength="linux_only",
                    enforces_no_network=True,
                    enforces_no_host_mounts=True,
                    enforces_resource_limits=True,
                    reason="Linux-only isolation mechanism; unavailable natively on Windows.",
                )
            )
    else:
        backends.append(
            SandboxBackendCapability(
                backend_id="unsupported_os",
                display_name=f"No verified Foundation 02 sandbox driver for {os_fam}",
                target_os=os_fam,
                supported_on_current_os=False,
                available_locally=False,
                isolation_strength="none",
                enforces_no_network=False,
                enforces_no_host_mounts=False,
                enforces_resource_limits=False,
                reason="Foundation 02 supports Linux and Windows isolation assessment only.",
            )
        )

    recommended = next((b.backend_id for b in backends if b.available_locally), None)
    return {
        "osFamily": os_fam,
        "architecture": platform.machine() or "unknown",
        "hostFallbackAllowed": False,
        "recommendedBackend": recommended,
        "isolationAvailable": recommended is not None,
        "backends": [b.to_dict() for b in backends],
    }


def build_docker_rootless_command(
    *,
    policy: SandboxPolicy,
    image: str,
    script: str,
    use_gvisor: bool = False,
    container_name: str,
) -> list[str]:
    """Build hardened Docker Rootless command line with zero host mounts and network=none."""
    cpus = max(0.1, round((os.cpu_count() or 1) * (policy.cpu_limit_percent / 100.0), 2))
    cmd = [
        "docker",
        "run",
        "--rm",
        "--init",
        "--name",
        container_name,
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--user=65534:65534",
        f"--pids-limit={policy.pids_limit}",
        f"--cpus={cpus}",
        f"--memory={policy.memory_limit_mb}m",
        f"--memory-swap={policy.memory_limit_mb}m",
        f"--tmpfs=/work:rw,noexec,nosuid,nodev,size={policy.disk_limit_mb}m",
        "--workdir=/work",
    ]
    if use_gvisor:
        cmd.append("--runtime=runsc")
    cmd.extend([image, "python3", "-I", "-c", script])
    return cmd


def build_bubblewrap_command(
    *,
    policy: SandboxPolicy,
    workdir: Path,
    script_rel_name: str,
    python_exe: str = "/usr/bin/python3",
) -> list[str]:
    """
    Build hardened Bubblewrap command with unshared namespaces (net/pid/ipc/uts/user),
    no contributor home mounts, read-only /usr + /lib*, and writable ephemeral workdir only.
    """
    confined_script = validate_confined_sandbox_path(workdir, script_rel_name)
    cmd = [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "HOME",
        "/work",
        "--setenv",
        "ENTAS_FORBIDDEN_CANARY_PATH",
        "/etc/shadow",
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind-try",
        "/lib",
        "/lib",
        "--ro-bind-try",
        "/lib64",
        "/lib64",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--bind",
        str(workdir),
        "/work",
        "--chdir",
        "/work",
        python_exe,
        "-I",
        f"/work/{confined_script.name}",
    ]
    return cmd


class SandboxManager:
    """
    Foundation 02 sandbox orchestrator.
    Enforces policy validation, zero host mounts, verified cleanup, emergency kill,
    and STRICT refusal whenever an isolation runtime is unavailable.
    """

    allow_host_fallback: bool = False  # Immutable architectural invariant

    def __init__(
        self,
        emergency_controller: EmergencyStopController,
        *,
        capability_assessor: Callable[[], dict[str, Any]] = assess_sandbox_capabilities,
        command_runner: Callable[..., subprocess.Popen[str]] | None = None,
        demo_image: str = "python:3.11-alpine",
    ) -> None:
        self.emergency_controller = emergency_controller
        self.capability_assessor = capability_assessor
        self.command_runner = command_runner or self._default_popen
        self.demo_image = demo_image

    @staticmethod
    def _default_popen(cmd: list[str], **kwargs: Any) -> subprocess.Popen[str]:
        return subprocess.Popen(cmd, **kwargs)

    def _cleanup_workspace(self, workdir: Path, cleanup_fn: Callable[[Path], None] | None = None) -> None:
        try:
            if cleanup_fn is not None:
                cleanup_fn(workdir)
            elif workdir.exists():
                shutil.rmtree(workdir, ignore_errors=False)
        except OSError as exc:
            raise SandboxCleanupError(f"Sandbox workspace cleanup failed for {workdir}: {exc}") from exc

        if workdir.exists():
            raise SandboxCleanupError(
                f"Incomplete sandbox cleanup detected: directory {workdir} still exists after cleanup."
            )

    def _monitor_process(
        self,
        proc: subprocess.Popen[str],
        *,
        timeout_seconds: int,
        container_name: str | None = None,
    ) -> tuple[int, str, str, bool]:
        deadline = time.monotonic() + timeout_seconds
        emergency_triggered = False

        while True:
            if self.emergency_controller.is_armed():
                emergency_triggered = True
                proc.kill()
                if container_name and shutil.which("docker"):
                    subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, check=False)
                out, err = proc.communicate()
                return -1, out or "", err or "EMERGENCY_STOP triggered", emergency_triggered

            rc = proc.poll()
            if rc is not None:
                out, err = proc.communicate()
                return rc, out or "", err or "", emergency_triggered

            if time.monotonic() >= deadline:
                proc.kill()
                if container_name and shutil.which("docker"):
                    subprocess.run(["docker", "rm", "-f", container_name], capture_output=True, check=False)
                out, err = proc.communicate()
                raise SandboxExecutionError(f"Sandbox execution timed out after {timeout_seconds}s.")

            time.sleep(0.05)

    def run_harmless_demo(
        self,
        *,
        policy: SandboxPolicy,
        limits: ResourceLimits,
        preferred_backend: str = "auto",
        requested_mounts: list[str] | tuple[str, ...] = (),
        cleanup_override: Callable[[Path], None] | None = None,
    ) -> SandboxRunResult:
        started = time.monotonic()
        validate_requested_mounts(requested_mounts)

        hw = collect_hardware_profile()
        safe_limits = limits.clamped()
        effective_policy = SandboxPolicy(
            cpu_limit_percent=policy.cpu_limit_percent,
            memory_limit_mb=policy.memory_limit_mb,
            disk_limit_mb=policy.disk_limit_mb,
            timeout_seconds=policy.timeout_seconds,
            pids_limit=policy.pids_limit,
            network_mode=policy.network_mode,
            allow_host_mounts=policy.allow_host_mounts,
            allow_privileged=policy.allow_privileged,
            allow_privilege_escalation=policy.allow_privilege_escalation,
            explicit_consent_granted=policy.explicit_consent_granted,
            emergency_stop_armed=self.emergency_controller.is_armed() or policy.emergency_stop_armed,
        ).validate(
            host_ram_total_mb=hw.ram_total_mb,
            allowed_ram_percent=safe_limits.max_ram_percent,
            allowed_cpu_percent=safe_limits.max_cpu_percent,
        )

        caps = self.capability_assessor()
        available_backends = {
            b["backend_id"]: b for b in caps.get("backends", []) if b.get("available_locally")
        }

        if preferred_backend == "auto":
            selected = caps.get("recommendedBackend")
        else:
            selected = preferred_backend if preferred_backend in available_backends else None

        if not selected or selected not in available_backends:
            raise SandboxUnavailableError(
                "No verified sandbox isolation runtime is available on this host; host-level execution is strictly forbidden."
            )

        # Windows non-VM Job Object alone does not provide strong network isolation in Foundation 02
        if selected == "windows_job_sandbox" and not available_backends[selected].get("enforces_no_network", False):
            raise SandboxUnavailableError(
                "windows_job_sandbox lacks verified network isolation without Hyper-V/Docker; execution refused."
            )

        workdir = Path(tempfile.mkdtemp(prefix="entas_sbx_"))
        container_name: str | None = None
        probe_data: dict[str, Any] | None = None

        try:
            script_path = validate_confined_sandbox_path(workdir, "demo_probe.py")
            script_path.write_text(HARMLESS_DEMO_SCRIPT, encoding="utf-8")

            if selected in ("docker_rootless", "gvisor_runsc", "windows_hyperv_docker"):
                container_name = f"entas-demo-{os.getpid()}-{int(time.time() * 1000)}"
                cmd = build_docker_rootless_command(
                    policy=effective_policy,
                    image=self.demo_image,
                    script=HARMLESS_DEMO_SCRIPT,
                    use_gvisor=(selected == "gvisor_runsc"),
                    container_name=container_name,
                )
            elif selected == "bubblewrap":
                cmd = build_bubblewrap_command(
                    policy=effective_policy,
                    workdir=workdir,
                    script_rel_name="demo_probe.py",
                )
            else:
                raise SandboxUnavailableError(
                    f"Backend {selected!r} has no enabled demo execution driver in Foundation 02."
                )

            proc = self.command_runner(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                shell=False,
            )
            rc, out, err, emergency_triggered = self._monitor_process(
                proc,
                timeout_seconds=effective_policy.timeout_seconds,
                container_name=container_name,
            )
            if emergency_triggered:
                raise PermissionError("Sandbox demo aborted immediately by EMERGENCY_STOP.")
            if rc != 0:
                raise SandboxExecutionError(f"Sandbox runtime exited with code {rc}: {err or out}")

            try:
                probe_data = json.loads(out.strip().splitlines()[-1])
            except (ValueError, IndexError) as exc:
                raise SandboxExecutionError(f"Invalid sandbox demo probe JSON output: {out!r}") from exc

            if not (probe_data.get("network_blocked") and probe_data.get("forbidden_path_blocked")):
                raise SandboxExecutionError(
                    f"Sandbox isolation check failed inside container: {probe_data!r}"
                )
        finally:
            self._cleanup_workspace(workdir, cleanup_fn=cleanup_override)

        elapsed_ms = max(1, int((time.monotonic() - started) * 1000))
        return SandboxRunResult(
            executed=True,
            backend_used=selected,
            isolation_verified=True,
            network_blocked_verified=bool(probe_data and probe_data.get("network_blocked")),
            forbidden_host_access_blocked=bool(probe_data and probe_data.get("forbidden_path_blocked")),
            cleanup_verified=not workdir.exists(),
            emergency_stop_triggered=False,
            duration_ms=elapsed_ms,
            policy=effective_policy.to_dict(),
            probe_output=probe_data,
            audit_reason=f"harmless_demo_verified_via_{selected}",
        )
