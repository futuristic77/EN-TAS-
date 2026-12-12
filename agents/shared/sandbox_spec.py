"""Canonical sandbox isolation policy and path/mount guards (Foundation 02)."""
from __future__ import annotations

import os
import posixpath
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

try:
    from .protocol import MAX_SAFE_RESOURCE_PERCENT, SANDBOX_PROTOCOL_VERSION
except ImportError:
    from agents.shared.protocol import MAX_SAFE_RESOURCE_PERCENT, SANDBOX_PROTOCOL_VERSION


ALLOWED_NETWORK_MODES = ("none",)
FORBIDDEN_HOST_PREFIXES_POSIX = (
    "/home",
    "/root",
    "/etc",
    "/var",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/Users",
)


@dataclass(frozen=True)
class SandboxPolicy:
    cpu_limit_percent: int = 50
    memory_limit_mb: int = 256
    disk_limit_mb: int = 64
    timeout_seconds: int = 10
    pids_limit: int = 32
    network_mode: str = "none"
    allow_host_mounts: bool = False
    allow_privileged: bool = False
    allow_privilege_escalation: bool = False
    explicit_consent_granted: bool = False
    emergency_stop_armed: bool = False
    protocol_version: str = SANDBOX_PROTOCOL_VERSION

    def validate(self, *, host_ram_total_mb: int, allowed_ram_percent: int, allowed_cpu_percent: int) -> "SandboxPolicy":
        if self.emergency_stop_armed:
            raise PermissionError("Sandbox execution blocked: local EMERGENCY_STOP is armed.")
        if not self.explicit_consent_granted:
            raise PermissionError("Sandbox execution blocked: explicit contributor consent is required.")
        if self.allow_host_mounts:
            raise PermissionError("Sandbox security violation: host filesystem mounts are strictly forbidden.")
        if self.allow_privileged:
            raise PermissionError("Sandbox security violation: privileged containers/processes are strictly forbidden.")
        if self.allow_privilege_escalation:
            raise PermissionError("Sandbox security violation: privilege escalation is strictly forbidden.")
        if self.network_mode not in ALLOWED_NETWORK_MODES:
            raise PermissionError(
                f"Sandbox security violation: network_mode={self.network_mode!r} is forbidden in Foundation 02 (must be 'none')."
            )

        safe_cpu_cap = max(1, min(MAX_SAFE_RESOURCE_PERCENT, int(allowed_cpu_percent)))
        safe_ram_cap_pct = max(1, min(MAX_SAFE_RESOURCE_PERCENT, int(allowed_ram_percent)))
        max_host_ram_mb = max(32, int((max(64, host_ram_total_mb) * safe_ram_cap_pct) / 100))

        if self.cpu_limit_percent <= 0 or self.cpu_limit_percent > safe_cpu_cap:
            raise ValueError(
                f"Requested CPU limit ({self.cpu_limit_percent}%) exceeds contributor safe ceiling ({safe_cpu_cap}%)."
            )
        if self.memory_limit_mb < 32 or self.memory_limit_mb > max_host_ram_mb:
            raise ValueError(
                f"Requested RAM limit ({self.memory_limit_mb} MB) exceeds contributor safe ceiling ({max_host_ram_mb} MB / {safe_ram_cap_pct}%)."
            )
        if self.disk_limit_mb < 8 or self.disk_limit_mb > 512:
            raise ValueError("Requested ephemeral disk limit must be between 8 MB and 512 MB.")
        if self.timeout_seconds < 1 or self.timeout_seconds > 30:
            raise ValueError("Sandbox demo timeout must be between 1 and 30 seconds.")
        if self.pids_limit < 4 or self.pids_limit > 64:
            raise ValueError("Sandbox pids_limit must be between 4 and 64.")
        return self

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def validate_requested_mounts(mounts: list[str] | tuple[str, ...]) -> None:
    """Reject ANY host mount specification in Foundation 02."""
    if mounts:
        raise PermissionError(
            f"Host filesystem mounts are strictly forbidden in Foundation 02 (requested: {list(mounts)!r})."
        )


def validate_confined_sandbox_path(sandbox_root: Path, requested_path: str) -> Path:
    """
    Resolve a relative path inside the ephemeral sandbox root and block traversal,
    absolute host paths, or symlinks escaping the sandbox directory.
    """
    raw = str(requested_path).strip()
    if not raw:
        raise PermissionError("Empty path is forbidden.")

    # Reject POSIX or Windows absolute paths and drive letters
    if raw.startswith(("/", "\\")) or PurePosixPath(raw).is_absolute() or PureWindowsPath(raw).is_absolute():
        raise PermissionError(f"Absolute host path access is forbidden inside sandbox: {raw!r}")
    if len(raw) >= 2 and raw[1] == ":":
        raise PermissionError(f"Windows drive-qualified host path is forbidden inside sandbox: {raw!r}")

    normalized = posixpath.normpath(raw.replace("\\", "/"))
    if normalized == ".." or normalized.startswith("../"):
        raise PermissionError(f"Path traversal outside sandbox workspace is forbidden: {raw!r}")

    root_resolved = sandbox_root.resolve()
    candidate = (root_resolved / normalized).resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError as exc:
        raise PermissionError(f"Resolved path escapes sandbox confinement boundary: {raw!r}") from exc

    if candidate == root_resolved:
        return candidate
    if os.path.sep not in str(candidate) or not str(candidate).startswith(str(root_resolved) + os.path.sep):
        raise PermissionError(f"Path boundary violation for {raw!r}")
    return candidate
