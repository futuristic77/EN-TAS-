from __future__ import annotations

import os
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

try:
    from .hardware_detector import collect_hardware_profile, detect_os_family
except ImportError:
    from src.hardware_detector import collect_hardware_profile, detect_os_family


@dataclass(frozen=True)
class SystemTelemetry:
    cpu_usage_percent: float
    ram_usage_percent: float
    gpu_usage_percent: float | None
    temperature_celsius: float | None
    uptime_seconds: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _linux_uptime_seconds() -> int:
    uptime_path = Path("/proc/uptime")
    if uptime_path.exists():
        try:
            first_token = uptime_path.read_text(encoding="utf-8").split()[0]
            return max(0, int(float(first_token)))
        except (OSError, ValueError, IndexError):
            pass
    return 0


def _estimate_cpu_usage_percent() -> float:
    if hasattr(os, "getloadavg"):
        try:
            load_1m = os.getloadavg()[0]
            cores = os.cpu_count() or 1
            return round(min(100.0, max(0.0, (load_1m / cores) * 100.0)), 2)
        except OSError:
            pass
    return 0.0


def sample_system_telemetry(started_monotonic: float | None = None) -> SystemTelemetry:
    hw = collect_hardware_profile()
    ram_usage = 0.0
    if hw.ram_available_mb is not None and hw.ram_total_mb > 0:
        used_mb = max(0, hw.ram_total_mb - hw.ram_available_mb)
        ram_usage = round(min(100.0, (used_mb / hw.ram_total_mb) * 100.0), 2)

    uptime = _linux_uptime_seconds() if detect_os_family() == "linux" else 0
    if uptime == 0 and started_monotonic is not None:
        uptime = max(0, int(time.monotonic() - started_monotonic))

    return SystemTelemetry(
        cpu_usage_percent=_estimate_cpu_usage_percent(),
        ram_usage_percent=ram_usage,
        gpu_usage_percent=None,
        temperature_celsius=None,
        uptime_seconds=uptime,
    )
