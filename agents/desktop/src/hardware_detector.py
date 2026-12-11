from __future__ import annotations

import ctypes
import os
import platform
import shutil
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class DetectedGpu:
    index: int
    name: str
    vendor: str
    vram_mb: int | None
    driver_version: str | None
    verified: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HardwareProfile:
    os_family: str
    os_name: str
    os_version: str
    hostname: str
    cpu_model: str
    cpu_architecture: str
    cpu_cores_physical: int | None
    cpu_threads_logical: int
    ram_total_mb: int
    ram_available_mb: int | None
    gpus: list[DetectedGpu]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["gpus"] = [gpu.to_dict() for gpu in self.gpus]
        return data


def detect_os_family() -> str:
    sys_name = platform.system().lower()
    if sys_name == "linux":
        return "linux"
    if sys_name == "windows":
        return "windows"
    if sys_name == "darwin":
        return "macos"
    return "other"


def _detect_cpu_linux() -> tuple[str, int | None]:
    cpuinfo = Path("/proc/cpuinfo")
    if not cpuinfo.exists():
        return platform.processor() or "Unknown CPU", None
    model = ""
    physical_ids: set[tuple[str, str]] = set()
    current_phys = "0"
    current_core = ""
    try:
        for line in cpuinfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("model name") and not model:
                model = line.split(":", 1)[1].strip()
            elif line.startswith("physical id"):
                current_phys = line.split(":", 1)[1].strip()
            elif line.startswith("core id"):
                current_core = line.split(":", 1)[1].strip()
                physical_ids.add((current_phys, current_core))
    except OSError:
        pass
    return model or platform.processor() or "Unknown Linux CPU", (len(physical_ids) or None)


def _detect_ram_linux() -> tuple[int, int | None]:
    meminfo = Path("/proc/meminfo")
    if not meminfo.exists():
        return 1024, None
    total_kb = 0
    avail_kb: int | None = None
    try:
        for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                total_kb = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                avail_kb = int(line.split()[1])
    except (OSError, ValueError):
        return 1024, None
    total_mb = max(1, total_kb // 1024)
    avail_mb = (avail_kb // 1024) if avail_kb is not None else None
    return total_mb, avail_mb


def _detect_ram_windows() -> tuple[int, int | None]:
    class MEMORYSTATUSEX(ctypes.Structure):
        _fields_ = [
            ("dwLength", ctypes.c_ulong),
            ("dwMemoryLoad", ctypes.c_ulong),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    try:
        stat = MEMORYSTATUSEX()
        stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
            return max(1, int(stat.ullTotalPhys // (1024 * 1024))), int(stat.ullAvailPhys // (1024 * 1024))
    except Exception:
        pass
    return 1024, None


def _run_probe(cmd: list[str], timeout: float = 3.0) -> str | None:
    if not shutil.which(cmd[0]):
        return None
    try:
        completed = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        if completed.returncode == 0 and completed.stdout.strip():
            return completed.stdout.strip()
    except Exception:
        return None
    return None


def detect_gpus() -> list[DetectedGpu]:
    """
    Detect locally verifiable GPUs without inventing specs.
    Supports NVIDIA (nvidia-smi) and Linux PCI fallback (lspci).
    """
    gpus: list[DetectedGpu] = []
    nvidia_out = _run_probe(
        [
            "nvidia-smi",
            "--query-gpu=index,name,memory.total,driver_version",
            "--format=csv,noheader,nounits",
        ]
    )
    if nvidia_out:
        for line in nvidia_out.splitlines():
            parts = [p.strip() for p in line.split(",")]
            if len(parts) >= 4:
                try:
                    idx = int(parts[0])
                    vram = int(float(parts[2])) if parts[2].replace(".", "", 1).isdigit() else None
                    gpus.append(
                        DetectedGpu(
                            index=idx,
                            name=parts[1],
                            vendor="NVIDIA",
                            vram_mb=vram,
                            driver_version=parts[3] or None,
                            verified=True,
                        )
                    )
                except ValueError:
                    continue
        if gpus:
            return gpus

    if detect_os_family() == "linux":
        lspci_out = _run_probe(["lspci"])
        if lspci_out:
            idx = 0
            for line in lspci_out.splitlines():
                lower = line.lower()
                if "vga compatible controller" in lower or "3d controller" in lower:
                    desc = line.split(":", 2)[-1].strip()
                    vendor = "Unknown"
                    if "nvidia" in lower:
                        vendor = "NVIDIA"
                    elif "amd" in lower or "ati" in lower:
                        vendor = "AMD"
                    elif "intel" in lower:
                        vendor = "Intel"
                    gpus.append(
                        DetectedGpu(
                            index=idx,
                            name=desc,
                            vendor=vendor,
                            vram_mb=None,
                            driver_version=None,
                            verified=True,
                        )
                    )
                    idx += 1
    elif detect_os_family() == "windows":
        import json as _json

        ps_out = _run_probe(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion | ConvertTo-Json -Compress",
            ],
            timeout=4.0,
        )
        if ps_out:
            try:
                parsed = _json.loads(ps_out)
                items = parsed if isinstance(parsed, list) else [parsed]
                for idx, item in enumerate(items):
                    if not isinstance(item, dict) or not item.get("Name"):
                        continue
                    name = str(item["Name"]).strip()
                    lower = name.lower()
                    vendor = (
                        "NVIDIA"
                        if "nvidia" in lower
                        else "AMD"
                        if "amd" in lower or "radeon" in lower
                        else "Intel"
                        if "intel" in lower
                        else "Unknown"
                    )
                    driver = str(item["DriverVersion"]).strip() if item.get("DriverVersion") else None
                    gpus.append(
                        DetectedGpu(
                            index=idx,
                            name=name,
                            vendor=vendor,
                            vram_mb=None,
                            driver_version=driver,
                            verified=True,
                        )
                    )
            except ValueError:
                pass
    return gpus


def collect_hardware_profile() -> HardwareProfile:
    os_family = detect_os_family()
    logical_threads = os.cpu_count() or 1
    if os_family == "linux":
        cpu_model, physical_cores = _detect_cpu_linux()
        ram_total_mb, ram_avail_mb = _detect_ram_linux()
    elif os_family == "windows":
        cpu_model = platform.processor() or "Windows CPU"
        physical_cores = None
        ram_total_mb, ram_avail_mb = _detect_ram_windows()
    else:
        cpu_model = platform.processor() or "Generic CPU"
        physical_cores = None
        ram_total_mb, ram_avail_mb = 2048, None

    return HardwareProfile(
        os_family=os_family,
        os_name=platform.system(),
        os_version=platform.release(),
        hostname=platform.node() or "unknown-host",
        cpu_model=cpu_model,
        cpu_architecture=platform.machine() or "unknown",
        cpu_cores_physical=physical_cores,
        cpu_threads_logical=logical_threads,
        ram_total_mb=ram_total_mb,
        ram_available_mb=ram_avail_mb,
        gpus=detect_gpus(),
    )
