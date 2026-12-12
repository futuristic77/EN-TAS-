"""Two-level non-intrusive hardware diagnostic and resource-capped benchmark (Foundation 02)."""
from __future__ import annotations

import hashlib
import math
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any

try:
    from .emergency_stop import EmergencyStopController
    from .hardware_detector import HardwareProfile, collect_hardware_profile
    from .resource_limiter import ResourceLimits
    from .sandbox import assess_sandbox_capabilities
    from .system_monitor import SystemTelemetry, sample_system_telemetry
except ImportError:
    from src.emergency_stop import EmergencyStopController
    from src.hardware_detector import HardwareProfile, collect_hardware_profile
    from src.resource_limiter import ResourceLimits
    from src.sandbox import assess_sandbox_capabilities
    from src.system_monitor import SystemTelemetry, sample_system_telemetry

from agents.shared.protocol import BENCHMARK_PROTOCOL_VERSION, MAX_SAFE_RESOURCE_PERCENT  # noqa: E402


@dataclass(frozen=True)
class BenchmarkReport:
    protocol_version: str
    benchmark_level: str
    collected_at: str
    explicit_consent_granted: bool
    emergency_stop_armed: bool
    os_family: str
    cpu_model: str
    cpu_architecture: str
    cpu_cores_physical: int | None
    cpu_threads_logical: int
    ram_total_mb: int
    ram_available_mb: int | None
    gpus: list[dict[str, Any]]
    allowed_cpu_percent: int
    allowed_ram_percent: int
    allowed_gpu_percent: int
    current_cpu_usage_percent: float
    current_ram_usage_percent: float
    cpu_single_thread_ops_per_sec: float | None
    cpu_multi_thread_ops_per_sec: float | None
    threads_used: int
    memory_bandwidth_mb_s: float | None
    gpu_benchmark_status: str
    duration_ms: int
    measurement_notes: list[str]
    sandbox_summary: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _cpu_kernel_work(iterations: int) -> int:
    acc = 0x9E3779B9
    block = b"entas-bench-f02"
    for i in range(iterations):
        digest = hashlib.sha256(block + i.to_bytes(4, "little")).digest()
        acc ^= int.from_bytes(digest[:4], "little")
    return acc


def run_light_diagnostic(
    *,
    limits: ResourceLimits,
    explicit_consent_granted: bool,
    emergency: EmergencyStopController,
    hw: HardwareProfile | None = None,
    telemetry: SystemTelemetry | None = None,
) -> BenchmarkReport:
    """
    Level A: zero-stress passive hardware inventory & availability snapshot.
    Never applies synthetic CPU/RAM load and never invents unmeasurable metrics.
    """
    started = time.monotonic()
    safe_limits = limits.clamped()
    profile = hw or collect_hardware_profile()
    snap = telemetry or sample_system_telemetry()
    sandbox_caps = assess_sandbox_capabilities()

    notes = [
        "Level A light_diagnostic uses passive OS counters only (no synthetic CPU/RAM stress).",
        "Unverified metrics (e.g. VRAM without vendor tool) remain null rather than estimated.",
    ]
    gpu_status = (
        "detected_passive_inventory_only" if profile.gpus else "no_gpu_detected"
    )
    elapsed_ms = max(1, int((time.monotonic() - started) * 1000))

    return BenchmarkReport(
        protocol_version=BENCHMARK_PROTOCOL_VERSION,
        benchmark_level="light_diagnostic",
        collected_at=datetime.now(timezone.utc).isoformat(),
        explicit_consent_granted=explicit_consent_granted,
        emergency_stop_armed=emergency.is_armed(),
        os_family=profile.os_family,
        cpu_model=profile.cpu_model,
        cpu_architecture=profile.cpu_architecture,
        cpu_cores_physical=profile.cpu_cores_physical,
        cpu_threads_logical=profile.cpu_threads_logical,
        ram_total_mb=profile.ram_total_mb,
        ram_available_mb=profile.ram_available_mb,
        gpus=[g.to_dict() for g in profile.gpus],
        allowed_cpu_percent=safe_limits.max_cpu_percent,
        allowed_ram_percent=safe_limits.max_ram_percent,
        allowed_gpu_percent=safe_limits.max_gpu_percent,
        current_cpu_usage_percent=snap.cpu_usage_percent,
        current_ram_usage_percent=snap.ram_usage_percent,
        cpu_single_thread_ops_per_sec=None,
        cpu_multi_thread_ops_per_sec=None,
        threads_used=0,
        memory_bandwidth_mb_s=None,
        gpu_benchmark_status=gpu_status,
        duration_ms=elapsed_ms,
        measurement_notes=notes,
        sandbox_summary={
            "isolationAvailable": sandbox_caps["isolationAvailable"],
            "recommendedBackend": sandbox_caps["recommendedBackend"],
        },
    )


def run_deep_benchmark(
    *,
    limits: ResourceLimits,
    explicit_consent_granted: bool,
    deep_benchmark_consent: bool,
    emergency: EmergencyStopController,
    duration_seconds: float = 2.0,
    hw: HardwareProfile | None = None,
    telemetry_sampler: Any = sample_system_telemetry,
) -> BenchmarkReport:
    """
    Level B: short, resource-capped hardware measurement.
    Requires explicit consent, respects the 90% ceiling, checks host headroom,
    and aborts immediately if EMERGENCY_STOP is armed.
    """
    if emergency.is_armed():
        raise PermissionError("Deep benchmark refused: local EMERGENCY_STOP is armed.")
    if not (explicit_consent_granted and deep_benchmark_consent):
        raise PermissionError(
            "Deep benchmark refused: explicit contributor consent and deep-benchmark confirmation are required."
        )

    safe_limits = limits.clamped()
    if (
        safe_limits.max_cpu_percent <= 0
        or safe_limits.max_ram_percent <= 0
        or safe_limits.max_cpu_percent > MAX_SAFE_RESOURCE_PERCENT
        or safe_limits.max_ram_percent > MAX_SAFE_RESOURCE_PERCENT
    ):
        raise ValueError("Resource limits must be > 0% and <= 90% before running a deep benchmark.")

    bounded_duration = max(0.5, min(10.0, float(duration_seconds)))
    profile = hw or collect_hardware_profile()
    pre_telemetry: SystemTelemetry = telemetry_sampler()
    if not safe_limits.can_accept_load(pre_telemetry.cpu_usage_percent, pre_telemetry.ram_usage_percent):
        raise RuntimeError(
            f"Deep benchmark refused: current host utilization (CPU {pre_telemetry.cpu_usage_percent}%, "
            f"RAM {pre_telemetry.ram_usage_percent}%) already exceeds contributor ceilings "
            f"({safe_limits.max_cpu_percent}% CPU / {safe_limits.max_ram_percent}% RAM)."
        )

    started = time.monotonic()
    threads_allowed = max(
        1,
        min(
            profile.cpu_threads_logical,
            math.floor(profile.cpu_threads_logical * (safe_limits.max_cpu_percent / 100.0)) or 1,
        ),
    )

    # Phase 1: Single-thread CPU throughput (bounded ~35% of duration budget)
    st_budget = min(bounded_duration * 0.35, 2.5)
    st_ops = 0
    st_start = time.monotonic()
    while (time.monotonic() - st_start) < st_budget:
        if emergency.is_armed():
            raise PermissionError("Deep benchmark aborted mid-run by EMERGENCY_STOP.")
        batch = 500
        _cpu_kernel_work(batch)
        st_ops += batch
    st_elapsed = max(0.001, time.monotonic() - st_start)
    st_ops_per_sec = round(st_ops / st_elapsed, 2)

    # Phase 2: Bounded multi-thread CPU throughput (threads_allowed capped by allowed_cpu_percent <= 90%)
    mt_budget = min(bounded_duration * 0.4, 3.0)
    mt_ops = 0
    mt_start = time.monotonic()
    with ThreadPoolExecutor(max_workers=threads_allowed) as pool:
        while (time.monotonic() - mt_start) < mt_budget:
            if emergency.is_armed():
                raise PermissionError("Deep benchmark aborted mid-run by EMERGENCY_STOP.")
            mid_snap: SystemTelemetry = telemetry_sampler()
            if mid_snap.ram_usage_percent >= safe_limits.max_ram_percent:
                raise RuntimeError("Deep benchmark halted: RAM usage reached contributor ceiling.")
            futures = [pool.submit(_cpu_kernel_work, 300) for _ in range(threads_allowed)]
            for fut in futures:
                fut.result()
            mt_ops += 300 * threads_allowed
    mt_elapsed = max(0.001, time.monotonic() - mt_start)
    mt_ops_per_sec = round(mt_ops / mt_elapsed, 2)

    # Phase 3: Safe RAM copy bandwidth probe (capped well under contributor RAM allowance, max 32 MB)
    max_allowed_ram_mb = int((profile.ram_total_mb * safe_limits.max_ram_percent) / 100)
    avail_ram_mb = profile.ram_available_mb if profile.ram_available_mb is not None else max_allowed_ram_mb
    buf_mb = max(2, min(32, max_allowed_ram_mb // 4, max(2, avail_ram_mb // 8)))
    buf_bytes = buf_mb * 1024 * 1024

    mem_bw_mb_s: float | None = None
    src_buf = None
    dst_buf = None
    try:
        if emergency.is_armed():
            raise PermissionError("Deep benchmark aborted mid-run by EMERGENCY_STOP.")
        src_buf = bytearray(b"E" * buf_bytes)
        dst_buf = bytearray(buf_bytes)
        t_mem0 = time.monotonic()
        repeats = 3
        for _ in range(repeats):
            if emergency.is_armed():
                raise PermissionError("Deep benchmark aborted mid-run by EMERGENCY_STOP.")
            dst_buf[:] = src_buf
        t_mem_elapsed = max(0.001, time.monotonic() - t_mem0)
        mem_bw_mb_s = round((buf_mb * repeats) / t_mem_elapsed, 2)
    finally:
        del src_buf
        del dst_buf

    post_telemetry: SystemTelemetry = telemetry_sampler()
    sandbox_caps = assess_sandbox_capabilities()
    total_ms = max(1, int((time.monotonic() - started) * 1000))

    gpu_status = (
        "gpu_detected_no_compute_probe_without_vendor_sdk"
        if profile.gpus
        else "no_gpu_detected"
    )

    notes = [
        f"Bounded deep benchmark executed with <= {safe_limits.max_cpu_percent}% CPU thread ratio ({threads_allowed}/{profile.cpu_threads_logical} threads) and {buf_mb} MB RAM buffer.",
        "GPU compute throughput is not fabricated without a real compute runtime.",
    ]

    return BenchmarkReport(
        protocol_version=BENCHMARK_PROTOCOL_VERSION,
        benchmark_level="deep_benchmark",
        collected_at=datetime.now(timezone.utc).isoformat(),
        explicit_consent_granted=True,
        emergency_stop_armed=emergency.is_armed(),
        os_family=profile.os_family,
        cpu_model=profile.cpu_model,
        cpu_architecture=profile.cpu_architecture,
        cpu_cores_physical=profile.cpu_cores_physical,
        cpu_threads_logical=profile.cpu_threads_logical,
        ram_total_mb=profile.ram_total_mb,
        ram_available_mb=profile.ram_available_mb,
        gpus=[g.to_dict() for g in profile.gpus],
        allowed_cpu_percent=safe_limits.max_cpu_percent,
        allowed_ram_percent=safe_limits.max_ram_percent,
        allowed_gpu_percent=safe_limits.max_gpu_percent,
        current_cpu_usage_percent=post_telemetry.cpu_usage_percent,
        current_ram_usage_percent=post_telemetry.ram_usage_percent,
        cpu_single_thread_ops_per_sec=st_ops_per_sec,
        cpu_multi_thread_ops_per_sec=mt_ops_per_sec,
        threads_used=threads_allowed,
        memory_bandwidth_mb_s=mem_bw_mb_s,
        gpu_benchmark_status=gpu_status,
        duration_ms=total_ms,
        measurement_notes=notes,
        sandbox_summary={
            "isolationAvailable": sandbox_caps["isolationAvailable"],
            "recommendedBackend": sandbox_caps["recommendedBackend"],
        },
    )
