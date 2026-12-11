from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ResourceLimits:
    max_cpu_percent: int = 50
    max_ram_percent: int = 50
    max_gpu_percent: int = 50

    def clamped(self) -> "ResourceLimits":
        return ResourceLimits(
            max_cpu_percent=max(0, min(90, int(self.max_cpu_percent))),
            max_ram_percent=max(0, min(90, int(self.max_ram_percent))),
            max_gpu_percent=max(0, min(90, int(self.max_gpu_percent))),
        )

    def can_accept_load(self, current_cpu_percent: float, current_ram_percent: float) -> bool:
        safe = self.clamped()
        return current_cpu_percent < safe.max_cpu_percent and current_ram_percent < safe.max_ram_percent
