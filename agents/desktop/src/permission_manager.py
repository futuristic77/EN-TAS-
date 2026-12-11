from __future__ import annotations

from dataclasses import dataclass

try:
    from .agents_shared_guard import ALLOWED_MODES
except ImportError:
    from agents_shared_guard import ALLOWED_MODES


@dataclass(frozen=True)
class PermissionState:
    explicit_consent_granted: bool
    mode: str = "diagnostic_only"

    def validate(self) -> None:
        if self.mode not in ALLOWED_MODES:
            raise ValueError(f"Unsupported permission mode: {self.mode}")

    def allow_network_communication(self, emergency_stop_armed: bool) -> bool:
        self.validate()
        if emergency_stop_armed:
            return False
        if not self.explicit_consent_granted:
            return False
        return self.mode == "connected_idle"
