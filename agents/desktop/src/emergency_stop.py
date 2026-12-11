from __future__ import annotations

from pathlib import Path


class EmergencyStopController:
    """
    Local hardware kill-switch.
    When armed, the agent immediately refuses remote registration or heartbeats.
    """

    def __init__(self, config_dir: Path) -> None:
        self.flag_path = config_dir / "EMERGENCY_STOP"

    def is_armed(self) -> bool:
        return self.flag_path.exists()

    def arm(self, reason: str = "Manual contributor emergency stop") -> None:
        self.flag_path.parent.mkdir(parents=True, exist_ok=True)
        self.flag_path.write_text(f"{reason}\n", encoding="utf-8")

    def clear(self) -> None:
        if self.flag_path.exists():
            self.flag_path.unlink()
