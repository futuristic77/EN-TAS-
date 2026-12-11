"""Shared protocol constants for EN-TAS desktop agents (Foundation 01)."""

AGENT_PROTOCOL_VERSION = "0.1.0"
MIN_HEARTBEAT_INTERVAL_SECONDS = 15
DEFAULT_HEARTBEAT_INTERVAL_SECONDS = 30
ALLOWED_PERMISSION_MODES = ("diagnostic_only", "connected_idle", "suspended")
PRIVACY_GUARANTEES = (
    "Never reads personal user files or browser data.",
    "Never downloads or executes arbitrary remote code.",
    "Requires explicit local contributor consent before network registration.",
    "Enforces configurable CPU/RAM/GPU percentage ceilings and immediate emergency stop.",
)
