"""Shared protocol constants for EN-TAS desktop agents and backend (Foundation 01 + 02)."""

AGENT_PROTOCOL_VERSION = "0.2.0"
MIN_HEARTBEAT_INTERVAL_SECONDS = 15
DEFAULT_HEARTBEAT_INTERVAL_SECONDS = 30
ALLOWED_PERMISSION_MODES = ("diagnostic_only", "connected_idle", "suspended")

# Foundation 02: Isolation, cryptography, and benchmarking invariants
DISPATCH_ENABLED = False
PAYOUTS_ENABLED = False
MAX_SAFE_RESOURCE_PERCENT = 90

CRYPTO_PROTOCOL_VERSION = "entas-ed25519-v1"
SANDBOX_PROTOCOL_VERSION = "entas-sandbox-v1"
BENCHMARK_PROTOCOL_VERSION = "entas-bench-v1"

ALLOWED_SANDBOX_DEMO_TASK_TYPES = (
    "sandbox_demo_probe",
    "hardware_verification_demo",
)

PRIVACY_GUARANTEES = (
    "Never reads personal user files or browser data.",
    "Never downloads or executes arbitrary remote code.",
    "Requires explicit local contributor consent before network registration or deep benchmarks.",
    "Enforces configurable CPU/RAM/GPU percentage ceilings (max 90%) and immediate emergency stop.",
    "Refuses task or demo execution when verified sandbox isolation runtime is unavailable (zero host bypass).",
)
