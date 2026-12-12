from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class UserRegisterRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    display_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    role: Literal["admin", "operator", "contributor", "viewer"] = "contributor"


class AdminBootstrapRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    display_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=12, max_length=128)
    bootstrap_token: str | None = Field(default=None, min_length=16, max_length=256)


class AdminCreateUserRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    display_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    role: Literal["operator", "contributor", "viewer"] = "operator"


class BootstrapStatusResponse(BaseModel):
    admin_bootstrapped: bool
    http_bootstrap_configured: bool


class UserLoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=8, max_length=128)


class UserProfileResponse(BaseModel):
    id: str
    email: str
    display_name: str
    role: str
    is_active: bool
    created_at: datetime


class AuthTokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    user: UserProfileResponse


class GpuInfoSchema(BaseModel):
    index: int = Field(ge=0)
    name: str = Field(min_length=1, max_length=255)
    vendor: str = Field(min_length=1, max_length=64)
    vram_mb: int | None = Field(default=None, ge=0)
    driver_version: str | None = Field(default=None, max_length=64)
    verified: bool = True


class HardwarePayload(BaseModel):
    cpu_model: str = Field(min_length=1, max_length=255)
    cpu_architecture: str = Field(min_length=1, max_length=64)
    cpu_cores_physical: int | None = Field(default=None, ge=1)
    cpu_threads_logical: int = Field(ge=1)
    ram_total_mb: int = Field(ge=1)
    ram_available_mb: int | None = Field(default=None, ge=0)
    gpus: list[GpuInfoSchema] = Field(default_factory=list)
    allowed_cpu_percent: int = Field(default=50, ge=0, le=100)
    allowed_ram_percent: int = Field(default=50, ge=0, le=100)
    allowed_gpu_percent: int = Field(default=50, ge=0, le=100)


class DeviceRegisterRequest(BaseModel):
    device_fingerprint: str = Field(min_length=8, max_length=128)
    hostname: str = Field(min_length=1, max_length=255)
    display_name: str | None = Field(default=None, max_length=255)
    os_family: Literal["linux", "windows", "macos", "other"]
    os_version: str = Field(min_length=1, max_length=128)
    agent_version: str = Field(default="0.1.0", min_length=1, max_length=32)
    explicit_consent_granted: bool
    hardware: HardwarePayload


class DeviceRegisterResponse(BaseModel):
    device_id: str
    session_id: str
    agent_token: str
    token_prefix: str
    permission_mode: str
    notice: str


class AgentHeartbeatRequest(BaseModel):
    device_id: str
    cpu_usage_percent: float = Field(ge=0, le=100)
    ram_usage_percent: float = Field(ge=0, le=100)
    gpu_usage_percent: float | None = Field(default=None, ge=0, le=100)
    temperature_celsius: float | None = Field(default=None, ge=-40, le=150)
    uptime_seconds: int = Field(ge=0)
    permission_mode: Literal["diagnostic_only", "connected_idle", "suspended"] = "connected_idle"


class AgentHeartbeatResponse(BaseModel):
    acknowledged: bool
    device_id: str
    status: str
    server_time: datetime
    assigned_task_id: None = None
    foundation_notice: str


class DeviceSummary(BaseModel):
    id: str
    device_fingerprint: str
    hostname: str
    display_name: str
    os_family: str
    os_version: str
    status: str
    permission_mode: str
    agent_version: str
    is_demo: bool
    last_heartbeat_at: datetime | None
    uptime_seconds: int


class NetworkSettingsUpdateRequest(BaseModel):
    heartbeatIntervalSeconds: int | None = Field(default=None, ge=15, le=300)
    staleDeviceTimeoutSeconds: int | None = Field(default=None, ge=30, le=600)
    requireExplicitConsent: bool | None = None
    defaultMaxCpuPercent: int | None = Field(default=None, ge=10, le=90)
    defaultMaxRamPercent: int | None = Field(default=None, ge=10, le=90)
    defaultMaxGpuPercent: int | None = Field(default=None, ge=0, le=90)


class OverviewResponse(BaseModel):
    registered_devices: int
    connected_devices: int
    offline_devices: int
    total_cpu_threads: int
    total_ram_gb: float
    detected_gpus: int
    total_vram_gb: float
    network_state: Literal["foundation_standby", "degraded", "local_only"]
    demo_mode_active: bool
    foundation_phase: str = "Foundation 01"


# --- Foundation 02 Security, Sandbox & Benchmark Contracts ---


class TrustKeyRotateRequest(BaseModel):
    retire_previous_as: Literal["grace_rotated", "revoked"] = "grace_rotated"


class TrustKeyRevokeRequest(BaseModel):
    reason: str = Field(default="Revoked by administrator", min_length=3, max_length=255)


class DemoEnvelopeSignRequest(BaseModel):
    task_type: Literal["sandbox_demo_probe", "hardware_verification_demo"] = "sandbox_demo_probe"
    ttl_seconds: int = Field(default=300, ge=10, le=3600)
    payload: dict[str, object] = Field(default_factory=lambda: {"probe": "foundation_02_harmless_demo"})


class AgentBenchmarkSubmitRequest(BaseModel):
    device_id: str
    benchmark_level: Literal["light_diagnostic", "deep_benchmark"]
    explicit_consent_granted: bool
    sandbox_backend: str | None = Field(default=None, max_length=64)
    sandbox_available: bool = False
    sandbox_isolated_verified: bool = False
    cpu_single_thread_ops_per_sec: float | None = Field(default=None, ge=0)
    cpu_multi_thread_ops_per_sec: float | None = Field(default=None, ge=0)
    memory_bandwidth_mb_s: float | None = Field(default=None, ge=0)
    ram_available_mb: int | None = Field(default=None, ge=0)
    max_cpu_percent_used: int = Field(default=50, ge=0, le=90)
    max_ram_percent_used: int = Field(default=50, ge=0, le=90)
    duration_ms: int = Field(default=0, ge=0)
    report_json: dict[str, object] = Field(default_factory=dict)

