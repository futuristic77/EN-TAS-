from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    Numeric,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_uuid() -> str:
    return str(uuid.uuid4())


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="contributor")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    devices: Mapped[list["Device"]] = relationship(back_populates="owner")

    __table_args__ = (
        CheckConstraint("role IN ('admin', 'operator', 'contributor', 'viewer')", name="ck_users_role"),
    )


class Device(Base):
    __tablename__ = "devices"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    owner_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    device_fingerprint: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    os_family: Mapped[str] = mapped_column(String(32), nullable=False)
    os_version: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="offline")
    permission_mode: Mapped[str] = mapped_column(String(32), nullable=False, default="diagnostic_only")
    agent_version: Mapped[str] = mapped_column(String(32), nullable=False, default="0.1.0")
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    last_heartbeat_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    uptime_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    owner: Mapped[User | None] = relationship(back_populates="devices")
    hardware: Mapped["HardwareInventory | None"] = relationship(
        back_populates="device", uselist=False, cascade="all, delete-orphan"
    )
    sessions: Mapped[list["AgentSession"]] = relationship(back_populates="device", cascade="all, delete-orphan")
    metrics: Mapped[list["ResourceMetric"]] = relationship(back_populates="device", cascade="all, delete-orphan")
    contributions: Mapped[list["Contribution"]] = relationship(back_populates="device", cascade="all, delete-orphan")

    __table_args__ = (
        CheckConstraint("os_family IN ('linux', 'windows', 'macos', 'other')", name="ck_devices_os_family"),
        CheckConstraint("status IN ('online', 'offline', 'paused', 'revoked')", name="ck_devices_status"),
        CheckConstraint(
            "permission_mode IN ('diagnostic_only', 'connected_idle', 'suspended')",
            name="ck_devices_permission_mode",
        ),
        CheckConstraint("uptime_seconds >= 0", name="ck_devices_uptime_non_negative"),
        Index("ix_devices_owner_id", "owner_id"),
        Index("ix_devices_status", "status"),
    )


class HardwareInventory(Base):
    __tablename__ = "hardware_inventory"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    device_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("devices.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    cpu_model: Mapped[str] = mapped_column(String(255), nullable=False)
    cpu_architecture: Mapped[str] = mapped_column(String(64), nullable=False)
    cpu_cores_physical: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cpu_threads_logical: Mapped[int] = mapped_column(Integer, nullable=False)
    ram_total_mb: Mapped[int] = mapped_column(Integer, nullable=False)
    ram_available_mb: Mapped[int | None] = mapped_column(Integer, nullable=True)
    gpus_json: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    allowed_cpu_percent: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    allowed_ram_percent: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    allowed_gpu_percent: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    verified_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    device: Mapped[Device] = relationship(back_populates="hardware")

    __table_args__ = (
        CheckConstraint("cpu_threads_logical > 0", name="ck_hw_threads_positive"),
        CheckConstraint("ram_total_mb > 0", name="ck_hw_ram_positive"),
        CheckConstraint("allowed_cpu_percent BETWEEN 0 AND 100", name="ck_hw_allowed_cpu_pct"),
        CheckConstraint("allowed_ram_percent BETWEEN 0 AND 100", name="ck_hw_allowed_ram_pct"),
        CheckConstraint("allowed_gpu_percent BETWEEN 0 AND 100", name="ck_hw_allowed_gpu_pct"),
    )


class AgentSession(Base):
    __tablename__ = "agent_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    device_id: Mapped[str] = mapped_column(String(36), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    token_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_ip_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    device: Mapped[Device] = relationship(back_populates="sessions")

    __table_args__ = (Index("ix_agent_sessions_device_id", "device_id"),)


class ResourceMetric(Base):
    __tablename__ = "resource_metrics"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    device_id: Mapped[str] = mapped_column(String(36), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    cpu_usage_percent: Mapped[float] = mapped_column(Numeric(5, 2), nullable=False)
    ram_usage_percent: Mapped[float] = mapped_column(Numeric(5, 2), nullable=False)
    gpu_usage_percent: Mapped[float | None] = mapped_column(Numeric(5, 2), nullable=True)
    temperature_celsius: Mapped[float | None] = mapped_column(Numeric(5, 2), nullable=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    device: Mapped[Device] = relationship(back_populates="metrics")

    __table_args__ = (
        CheckConstraint("cpu_usage_percent BETWEEN 0 AND 100", name="ck_metrics_cpu_range"),
        CheckConstraint("ram_usage_percent BETWEEN 0 AND 100", name="ck_metrics_ram_range"),
        Index("ix_resource_metrics_device_recorded", "device_id", "recorded_at"),
    )


class Task(Base):
    __tablename__ = "tasks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    task_code: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    task_type: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="draft")
    assigned_device_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True
    )
    duration_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    __table_args__ = (
        CheckConstraint(
            "status IN ('draft', 'queued', 'assigned', 'cancelled', 'completed', 'failed')",
            name="ck_tasks_status",
        ),
        Index("ix_tasks_status", "status"),
    )


class Contribution(Base):
    __tablename__ = "contributions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    device_id: Mapped[str] = mapped_column(String(36), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False)
    period_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    period_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    uptime_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    authorized_cpu_percent: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    authorized_ram_percent: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    authorized_gpu_percent: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="awaiting_phase_02")
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    device: Mapped[Device] = relationship(back_populates="contributions")

    __table_args__ = (
        CheckConstraint("uptime_minutes >= 0", name="ck_contributions_uptime"),
        Index("ix_contributions_device_id", "device_id"),
    )


class WalletLedger(Base):
    __tablename__ = "wallet_ledger"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    user_id: Mapped[str | None] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    device_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("devices.id", ondelete="SET NULL"), nullable=True
    )
    entry_type: Mapped[str] = mapped_column(String(48), nullable=False, default="payout_disabled")
    amount_minor_units: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    currency_code: Mapped[str] = mapped_column(String(12), nullable=False, default="NONE")
    is_real_financial_value: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (
        CheckConstraint("is_real_financial_value = FALSE", name="ck_wallet_ledger_no_real_payouts_f01"),
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    actor_label: Mapped[str] = mapped_column(String(128), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    target_resource: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, default="info")
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (
        CheckConstraint("actor_type IN ('system', 'user', 'agent')", name="ck_audit_actor_type"),
        CheckConstraint("severity IN ('info', 'warning', 'security')", name="ck_audit_severity"),
        Index("ix_audit_logs_created_at", "created_at"),
    )


class NetworkSetting(Base):
    __tablename__ = "network_settings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default="default")
    network_name: Mapped[str] = mapped_column(
        String(255), nullable=False, default="EN-TAS — Distributed Computing Network"
    )
    slogan: Mapped[str] = mapped_column(String(255), nullable=False, default="La puissance du collectif.")
    heartbeat_interval_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=30)
    stale_device_timeout_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=120)
    require_explicit_consent: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    default_max_cpu_percent: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    default_max_ram_percent: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    default_max_gpu_percent: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    __table_args__ = (
        CheckConstraint("heartbeat_interval_seconds BETWEEN 15 AND 300", name="ck_settings_hb_interval"),
        CheckConstraint("stale_device_timeout_seconds BETWEEN 30 AND 600", name="ck_settings_stale_timeout"),
        CheckConstraint("default_max_cpu_percent BETWEEN 10 AND 90", name="ck_settings_max_cpu"),
        CheckConstraint("default_max_ram_percent BETWEEN 10 AND 90", name="ck_settings_max_ram"),
        CheckConstraint("default_max_gpu_percent BETWEEN 0 AND 90", name="ck_settings_max_gpu"),
    )


class BootstrapLock(Base):
    __tablename__ = "bootstrap_locks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default="primary_admin")
    admin_user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    bootstrapped_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class SigningKey(Base):
    """Public Ed25519 trust registry (private keys are NEVER stored in this table)."""

    __tablename__ = "signing_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    key_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    algorithm: Mapped[str] = mapped_column(String(24), nullable=False, default="Ed25519")
    public_key_b64: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active")
    activated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revocation_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(String(128), nullable=False, default="system")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (
        CheckConstraint("algorithm = 'Ed25519'", name="ck_signing_keys_algorithm"),
        CheckConstraint("status IN ('active', 'grace_rotated', 'revoked')", name="ck_signing_keys_status"),
        Index("ix_signing_keys_status", "status"),
    )


class SignedTaskEnvelopeRecord(Base):
    """Audited Foundation 02 harmless demo envelopes signed with Ed25519."""

    __tablename__ = "signed_task_envelopes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    task_id: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    task_type: Mapped[str] = mapped_column(String(64), nullable=False)
    protocol_version: Mapped[str] = mapped_column(String(32), nullable=False, default="entas-ed25519-v1")
    key_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("signing_keys.key_id", ondelete="RESTRICT"), nullable=False
    )
    nonce: Mapped[str] = mapped_column(String(96), unique=True, nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    envelope_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    is_harmless_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (
        CheckConstraint(
            "task_type IN ('sandbox_demo_probe', 'hardware_verification_demo')",
            name="ck_signed_envelopes_task_type_f02",
        ),
        CheckConstraint("is_harmless_demo = TRUE", name="ck_signed_envelopes_demo_only_f02"),
        Index("ix_signed_task_envelopes_key_id", "key_id"),
    )


class DeviceBenchmark(Base):
    """Non-intrusive Level A/B hardware benchmark and sandbox capability records."""

    __tablename__ = "device_benchmarks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=new_uuid)
    device_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("devices.id", ondelete="CASCADE"), nullable=False
    )
    benchmark_level: Mapped[str] = mapped_column(String(32), nullable=False)
    explicit_consent_granted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    sandbox_backend: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sandbox_available: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    sandbox_isolated_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    cpu_single_thread_ops_per_sec: Mapped[float | None] = mapped_column(Numeric(14, 2), nullable=True)
    cpu_multi_thread_ops_per_sec: Mapped[float | None] = mapped_column(Numeric(14, 2), nullable=True)
    memory_bandwidth_mb_s: Mapped[float | None] = mapped_column(Numeric(12, 2), nullable=True)
    ram_available_mb: Mapped[int | None] = mapped_column(Integer, nullable=True)
    max_cpu_percent_used: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    max_ram_percent_used: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    report_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    recorded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (
        CheckConstraint(
            "benchmark_level IN ('light_diagnostic', 'deep_benchmark')",
            name="ck_device_benchmarks_level",
        ),
        CheckConstraint("max_cpu_percent_used BETWEEN 0 AND 90", name="ck_device_benchmarks_cpu_cap"),
        CheckConstraint("max_ram_percent_used BETWEEN 0 AND 90", name="ck_device_benchmarks_ram_cap"),
        CheckConstraint("duration_ms >= 0", name="ck_device_benchmarks_duration"),
        Index("ix_device_benchmarks_device_recorded", "device_id", "recorded_at"),
    )

