"""Initial EN-TAS Foundation 01 database schema.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-11
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("email", sa.String(length=255), nullable=False, unique=True),
        sa.Column("display_name", sa.String(length=120), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False, server_default="contributor"),
        sa.Column("is_active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("role IN ('admin', 'operator', 'contributor', 'viewer')", name="ck_users_role"),
    )

    op.create_table(
        "devices",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("owner_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("device_fingerprint", sa.String(length=128), nullable=False, unique=True),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("display_name", sa.String(length=255), nullable=False),
        sa.Column("os_family", sa.String(length=32), nullable=False),
        sa.Column("os_version", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="offline"),
        sa.Column("permission_mode", sa.String(length=32), nullable=False, server_default="diagnostic_only"),
        sa.Column("agent_version", sa.String(length=32), nullable=False, server_default="0.1.0"),
        sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("last_heartbeat_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("uptime_seconds", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("os_family IN ('linux', 'windows', 'macos', 'other')", name="ck_devices_os_family"),
        sa.CheckConstraint("status IN ('online', 'offline', 'paused', 'revoked')", name="ck_devices_status"),
        sa.CheckConstraint(
            "permission_mode IN ('diagnostic_only', 'connected_idle', 'suspended')",
            name="ck_devices_permission_mode",
        ),
        sa.CheckConstraint("uptime_seconds >= 0", name="ck_devices_uptime_non_negative"),
    )
    op.create_index("ix_devices_owner_id", "devices", ["owner_id"])
    op.create_index("ix_devices_status", "devices", ["status"])

    op.create_table(
        "hardware_inventory",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("device_id", sa.String(length=36), sa.ForeignKey("devices.id", ondelete="CASCADE"), nullable=False, unique=True),
        sa.Column("cpu_model", sa.String(length=255), nullable=False),
        sa.Column("cpu_architecture", sa.String(length=64), nullable=False),
        sa.Column("cpu_cores_physical", sa.Integer(), nullable=True),
        sa.Column("cpu_threads_logical", sa.Integer(), nullable=False),
        sa.Column("ram_total_mb", sa.Integer(), nullable=False),
        sa.Column("ram_available_mb", sa.Integer(), nullable=True),
        sa.Column("gpus_json", sa.JSON(), nullable=False),
        sa.Column("allowed_cpu_percent", sa.Integer(), nullable=False, server_default="50"),
        sa.Column("allowed_ram_percent", sa.Integer(), nullable=False, server_default="50"),
        sa.Column("allowed_gpu_percent", sa.Integer(), nullable=False, server_default="50"),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("cpu_threads_logical > 0", name="ck_hw_threads_positive"),
        sa.CheckConstraint("ram_total_mb > 0", name="ck_hw_ram_positive"),
        sa.CheckConstraint("allowed_cpu_percent BETWEEN 0 AND 100", name="ck_hw_allowed_cpu_pct"),
        sa.CheckConstraint("allowed_ram_percent BETWEEN 0 AND 100", name="ck_hw_allowed_ram_pct"),
        sa.CheckConstraint("allowed_gpu_percent BETWEEN 0 AND 100", name="ck_hw_allowed_gpu_pct"),
    )

    op.create_table(
        "agent_sessions",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("device_id", sa.String(length=36), sa.ForeignKey("devices.id", ondelete="CASCADE"), nullable=False),
        sa.Column("token_hash", sa.String(length=128), nullable=False, unique=True),
        sa.Column("token_prefix", sa.String(length=16), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_ip_hash", sa.String(length=128), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_agent_sessions_device_id", "agent_sessions", ["device_id"])

    op.create_table(
        "resource_metrics",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("device_id", sa.String(length=36), sa.ForeignKey("devices.id", ondelete="CASCADE"), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("cpu_usage_percent", sa.Numeric(5, 2), nullable=False),
        sa.Column("ram_usage_percent", sa.Numeric(5, 2), nullable=False),
        sa.Column("gpu_usage_percent", sa.Numeric(5, 2), nullable=True),
        sa.Column("temperature_celsius", sa.Numeric(5, 2), nullable=True),
        sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.CheckConstraint("cpu_usage_percent BETWEEN 0 AND 100", name="ck_metrics_cpu_range"),
        sa.CheckConstraint("ram_usage_percent BETWEEN 0 AND 100", name="ck_metrics_ram_range"),
    )
    op.create_index("ix_resource_metrics_device_recorded", "resource_metrics", ["device_id", "recorded_at"])

    op.create_table(
        "tasks",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("task_code", sa.String(length=64), nullable=False, unique=True),
        sa.Column("task_type", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="draft"),
        sa.Column("assigned_device_id", sa.String(length=36), sa.ForeignKey("devices.id", ondelete="SET NULL"), nullable=True),
        sa.Column("duration_seconds", sa.Integer(), nullable=True),
        sa.Column("note", sa.Text(), nullable=False, server_default=""),
        sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "status IN ('draft', 'queued', 'assigned', 'cancelled', 'completed', 'failed')",
            name="ck_tasks_status",
        ),
    )
    op.create_index("ix_tasks_status", "tasks", ["status"])

    op.create_table(
        "contributions",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("device_id", sa.String(length=36), sa.ForeignKey("devices.id", ondelete="CASCADE"), nullable=False),
        sa.Column("period_start", sa.DateTime(timezone=True), nullable=False),
        sa.Column("period_end", sa.DateTime(timezone=True), nullable=False),
        sa.Column("uptime_minutes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("authorized_cpu_percent", sa.Integer(), nullable=False, server_default="50"),
        sa.Column("authorized_ram_percent", sa.Integer(), nullable=False, server_default="50"),
        sa.Column("authorized_gpu_percent", sa.Integer(), nullable=False, server_default="50"),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="awaiting_phase_02"),
        sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("uptime_minutes >= 0", name="ck_contributions_uptime"),
    )
    op.create_index("ix_contributions_device_id", "contributions", ["device_id"])

    op.create_table(
        "wallet_ledger",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("device_id", sa.String(length=36), sa.ForeignKey("devices.id", ondelete="SET NULL"), nullable=True),
        sa.Column("entry_type", sa.String(length=48), nullable=False, server_default="payout_disabled"),
        sa.Column("amount_minor_units", sa.BigInteger(), nullable=False, server_default="0"),
        sa.Column("currency_code", sa.String(length=12), nullable=False, server_default="NONE"),
        sa.Column("is_real_financial_value", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("is_real_financial_value = FALSE", name="ck_wallet_ledger_no_real_payouts_f01"),
    )

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("actor_type", sa.String(length=32), nullable=False),
        sa.Column("actor_label", sa.String(length=128), nullable=False),
        sa.Column("action", sa.String(length=128), nullable=False),
        sa.Column("target_resource", sa.String(length=255), nullable=False),
        sa.Column("severity", sa.String(length=24), nullable=False, server_default="info"),
        sa.Column("detail", sa.Text(), nullable=False, server_default=""),
        sa.Column("is_demo", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("actor_type IN ('system', 'user', 'agent')", name="ck_audit_actor_type"),
        sa.CheckConstraint("severity IN ('info', 'warning', 'security')", name="ck_audit_severity"),
    )
    op.create_index("ix_audit_logs_created_at", "audit_logs", ["created_at"])

    op.create_table(
        "network_settings",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("network_name", sa.String(length=255), nullable=False),
        sa.Column("slogan", sa.String(length=255), nullable=False),
        sa.Column("heartbeat_interval_seconds", sa.Integer(), nullable=False, server_default="30"),
        sa.Column("stale_device_timeout_seconds", sa.Integer(), nullable=False, server_default="120"),
        sa.Column("require_explicit_consent", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("default_max_cpu_percent", sa.Integer(), nullable=False, server_default="50"),
        sa.Column("default_max_ram_percent", sa.Integer(), nullable=False, server_default="50"),
        sa.Column("default_max_gpu_percent", sa.Integer(), nullable=False, server_default="50"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("heartbeat_interval_seconds BETWEEN 15 AND 300", name="ck_settings_hb_interval"),
        sa.CheckConstraint("stale_device_timeout_seconds BETWEEN 30 AND 600", name="ck_settings_stale_timeout"),
        sa.CheckConstraint("default_max_cpu_percent BETWEEN 10 AND 90", name="ck_settings_max_cpu"),
        sa.CheckConstraint("default_max_ram_percent BETWEEN 10 AND 90", name="ck_settings_max_ram"),
        sa.CheckConstraint("default_max_gpu_percent BETWEEN 0 AND 90", name="ck_settings_max_gpu"),
    )

    op.create_table(
        "bootstrap_locks",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("admin_user_id", sa.String(length=36), sa.ForeignKey("users.id", ondelete="RESTRICT"), nullable=False),
        sa.Column("bootstrapped_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("bootstrap_locks")
    op.drop_table("network_settings")
    op.drop_table("audit_logs")
    op.drop_table("wallet_ledger")
    op.drop_table("contributions")
    op.drop_table("tasks")
    op.drop_table("resource_metrics")
    op.drop_table("agent_sessions")
    op.drop_table("hardware_inventory")
    op.drop_table("devices")
    op.drop_table("users")
