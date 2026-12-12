"""Foundation 02 security tables: Ed25519 trust keys, signed demo envelopes, device benchmarks.

Revision ID: 0002_foundation_02_security
Revises: 0001_initial_schema
Create Date: 2026-12-12
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0002_foundation_02_security"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "signing_keys",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("key_id", sa.String(length=64), nullable=False, unique=True),
        sa.Column("algorithm", sa.String(length=24), nullable=False, server_default="Ed25519"),
        sa.Column("public_key_b64", sa.String(length=128), nullable=False),
        sa.Column("status", sa.String(length=24), nullable=False, server_default="active"),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revocation_reason", sa.Text(), nullable=True),
        sa.Column("created_by", sa.String(length=128), nullable=False, server_default="system"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("algorithm = 'Ed25519'", name="ck_signing_keys_algorithm"),
        sa.CheckConstraint("status IN ('active', 'grace_rotated', 'revoked')", name="ck_signing_keys_status"),
    )
    op.create_index("ix_signing_keys_status", "signing_keys", ["status"])

    op.create_table(
        "signed_task_envelopes",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("task_id", sa.String(length=64), nullable=False, unique=True),
        sa.Column("task_type", sa.String(length=64), nullable=False),
        sa.Column("protocol_version", sa.String(length=32), nullable=False, server_default="entas-ed25519-v1"),
        sa.Column(
            "key_id",
            sa.String(length=64),
            sa.ForeignKey("signing_keys.key_id", ondelete="RESTRICT"),
            nullable=False,
        ),
        sa.Column("nonce", sa.String(length=96), nullable=False, unique=True),
        sa.Column("payload_sha256", sa.String(length=64), nullable=False),
        sa.Column("envelope_json", sa.JSON(), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_harmless_demo", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "task_type IN ('sandbox_demo_probe', 'hardware_verification_demo')",
            name="ck_signed_envelopes_task_type_f02",
        ),
        sa.CheckConstraint("is_harmless_demo = TRUE", name="ck_signed_envelopes_demo_only_f02"),
    )
    op.create_index("ix_signed_task_envelopes_key_id", "signed_task_envelopes", ["key_id"])

    op.create_table(
        "device_benchmarks",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "device_id",
            sa.String(length=36),
            sa.ForeignKey("devices.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("benchmark_level", sa.String(length=32), nullable=False),
        sa.Column("explicit_consent_granted", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("sandbox_backend", sa.String(length=64), nullable=True),
        sa.Column("sandbox_available", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("sandbox_isolated_verified", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("cpu_single_thread_ops_per_sec", sa.Numeric(14, 2), nullable=True),
        sa.Column("cpu_multi_thread_ops_per_sec", sa.Numeric(14, 2), nullable=True),
        sa.Column("memory_bandwidth_mb_s", sa.Numeric(12, 2), nullable=True),
        sa.Column("ram_available_mb", sa.Integer(), nullable=True),
        sa.Column("max_cpu_percent_used", sa.Integer(), nullable=False, server_default="50"),
        sa.Column("max_ram_percent_used", sa.Integer(), nullable=False, server_default="50"),
        sa.Column("duration_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("report_json", sa.JSON(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "benchmark_level IN ('light_diagnostic', 'deep_benchmark')",
            name="ck_device_benchmarks_level",
        ),
        sa.CheckConstraint("max_cpu_percent_used BETWEEN 0 AND 90", name="ck_device_benchmarks_cpu_cap"),
        sa.CheckConstraint("max_ram_percent_used BETWEEN 0 AND 90", name="ck_device_benchmarks_ram_cap"),
        sa.CheckConstraint("duration_ms >= 0", name="ck_device_benchmarks_duration"),
    )
    op.create_index("ix_device_benchmarks_device_recorded", "device_benchmarks", ["device_id", "recorded_at"])


def downgrade() -> None:
    op.drop_index("ix_device_benchmarks_device_recorded", table_name="device_benchmarks")
    op.drop_table("device_benchmarks")
    op.drop_index("ix_signed_task_envelopes_key_id", table_name="signed_task_envelopes")
    op.drop_table("signed_task_envelopes")
    op.drop_index("ix_signing_keys_status", table_name="signing_keys")
    op.drop_table("signing_keys")
