-- ============================================================================
-- EN-TAS — Distributed Computing Network
-- Reference PostgreSQL Schema (Foundation 01)
-- Aligned 1:1 with services/api/app/models/entities.py and Alembic 0001.
-- Note: Runtime & Docker initialization use Alembic (python -m app.cli migrate)
-- as the single source of truth so alembic_version stays consistent.
-- Uses VARCHAR(36) UUID strings for seamless PostgreSQL & SQLite parity.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(36) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    email VARCHAR(255) NOT NULL UNIQUE,
    display_name VARCHAR(120) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'contributor'
        CHECK (role IN ('admin', 'operator', 'contributor', 'viewer')),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS devices (
    id VARCHAR(36) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    owner_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
    device_fingerprint VARCHAR(128) NOT NULL UNIQUE,
    hostname VARCHAR(255) NOT NULL,
    display_name VARCHAR(255) NOT NULL,
    os_family VARCHAR(32) NOT NULL CHECK (os_family IN ('linux', 'windows', 'macos', 'other')),
    os_version VARCHAR(128) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'offline'
        CHECK (status IN ('online', 'offline', 'paused', 'revoked')),
    permission_mode VARCHAR(32) NOT NULL DEFAULT 'diagnostic_only'
        CHECK (permission_mode IN ('diagnostic_only', 'connected_idle', 'suspended')),
    agent_version VARCHAR(32) NOT NULL DEFAULT '0.1.0',
    is_demo BOOLEAN NOT NULL DEFAULT FALSE,
    last_heartbeat_at TIMESTAMPTZ,
    uptime_seconds INTEGER NOT NULL DEFAULT 0 CHECK (uptime_seconds >= 0),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_devices_owner_id ON devices(owner_id);
CREATE INDEX IF NOT EXISTS ix_devices_status ON devices(status);

CREATE TABLE IF NOT EXISTS hardware_inventory (
    id VARCHAR(36) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    device_id VARCHAR(36) NOT NULL UNIQUE REFERENCES devices(id) ON DELETE CASCADE,
    cpu_model VARCHAR(255) NOT NULL,
    cpu_architecture VARCHAR(64) NOT NULL,
    cpu_cores_physical INTEGER CHECK (cpu_cores_physical IS NULL OR cpu_cores_physical > 0),
    cpu_threads_logical INTEGER NOT NULL CHECK (cpu_threads_logical > 0),
    ram_total_mb INTEGER NOT NULL CHECK (ram_total_mb > 0),
    ram_available_mb INTEGER CHECK (ram_available_mb IS NULL OR ram_available_mb >= 0),
    gpus_json JSONB NOT NULL DEFAULT '[]'::jsonb,
    allowed_cpu_percent INTEGER NOT NULL DEFAULT 50 CHECK (allowed_cpu_percent BETWEEN 0 AND 100),
    allowed_ram_percent INTEGER NOT NULL DEFAULT 50 CHECK (allowed_ram_percent BETWEEN 0 AND 100),
    allowed_gpu_percent INTEGER NOT NULL DEFAULT 50 CHECK (allowed_gpu_percent BETWEEN 0 AND 100),
    verified_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS agent_sessions (
    id VARCHAR(36) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    device_id VARCHAR(36) NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    token_hash VARCHAR(128) NOT NULL UNIQUE,
    token_prefix VARCHAR(16) NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    last_ip_hash VARCHAR(128),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_agent_sessions_device_id ON agent_sessions(device_id);

CREATE TABLE IF NOT EXISTS resource_metrics (
    id VARCHAR(36) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    device_id VARCHAR(36) NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    cpu_usage_percent NUMERIC(5, 2) NOT NULL CHECK (cpu_usage_percent BETWEEN 0 AND 100),
    ram_usage_percent NUMERIC(5, 2) NOT NULL CHECK (ram_usage_percent BETWEEN 0 AND 100),
    gpu_usage_percent NUMERIC(5, 2) CHECK (gpu_usage_percent IS NULL OR gpu_usage_percent BETWEEN 0 AND 100),
    temperature_celsius NUMERIC(5, 2),
    is_demo BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE INDEX IF NOT EXISTS ix_resource_metrics_device_recorded ON resource_metrics(device_id, recorded_at DESC);

CREATE TABLE IF NOT EXISTS tasks (
    id VARCHAR(36) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    task_code VARCHAR(64) NOT NULL UNIQUE,
    task_type VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'draft'
        CHECK (status IN ('draft', 'queued', 'assigned', 'cancelled', 'completed', 'failed')),
    assigned_device_id VARCHAR(36) REFERENCES devices(id) ON DELETE SET NULL,
    duration_seconds INTEGER CHECK (duration_seconds IS NULL OR duration_seconds >= 0),
    note TEXT NOT NULL DEFAULT '',
    is_demo BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_tasks_status ON tasks(status);

CREATE TABLE IF NOT EXISTS contributions (
    id VARCHAR(36) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    device_id VARCHAR(36) NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    period_start TIMESTAMPTZ NOT NULL,
    period_end TIMESTAMPTZ NOT NULL,
    uptime_minutes INTEGER NOT NULL DEFAULT 0 CHECK (uptime_minutes >= 0),
    authorized_cpu_percent INTEGER NOT NULL DEFAULT 50 CHECK (authorized_cpu_percent BETWEEN 0 AND 100),
    authorized_ram_percent INTEGER NOT NULL DEFAULT 50 CHECK (authorized_ram_percent BETWEEN 0 AND 100),
    authorized_gpu_percent INTEGER NOT NULL DEFAULT 50 CHECK (authorized_gpu_percent BETWEEN 0 AND 100),
    status VARCHAR(32) NOT NULL DEFAULT 'awaiting_phase_02',
    is_demo BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_contributions_device_id ON contributions(device_id);

CREATE TABLE IF NOT EXISTS wallet_ledger (
    id VARCHAR(36) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    user_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
    device_id VARCHAR(36) REFERENCES devices(id) ON DELETE SET NULL,
    entry_type VARCHAR(48) NOT NULL DEFAULT 'payout_disabled',
    amount_minor_units BIGINT NOT NULL DEFAULT 0,
    currency_code VARCHAR(12) NOT NULL DEFAULT 'NONE',
    is_real_financial_value BOOLEAN NOT NULL DEFAULT FALSE CHECK (is_real_financial_value = FALSE),
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id VARCHAR(36) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    actor_type VARCHAR(32) NOT NULL CHECK (actor_type IN ('system', 'user', 'agent')),
    actor_label VARCHAR(128) NOT NULL,
    action VARCHAR(128) NOT NULL,
    target_resource VARCHAR(255) NOT NULL,
    severity VARCHAR(24) NOT NULL DEFAULT 'info' CHECK (severity IN ('info', 'warning', 'security')),
    detail TEXT NOT NULL DEFAULT '',
    is_demo BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_audit_logs_created_at ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS network_settings (
    id VARCHAR(36) PRIMARY KEY,
    network_name VARCHAR(255) NOT NULL DEFAULT 'EN-TAS — Distributed Computing Network',
    slogan VARCHAR(255) NOT NULL DEFAULT 'La puissance du collectif.',
    heartbeat_interval_seconds INTEGER NOT NULL DEFAULT 30 CHECK (heartbeat_interval_seconds BETWEEN 15 AND 300),
    stale_device_timeout_seconds INTEGER NOT NULL DEFAULT 120 CHECK (stale_device_timeout_seconds BETWEEN 30 AND 600),
    require_explicit_consent BOOLEAN NOT NULL DEFAULT TRUE,
    default_max_cpu_percent INTEGER NOT NULL DEFAULT 50 CHECK (default_max_cpu_percent BETWEEN 10 AND 90),
    default_max_ram_percent INTEGER NOT NULL DEFAULT 50 CHECK (default_max_ram_percent BETWEEN 10 AND 90),
    default_max_gpu_percent INTEGER NOT NULL DEFAULT 50 CHECK (default_max_gpu_percent BETWEEN 0 AND 90),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS bootstrap_locks (
    id VARCHAR(36) PRIMARY KEY,
    admin_user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    bootstrapped_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS signing_keys (
    id VARCHAR(36) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    key_id VARCHAR(64) NOT NULL UNIQUE,
    algorithm VARCHAR(24) NOT NULL DEFAULT 'Ed25519' CHECK (algorithm = 'Ed25519'),
    public_key_b64 VARCHAR(128) NOT NULL,
    status VARCHAR(24) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'grace_rotated', 'revoked')),
    activated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    revocation_reason TEXT,
    created_by VARCHAR(128) NOT NULL DEFAULT 'system',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_signing_keys_status ON signing_keys(status);

CREATE TABLE IF NOT EXISTS signed_task_envelopes (
    id VARCHAR(36) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    task_id VARCHAR(64) NOT NULL UNIQUE,
    task_type VARCHAR(64) NOT NULL
        CHECK (task_type IN ('sandbox_demo_probe', 'hardware_verification_demo')),
    protocol_version VARCHAR(32) NOT NULL DEFAULT 'entas-ed25519-v1',
    key_id VARCHAR(64) NOT NULL REFERENCES signing_keys(key_id) ON DELETE RESTRICT,
    nonce VARCHAR(96) NOT NULL UNIQUE,
    payload_sha256 VARCHAR(64) NOT NULL,
    envelope_json JSONB NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    is_harmless_demo BOOLEAN NOT NULL DEFAULT TRUE CHECK (is_harmless_demo = TRUE),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_signed_task_envelopes_key_id ON signed_task_envelopes(key_id);

CREATE TABLE IF NOT EXISTS device_benchmarks (
    id VARCHAR(36) PRIMARY KEY DEFAULT gen_random_uuid()::text,
    device_id VARCHAR(36) NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    benchmark_level VARCHAR(32) NOT NULL CHECK (benchmark_level IN ('light_diagnostic', 'deep_benchmark')),
    explicit_consent_granted BOOLEAN NOT NULL DEFAULT FALSE,
    sandbox_backend VARCHAR(64),
    sandbox_available BOOLEAN NOT NULL DEFAULT FALSE,
    sandbox_isolated_verified BOOLEAN NOT NULL DEFAULT FALSE,
    cpu_single_thread_ops_per_sec NUMERIC(14, 2),
    cpu_multi_thread_ops_per_sec NUMERIC(14, 2),
    memory_bandwidth_mb_s NUMERIC(12, 2),
    ram_available_mb INTEGER,
    max_cpu_percent_used INTEGER NOT NULL DEFAULT 50 CHECK (max_cpu_percent_used BETWEEN 0 AND 90),
    max_ram_percent_used INTEGER NOT NULL DEFAULT 50 CHECK (max_ram_percent_used BETWEEN 0 AND 90),
    duration_ms INTEGER NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
    report_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ix_device_benchmarks_device_recorded ON device_benchmarks(device_id, recorded_at DESC);
