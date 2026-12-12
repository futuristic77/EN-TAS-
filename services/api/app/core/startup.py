from __future__ import annotations

from pathlib import Path
import time

from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError


API_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ALEMBIC_INI = API_ROOT / "alembic.ini"

FOUNDATION_01_TABLES = frozenset(
    {
        "users",
        "devices",
        "hardware_inventory",
        "agent_sessions",
        "resource_metrics",
        "tasks",
        "contributions",
        "wallet_ledger",
        "audit_logs",
        "network_settings",
        "bootstrap_locks",
    }
)

FOUNDATION_02_TABLES = frozenset(
    {
        "signing_keys",
        "signed_task_envelopes",
        "device_benchmarks",
    }
)

REQUIRED_TABLES = FOUNDATION_01_TABLES | FOUNDATION_02_TABLES


def wait_for_database(
    database_url: str,
    *,
    timeout_seconds: float = 30.0,
    poll_interval: float = 1.0,
) -> None:
    """Wait until the configured database accepts connections."""
    deadline = time.monotonic() + max(0.1, timeout_seconds)
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    probe_engine = create_engine(database_url, connect_args=connect_args, future=True, pool_pre_ping=True)
    last_error: Exception | None = None

    try:
        while True:
            try:
                with probe_engine.connect() as conn:
                    conn.execute(text("SELECT 1"))
                return
            except SQLAlchemyError as exc:
                last_error = exc
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        f"Database is unavailable after {timeout_seconds:.1f}s."
                    ) from last_error
                time.sleep(poll_interval)
    finally:
        probe_engine.dispose()


def _build_alembic_config(database_url: str, alembic_ini_path: Path | None = None) -> Config:
    ini_path = alembic_ini_path or DEFAULT_ALEMBIC_INI
    cfg = Config(str(ini_path))
    cfg.set_main_option("script_location", str(API_ROOT / "migrations"))
    cfg.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    cfg.attributes["explicit_sqlalchemy_url"] = database_url
    return cfg


def run_migrations(database_url: str, alembic_ini_path: Path | None = None) -> None:
    """
    Apply Alembic migrations up to head.

    If a database was previously initialized from schema.sql or metadata without an
    alembic_version table, detect whether Foundation 01 or Foundation 02 tables already
    exist and stamp the matching baseline before upgrading so existing data is preserved.
    """
    connect_args = {"check_same_thread": False} if database_url.startswith("sqlite") else {}
    probe_engine = create_engine(database_url, connect_args=connect_args, future=True)
    cfg = _build_alembic_config(database_url, alembic_ini_path)
    stamp_revision: str | None = None

    try:
        insp = inspect(probe_engine)
        existing_tables = set(insp.get_table_names())
        has_alembic_table = "alembic_version" in existing_tables
        has_alembic_revision = False
        if has_alembic_table:
            with probe_engine.connect() as conn:
                rev = conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).scalar()
                has_alembic_revision = bool(rev)

        if not has_alembic_revision:
            if REQUIRED_TABLES.issubset(existing_tables):
                stamp_revision = "0002_foundation_02_security"
            elif FOUNDATION_01_TABLES.issubset(existing_tables):
                stamp_revision = "0001_initial_schema"
    finally:
        probe_engine.dispose()

    if stamp_revision is not None:
        command.stamp(cfg, stamp_revision)

    command.upgrade(cfg, "head")


def verify_database_ready(target: Engine | str) -> None:
    """Verify Alembic tracking and all core EN-TAS tables exist before serving traffic."""
    owned_engine = None
    if isinstance(target, str):
        connect_args = {"check_same_thread": False} if target.startswith("sqlite") else {}
        owned_engine = create_engine(target, connect_args=connect_args, future=True)
        engine = owned_engine
    else:
        engine = target

    try:
        insp = inspect(engine)
        existing_tables = set(insp.get_table_names())
        missing = sorted(REQUIRED_TABLES - existing_tables)
        if missing:
            raise RuntimeError(
                f"Database schema incomplete (missing tables: {', '.join(missing)}). Run Alembic migrations first."
            )
        if "alembic_version" not in existing_tables:
            raise RuntimeError(
                "Missing alembic_version table. Run 'alembic upgrade head' or 'python -m app.cli migrate'."
            )
        with engine.connect() as conn:
            revision = conn.execute(text("SELECT version_num FROM alembic_version LIMIT 1")).scalar()
            if not revision:
                raise RuntimeError("Empty alembic_version table. Run Alembic migrations before starting the API.")
    finally:
        if owned_engine is not None:
            owned_engine.dispose()
