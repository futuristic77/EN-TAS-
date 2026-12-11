from __future__ import annotations

import os
from dataclasses import dataclass


def _load_secret_key(environment: str) -> str:
    raw = os.getenv("ENTAS_SECRET_KEY", "").strip()
    is_prod_like = environment.lower() in ("production", "prod", "staging")
    is_insecure = (
        not raw
        or raw.startswith("dev-only-")
        or raw.startswith("CHANGE_ME")
        or len(raw) < 32
    )
    if is_prod_like and is_insecure:
        raise RuntimeError(
            "ENTAS_SECRET_KEY must be set to a strong random secret (>= 32 chars) when ENTAS_ENV is production or staging."
        )
    return raw or "dev-only-insecure-key-replace-before-production-0000000000000000"


def _load_bootstrap_token(environment: str) -> str | None:
    raw = os.getenv("ENTAS_BOOTSTRAP_TOKEN", "").strip()
    is_insecure = (
        not raw
        or raw.startswith("CHANGE_ME")
        or len(raw) < 16
    )
    if is_insecure:
        return None
    return raw


def _load_cors_origins(environment: str) -> tuple[str, ...]:
    origins = tuple(
        origin.strip()
        for origin in os.getenv(
            "ENTAS_CORS_ORIGINS",
            "http://localhost:3000,http://127.0.0.1:3000,http://localhost:3001,http://127.0.0.1:3001",
        ).split(",")
        if origin.strip()
    )
    is_prod_like = environment.lower() in ("production", "prod", "staging")
    if is_prod_like and "*" in origins:
        raise RuntimeError("Wildcard '*' is forbidden in ENTAS_CORS_ORIGINS when credentials are enabled.")
    return origins


@dataclass(frozen=True)
class Settings:
    app_name: str = "EN-TAS API"
    app_version: str = "0.1.0-foundation-01"
    environment: str = os.getenv("ENTAS_ENV", "development")
    database_url: str = os.getenv("DATABASE_URL", "sqlite+pysqlite:///./entas_dev.db")
    secret_key: str = _load_secret_key(os.getenv("ENTAS_ENV", "development"))
    bootstrap_token: str | None = _load_bootstrap_token(os.getenv("ENTAS_ENV", "development"))
    cors_origins: tuple[str, ...] = _load_cors_origins(os.getenv("ENTAS_ENV", "development"))
    stale_device_timeout_seconds: int = int(os.getenv("ENTAS_STALE_TIMEOUT_SECONDS", "120"))


settings = Settings()
