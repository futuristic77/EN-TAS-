from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field


def _is_placeholder_secret(raw: str) -> bool:
    upper = raw.upper()
    return (
        not raw
        or upper.startswith("CHANGE_ME")
        or raw.startswith("dev-only-")
        or raw.startswith("replace-")
    )


def _load_secret_key(environment: str) -> str:
    raw = os.getenv("ENTAS_SECRET_KEY", "").strip()
    is_prod_like = environment.lower() in ("production", "prod", "staging")
    is_placeholder = _is_placeholder_secret(raw)
    is_weak = len(raw) < 32

    if is_prod_like:
        if is_placeholder or is_weak:
            raise RuntimeError(
                "ENTAS_SECRET_KEY must be set to a strong random secret (>= 32 chars) when ENTAS_ENV is production or staging."
            )
        return raw

    if raw and not is_placeholder and is_weak:
        raise RuntimeError(
            "ENTAS_SECRET_KEY must contain at least 32 varied characters when explicitly configured."
        )

    if not raw or is_placeholder:
        return secrets.token_hex(32)

    return raw


def _load_bootstrap_token(environment: str) -> str | None:
    raw = os.getenv("ENTAS_BOOTSTRAP_TOKEN", "").strip()
    is_insecure = (
        not raw
        or raw.upper().startswith("CHANGE_ME")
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
    environment: str = field(default_factory=lambda: os.getenv("ENTAS_ENV", "development"))
    database_url: str = field(
        default_factory=lambda: os.getenv("DATABASE_URL", "sqlite+pysqlite:///./entas_dev.db")
    )
    secret_key: str = field(
        default_factory=lambda: _load_secret_key(os.getenv("ENTAS_ENV", "development"))
    )
    bootstrap_token: str | None = field(
        default_factory=lambda: _load_bootstrap_token(os.getenv("ENTAS_ENV", "development"))
    )
    cors_origins: tuple[str, ...] = field(
        default_factory=lambda: _load_cors_origins(os.getenv("ENTAS_ENV", "development"))
    )
    stale_device_timeout_seconds: int = field(
        default_factory=lambda: int(os.getenv("ENTAS_STALE_TIMEOUT_SECONDS", "120"))
    )


settings = Settings()
