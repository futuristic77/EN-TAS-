from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router as api_v1_router
from app.core.config import settings
from app.core.database import engine
from app.core.startup import run_migrations, verify_database_ready


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    env = settings.environment.lower()
    skip_auto_migrate = os.getenv("ENTAS_SKIP_AUTO_MIGRATE", "").strip() == "1"
    skip_ready_check = os.getenv("ENTAS_SKIP_DB_READY_CHECK", "").strip() == "1"

    if env == "development" and settings.database_url.startswith("sqlite") and not skip_auto_migrate:
        run_migrations(settings.database_url)
    elif env in ("production", "prod", "staging") and not skip_ready_check:
        verify_database_ready(engine)

    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "EN-TAS — Distributed Computing Network API (Foundation 01). "
            "Device registration, verified hardware inventory, revocable agent sessions, "
            "and foundational data models."
        ),
        openapi_url="/api/v1/openapi.json",
        docs_url="/api/v1/docs",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    app.include_router(api_v1_router, prefix="/api/v1")
    return app


app = create_app()
