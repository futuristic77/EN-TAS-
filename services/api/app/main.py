from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router as api_v1_router
from app.core.config import settings
from app.core.database import Base, engine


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


def init_dev_tables() -> None:
    """Create tables locally when running without Alembic in ephemeral SQLite mode."""
    Base.metadata.create_all(bind=engine)
