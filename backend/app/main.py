"""VEILTRACE FastAPI application entrypoint."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1 import (
    analyze,
    awareness,
    dashboard,
    domain,
    explain,
    health,
    indicators,
    investigations,
    model,
    reports,
    settings as settings_router,
)
from app.core.config import REPORTS_DIR, settings
from app.core.logging import logger
from app.database.engine import init_db


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize storage directories and database schema on startup."""
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
    logger.info("VEILTRACE backend initialized (env=%s)", settings.app_env)
    yield
    logger.info("VEILTRACE backend shutting down")


def create_app() -> FastAPI:
    app = FastAPI(
        title="VEILTRACE API",
        description="Verifiable Email & Internet Link Intelligence — Explainable Phishing Intelligence Platform",
        version=settings.app_version,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.exception_handler(ValueError)
    async def value_error_handler(_request: Request, exc: ValueError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    app.include_router(health.router)
    app.include_router(dashboard.router)
    app.include_router(analyze.router)
    app.include_router(investigations.router)
    app.include_router(explain.router)
    app.include_router(model.router)
    app.include_router(domain.router)
    app.include_router(awareness.router)
    app.include_router(indicators.router)
    app.include_router(reports.router)
    app.include_router(settings_router.router)
    return app


app = create_app()
