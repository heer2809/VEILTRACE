"""Health check endpoint."""

from __future__ import annotations

import time
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database.engine import get_db
from app.database.repository import get_active_model_version
from app.schemas.common import HealthResponse, ModelStatusSummary

router = APIRouter(tags=["health"])
_START_TIME = time.monotonic()


@router.get("/health", response_model=HealthResponse)
def health_check(db: Session = Depends(get_db)) -> HealthResponse:
    """Return service liveness, database connectivity, and ML model availability."""
    db_ok = False
    try:
        db.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    models_status = []
    for task in ("url", "email"):
        mv = get_active_model_version(db, task) if db_ok else None
        models_status.append(
            ModelStatusSummary(
                task_type=task,
                available=mv is not None,
                version_tag=mv.version_tag if mv else None,
                algorithm=mv.algorithm if mv else None,
                trained_at=mv.trained_at if mv else None,
            )
        )

    return HealthResponse(
        status="healthy" if db_ok else "degraded",
        app_name=settings.app_name,
        version=settings.app_version,
        environment=settings.app_env,
        database_connected=db_ok,
        models=models_status,
        uptime_seconds=round(time.monotonic() - _START_TIME, 2),
        timestamp=datetime.now(timezone.utc),
    )
