"""Privacy, retention, risk-engine weights, and integration status endpoints."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database.engine import get_db
from app.database.models import Investigation
from app.database.repository import (
    get_effective_privacy_settings,
    record_audit_event,
    upsert_system_setting,
)
from app.schemas.common import (
    PurgeResponse,
    RiskWeightsConfig,
    SettingsResponse,
    SettingsUpdateRequest,
)

router = APIRouter(prefix="/api/v1/settings", tags=["settings"])


def _build_settings_response(db: Session) -> SettingsResponse:
    eff = get_effective_privacy_settings(db)
    integrations = {
        "virustotal": "configured" if settings.virustotal_api_key.strip() else "not_configured",
        "urlhaus": "configured" if settings.urlhaus_auth_key.strip() else "not_configured",
        "abuseipdb": "configured" if settings.abuseipdb_api_key.strip() else "not_configured",
    }
    return SettingsResponse(
        store_raw_email=eff["store_raw_email"],
        retention_days=eff["retention_days"],
        allow_active_url_redirect_trace=eff["allow_active_url_redirect_trace"],
        risk_weights=RiskWeightsConfig(
            ml_weight=eff["risk_weight_ml"],
            heuristic_weight=eff["risk_weight_heuristic"],
            reputation_weight=eff["risk_weight_reputation"],
        ),
        integrations=integrations,
        database_backend="sqlite",
        max_email_upload_bytes=settings.max_email_upload_bytes,
    )


@router.get("", response_model=SettingsResponse)
def get_settings_endpoint(db: Session = Depends(get_db)):
    return _build_settings_response(db)


@router.put("", response_model=SettingsResponse)
def update_settings_endpoint(payload: SettingsUpdateRequest, db: Session = Depends(get_db)):
    if payload.store_raw_email is not None:
        upsert_system_setting(db, "store_raw_email", str(payload.store_raw_email).lower())
    if payload.retention_days is not None:
        upsert_system_setting(db, "retention_days", str(payload.retention_days))
    if payload.allow_active_url_redirect_trace is not None:
        upsert_system_setting(
            db, "allow_active_url_redirect_trace", str(payload.allow_active_url_redirect_trace).lower()
        )
    if payload.ml_weight is not None:
        upsert_system_setting(db, "risk_weight_ml", str(payload.ml_weight))
    if payload.heuristic_weight is not None:
        upsert_system_setting(db, "risk_weight_heuristic", str(payload.heuristic_weight))
    if payload.reputation_weight is not None:
        upsert_system_setting(db, "risk_weight_reputation", str(payload.reputation_weight))

    record_audit_event(
        db,
        event_type="settings_updated",
        resource_type="settings",
        resource_id="runtime",
        summary="Updated VEILTRACE privacy/retention or risk-engine settings.",
    )
    db.commit()
    return _build_settings_response(db)


@router.post("/purge", response_model=PurgeResponse)
def purge_data_endpoint(
    mode: str = Query(default="expired", pattern="^(expired|all)$"),
    db: Session = Depends(get_db),
):
    """Delete expired investigations or purge all stored user investigations per privacy policy."""
    now = datetime.now(timezone.utc)
    if mode == "all":
        targets = db.scalars(select(Investigation)).all()
    else:
        targets = db.scalars(
            select(Investigation).where(Investigation.expires_at.is_not(None), Investigation.expires_at <= now)
        ).all()

    purged = len(targets)
    redacted_bodies = sum(1 for t in targets if t.raw_content_redacted is not None)
    for inv in targets:
        db.delete(inv)

    record_audit_event(
        db,
        event_type="data_purged",
        resource_type="privacy",
        resource_id=mode,
        summary=f"Executed '{mode}' privacy purge: removed {purged} investigation(s).",
    )
    db.commit()
    return PurgeResponse(
        purged_investigations=purged,
        redacted_raw_bodies=redacted_bodies,
        message=f"Purged {purged} investigation(s) under '{mode}' policy.",
    )
