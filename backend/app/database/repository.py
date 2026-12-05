"""Database repository helpers for VEILTRACE."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.database.models import (
    AuditEvent,
    ModelVersion,
    SystemSetting,
)


def generate_case_ref(prefix: str = "VT") -> str:
    """Create a short human-readable unique case identifier."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    suffix = uuid.uuid4().hex[:6].upper()
    return f"{prefix}-{stamp}-{suffix}"


def record_audit_event(
    db: Session,
    event_type: str,
    resource_type: str,
    resource_id: str,
    summary: str,
) -> AuditEvent:
    """Persist an operational audit event without storing raw sensitive payloads."""
    evt = AuditEvent(
        event_type=event_type,
        resource_type=resource_type,
        resource_id=str(resource_id),
        summary=summary[:500],
    )
    db.add(evt)
    return evt


def get_runtime_settings_map(db: Session) -> Dict[str, str]:
    rows = db.scalars(select(SystemSetting)).all()
    return {r.key: r.value for r in rows}


def get_effective_privacy_settings(db: Session) -> dict:
    stored = get_runtime_settings_map(db)
    store_raw = stored.get("store_raw_email", str(settings.default_store_raw_email).lower()) == "true"
    retention_days = int(stored.get("retention_days", str(settings.default_retention_days)))
    allow_trace = (
        stored.get("allow_active_url_redirect_trace", str(settings.allow_active_url_redirect_trace).lower())
        == "true"
    )
    ml_w = float(stored.get("risk_weight_ml", str(settings.risk_weight_ml)))
    heur_w = float(stored.get("risk_weight_heuristic", str(settings.risk_weight_heuristic)))
    rep_w = float(stored.get("risk_weight_reputation", str(settings.risk_weight_reputation)))
    return {
        "store_raw_email": store_raw,
        "retention_days": retention_days,
        "allow_active_url_redirect_trace": allow_trace,
        "risk_weight_ml": ml_w,
        "risk_weight_heuristic": heur_w,
        "risk_weight_reputation": rep_w,
    }


def upsert_system_setting(db: Session, key: str, value: str) -> None:
    existing = db.get(SystemSetting, key)
    if existing:
        existing.value = value
        existing.updated_at = datetime.now(timezone.utc)
    else:
        db.add(SystemSetting(key=key, value=value))


def compute_expiry(retention_days: int) -> datetime:
    return datetime.now(timezone.utc) + timedelta(days=max(1, retention_days))


def get_active_model_version(db: Session, task_type: str) -> Optional[ModelVersion]:
    stmt = (
        select(ModelVersion)
        .where(ModelVersion.task_type == task_type, ModelVersion.is_active.is_(True))
        .order_by(ModelVersion.trained_at.desc())
    )
    return db.scalars(stmt).first()


def safe_json_loads(raw: Optional[str], fallback):
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except (ValueError, TypeError):
        return fallback
