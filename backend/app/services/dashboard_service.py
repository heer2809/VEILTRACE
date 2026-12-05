"""Dashboard aggregation service powered strictly by real SQLite data."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Dict

from sqlalchemy import desc, select
from sqlalchemy.orm import Session, joinedload

from app.database.models import AnalysisResult, AuditEvent, Investigation
from app.database.repository import get_active_model_version


def get_dashboard_summary(db: Session) -> Dict:
    investigations = (
        db.scalars(
            select(Investigation)
            .options(joinedload(Investigation.analysis_result))
            .order_by(desc(Investigation.created_at))
        )
        .unique()
        .all()
    )

    total_emails = sum(1 for inv in investigations if inv.target_type == "email")
    total_urls = sum(1 for inv in investigations if inv.target_type == "url")

    phishing_count = 0
    legitimate_count = 0
    unknown_count = 0
    high_risk_findings = 0
    categories: Counter[str] = Counter()
    trends_map: Dict[str, Dict[str, int]] = defaultdict(lambda: {"phishing": 0, "legitimate": 0, "high_risk": 0})

    recent_investigations = []
    for inv in investigations:
        ar: AnalysisResult | None = inv.analysis_result
        date_key = inv.created_at.strftime("%Y-%m-%d") if inv.created_at else "unknown"
        if ar:
            if ar.ml_label == "phishing":
                phishing_count += 1
                trends_map[date_key]["phishing"] += 1
            elif ar.ml_label == "legitimate":
                legitimate_count += 1
                trends_map[date_key]["legitimate"] += 1
            else:
                unknown_count += 1

            if ar.risk_level in ("High", "Critical"):
                high_risk_findings += 1
                trends_map[date_key]["high_risk"] += 1

            categories[ar.threat_category] += 1

        if len(recent_investigations) < 8:
            recent_investigations.append(
                {
                    "id": inv.id,
                    "case_ref": inv.case_ref,
                    "target_type": inv.target_type,
                    "target_summary": inv.target_summary,
                    "subject_or_domain": inv.subject_or_domain,
                    "ml_label": ar.ml_label if ar else "unknown",
                    "ml_confidence": ar.ml_confidence if ar else None,
                    "heuristic_score": ar.heuristic_score if ar else 0.0,
                    "final_risk_score": ar.final_risk_score if ar else 0.0,
                    "risk_level": ar.risk_level if ar else "Informational",
                    "threat_category": ar.threat_category if ar else "Unclassified",
                    "created_at": inv.created_at,
                }
            )

    detection_trends = [
        {"date": d, **vals} for d, vals in sorted(trends_map.items(), key=lambda kv: kv[0])[-14:]
    ]
    threat_categories = [
        {"category": cat, "count": cnt} for cat, cnt in categories.most_common(8)
    ]

    audit_rows = db.scalars(
        select(AuditEvent).order_by(desc(AuditEvent.created_at)).limit(12)
    ).all()
    recent_activity = [
        {
            "id": evt.id,
            "event_type": evt.event_type,
            "resource_type": evt.resource_type,
            "summary": evt.summary,
            "created_at": evt.created_at,
        }
        for evt in audit_rows
    ]

    models_summary = []
    for task in ("url", "email"):
        mv = get_active_model_version(db, task)
        models_summary.append(
            {
                "task_type": task,
                "available": mv is not None,
                "version_tag": mv.version_tag if mv else None,
                "algorithm": mv.algorithm if mv else None,
                "trained_at": mv.trained_at.isoformat() if mv and mv.trained_at else None,
            }
        )

    return {
        "total_investigations": len(investigations),
        "total_emails_analysed": total_emails,
        "total_urls_analysed": total_urls,
        "phishing_count": phishing_count,
        "legitimate_count": legitimate_count,
        "unknown_count": unknown_count,
        "high_risk_findings": high_risk_findings,
        "detection_trends": detection_trends,
        "threat_categories": threat_categories,
        "recent_investigations": recent_investigations,
        "recent_activity": recent_activity,
        "models": models_summary,
        "last_updated": datetime.now(timezone.utc),
    }
