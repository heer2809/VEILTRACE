"""Investigation orchestration service: URL & email analysis, risk scoring, and persistence."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from sqlalchemy import desc, or_, select
from sqlalchemy.orm import Session, joinedload

from app.core.risk_engine import aggregate_risk
from app.core.security import redact_email_preview, sanitize_display_text
from app.database.models import AnalysisResult, ExtractedIndicator, Investigation, ModelVersion
from app.database.repository import (
    compute_expiry,
    generate_case_ref,
    get_active_model_version,
    get_effective_privacy_settings,
    record_audit_event,
    safe_json_loads,
)
from app.email_analysis.heuristics import evaluate_email_heuristics
from app.email_analysis.parser import parse_email_bytes_or_text
from app.url_analysis.heuristics import evaluate_url_heuristics
from app.url_analysis.parser import parse_url_safely
from app.url_analysis.safe_redirect import trace_redirects_safely


def _run_optional_url_ml(db: Session, normalized_url: str, features: Dict[str, float]):
    """Invoke URL ML predictor & explainer if active artifact exists; otherwise degrade gracefully."""
    try:
        from app.ml.predictor import predict_url
        from app.explainability.explainer import explain_url_prediction

        mv = get_active_model_version(db, "url")
        pred = predict_url(normalized_url, features, mv.artifact_path if mv else None)
        if pred is None:
            return None, None, None
        expl = explain_url_prediction(normalized_url, features, mv.artifact_path if mv else None, pred)
        return mv, pred, expl
    except Exception:
        return None, None, None


def _run_optional_email_ml(db: Session, text: str, features: Dict[str, float]):
    """Invoke Email ML predictor & explainer if active artifact exists; otherwise degrade gracefully."""
    try:
        from app.ml.predictor import predict_email
        from app.explainability.explainer import explain_email_prediction

        mv = get_active_model_version(db, "email")
        pred = predict_email(text, features, mv.artifact_path if mv else None)
        if pred is None:
            return None, None, None
        expl = explain_email_prediction(text, features, mv.artifact_path if mv else None, pred)
        return mv, pred, expl
    except Exception:
        return None, None, None


def _build_limitations(
    *,
    target_type: str,
    ml_available: bool,
    ext_status: str,
    redirect_status: Optional[str] = None,
    auth_headers_present: Optional[bool] = None,
) -> List[str]:
    notes: List[str] = [
        "Heuristic indicators and ML feature correlations reflect statistical or structural signals, not definitive proof of malicious intent.",
    ]
    if not ml_available:
        notes.append("ML classifier artifact is not currently loaded; classification is based solely on deterministic heuristic evidence.")
    if ext_status in ("not_configured", "unavailable"):
        notes.append(f"External threat-intelligence reputation lookup status: {ext_status}.")
    if target_type == "url" and redirect_status in ("skipped", "disabled", "unreachable", "blocked_ssrf"):
        notes.append(f"Live redirect tracing status: {redirect_status}. Destination behavior beyond parsed URL was not observed.")
    if target_type == "email" and auth_headers_present is False:
        notes.append("No SPF/DKIM/DMARC Authentication-Results headers were present in the submitted email; sender authenticity could not be verified from headers.")
    return notes


def analyze_and_persist_url(
    db: Session,
    *,
    raw_url: str,
    trace_redirects: bool = False,
) -> Dict[str, Any]:
    """Parse an untrusted URL, run heuristics & optional ML, aggregate risk, and persist to SQLite."""
    parsed = parse_url_safely(raw_url)
    heuristic_score, indicators = evaluate_url_heuristics(parsed)

    privacy = get_effective_privacy_settings(db)
    redirect_res = trace_redirects_safely(
        parsed.normalized_url,
        enabled=bool(trace_redirects and privacy["allow_active_url_redirect_trace"]),
    )

    # Extra heuristic bump if redirect crossed domains or was SSRF-blocked
    if redirect_res.status == "completed" and redirect_res.cross_domain_redirect:
        from app.url_analysis.heuristics import HeuristicIndicator

        indicators.append(
            HeuristicIndicator(
                rule_id="URL_CROSS_DOMAIN_REDIRECT",
                category="Destination Masking",
                severity="Medium",
                title="Cross-domain HTTP redirect observed",
                evidence=f"Initial host '{parsed.hostname}' redirected to '{redirect_res.final_url}'.",
                score_contribution=15.0,
                provenance="safe_redirect_tracer_v1",
            )
        )
        heuristic_score = min(100.0, round(heuristic_score + 15.0, 2))
    elif redirect_res.status == "blocked_ssrf":
        from app.url_analysis.heuristics import HeuristicIndicator

        indicators.append(
            HeuristicIndicator(
                rule_id="URL_SSRF_INTERNAL_TARGET",
                category="Infrastructure Anomaly",
                severity="High",
                title="URL resolved to internal/private network space",
                evidence=redirect_res.notes,
                score_contribution=25.0,
                provenance="ssrf_guard_v1",
            )
        )
        heuristic_score = min(100.0, round(heuristic_score + 25.0, 2))

    mv, pred, expl = _run_optional_url_ml(db, parsed.normalized_url, parsed.features)
    ml_available = pred is not None
    ml_label = pred["label"] if pred else "unknown"
    ml_prob = pred["phishing_probability"] if pred else None

    risk = aggregate_risk(
        target_type="url",
        ml_label=ml_label,
        ml_phishing_prob=ml_prob,
        ml_available=ml_available,
        heuristic_score=heuristic_score,
        rule_ids=[ind.rule_id for ind in indicators],
        external_reputation_status="not_configured",
        external_reputation_score=None,
        ml_weight=privacy["risk_weight_ml"],
        heuristic_weight=privacy["risk_weight_heuristic"],
        reputation_weight=privacy["risk_weight_reputation"],
    )

    plain_summary = _compose_url_summary(parsed, risk, indicators, expl)
    explanation_payload = {
        "plain_language_summary": plain_summary,
        "ml_method": expl["method"] if expl else "ML classifier unavailable (heuristic mode)",
        "top_ml_contributions": expl["contributions"] if expl else [],
        "heuristic_summary": (
            f"Triggered {len(indicators)} structural/lexical rule(s) yielding heuristic score {heuristic_score:.1f}/100."
            if indicators
            else "No suspicious structural or lexical rules were triggered."
        ),
        "risk_breakdown": {
            "ml_component": risk.ml_component,
            "heuristic_component": risk.heuristic_component,
            "reputation_component": risk.reputation_component,
            "weights_used": risk.weights_used,
            "note": risk.aggregation_note,
        },
    }

    limitations = _build_limitations(
        target_type="url",
        ml_available=ml_available,
        ext_status="not_configured",
        redirect_status=redirect_res.status,
    )

    parsed_data = parsed.to_dict()
    parsed_data["redirect_trace"] = redirect_res.to_dict()

    inv = Investigation(
        case_ref=generate_case_ref("VT-URL"),
        target_type="url",
        target_summary=sanitize_display_text(parsed.original_url, 500),
        subject_or_domain=parsed.registered_domain or parsed.hostname,
        raw_content_redacted=None,
        store_raw_content=False,
        status="completed",
        expires_at=compute_expiry(privacy["retention_days"]),
    )
    db.add(inv)
    db.flush()

    # Persist extracted indicators
    db.add(
        ExtractedIndicator(
            investigation_id=inv.id,
            indicator_type="url",
            value=sanitize_display_text(parsed.original_url, 950),
            normalized_value=sanitize_display_text(parsed.normalized_url, 950).lower(),
            source_provenance="url_parser_v1",
            risk_hint=risk.risk_level.lower(),
        )
    )
    if parsed.registered_domain and not parsed.is_ip_hostname:
        db.add(
            ExtractedIndicator(
                investigation_id=inv.id,
                indicator_type="domain",
                value=parsed.registered_domain,
                normalized_value=parsed.registered_domain.lower(),
                source_provenance="url_parser_v1",
                risk_hint=risk.risk_level.lower(),
            )
        )
    if parsed.is_ip_hostname:
        db.add(
            ExtractedIndicator(
                investigation_id=inv.id,
                indicator_type="ip",
                value=parsed.hostname,
                normalized_value=parsed.hostname.lower(),
                source_provenance="url_parser_v1",
                risk_hint="high",
            )
        )

    ar = AnalysisResult(
        investigation_id=inv.id,
        model_version_id=mv.id if mv else None,
        ml_label=risk.ml_label,
        ml_confidence=risk.ml_confidence,
        ml_available=risk.ml_available,
        heuristic_score=risk.heuristic_score,
        external_reputation_status=risk.external_reputation_status,
        external_reputation_score=risk.external_reputation_score,
        final_risk_score=risk.final_risk_score,
        risk_level=risk.risk_level,
        threat_category=risk.threat_category,
        evidence_json=json.dumps({
            "parsed_data": parsed_data,
            "heuristic_indicators": [ind.to_dict() for ind in indicators],
            "model_version_tag": mv.version_tag if mv else "heuristic-only",
        }),
        explanation_json=json.dumps(explanation_payload),
        limitations_json=json.dumps(limitations),
    )
    db.add(ar)
    record_audit_event(
        db,
        event_type="url_analyzed",
        resource_type="investigation",
        resource_id=str(inv.id),
        summary=f"Analyzed URL on domain '{inv.subject_or_domain}' -> {risk.risk_level} ({risk.final_risk_score})",
    )
    db.commit()
    return serialize_investigation_detail(db, inv.id)


def _compose_url_summary(parsed, risk, indicators, expl) -> str:
    parts = [
        f"URL targeting '{parsed.hostname}' (registered domain '{parsed.registered_domain}') was assessed as {risk.risk_level} risk (score {risk.final_risk_score:.1f}/100)."
    ]
    if risk.ml_available and risk.ml_confidence is not None:
        parts.append(
            f"The ML classifier predicted '{risk.ml_label}' with phishing probability {risk.ml_confidence * 100:.1f}%."
        )
    else:
        parts.append("No trained ML URL classifier is loaded yet, so this assessment relies on deterministic heuristics.")
    if indicators:
        top_titles = ", ".join(ind.title.lower() for ind in indicators[:3])
        parts.append(f"Key observed signals: {top_titles}.")
    else:
        parts.append("No suspicious structural or lexical anomalies were observed by heuristic rules.")
    if expl and expl.get("contributions"):
        top_feat = expl["contributions"][0]
        parts.append(f"Strongest ML feature signal: {top_feat['feature']} ({top_feat['direction']}).")
    return " ".join(parts)


def _compose_email_summary(parsed, risk, indicators, expl) -> str:
    subject_label = f"'{parsed.subject[:60]}'" if parsed.subject else "(no subject)"
    sender_label = parsed.from_address or "(unknown sender)"
    parts = [
        f"Email {subject_label} from '{sender_label}' was assessed as {risk.risk_level} risk (score {risk.final_risk_score:.1f}/100)."
    ]
    if risk.ml_available and risk.ml_confidence is not None:
        parts.append(
            f"The Email ML classifier predicted '{risk.ml_label}' with phishing probability {risk.ml_confidence * 100:.1f}%."
        )
    else:
        parts.append("No trained ML Email classifier is loaded yet, so this assessment relies on deterministic forensic heuristics.")
    if indicators:
        top_titles = ", ".join(ind.title.lower() for ind in indicators[:3])
        parts.append(f"Observed forensic signals: {top_titles}.")
    else:
        parts.append("No suspicious header, link, or linguistic deception rules were triggered.")
    if expl and expl.get("contributions"):
        top_feat = expl["contributions"][0]
        parts.append(f"Strongest ML signal: {top_feat['feature']} ({top_feat['direction']}).")
    return " ".join(parts)


def analyze_and_persist_email(
    db: Session,
    *,
    raw_input: bytes | str,
    store_raw_override: Optional[bool] = None,
    source_name: str = "email_text_paste",
) -> Dict[str, Any]:
    """Parse raw email or .eml safely, extract indicators, evaluate ML + heuristics, and persist."""
    parsed = parse_email_bytes_or_text(raw_input)
    heuristic_score, indicators = evaluate_email_heuristics(parsed)
    privacy = get_effective_privacy_settings(db)
    should_store_raw = privacy["store_raw_email"] if store_raw_override is None else bool(store_raw_override)

    mv, pred, expl = _run_optional_email_ml(db, parsed.combined_ml_text, parsed.features)
    ml_available = pred is not None
    ml_label = pred["label"] if pred else "unknown"
    ml_prob = pred["phishing_probability"] if pred else None

    risk = aggregate_risk(
        target_type="email",
        ml_label=ml_label,
        ml_phishing_prob=ml_prob,
        ml_available=ml_available,
        heuristic_score=heuristic_score,
        rule_ids=[ind.rule_id for ind in indicators],
        external_reputation_status="not_configured",
        external_reputation_score=None,
        ml_weight=privacy["risk_weight_ml"],
        heuristic_weight=privacy["risk_weight_heuristic"],
        reputation_weight=privacy["risk_weight_reputation"],
    )

    plain_summary = _compose_email_summary(parsed, risk, indicators, expl)
    explanation_payload = {
        "plain_language_summary": plain_summary,
        "ml_method": expl["method"] if expl else "ML classifier unavailable (heuristic mode)",
        "top_ml_contributions": expl["contributions"] if expl else [],
        "heuristic_summary": (
            f"Triggered {len(indicators)} email forensic rule(s) yielding heuristic score {heuristic_score:.1f}/100."
            if indicators
            else "No suspicious email forensic rules were triggered."
        ),
        "risk_breakdown": {
            "ml_component": risk.ml_component,
            "heuristic_component": risk.heuristic_component,
            "reputation_component": risk.reputation_component,
            "weights_used": risk.weights_used,
            "note": risk.aggregation_note,
        },
    }

    limitations = _build_limitations(
        target_type="email",
        ml_available=ml_available,
        ext_status="not_configured",
        auth_headers_present=parsed.auth.headers_present,
    )

    raw_preview = None
    if should_store_raw:
        raw_preview = redact_email_preview(parsed.plain_text_body, max_len=600)

    target_summary = parsed.subject or parsed.from_address or "Submitted Email Message"
    inv = Investigation(
        case_ref=generate_case_ref("VT-EML"),
        target_type="email",
        target_summary=sanitize_display_text(target_summary, 500),
        subject_or_domain=parsed.from_domain or sanitize_display_text(parsed.subject, 200),
        raw_content_redacted=raw_preview,
        store_raw_content=should_store_raw,
        status="completed",
        expires_at=compute_expiry(privacy["retention_days"]),
    )
    db.add(inv)
    db.flush()

    if parsed.from_address:
        db.add(
            ExtractedIndicator(
                investigation_id=inv.id,
                indicator_type="email_address",
                value=parsed.from_address,
                normalized_value=parsed.from_address.lower(),
                source_provenance=f"{source_name}:from_header",
                risk_hint=risk.risk_level.lower(),
            )
        )
    if parsed.from_domain:
        db.add(
            ExtractedIndicator(
                investigation_id=inv.id,
                indicator_type="domain",
                value=parsed.from_domain,
                normalized_value=parsed.from_domain.lower(),
                source_provenance=f"{source_name}:from_domain",
                risk_hint=risk.risk_level.lower(),
            )
        )
    if parsed.reply_to_address and parsed.reply_to_address != parsed.from_address:
        db.add(
            ExtractedIndicator(
                investigation_id=inv.id,
                indicator_type="email_address",
                value=parsed.reply_to_address,
                normalized_value=parsed.reply_to_address.lower(),
                source_provenance=f"{source_name}:reply_to_header",
                risk_hint="medium",
            )
        )

    seen_domains = {parsed.from_domain} if parsed.from_domain else set()
    for lnk in parsed.links[:25]:
        db.add(
            ExtractedIndicator(
                investigation_id=inv.id,
                indicator_type="url",
                value=sanitize_display_text(lnk.url, 950),
                normalized_value=sanitize_display_text(lnk.url, 950).lower(),
                source_provenance=f"{source_name}:{lnk.source}",
                risk_hint="high" if (lnk.scheme_unsafe or lnk.text_href_mismatch) else risk.risk_level.lower(),
            )
        )
        if not lnk.scheme_unsafe:
            try:
                u_parsed = parse_url_safely(lnk.url)
                if u_parsed.registered_domain and u_parsed.registered_domain not in seen_domains:
                    seen_domains.add(u_parsed.registered_domain)
                    db.add(
                        ExtractedIndicator(
                            investigation_id=inv.id,
                            indicator_type="domain",
                            value=u_parsed.registered_domain,
                            normalized_value=u_parsed.registered_domain.lower(),
                            source_provenance=f"{source_name}:embedded_url",
                            risk_hint=risk.risk_level.lower(),
                        )
                    )
            except ValueError:
                pass

    for att in parsed.attachments[:15]:
        db.add(
            ExtractedIndicator(
                investigation_id=inv.id,
                indicator_type="attachment_meta",
                value=f"{att.filename} ({att.content_type}, {att.size_bytes} bytes)",
                normalized_value=att.filename.lower(),
                source_provenance=f"{source_name}:attachment_header",
                risk_hint="high" if att.suspicious_extension else "informational",
            )
        )

    ar = AnalysisResult(
        investigation_id=inv.id,
        model_version_id=mv.id if mv else None,
        ml_label=risk.ml_label,
        ml_confidence=risk.ml_confidence,
        ml_available=risk.ml_available,
        heuristic_score=risk.heuristic_score,
        external_reputation_status=risk.external_reputation_status,
        external_reputation_score=risk.external_reputation_score,
        final_risk_score=risk.final_risk_score,
        risk_level=risk.risk_level,
        threat_category=risk.threat_category,
        evidence_json=json.dumps({
            "parsed_data": parsed.to_dict(),
            "heuristic_indicators": [ind.to_dict() for ind in indicators],
            "model_version_tag": mv.version_tag if mv else "heuristic-only",
        }),
        explanation_json=json.dumps(explanation_payload),
        limitations_json=json.dumps(limitations),
    )
    db.add(ar)
    record_audit_event(
        db,
        event_type="email_analyzed",
        resource_type="investigation",
        resource_id=str(inv.id),
        summary=f"Analyzed email from domain '{parsed.from_domain or 'unknown'}' -> {risk.risk_level} ({risk.final_risk_score})",
    )
    db.commit()
    return serialize_investigation_detail(db, inv.id)


def list_investigations_filtered(
    db: Session,
    *,
    target_type: Optional[str] = None,
    risk_level: Optional[str] = None,
    ml_label: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> Dict[str, Any]:
    stmt = (
        select(Investigation)
        .join(AnalysisResult, AnalysisResult.investigation_id == Investigation.id)
        .options(joinedload(Investigation.analysis_result))
        .order_by(desc(Investigation.created_at))
    )
    if target_type:
        stmt = stmt.where(Investigation.target_type == target_type)
    if risk_level:
        stmt = stmt.where(AnalysisResult.risk_level == risk_level)
    if ml_label:
        stmt = stmt.where(AnalysisResult.ml_label == ml_label)
    if search:
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                Investigation.case_ref.ilike(pattern),
                Investigation.target_summary.ilike(pattern),
                Investigation.subject_or_domain.ilike(pattern),
            )
        )

    rows = db.scalars(stmt).unique().all()
    total = len(rows)
    sliced = rows[offset : offset + limit]

    items = []
    for inv in sliced:
        ar = inv.analysis_result
        items.append(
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
    return {"items": items, "total": total}


def serialize_investigation_detail(db: Session, investigation_id: int) -> Optional[Dict[str, Any]]:
    stmt = (
        select(Investigation)
        .where(Investigation.id == investigation_id)
        .options(
            joinedload(Investigation.analysis_result),
            joinedload(Investigation.indicators),
        )
    )
    inv = db.scalars(stmt).unique().first()
    if not inv or not inv.analysis_result:
        return None

    ar = inv.analysis_result
    ev = safe_json_loads(ar.evidence_json, {})
    expl = safe_json_loads(ar.explanation_json, {})
    lims = safe_json_loads(ar.limitations_json, [])

    return {
        "id": inv.id,
        "case_ref": inv.case_ref,
        "target_type": inv.target_type,
        "target_summary": inv.target_summary,
        "subject_or_domain": inv.subject_or_domain,
        "raw_content_redacted": inv.raw_content_redacted,
        "status": inv.status,
        "created_at": inv.created_at,
        "expires_at": inv.expires_at,
        "ml_label": ar.ml_label,
        "ml_confidence": ar.ml_confidence,
        "ml_available": ar.ml_available,
        "heuristic_score": ar.heuristic_score,
        "external_reputation_status": ar.external_reputation_status,
        "external_reputation_score": ar.external_reputation_score,
        "final_risk_score": ar.final_risk_score,
        "risk_level": ar.risk_level,
        "threat_category": ar.threat_category,
        "model_version_tag": ev.get("model_version_tag", "heuristic-only"),
        "parsed_data": ev.get("parsed_data", {}),
        "heuristic_indicators": ev.get("heuristic_indicators", []),
        "explanation": expl,
        "limitations": lims,
        "indicators": [
            {
                "id": ind.id,
                "indicator_type": ind.indicator_type,
                "value": ind.value,
                "normalized_value": ind.normalized_value,
                "source_provenance": ind.source_provenance,
                "risk_hint": ind.risk_hint,
            }
            for ind in inv.indicators
        ],
    }


def delete_investigation_by_id(db: Session, investigation_id: int) -> bool:
    inv = db.get(Investigation, investigation_id)
    if not inv:
        return False
    case_ref = inv.case_ref
    db.delete(inv)
    record_audit_event(
        db,
        event_type="investigation_deleted",
        resource_type="investigation",
        resource_id=str(investigation_id),
        summary=f"Deleted investigation {case_ref} per user privacy request.",
    )
    db.commit()
    return True
