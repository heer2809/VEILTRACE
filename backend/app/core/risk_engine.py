"""Evidence-based risk aggregation engine keeping ML, heuristics, and external reputation separate."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Dict, Optional


@dataclass
class RiskAssessment:
    ml_label: str
    ml_confidence: Optional[float]
    ml_available: bool
    heuristic_score: float
    external_reputation_status: str
    external_reputation_score: Optional[float]
    final_risk_score: float
    risk_level: str
    threat_category: str
    ml_component: Optional[float]
    heuristic_component: float
    reputation_component: Optional[float]
    weights_used: Dict[str, float]
    aggregation_note: str

    def to_dict(self) -> dict:
        return asdict(self)


def score_to_risk_level(score: float) -> str:
    if score >= 80.0:
        return "Critical"
    if score >= 60.0:
        return "High"
    if score >= 35.0:
        return "Medium"
    if score >= 15.0:
        return "Low"
    return "Informational"


def infer_threat_category(
    target_type: str,
    final_risk_score: float,
    rule_ids: list[str],
    ml_label: str,
) -> str:
    if final_risk_score < 20.0 and ml_label != "phishing":
        return "Benign / Low Signal"

    joined = " ".join(rule_ids)
    if "BRAND" in joined or "LOOKALIKE" in joined or "IMPERSONATION" in joined:
        return "Brand Impersonation"
    if "REPLY_TO_MISMATCH" in joined or "AUTH" in joined:
        return "Sender Spoofing / Header Anomaly"
    if "CREDENTIAL" in joined or "URGENCY" in joined:
        return "Credential Harvesting Lure"
    if "IP_HOSTNAME" in joined or "PUNYCODE" in joined or "ENCODING" in joined:
        return "Obfuscated Infrastructure"
    if "ATTACHMENT" in joined:
        return "Suspicious Attachment Metadata"
    if target_type == "email" and ml_label == "phishing":
        return "Suspected Phishing Email"
    if target_type == "url" and ml_label == "phishing":
        return "Suspected Phishing URL"
    return "Anomalous Signal (Review)"


def aggregate_risk(
    *,
    target_type: str,
    ml_label: str,
    ml_phishing_prob: Optional[float],
    ml_available: bool,
    heuristic_score: float,
    rule_ids: list[str],
    external_reputation_status: str = "not_configured",
    external_reputation_score: Optional[float] = None,
    ml_weight: float = 0.45,
    heuristic_weight: float = 0.40,
    reputation_weight: float = 0.15,
) -> RiskAssessment:
    """
    Combine available evidence channels via dynamic weight renormalization.
    Missing/unavailable channels never count as 'clean' or 'malicious'; weights
    renormalize across the channels that actually produced valid signals.
    """
    active_sources: Dict[str, tuple[float, float]] = {
        "heuristic": (max(0.0, min(100.0, heuristic_score)), max(0.0, heuristic_weight)),
    }

    ml_component: Optional[float] = None
    if ml_available and ml_phishing_prob is not None:
        ml_component = round(max(0.0, min(1.0, ml_phishing_prob)) * 100.0, 2)
        active_sources["ml"] = (ml_component, max(0.0, ml_weight))

    rep_component: Optional[float] = None
    if external_reputation_score is not None:
        rep_component = round(max(0.0, min(100.0, external_reputation_score)), 2)
        active_sources["reputation"] = (rep_component, max(0.0, reputation_weight))

    total_weight = sum(w for _, w in active_sources.values())
    if total_weight <= 0.0:
        weights_used = {"heuristic": 1.0}
        final_score = round(heuristic_score, 2)
    else:
        weights_used = {k: round(w / total_weight, 4) for k, (_, w) in active_sources.items()}
        final_score = round(
            sum(val * weights_used[k] for k, (val, _) in active_sources.items()),
            2,
        )

    risk_level = score_to_risk_level(final_score)
    category = infer_threat_category(target_type, final_score, rule_ids, ml_label)

    missing = []
    if not ml_available:
        missing.append("ML classifier not loaded")
    if external_reputation_score is None:
        missing.append(f"External reputation {external_reputation_status}")
    note = (
        "Renormalized weights across available signals ("
        + ", ".join(f"{k}={v:.0%}" for k, v in weights_used.items())
        + ")."
    )
    if missing:
        note += " Excluded unavailable channels: " + "; ".join(missing) + "."

    return RiskAssessment(
        ml_label=ml_label,
        ml_confidence=round(ml_phishing_prob, 4) if ml_phishing_prob is not None else None,
        ml_available=ml_available,
        heuristic_score=round(heuristic_score, 2),
        external_reputation_status=external_reputation_status,
        external_reputation_score=rep_component,
        final_risk_score=final_score,
        risk_level=risk_level,
        threat_category=category,
        ml_component=ml_component,
        heuristic_component=round(heuristic_score, 2),
        reputation_component=rep_component,
        weights_used=weights_used,
        aggregation_note=note,
    )
