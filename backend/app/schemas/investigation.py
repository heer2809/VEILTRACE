"""Pydantic schemas for investigations, indicators, explanations, and dashboard summary."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel


class HeuristicIndicatorSchema(BaseModel):
    rule_id: str
    category: str
    severity: str
    title: str
    evidence: str
    score_contribution: float
    provenance: str


class FeatureContributionSchema(BaseModel):
    feature: str
    value: Any
    contribution: float
    direction: str
    interpretation: str


class RiskBreakdownSchema(BaseModel):
    ml_component: Optional[float] = None
    heuristic_component: float
    reputation_component: Optional[float] = None
    weights_used: Dict[str, float]
    note: str


class ExplanationSchema(BaseModel):
    plain_language_summary: str
    ml_method: str
    top_ml_contributions: List[FeatureContributionSchema]
    heuristic_summary: str
    risk_breakdown: RiskBreakdownSchema


class ExtractedIndicatorSchema(BaseModel):
    id: int
    indicator_type: str
    value: str
    normalized_value: str
    source_provenance: str
    risk_hint: str


class InvestigationSummarySchema(BaseModel):
    id: int
    case_ref: str
    target_type: str
    target_summary: str
    subject_or_domain: str
    ml_label: str
    ml_confidence: Optional[float] = None
    heuristic_score: float
    final_risk_score: float
    risk_level: str
    threat_category: str
    created_at: datetime


class InvestigationListResponse(BaseModel):
    items: List[InvestigationSummarySchema]
    total: int


class InvestigationDetailSchema(BaseModel):
    id: int
    case_ref: str
    target_type: str
    target_summary: str
    subject_or_domain: str
    raw_content_redacted: Optional[str] = None
    status: str
    created_at: datetime
    expires_at: Optional[datetime] = None
    ml_label: str
    ml_confidence: Optional[float] = None
    ml_available: bool
    heuristic_score: float
    external_reputation_status: str
    external_reputation_score: Optional[float] = None
    final_risk_score: float
    risk_level: str
    threat_category: str
    model_version_tag: str
    parsed_data: Dict[str, Any]
    heuristic_indicators: List[HeuristicIndicatorSchema]
    explanation: ExplanationSchema
    limitations: List[str]
    indicators: List[ExtractedIndicatorSchema]


class DetectionTrendPoint(BaseModel):
    date: str
    phishing: int
    legitimate: int
    high_risk: int


class ThreatCategoryPoint(BaseModel):
    category: str
    count: int


class AuditActivityPoint(BaseModel):
    id: int
    event_type: str
    resource_type: str
    summary: str
    created_at: datetime


class DashboardSummaryResponse(BaseModel):
    total_investigations: int
    total_emails_analysed: int
    total_urls_analysed: int
    phishing_count: int
    legitimate_count: int
    unknown_count: int
    high_risk_findings: int
    detection_trends: List[DetectionTrendPoint]
    threat_categories: List[ThreatCategoryPoint]
    recent_investigations: List[InvestigationSummarySchema]
    recent_activity: List[AuditActivityPoint]
    models: List[Dict[str, Any]]
    last_updated: datetime
