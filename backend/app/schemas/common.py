"""Shared Pydantic schemas for health, settings, and common responses."""

from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Optional
from pydantic import BaseModel, Field


class ModelStatusSummary(BaseModel):
    task_type: str
    available: bool
    version_tag: Optional[str] = None
    algorithm: Optional[str] = None
    trained_at: Optional[datetime] = None


class HealthResponse(BaseModel):
    status: str
    app_name: str
    version: str
    environment: str
    database_connected: bool
    models: List[ModelStatusSummary]
    uptime_seconds: float
    timestamp: datetime


class RiskWeightsConfig(BaseModel):
    ml_weight: float = Field(ge=0.0, le=1.0)
    heuristic_weight: float = Field(ge=0.0, le=1.0)
    reputation_weight: float = Field(ge=0.0, le=1.0)


class SettingsResponse(BaseModel):
    store_raw_email: bool
    retention_days: int
    allow_active_url_redirect_trace: bool
    risk_weights: RiskWeightsConfig
    integrations: Dict[str, str]
    database_backend: str
    max_email_upload_bytes: int


class SettingsUpdateRequest(BaseModel):
    store_raw_email: Optional[bool] = None
    retention_days: Optional[int] = Field(default=None, ge=1, le=365)
    allow_active_url_redirect_trace: Optional[bool] = None
    ml_weight: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    heuristic_weight: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    reputation_weight: Optional[float] = Field(default=None, ge=0.0, le=1.0)


class PurgeResponse(BaseModel):
    purged_investigations: int
    redacted_raw_bodies: int
    message: str
