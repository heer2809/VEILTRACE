"""Pydantic request and response schemas for URL and email analysis."""

from __future__ import annotations

from typing import Optional
from pydantic import BaseModel, Field


class AnalyzeUrlRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=4096)
    trace_redirects: bool = Field(
        default=False,
        description="Explicitly opt in to bounded, SSRF-protected redirect chain tracing.",
    )


class AnalyzeEmailRequest(BaseModel):
    raw_email: str = Field(..., min_length=10, max_length=2_000_000)
    store_raw_content: Optional[bool] = Field(
        default=None,
        description="Override retention setting for whether a redacted preview is persisted.",
    )
