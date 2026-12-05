"""Analysis endpoints for URLs, raw emails, and .eml file uploads."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.core.security import validate_eml_upload
from app.database.engine import get_db
from app.schemas.analyze import AnalyzeEmailRequest, AnalyzeUrlRequest
from app.schemas.investigation import InvestigationDetailSchema
from app.services.investigation_service import analyze_and_persist_email, analyze_and_persist_url

router = APIRouter(prefix="/api/v1/analyze", tags=["analysis"])


@router.post("/url", response_model=InvestigationDetailSchema)
def analyze_url_endpoint(payload: AnalyzeUrlRequest, db: Session = Depends(get_db)):
    """Analyze an untrusted URL using safe parsing, heuristics, optional redirect tracing, and ML."""
    return analyze_and_persist_url(
        db,
        raw_url=payload.url,
        trace_redirects=payload.trace_redirects,
    )


@router.post("/email", response_model=InvestigationDetailSchema)
def analyze_email_endpoint(payload: AnalyzeEmailRequest, db: Session = Depends(get_db)):
    """Analyze raw email headers/body text without executing HTML or attachments."""
    return analyze_and_persist_email(
        db,
        raw_input=payload.raw_email,
        store_raw_override=payload.store_raw_content,
        source_name="email_text_paste",
    )


@router.post("/email/upload", response_model=InvestigationDetailSchema)
async def analyze_email_upload_endpoint(
    file: UploadFile = File(...),
    store_raw_content: Optional[bool] = Form(default=None),
    db: Session = Depends(get_db),
):
    """Validate and analyze an uploaded .eml file safely without executing attachments."""
    content = await file.read()
    valid, reason = validate_eml_upload(file.filename or "", content)
    if not valid:
        raise HTTPException(status_code=400, detail=reason)

    return analyze_and_persist_email(
        db,
        raw_input=content,
        store_raw_override=store_raw_content,
        source_name="eml_upload",
    )
