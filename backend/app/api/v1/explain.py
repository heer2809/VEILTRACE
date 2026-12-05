"""Explainable AI endpoint for individual investigations."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.database.engine import get_db
from app.schemas.investigation import InvestigationDetailSchema
from app.services.investigation_service import serialize_investigation_detail

router = APIRouter(prefix="/api/v1/explain", tags=["explainability"])


@router.get("/{investigation_id}", response_model=InvestigationDetailSchema)
def explain_investigation(investigation_id: int, db: Session = Depends(get_db)):
    """Return full ML explanation, feature contributions, heuristic breakdown, and limitations for a case."""
    detail = serialize_investigation_detail(db, investigation_id)
    if not detail:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found.")
    return detail
