"""Investigation retrieval and deletion endpoints."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database.engine import get_db
from app.schemas.investigation import InvestigationDetailSchema, InvestigationListResponse
from app.services.investigation_service import (
    delete_investigation_by_id,
    list_investigations_filtered,
    serialize_investigation_detail,
)

router = APIRouter(prefix="/api/v1/investigations", tags=["investigations"])


@router.get("", response_model=InvestigationListResponse)
def list_investigations(
    target_type: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    ml_label: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
):
    return list_investigations_filtered(
        db,
        target_type=target_type,
        risk_level=risk_level,
        ml_label=ml_label,
        search=search,
        limit=limit,
        offset=offset,
    )


@router.get("/{investigation_id}", response_model=InvestigationDetailSchema)
def get_investigation(investigation_id: int, db: Session = Depends(get_db)):
    detail = serialize_investigation_detail(db, investigation_id)
    if not detail:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found.")
    return detail


@router.delete("/{investigation_id}")
def delete_investigation(investigation_id: int, db: Session = Depends(get_db)):
    deleted = delete_investigation_by_id(db, investigation_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Investigation {investigation_id} not found.")
    return {"deleted": True, "id": investigation_id}
