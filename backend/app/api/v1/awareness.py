"""Awareness Lab educational simulation API endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.database.engine import get_db
from app.services.awareness_service import (
    get_awareness_catalog_and_stats,
    grade_awareness_submission,
)

router = APIRouter(prefix="/api/v1/awareness", tags=["awareness-lab"])


class AwarenessSubmitRequest(BaseModel):
    scenario_id: str = Field(..., min_length=2, max_length=64)
    selected_option_id: str = Field(..., min_length=1, max_length=16)


@router.get("/scenarios")
def list_awareness_scenarios(db: Session = Depends(get_db)):
    """Return fictional educational scenarios and cumulative quiz accuracy."""
    return get_awareness_catalog_and_stats(db)


@router.post("/submit")
def submit_awareness_answer(payload: AwarenessSubmitRequest, db: Session = Depends(get_db)):
    """Grade an educational quiz submission and persist learning progress."""
    return grade_awareness_submission(db, payload.scenario_id, payload.selected_option_id)
