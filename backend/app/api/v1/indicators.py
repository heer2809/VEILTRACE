"""Threat intelligence indicator explorer and local relationship graph endpoint."""

from __future__ import annotations

from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import desc, select
from sqlalchemy.orm import Session, joinedload

from app.database.engine import get_db
from app.database.models import AnalysisResult, ExtractedIndicator, Investigation

router = APIRouter(prefix="/api/v1/indicators", tags=["indicators"])


@router.get("")
def list_indicators(
    indicator_type: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    ml_label: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=300),
    db: Session = Depends(get_db),
):
    """Search extracted indicators and return a relationship graph derived strictly from local DB links."""
    stmt = (
        select(ExtractedIndicator)
        .join(Investigation, Investigation.id == ExtractedIndicator.investigation_id)
        .join(AnalysisResult, AnalysisResult.investigation_id == Investigation.id)
        .options(
            joinedload(ExtractedIndicator.investigation).joinedload(Investigation.analysis_result)
        )
        .order_by(desc(ExtractedIndicator.created_at))
    )

    if indicator_type:
        stmt = stmt.where(ExtractedIndicator.indicator_type == indicator_type)
    if risk_level:
        stmt = stmt.where(AnalysisResult.risk_level == risk_level)
    if ml_label:
        stmt = stmt.where(AnalysisResult.ml_label == ml_label)
    if search:
        pat = f"%{search.strip()}%"
        stmt = stmt.where(
            ExtractedIndicator.normalized_value.ilike(pat) | Investigation.case_ref.ilike(pat)
        )

    rows = db.scalars(stmt).unique().all()[:limit]

    items = []
    nodes_map: Dict[str, dict] = {}
    edges: List[dict] = []
    edge_keys = set()

    for ind in rows:
        inv = ind.investigation
        ar = inv.analysis_result if inv else None
        if not inv or not ar:
            continue

        items.append(
            {
                "id": ind.id,
                "investigation_id": inv.id,
                "case_ref": inv.case_ref,
                "indicator_type": ind.indicator_type,
                "value": ind.value,
                "normalized_value": ind.normalized_value,
                "source_provenance": ind.source_provenance,
                "risk_hint": ind.risk_hint,
                "target_type": inv.target_type,
                "final_risk_level": ar.risk_level,
                "ml_label": ar.ml_label,
                "created_at": ind.created_at,
            }
        )

        inv_node_id = f"case:{inv.id}"
        if inv_node_id not in nodes_map:
            nodes_map[inv_node_id] = {
                "id": inv_node_id,
                "label": inv.case_ref,
                "kind": "investigation",
                "risk_level": ar.risk_level,
            }

        if ind.indicator_type in ("domain", "url", "email_address") and len(nodes_map) < 40:
            ind_node_id = f"{ind.indicator_type}:{ind.normalized_value[:80]}"
            if ind_node_id not in nodes_map:
                nodes_map[ind_node_id] = {
                    "id": ind_node_id,
                    "label": ind.normalized_value[:42],
                    "kind": ind.indicator_type,
                    "risk_level": ind.risk_hint,
                }
            ek = (inv_node_id, ind_node_id)
            if ek not in edge_keys:
                edge_keys.add(ek)
                edges.append(
                    {
                        "source": inv_node_id,
                        "target": ind_node_id,
                        "relation": f"extracted_{ind.indicator_type}",
                    }
                )

    return {
        "indicators": items,
        "graph": {
            "nodes": list(nodes_map.values()),
            "edges": edges,
        },
    }
