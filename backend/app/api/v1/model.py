"""Model info, evaluation metrics, and dataset provenance endpoints."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from fastapi import APIRouter, Depends
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from app.core.config import MODELS_DIR
from app.database.engine import get_db
from app.database.models import DatasetVersion, ModelVersion
from app.database.repository import safe_json_loads

router = APIRouter(prefix="/api/v1/model", tags=["model-evaluation"])


def _serialize_models_from_db(db: Session) -> List[Dict[str, Any]]:
    rows = db.scalars(
        select(ModelVersion).order_by(desc(ModelVersion.is_active), desc(ModelVersion.trained_at))
    ).all()

    out: List[Dict[str, Any]] = []
    for mv in rows:
        dv = db.get(DatasetVersion, mv.dataset_version_id) if mv.dataset_version_id else None
        dataset_payload = None
        if dv:
            dataset_payload = {
                "name": dv.name,
                "source": dv.source,
                "license_info": dv.license_info,
                "record_count": dv.record_count,
                "class_distribution": safe_json_loads(dv.class_distribution_json, {}),
                "sha256_hash": dv.sha256_hash,
                "notes": dv.notes,
            }
        out.append(
            {
                "task_type": mv.task_type,
                "name": mv.name,
                "algorithm": mv.algorithm,
                "version_tag": mv.version_tag,
                "is_active": mv.is_active,
                "trained_at": mv.trained_at.isoformat() if mv.trained_at else None,
                "dataset": dataset_payload,
                "params": safe_json_loads(mv.params_json, {}),
                "metrics": safe_json_loads(mv.metrics_json, {}),
            }
        )

    # Fallback to evaluation_report.json if DB has not registered models yet (e.g. fresh test DB)
    if not out:
        report_file = MODELS_DIR / "evaluation_report.json"
        if report_file.exists():
            raw = json.loads(report_file.read_text(encoding="utf-8"))
            for task_key in ("url", "email"):
                item = raw.get(task_key)
                if item:
                    out.append(
                        {
                            "task_type": item["task_type"],
                            "name": item["name"],
                            "algorithm": item["algorithm"],
                            "version_tag": item["version_tag"],
                            "is_active": True,
                            "trained_at": None,
                            "dataset": item.get("dataset_meta"),
                            "params": item.get("params", {}),
                            "metrics": item.get("metrics", {}),
                        }
                    )
    return out


@router.get("/info")
def get_model_info(db: Session = Depends(get_db)):
    """Return active model metadata and dataset provenance."""
    return {"models": _serialize_models_from_db(db)}


@router.get("/metrics")
def get_model_metrics(db: Session = Depends(get_db)):
    """Return full held-out evaluation metrics, ROC/PR curves, thresholds, and ablations."""
    return {"models": _serialize_models_from_db(db)}
