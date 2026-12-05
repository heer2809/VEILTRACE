"""Runtime ML model loading and inference helpers."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Optional

import joblib
import pandas as pd

from app.core.config import MODELS_DIR
from app.email_analysis.parser import EMAIL_STRUCTURED_FEATURE_NAMES


@lru_cache(maxsize=8)
def _load_bundle(path_str: str) -> Any:
    p = Path(path_str)
    if not p.exists():
        return None
    return joblib.load(p)


def clear_model_cache() -> None:
    _load_bundle.cache_clear()


def _resolve_artifact_path(task_type: str, explicit_path: Optional[str]) -> Optional[Path]:
    if explicit_path:
        p = Path(explicit_path)
        if p.exists():
            return p
    default_p = MODELS_DIR / f"{task_type}_classifier_latest.joblib"
    if default_p.exists():
        return default_p
    return None


def predict_url(
    normalized_url: str,
    features: Dict[str, float],
    artifact_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Run trained URL classifier pipeline. Returns None if artifact is unavailable."""
    resolved = _resolve_artifact_path("url", artifact_path)
    if resolved is None:
        return None
    bundle = _load_bundle(str(resolved))
    if not bundle:
        return None

    pipeline = bundle["pipeline"]
    prob = float(pipeline.predict_proba([normalized_url])[0][1])
    label = "phishing" if prob >= 0.5 else "legitimate"
    return {
        "label": label,
        "phishing_probability": round(prob, 4),
        "version_tag": bundle.get("version_tag", "unknown"),
        "algorithm": bundle.get("algorithm", "unknown"),
    }


def predict_email(
    combined_text: str,
    features: Dict[str, float],
    artifact_path: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Run trained Email classifier pipeline. Returns None if artifact is unavailable."""
    resolved = _resolve_artifact_path("email", artifact_path)
    if resolved is None:
        return None
    bundle = _load_bundle(str(resolved))
    if not bundle:
        return None

    pipeline = bundle["pipeline"]
    row = {"combined_text": combined_text}
    for fname in EMAIL_STRUCTURED_FEATURE_NAMES:
        row[fname] = float(features.get(fname, 0.0))
    df_in = pd.DataFrame([row])

    prob = float(pipeline.predict_proba(df_in)[0][1])
    label = "phishing" if prob >= 0.5 else "legitimate"
    return {
        "label": label,
        "phishing_probability": round(prob, 4),
        "version_tag": bundle.get("version_tag", "unknown"),
        "algorithm": bundle.get("algorithm", "unknown"),
    }
