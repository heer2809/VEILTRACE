"""Scikit-learn compatible feature extraction transformers for URL and Email pipelines."""

from __future__ import annotations

from typing import Iterable, List

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

from app.email_analysis.parser import EMAIL_STRUCTURED_FEATURE_NAMES, parse_email_bytes_or_text
from app.url_analysis.parser import URL_LEXICAL_FEATURE_NAMES, parse_url_safely


class UrlLexicalTransformer(BaseEstimator, TransformerMixin):
    """Extract deterministic URL lexical feature matrix from raw URL strings."""

    def fit(self, X: Iterable[str], y=None):
        return self

    def transform(self, X: Iterable[str]) -> np.ndarray:
        rows: List[List[float]] = []
        for raw_url in X:
            try:
                parsed = parse_url_safely(str(raw_url))
                rows.append([parsed.features[name] for name in URL_LEXICAL_FEATURE_NAMES])
            except ValueError:
                rows.append([0.0 for _ in URL_LEXICAL_FEATURE_NAMES])
        return np.asarray(rows, dtype=np.float64)

    def get_feature_names_out(self, input_features=None):
        return np.asarray(URL_LEXICAL_FEATURE_NAMES, dtype=object)


class EmailTextSelector(BaseEstimator, TransformerMixin):
    """Select text column from DataFrame/dict sequence for TF-IDF inside Pipeline."""

    def __init__(self, field: str = "combined_text") -> None:
        self.field = field

    def fit(self, X, y=None):
        return self

    def transform(self, X) -> List[str]:
        if hasattr(X, "__getitem__") and hasattr(X, "columns"):
            return [str(v) for v in X[self.field].fillna("").tolist()]
        return [str(item.get(self.field, "")) for item in X]


class EmailStructuredSelector(BaseEstimator, TransformerMixin):
    """Select numeric email forensic columns in fixed schema order."""

    def fit(self, X, y=None):
        return self

    def transform(self, X) -> np.ndarray:
        if hasattr(X, "columns"):
            return X[EMAIL_STRUCTURED_FEATURE_NAMES].astype(np.float64).to_numpy()
        rows = []
        for item in X:
            rows.append([float(item.get(name, 0.0)) for name in EMAIL_STRUCTURED_FEATURE_NAMES])
        return np.asarray(rows, dtype=np.float64)

    def get_feature_names_out(self, input_features=None):
        return np.asarray(EMAIL_STRUCTURED_FEATURE_NAMES, dtype=object)


def extract_email_feature_row(raw_email: str) -> dict:
    """Parse an email into the unified ML input dict (text + structured features)."""
    parsed = parse_email_bytes_or_text(raw_email)
    row = {"combined_text": parsed.combined_ml_text}
    row.update(parsed.features)
    return row
