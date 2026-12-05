"""Explainable AI (SHAP & Linear/Tree feature attribution) layer for VEILTRACE."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd
import shap

from app.email_analysis.parser import EMAIL_STRUCTURED_FEATURE_NAMES
from app.ml.predictor import _load_bundle, _resolve_artifact_path


_FRIENDLY_LABELS = {
    "url_length": "Total URL length",
    "hostname_length": "Hostname length",
    "path_length": "URL path length",
    "query_length": "Query string length",
    "subdomain_count": "Subdomain depth",
    "dot_count": "Total dot count",
    "hyphen_count": "Hyphen count",
    "underscore_count": "Underscore count",
    "slash_count": "Slash count",
    "question_mark_count": "Query delimiter (?) count",
    "equal_count": "Parameter (=) count",
    "at_symbol_count": "'@' symbol presence",
    "percent_encoding_count": "Percent-encoded sequences",
    "digit_ratio": "Numeric digit ratio",
    "has_ip_hostname": "Direct IP hostname",
    "is_https": "HTTPS scheme present",
    "suspicious_tld_flag": "High-abuse TLD flag",
    "punycode_flag": "Punycode (xn--) flag",
    "has_port": "Explicit TCP port",
    "brand_keyword_mismatch": "Brand keyword outside official domain",
    "shortener_domain_flag": "URL shortener domain",
    "hostname_entropy": "Hostname Shannon entropy",
    "sensitive_path_token_count": "Sensitive auth/lure terms in path",
    "url_count": "Embedded URL count",
    "has_ip_url": "Embedded IP-based URL",
    "sender_reply_to_mismatch": "From / Reply-To domain mismatch",
    "return_path_mismatch": "From / Return-Path domain mismatch",
    "urgency_keyword_count": "Urgency/coercion keywords",
    "credential_keyword_count": "Credential request keywords",
    "financial_keyword_count": "Financial/billing lure keywords",
    "uppercase_ratio": "Uppercase character ratio",
    "exclamation_count": "Exclamation mark count",
    "html_part_present": "HTML MIME part present",
    "mismatched_anchor_count": "Hyperlink text vs href mismatch",
    "suspicious_attachment_ext_count": "Suspicious attachment extension count",
    "auth_spf_fail": "SPF failure header",
    "auth_dmarc_fail": "DMARC failure header",
}


def _prettify_feature_name(raw_name: str) -> str:
    # Strip sklearn pipeline prefixes such as "lexical__", "structured__", "char_ngram__", "text__"
    if "__" in raw_name:
        prefix, leaf = raw_name.split("__", 1)
    else:
        prefix, leaf = "", raw_name

    if leaf in _FRIENDLY_LABELS:
        return _FRIENDLY_LABELS[leaf]
    if prefix == "char_ngram":
        return f"URL char pattern '{leaf}'"
    if prefix == "text":
        return f"Email token '{leaf}'"
    return leaf.replace("_", " ")


def _compute_contributions_from_bundle(
    bundle: dict,
    transformed_row: np.ndarray,
    raw_feature_values: Dict[str, float],
    top_k: int = 10,
) -> Dict[str, Any]:
    pipeline = bundle["pipeline"]
    clf = pipeline.named_steps["clf"]
    feature_names: List[str] = bundle.get("feature_names") or [
        f"feature_{i}" for i in range(transformed_row.shape[1])
    ]
    bg_mean = bundle.get("background_mean")

    shap_vals: Optional[np.ndarray] = None
    method = "Feature contribution attribution"

    if hasattr(clf, "estimators_") or hasattr(clf, "tree_"):
        # Tree-based classifier (RandomForest / GradientBoosting) -> SHAP TreeExplainer
        try:
            explainer = shap.TreeExplainer(clf)
            raw_shap = explainer.shap_values(transformed_row)
            if isinstance(raw_shap, list):
                shap_vals = np.asarray(raw_shap[1][0], dtype=float)
            elif isinstance(raw_shap, np.ndarray) and raw_shap.ndim == 3:
                # shape (1, n_features, 2)
                shap_vals = np.asarray(raw_shap[0, :, 1], dtype=float)
            else:
                shap_vals = np.asarray(raw_shap[0], dtype=float)
            method = f"SHAP TreeExplainer ({bundle.get('algorithm', 'TreeModel')})"
        except Exception:
            shap_vals = None

    if shap_vals is None and hasattr(clf, "coef_"):
        # Linear model (LogisticRegression) -> Exact Linear SHAP log-odds attribution: w_i * (x_i - E[x_i])
        coefs = np.asarray(clf.coef_[0], dtype=float)
        x_vec = np.asarray(transformed_row[0], dtype=float)
        mean_vec = np.asarray(bg_mean, dtype=float) if bg_mean is not None else np.zeros_like(x_vec)
        shap_vals = coefs * (x_vec - mean_vec)
        method = "Linear SHAP (exact log-odds feature attribution)"

    if shap_vals is None:
        return {"method": "Unavailable for active model", "contributions": []}

    # Select top_k by absolute magnitude
    order = np.argsort(np.abs(shap_vals))[::-1][:top_k]
    contributions = []
    for idx in order:
        val = float(shap_vals[idx])
        if abs(val) < 1e-6:
            continue
        raw_name = feature_names[idx] if idx < len(feature_names) else f"feature_{idx}"
        leaf_name = raw_name.split("__", 1)[-1]
        display_name = _prettify_feature_name(raw_name)
        observed_val = raw_feature_values.get(leaf_name)
        if observed_val is None:
            observed_val = round(float(transformed_row[0, idx]), 4)

        direction = "phishing" if val > 0 else "legitimate"
        interp = (
            f"Increased phishing log-odds/score by {abs(val):.3f}"
            if val > 0
            else f"Shifted prediction toward legitimate by {abs(val):.3f}"
        )
        contributions.append(
            {
                "feature": display_name,
                "value": observed_val,
                "contribution": round(val, 4),
                "direction": direction,
                "interpretation": interp,
            }
        )

    return {"method": method, "contributions": contributions}


def explain_url_prediction(
    normalized_url: str,
    features: Dict[str, float],
    artifact_path: Optional[str],
    _pred: dict,
) -> Optional[Dict[str, Any]]:
    resolved = _resolve_artifact_path("url", artifact_path)
    if resolved is None:
        return None
    bundle = _load_bundle(str(resolved))
    if not bundle:
        return None

    transformed = bundle["pipeline"].named_steps["features"].transform([normalized_url])
    dense_row = transformed.toarray() if hasattr(transformed, "toarray") else np.asarray(transformed)
    return _compute_contributions_from_bundle(bundle, dense_row, features, top_k=10)


def explain_email_prediction(
    combined_text: str,
    features: Dict[str, float],
    artifact_path: Optional[str],
    _pred: dict,
) -> Optional[Dict[str, Any]]:
    resolved = _resolve_artifact_path("email", artifact_path)
    if resolved is None:
        return None
    bundle = _load_bundle(str(resolved))
    if not bundle:
        return None

    row = {"combined_text": combined_text}
    for fname in EMAIL_STRUCTURED_FEATURE_NAMES:
        row[fname] = float(features.get(fname, 0.0))
    df_in = pd.DataFrame([row])

    transformed = bundle["pipeline"].named_steps["features"].transform(df_in)
    dense_row = transformed.toarray() if hasattr(transformed, "toarray") else np.asarray(transformed)
    return _compute_contributions_from_bundle(bundle, dense_row, features, top_k=10)
