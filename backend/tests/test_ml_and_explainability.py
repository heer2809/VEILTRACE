"""Tests for Phase 4 & 5: ML preprocessing, prediction consistency, explainability, and model API."""

from __future__ import annotations

import numpy as np

from app.email_analysis.parser import EMAIL_STRUCTURED_FEATURE_NAMES, parse_email_bytes_or_text
from app.explainability.explainer import explain_email_prediction, explain_url_prediction
from app.ml.features import UrlLexicalTransformer
from app.ml.predictor import predict_email, predict_url
from app.url_analysis.parser import URL_LEXICAL_FEATURE_NAMES, parse_url_safely


def test_url_lexical_transformer_outputs_fixed_shape():
    transformer = UrlLexicalTransformer()
    mat = transformer.transform([
        "https://docs.python.org/3/",
        "http://198.51.100.12/login/verify?id=1",
    ])
    assert isinstance(mat, np.ndarray)
    assert mat.shape == (2, len(URL_LEXICAL_FEATURE_NAMES))
    assert not np.isnan(mat).any()


def test_url_prediction_and_explainability_consistency():
    parsed = parse_url_safely("http://198.51.100.22/paypal/login/verify-account")
    pred = predict_url(parsed.normalized_url, parsed.features)
    if pred is None:
        return  # Model artifacts not trained yet in isolated CI
    assert pred["label"] in ("phishing", "legitimate")
    assert 0.0 <= pred["phishing_probability"] <= 1.0

    expl = explain_url_prediction(parsed.normalized_url, parsed.features, None, pred)
    assert expl is not None
    assert len(expl["contributions"]) > 0
    for c in expl["contributions"]:
        assert c["direction"] in ("phishing", "legitimate")


def test_email_prediction_and_explainability_consistency():
    raw = (
        "From: Security <alert@paypa1-verify.xyz>\n"
        "Reply-To: drop@evil.top\n"
        "Subject: URGENT: Verify your password immediately\n\n"
        "Your account was suspended. Click http://198.51.100.12/login now."
    )
    parsed = parse_email_bytes_or_text(raw)
    assert len(parsed.features) == len(EMAIL_STRUCTURED_FEATURE_NAMES)
    pred = predict_email(parsed.combined_ml_text, parsed.features)
    if pred is None:
        return
    assert pred["label"] in ("phishing", "legitimate")
    assert 0.0 <= pred["phishing_probability"] <= 1.0

    expl = explain_email_prediction(parsed.combined_ml_text, parsed.features, None, pred)
    assert expl is not None
    assert len(expl["contributions"]) > 0


def test_explain_and_model_metrics_endpoints(client):
    resp = client.post(
        "/api/v1/analyze/url",
        json={"url": "http://login.paypal-verify.xyz/signin", "trace_redirects": False},
    )
    assert resp.status_code == 200
    inv_id = resp.json()["id"]

    exp_resp = client.get(f"/api/v1/explain/{inv_id}")
    assert exp_resp.status_code == 200
    exp_data = exp_resp.json()
    assert "explanation" in exp_data
    assert "risk_breakdown" in exp_data["explanation"]

    metrics_resp = client.get("/api/v1/model/metrics")
    assert metrics_resp.status_code == 200
    assert "models" in metrics_resp.json()
