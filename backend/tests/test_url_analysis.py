"""Tests for Phase 2: URL parsing, heuristics, SSRF protection, and URL analysis API."""

from __future__ import annotations

import pytest

from app.core.security import validate_outbound_url_ssrf
from app.url_analysis.heuristics import evaluate_url_heuristics
from app.url_analysis.parser import parse_url_safely


def test_url_parser_extracts_structural_components():
    parsed = parse_url_safely("https://accounts.example.co.uk:8443/auth/login?next=dashboard&id=42")
    assert parsed.scheme == "https"
    assert parsed.hostname == "accounts.example.co.uk"
    assert parsed.registered_domain == "example.co.uk"
    assert parsed.subdomain == "accounts"
    assert parsed.tld == "co.uk"
    assert parsed.port == 8443
    assert parsed.query_param_keys == ["next", "id"]
    assert parsed.features["is_https"] == 1.0
    assert parsed.features["has_port"] == 1.0


def test_url_parser_rejects_unsafe_schemes_and_malformed_input():
    with pytest.raises(ValueError, match="Unsafe or non-web URL scheme"):
        parse_url_safely("javascript:alert(1)")
    with pytest.raises(ValueError, match="Unsafe or non-web URL scheme"):
        parse_url_safely("file:///etc/passwd")
    with pytest.raises(ValueError):
        parse_url_safely("http://example.com\r\nInjected: header")


def test_url_heuristics_flag_ip_brand_and_lookalike():
    ip_parsed = parse_url_safely("http://192.168.1.55/paypal/login/verify")
    score, indicators = evaluate_url_heuristics(ip_parsed)
    rule_ids = {ind.rule_id for ind in indicators}
    assert "URL_IP_HOSTNAME" in rule_ids
    assert "URL_NO_HTTPS" in rule_ids
    assert "URL_CREDENTIAL_LURE_TOKENS" in rule_ids
    assert score >= 45.0

    lookalike_parsed = parse_url_safely("https://paypa1-secure.xyz/signin")
    _score2, ind2 = evaluate_url_heuristics(lookalike_parsed)
    assert any(i.rule_id in ("URL_HIGH_ABUSE_TLD", "URL_BRAND_IN_SUBDOMAIN_OR_PATH") for i in ind2)

    typosquat_parsed = parse_url_safely("https://paypa1.com/login")
    _score3, ind3 = evaluate_url_heuristics(typosquat_parsed)
    assert any(i.rule_id == "URL_LOOKALIKE_DOMAIN" for i in ind3)


def test_ssrf_guard_blocks_loopback_private_and_link_local():
    for blocked_url in (
        "http://127.0.0.1:8080/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://192.168.1.1/",
        "http://localhost/health",
        "http://[::1]/",
    ):
        res = validate_outbound_url_ssrf(blocked_url, resolve_dns=False)
        assert res.allowed is False, f"Expected SSRF block for {blocked_url}"


def test_analyze_url_endpoint_persists_and_updates_dashboard(client):
    resp = client.post(
        "/api/v1/analyze/url",
        json={
            "url": "http://login.microsoft.verify-account.xyz/auth/signin?session=123",
            "trace_redirects": False,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["target_type"] == "url"
    assert data["case_ref"].startswith("VT-URL-")
    assert data["heuristic_score"] > 30.0
    assert data["final_risk_score"] > 30.0
    assert len(data["heuristic_indicators"]) >= 3
    assert data["parsed_data"]["redirect_trace"]["status"] == "skipped"

    inv_id = data["id"]
    get_resp = client.get(f"/api/v1/investigations/{inv_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["case_ref"] == data["case_ref"]

    dash = client.get("/api/v1/dashboard/summary").json()
    assert dash["total_urls_analysed"] == 1
    assert dash["total_investigations"] == 1
