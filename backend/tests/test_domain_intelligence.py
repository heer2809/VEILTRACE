"""Tests for Phase 6: Domain intelligence, SSRF checks, and honest unavailable/not_configured states."""

from __future__ import annotations

from app.domain_intelligence.reputation import query_external_reputation
from app.domain_intelligence.tls_inspector import inspect_domain_tls


def test_domain_inspect_rejects_internal_and_invalid_domains(client):
    resp = client.post("/api/v1/domain/inspect", json={"domain": "localhost.local"})
    assert resp.status_code == 400

    resp_bad = client.post("/api/v1/domain/inspect", json={"domain": "not a domain"})
    assert resp_bad.status_code == 400


def test_tls_inspector_blocks_loopback_via_ssrf_guard():
    res = inspect_domain_tls("localhost")
    assert res["status"] == "unavailable"
    assert res["issuer"] is None
    assert "blocked" in res["notes"].lower()


def test_external_reputation_reports_not_configured_without_api_keys():
    rep = query_external_reputation("example.org")
    assert rep["overall_status"] == "not_configured"
    assert all(p["status"] == "not_configured" for p in rep["providers"])


def test_domain_inspect_returns_honest_structure_when_mocked_offline(client, monkeypatch):
    monkeypatch.setattr(
        "app.api.v1.domain.lookup_domain_dns",
        lambda _d: {
            "status": "unavailable",
            "a_records": [],
            "aaaa_records": [],
            "mx_records": [],
            "ns_records": [],
            "txt_records": [],
            "spf_present": False,
            "dmarc_present": False,
            "dmarc_policy": None,
            "notes": "Offline test",
        },
    )
    monkeypatch.setattr(
        "app.api.v1.domain.inspect_domain_tls",
        lambda _d: {
            "status": "unavailable",
            "issuer": None,
            "subject": None,
            "not_before": None,
            "not_after": None,
            "days_remaining": None,
            "san_count": None,
            "notes": "Offline test",
        },
    )
    monkeypatch.setattr(
        "app.api.v1.domain.lookup_domain_rdap",
        lambda _d: {
            "status": "unavailable",
            "registrar": None,
            "created_date": None,
            "domain_age_days": None,
            "notes": "Offline test",
        },
    )

    resp = client.post("/api/v1/domain/inspect", json={"domain": "example.org"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["domain"] == "example.org"
    assert data["dns"]["status"] == "unavailable"
    assert data["tls"]["status"] == "unavailable"
    assert data["rdap"]["domain_age_days"] is None
    assert data["reputation"]["overall_status"] == "not_configured"
