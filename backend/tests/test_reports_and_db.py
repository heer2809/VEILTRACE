"""Tests for Phase 8: Indicator explorer, PDF/CSV report generation, and privacy settings."""

from __future__ import annotations

from pathlib import Path


def test_indicator_explorer_reports_and_privacy_purge(client, tmp_path, monkeypatch):
    # Redirect generated report output to pytest tmp_path
    monkeypatch.setattr("app.reporting.generator.REPORTS_DIR", tmp_path)

    r1 = client.post(
        "/api/v1/analyze/url",
        json={"url": "http://login.paypal-verify.xyz/signin", "trace_redirects": False},
    )
    assert r1.status_code == 200
    inv_id = r1.json()["id"]

    # Indicators explorer + relationship graph
    ind_res = client.get("/api/v1/indicators")
    assert ind_res.status_code == 200
    ind_data = ind_res.json()
    assert len(ind_data["indicators"]) >= 2
    assert len(ind_data["graph"]["edges"]) >= 1

    # Generate PDF report
    pdf_gen = client.post(
        "/api/v1/reports/generate",
        json={"investigation_id": inv_id, "report_format": "pdf"},
    )
    assert pdf_gen.status_code == 200
    pdf_meta = pdf_gen.json()
    assert pdf_meta["report_format"] == "pdf"
    dl_pdf = client.get(f"/api/v1/reports/{pdf_meta['id']}/download")
    assert dl_pdf.status_code == 200
    assert dl_pdf.content.startswith(b"%PDF-")

    # Generate CSV report
    csv_gen = client.post(
        "/api/v1/reports/generate",
        json={"investigation_id": inv_id, "report_format": "csv"},
    )
    assert csv_gen.status_code == 200
    csv_meta = csv_gen.json()
    dl_csv = client.get(f"/api/v1/reports/{csv_meta['id']}/download")
    assert dl_csv.status_code == 200
    assert b"case_summary" in dl_csv.content

    # List reports
    rep_list = client.get("/api/v1/reports").json()["reports"]
    assert len(rep_list) == 2

    # Settings read + update + purge
    s_get = client.get("/api/v1/settings")
    assert s_get.status_code == 200
    assert s_get.json()["integrations"]["virustotal"] == "not_configured"

    s_put = client.put("/api/v1/settings", json={"retention_days": 14, "store_raw_email": False})
    assert s_put.status_code == 200
    assert s_put.json()["retention_days"] == 14

    purge_res = client.post("/api/v1/settings/purge?mode=all")
    assert purge_res.status_code == 200
    assert purge_res.json()["purged_investigations"] == 1
