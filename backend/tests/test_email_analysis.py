"""Tests for Phase 3: email parsing, .eml upload validation, and email forensic heuristics."""

from __future__ import annotations

import pytest

from app.core.security import validate_eml_upload
from app.email_analysis.heuristics import evaluate_email_heuristics
from app.email_analysis.parser import parse_email_bytes_or_text


SAMPLE_PHISH_EML = """From: "PayPal Security" <alert@paypa1-support.xyz>
To: victim@example.org
Reply-To: collector@proton-external-drop.top
Return-Path: <bounce@unverified-mailer.top>
Subject: URGENT: Your account has been suspended - verify immediately
Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=unverified-mailer.top; dmarc=fail
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUND123"

--BOUND123
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Dear Customer, unauthorized login detected! Verify your password within 24 hours.</p>
<a href="http://198.51.100.22/paypal/login">https://www.paypal.com/security</a>
<script>alert('xss')</script>
</body></html>

--BOUND123
Content-Type: application/octet-stream; name="invoice_scan.html"
Content-Disposition: attachment; filename="invoice_scan.html"

<html>fake attachment</html>
--BOUND123--
"""


SAMPLE_LEGIT_EML = """From: University IT Helpdesk <helpdesk@university.edu>
To: student@university.edu
Subject: Scheduled campus Wi-Fi maintenance on Sunday
Date: Thu, 05 Dec 2026 09:00:00 +0000

Hello,

Campus Wi-Fi maintenance will occur Sunday between 02:00 and 04:00 UTC.
See status updates at https://status.university.edu/network.

Regards,
Campus IT
"""


def test_email_parser_extracts_headers_auth_links_and_attachment_metadata():
    parsed = parse_email_bytes_or_text(SAMPLE_PHISH_EML)
    assert parsed.from_address == "alert@paypa1-support.xyz"
    assert parsed.reply_to_domain == "proton-external-drop.top"
    assert parsed.auth.headers_present is True
    assert parsed.auth.spf == "fail"
    assert parsed.auth.dmarc == "fail"
    assert len(parsed.links) >= 1
    assert any(l.text_href_mismatch for l in parsed.links)
    assert len(parsed.attachments) == 1
    assert parsed.attachments[0].filename == "invoice_scan.html"
    assert parsed.attachments[0].suspicious_extension is True
    # Ensure <script> tag content was stripped and never kept as active code
    assert "<script>" not in parsed.plain_text_body


def test_email_parser_does_not_fabricate_missing_auth_headers():
    parsed = parse_email_bytes_or_text(SAMPLE_LEGIT_EML)
    assert parsed.auth.headers_present is False
    assert parsed.auth.spf is None
    assert parsed.auth.dkim is None
    assert parsed.auth.dmarc is None


def test_email_heuristics_detect_mismatch_auth_fail_and_lures():
    parsed = parse_email_bytes_or_text(SAMPLE_PHISH_EML)
    score, indicators = evaluate_email_heuristics(parsed)
    rule_ids = {i.rule_id for i in indicators}
    assert "EMAIL_REPLY_TO_MISMATCH" in rule_ids
    assert "EMAIL_AUTH_SPF_FAIL" in rule_ids
    assert "EMAIL_AUTH_DMARC_FAIL" in rule_ids
    assert "EMAIL_MISMATCHED_HYPERLINK" in rule_ids
    assert "EMAIL_SUSPICIOUS_ATTACHMENT_META" in rule_ids
    assert score >= 75.0


def test_eml_upload_validation_blocks_executables_and_oversized():
    ok, _ = validate_eml_upload("suspicious.eml", SAMPLE_PHISH_EML.encode("utf-8"))
    assert ok is True

    bad_ext, msg_ext = validate_eml_upload("payload.exe", b"MZ\x90\x00")
    assert bad_ext is False
    assert "Unsupported file type" in msg_ext

    bad_magic, msg_magic = validate_eml_upload("disguised.eml", b"MZ\x90\x00\x03\x00\x00\x00")
    assert bad_magic is False
    assert "Binary or executable" in msg_magic


def test_analyze_email_and_upload_endpoints(client):
    resp = client.post(
        "/api/v1/analyze/email",
        json={"raw_email": SAMPLE_PHISH_EML, "store_raw_content": False},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["target_type"] == "email"
    assert data["raw_content_redacted"] is None
    assert data["final_risk_score"] >= 60.0
    assert data["risk_level"] in ("High", "Critical")

    upload_resp = client.post(
        "/api/v1/analyze/email/upload",
        files={"file": ("sample.eml", SAMPLE_LEGIT_EML.encode("utf-8"), "message/rfc822")},
    )
    assert upload_resp.status_code == 200
    legit = upload_resp.json()
    assert legit["parsed_data"]["auth"]["headers_present"] is False
    assert any("No SPF/DKIM/DMARC" in lim for lim in legit["limitations"])

    bad_upload = client.post(
        "/api/v1/analyze/email/upload",
        files={"file": ("evil.eml", b"MZ\x90\x00fake-pe", "application/octet-stream")},
    )
    assert bad_upload.status_code == 400
