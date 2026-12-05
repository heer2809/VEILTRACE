"""Tests for Phase 9: Security edge cases, risk engine renormalization, and log redaction."""

from __future__ import annotations

import logging

from app.core.logging import RedactingFilter
from app.core.risk_engine import aggregate_risk
from app.core.security import is_ip_public_and_routable, strip_html_safely, validate_eml_upload
from app.email_analysis.parser import parse_email_bytes_or_text


def test_ssrf_ip_classifier_blocks_all_non_public_ranges():
    blocked = ["127.0.0.1", "10.1.2.3", "172.16.5.4", "192.168.0.10", "169.254.169.254", "100.64.1.1", "0.0.0.0", "::1"]
    for ip in blocked:
        ok, _ = is_ip_public_and_routable(ip)
        assert ok is False, f"{ip} must be blocked"

    ok_pub, _ = is_ip_public_and_routable("93.184.216.34")
    assert ok_pub is True


def test_html_sanitizer_strips_scripts_and_tags():
    raw = "<div>Hello <script>fetch('http://evil')</script><b>Analyst</b></div>"
    cleaned = strip_html_safely(raw)
    assert "script" not in cleaned.lower()
    assert "fetch" not in cleaned.lower()
    assert "Hello Analyst" in cleaned


def test_malformed_email_charset_falls_back_safely():
    raw = (
        b"From: attacker@example.xyz\r\n"
        b"Subject: Test malformed charset\r\n"
        b"Content-Type: text/plain; charset=utf-8x-priority: 3\r\n\r\n"
        b"Please verify at http://example.xyz/login"
    )
    parsed = parse_email_bytes_or_text(raw)
    assert parsed.subject == "Test malformed charset"
    assert len(parsed.links) == 1


def test_upload_validation_rejects_oversized_and_null_bytes(monkeypatch):
    monkeypatch.setattr("app.core.security.settings.max_email_upload_bytes", 100)
    ok_size, msg_size = validate_eml_upload("big.eml", b"A" * 101)
    assert ok_size is False
    assert "exceeds maximum" in msg_size

    ok_null, msg_null = validate_eml_upload("bad.eml", b"From: a@b.com\x00body")
    assert ok_null is False
    assert "Null bytes" in msg_null


def test_log_redacting_filter_scrubs_secrets():
    filt = RedactingFilter()
    record = logging.LogRecord(
        name="veiltrace",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Calling API with api_key=supersecret123 and Authorization: Bearer abcdef123456",
        args=(),
        exc_info=None,
    )
    assert filt.filter(record) is True
    assert "supersecret123" not in record.msg
    assert "abcdef123456" not in record.msg
    assert "[REDACTED]" in record.msg


def test_risk_engine_renormalizes_when_external_reputation_unavailable():
    res = aggregate_risk(
        target_type="url",
        ml_label="phishing",
        ml_phishing_prob=0.90,
        ml_available=True,
        heuristic_score=80.0,
        rule_ids=["URL_IP_HOSTNAME"],
        external_reputation_status="not_configured",
        external_reputation_score=None,
        ml_weight=0.45,
        heuristic_weight=0.40,
        reputation_weight=0.15,
    )
    # Effective weights: 0.45 / 0.85 = 0.5294, 0.40 / 0.85 = 0.4706 -> score ~ 85.29
    assert abs(sum(res.weights_used.values()) - 1.0) < 0.01
    assert "reputation" not in res.weights_used
    assert res.final_risk_score > 80.0
    assert res.risk_level == "Critical"
