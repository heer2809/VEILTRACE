"""SSRF-guarded TLS certificate metadata inspector."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any, Dict

from app.core.security import validate_outbound_url_ssrf


def inspect_domain_tls(domain: str, timeout: float = 4.0) -> Dict[str, Any]:
    """Perform a handshake-only TLS inspection on port 443 after SSRF verification."""
    ssrf = validate_outbound_url_ssrf(f"https://{domain}", resolve_dns=True)
    if not ssrf.allowed:
        return {
            "status": "unavailable",
            "issuer": None,
            "subject": None,
            "not_before": None,
            "not_after": None,
            "days_remaining": None,
            "san_count": None,
            "notes": f"TLS inspection skipped/blocked: {ssrf.reason}",
        }

    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((ssrf.resolved_ips[0], 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
    except Exception as exc:
        return {
            "status": "unavailable",
            "issuer": None,
            "subject": None,
            "not_before": None,
            "not_after": None,
            "days_remaining": None,
            "san_count": None,
            "notes": f"TLS handshake unavailable: {type(exc).__name__}.",
        }

    if not cert:
        return {
            "status": "unavailable",
            "issuer": None,
            "subject": None,
            "not_before": None,
            "not_after": None,
            "days_remaining": None,
            "san_count": None,
            "notes": "No peer certificate metadata returned.",
        }

    def _flatten_rdn(rdn_tuple) -> str:
        parts = []
        for item in rdn_tuple:
            for k, v in item:
                parts.append(f"{k}={v}")
        return ", ".join(parts)

    issuer = _flatten_rdn(cert.get("issuer", ()))
    subject = _flatten_rdn(cert.get("subject", ()))
    not_before = cert.get("notBefore")
    not_after = cert.get("notAfter")
    san_list = cert.get("subjectAltName", ())

    days_remaining = None
    if not_after:
        try:
            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_remaining = (exp_dt - datetime.now(timezone.utc)).days
        except ValueError:
            days_remaining = None

    return {
        "status": "available",
        "issuer": issuer or None,
        "subject": subject or None,
        "not_before": not_before,
        "not_after": not_after,
        "days_remaining": days_remaining,
        "san_count": len(san_list),
        "notes": "Verified TLS handshake certificate metadata on TCP/443.",
    }
