"""Security, sanitization, upload validation, and SSRF protection utilities."""

from __future__ import annotations

import html
import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import List, Tuple
from urllib.parse import urlparse

from app.core.config import settings

ALLOWED_URL_SCHEMES = {"http", "https"}
DISALLOWED_MAGIC_PREFIXES = (
    b"MZ",        # PE/EXE/DLL
    b"\x7fELF",   # ELF executable
    b"%PDF-",     # PDF
    b"PK\x03\x04",  # ZIP/DOCX/XLSM
    b"\xd0\xcf\x11\xe0",  # OLE2/DOC/XLS
)

_HTML_TAG_RE = re.compile(r"<[^>]+>")
_SCRIPT_STYLE_RE = re.compile(r"(?is)<(script|style|iframe|object|embed)[^>]*>.*?</\1>")


def strip_html_safely(raw_html: str) -> str:
    """Remove script/style blocks and HTML tags, returning decoded plain text."""
    if not raw_html:
        return ""
    cleaned = _SCRIPT_STYLE_RE.sub(" ", raw_html)
    cleaned = _HTML_TAG_RE.sub(" ", cleaned)
    cleaned = html.unescape(cleaned)
    return re.sub(r"\s+", " ", cleaned).strip()


def sanitize_display_text(value: str, max_len: int = 2000) -> str:
    """Normalize control characters and cap length for safe UI display/storage."""
    if not value:
        return ""
    # Strip ASCII control chars except newline/tab
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", value)
    return cleaned[:max_len]


def redact_email_preview(raw_text: str, max_len: int = 240) -> str:
    """Create a minimal privacy-aware preview without storing full sensitive payloads."""
    cleaned = sanitize_display_text(raw_text, max_len=max_len)
    # Mask long numeric sequences (potential account/card numbers)
    cleaned = re.sub(r"\b\d{8,19}\b", "[REDACTED_NUMBER]", cleaned)
    return cleaned


def validate_eml_upload(filename: str, content: bytes) -> Tuple[bool, str]:
    """Validate uploaded email file size, extension, and binary safety."""
    if not filename:
        return False, "Missing filename."
    lower_name = filename.lower().strip()
    if not (lower_name.endswith(".eml") or lower_name.endswith(".txt")):
        return False, "Unsupported file type. Only .eml and plain-text RFC-822 files are accepted."
    if not content:
        return False, "Uploaded file is empty."
    if len(content) > settings.max_email_upload_bytes:
        return (
            False,
            f"File exceeds maximum allowed size of {settings.max_email_upload_bytes // (1024 * 1024)} MB.",
        )
    for magic in DISALLOWED_MAGIC_PREFIXES:
        if content.startswith(magic):
            return False, "Binary or executable payload signature detected; upload rejected."
    # Check excessive non-printable binary bytes
    sample = content[:4096]
    if b"\x00" in sample:
        return False, "Null bytes detected in uploaded file; expected text RFC-5322 email."
    return True, "OK"


@dataclass
class SSRFCheckResult:
    allowed: bool
    reason: str
    resolved_ips: List[str]


def is_ip_public_and_routable(ip_str: str) -> Tuple[bool, str]:
    """Return True only if ip_str is globally routable (not private/loopback/link-local/reserved)."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False, f"Invalid IP address: {ip_str}"

    if ip_obj.is_private:
        return False, "Private network address blocked by SSRF policy."
    if ip_obj.is_loopback:
        return False, "Loopback address blocked by SSRF policy."
    if ip_obj.is_link_local:
        return False, "Link-local address blocked by SSRF policy."
    if ip_obj.is_multicast:
        return False, "Multicast address blocked by SSRF policy."
    if ip_obj.is_reserved:
        return False, "Reserved address blocked by SSRF policy."
    if ip_obj.is_unspecified:
        return False, "Unspecified address blocked by SSRF policy."
    # Explicit CGNAT 100.64.0.0/10 check for IPv4
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in ipaddress.IPv4Network("100.64.0.0/10"):
        return False, "Carrier-grade NAT (100.64.0.0/10) address blocked by SSRF policy."
    if not ip_obj.is_global:
        return False, "Non-global IP address blocked by SSRF policy."
    return True, "OK"


def validate_outbound_url_ssrf(url: str, resolve_dns: bool = True) -> SSRFCheckResult:
    """Validate that a URL uses http(s) and does not target internal/private infrastructure."""
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_URL_SCHEMES:
        return SSRFCheckResult(False, f"Unsupported or unsafe scheme '{scheme}'.", [])

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        return SSRFCheckResult(False, "Missing hostname in URL.", [])

    if hostname in {"localhost", "localhost.localdomain"} or hostname.endswith(".local") or hostname.endswith(".internal"):
        return SSRFCheckResult(False, f"Internal hostname '{hostname}' blocked by SSRF policy.", [])

    # Direct IP literal check
    try:
        ipaddress.ip_address(hostname)
        ok, reason = is_ip_public_and_routable(hostname)
        return SSRFCheckResult(ok, reason, [hostname] if ok else [])
    except ValueError:
        pass

    if not resolve_dns:
        return SSRFCheckResult(True, "Syntax and hostname checks passed (DNS resolution skipped).", [])

    try:
        addr_info = socket.getaddrinfo(hostname, parsed.port or (443 if scheme == "https" else 80), type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return SSRFCheckResult(False, f"DNS resolution failed for '{hostname}': {exc}", [])

    resolved_ips: List[str] = []
    for entry in addr_info:
        ip_str = entry[4][0]
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)
        ok, reason = is_ip_public_and_routable(ip_str)
        if not ok:
            return SSRFCheckResult(False, f"Resolved IP {ip_str} rejected: {reason}", resolved_ips)

    if not resolved_ips:
        return SSRFCheckResult(False, "No IP addresses resolved for hostname.", [])
    return SSRFCheckResult(True, "Public routable target verified.", resolved_ips)
