"""Safe RFC-5322 / .eml email parser. Never executes attachments, scripts, or HTML."""

from __future__ import annotations

import email
import re
from dataclasses import asdict, dataclass, field
from email import policy
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from app.core.security import sanitize_display_text, strip_html_safely
from app.url_analysis.parser import PROTECTED_BRANDS, parse_url_safely

_URL_RE = re.compile(r"https?://[^\s<>'\"\)\]]+", re.IGNORECASE)
_SUSPICIOUS_ATTACHMENT_EXTS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf",
    ".hta", ".iso", ".img", ".lnk", ".docm", ".xlsm", ".pptm", ".html", ".htm",
    ".zip", ".rar", ".7z", ".jar", ".msi",
}

URGENCY_PATTERNS = [
    r"\burgent\b", r"\bimmediately\b", r"\bwithin 24 hours\b", r"\bwithin 48 hours\b",
    r"\bsuspend(?:ed|ing)?\b", r"\baccount (?:locked|restricted|disabled|closed)\b",
    r"\bfinal notice\b", r"\bunauthorized (?:access|activity|login)\b",
    r"\baction required\b", r"\bverify your (?:account|identity)\b", r"\bexpire[sd]?\b",
]
CREDENTIAL_PATTERNS = [
    r"\bpassword\b", r"\bpasscode\b", r"\blog\s?in\b", r"\bsign\s?in\b",
    r"\bcredential", r"\breset your\b", r"\b2fa\b", r"\botp\b", r"\bpin\b",
    r"\bsecurity code\b", r"\bconfirm your identity\b",
]
FINANCIAL_PATTERNS = [
    r"\bwire transfer\b", r"\bgift card\b", r"\binvoice\b", r"\boverdue\b",
    r"\bpayment (?:failed|declined|pending)\b", r"\brefund\b", r"\btax\b",
    r"\bbank account\b", r"\bcredit card\b", r"\bbilling\b",
]

EMAIL_STRUCTURED_FEATURE_NAMES: List[str] = [
    "url_count",
    "has_ip_url",
    "sender_reply_to_mismatch",
    "return_path_mismatch",
    "urgency_keyword_count",
    "credential_keyword_count",
    "financial_keyword_count",
    "uppercase_ratio",
    "exclamation_count",
    "html_part_present",
    "mismatched_anchor_count",
    "suspicious_attachment_ext_count",
    "auth_spf_fail",
    "auth_dmarc_fail",
]


class _SafeAnchorExtractor(HTMLParser):
    """Extract <a href="..."> visible text pairs without executing or rendering HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: List[Tuple[str, str]] = []
        self._in_a = False
        self._current_href = ""
        self._text_parts: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag.lower() == "a":
            attr_map = {k.lower(): (v or "") for k, v in attrs}
            self._in_a = True
            self._current_href = attr_map.get("href", "").strip()
            self._text_parts = []

    def handle_data(self, data: str) -> None:
        if self._in_a:
            self._text_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._in_a:
            text = re.sub(r"\s+", " ", "".join(self._text_parts)).strip()
            if self._current_href:
                self.anchors.append((self._current_href, text))
            self._in_a = False
            self._current_href = ""
            self._text_parts = []


@dataclass
class AttachmentMeta:
    filename: str
    content_type: str
    size_bytes: int
    suspicious_extension: bool


@dataclass
class ExtractedLink:
    url: str
    anchor_text: str
    source: str  # plain_text | html_href
    text_href_mismatch: bool
    scheme_unsafe: bool


@dataclass
class AuthHeadersResult:
    headers_present: bool
    spf: Optional[str] = None
    dkim: Optional[str] = None
    dmarc: Optional[str] = None
    raw_authentication_results: Optional[str] = None
    raw_received_spf: Optional[str] = None


@dataclass
class ParsedEmail:
    from_display: str
    from_address: str
    from_domain: str
    to_addresses: List[str]
    reply_to_address: str
    reply_to_domain: str
    return_path_address: str
    return_path_domain: str
    subject: str
    date_header: str
    message_id: str
    auth: AuthHeadersResult
    received_hops: List[str]
    plain_text_body: str
    html_part_present: bool
    links: List[ExtractedLink]
    attachments: List[AttachmentMeta]
    features: Dict[str, float]
    combined_ml_text: str

    def to_dict(self) -> dict:
        return {
            "from_display": self.from_display,
            "from_address": self.from_address,
            "from_domain": self.from_domain,
            "to_addresses": self.to_addresses,
            "reply_to_address": self.reply_to_address,
            "reply_to_domain": self.reply_to_domain,
            "return_path_address": self.return_path_address,
            "return_path_domain": self.return_path_domain,
            "subject": self.subject,
            "date_header": self.date_header,
            "message_id": self.message_id,
            "auth": asdict(self.auth),
            "received_hops": self.received_hops,
            "plain_text_preview": sanitize_display_text(self.plain_text_body, 1500),
            "html_part_present": self.html_part_present,
            "links": [asdict(l) for l in self.links],
            "attachments": [asdict(a) for a in self.attachments],
            "features": self.features,
        }


def _extract_domain(addr: str) -> str:
    if "@" in addr:
        return addr.split("@", 1)[1].strip().lower().strip(">")
    return ""


def _decode_payload_safely(payload: bytes, charset: Optional[str]) -> str:
    """Decode MIME payload bytes safely even when phishing emails declare malformed charsets."""
    if not payload:
        return ""
    for enc in (charset, "utf-8", "latin-1"):
        if not enc:
            continue
        try:
            return payload.decode(enc.strip(), errors="replace")
        except (LookupError, ValueError, UnicodeDecodeError):
            continue
    return payload.decode("utf-8", errors="replace")


def _parse_auth_headers(msg) -> AuthHeadersResult:
    auth_res_vals = [str(v) for v in msg.get_all("Authentication-Results", [])]
    recv_spf_vals = [str(v) for v in msg.get_all("Received-SPF", [])]
    dkim_sig_present = bool(msg.get_all("DKIM-Signature", []))

    if not auth_res_vals and not recv_spf_vals and not dkim_sig_present:
        return AuthHeadersResult(headers_present=False)

    joined_auth = " | ".join(auth_res_vals)
    joined_spf = " | ".join(recv_spf_vals)

    def _find_verdict(pattern: str, text: str) -> Optional[str]:
        m = re.search(pattern, text, re.IGNORECASE)
        return m.group(1).lower() if m else None

    spf = _find_verdict(r"\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)", joined_auth)
    if not spf and joined_spf:
        spf = _find_verdict(r"^\s*(pass|fail|softfail|neutral|none)", joined_spf)

    dkim = _find_verdict(r"\bdkim=(pass|fail|neutral|none|temperror|permerror)", joined_auth)
    if not dkim and dkim_sig_present:
        dkim = "signature_present_unverified"

    dmarc = _find_verdict(r"\bdmarc=(pass|fail|bestguesspass|none|temperror|permerror)", joined_auth)

    return AuthHeadersResult(
        headers_present=True,
        spf=spf,
        dkim=dkim,
        dmarc=dmarc,
        raw_authentication_results=sanitize_display_text(joined_auth, 500) if joined_auth else None,
        raw_received_spf=sanitize_display_text(joined_spf, 500) if joined_spf else None,
    )


def _check_anchor_mismatch(href: str, anchor_text: str) -> bool:
    """Detect when anchor text displays a URL/domain that differs from actual href host."""
    if not anchor_text or not href:
        return False
    m = _URL_RE.search(anchor_text)
    candidate = m.group(0) if m else ""
    if not candidate:
        dom_match = re.search(r"\b([a-zA-Z0-9-]+\.(?:com|org|net|edu|gov|io|co|uk|de|info))\b", anchor_text)
        if dom_match:
            candidate = f"https://{dom_match.group(1)}"
    if not candidate:
        return False

    try:
        href_host = (urlparse(href).hostname or "").lower()
        text_host = (urlparse(candidate).hostname or "").lower()
        if href_host and text_host and href_host != text_host and not href_host.endswith(f".{text_host}"):
            return True
    except Exception:
        return False
    return False


def parse_email_bytes_or_text(raw_input: bytes | str) -> ParsedEmail:
    """Parse raw email bytes or text into forensic structures safely."""
    if isinstance(raw_input, bytes):
        if not raw_input.strip():
            raise ValueError("Email input is empty.")
        msg = email.message_from_bytes(raw_input, policy=policy.default)
    elif isinstance(raw_input, str):
        if not raw_input.strip():
            raise ValueError("Email input is empty.")
        msg = email.message_from_string(raw_input, policy=policy.default)
    else:
        raise ValueError("Invalid email payload type.")

    from_display, from_addr = parseaddr(str(msg.get("From", "")))
    from_addr = from_addr.strip().lower()
    from_domain = _extract_domain(from_addr)

    to_pairs = getaddresses([str(v) for v in msg.get_all("To", [])])
    to_addresses = [addr.strip().lower() for _, addr in to_pairs if addr.strip()]

    _, reply_to_addr = parseaddr(str(msg.get("Reply-To", "")))
    reply_to_addr = reply_to_addr.strip().lower()
    reply_to_domain = _extract_domain(reply_to_addr)

    _, return_path_addr = parseaddr(str(msg.get("Return-Path", "")))
    return_path_addr = return_path_addr.strip().lower()
    return_path_domain = _extract_domain(return_path_addr)

    subject = sanitize_display_text(str(msg.get("Subject", "")), 400)
    date_header = sanitize_display_text(str(msg.get("Date", "")), 120)
    message_id = sanitize_display_text(str(msg.get("Message-ID", "")), 200)

    auth = _parse_auth_headers(msg)
    received_hops = [sanitize_display_text(str(r), 280) for r in msg.get_all("Received", [])[:10]]

    plain_parts: List[str] = []
    html_parts: List[str] = []
    attachments: List[AttachmentMeta] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = str(part.get_content_disposition() or "").lower()
            ctype = str(part.get_content_type() or "application/octet-stream").lower()
            fname = part.get_filename()
            payload = part.get_payload(decode=True) or b""

            if disp == "attachment" or fname:
                safe_name = sanitize_display_text(str(fname or "unnamed_attachment"), 180)
                ext = ""
                if "." in safe_name:
                    ext = "." + safe_name.rsplit(".", 1)[1].lower()
                attachments.append(
                    AttachmentMeta(
                        filename=safe_name,
                        content_type=ctype,
                        size_bytes=len(payload),
                        suspicious_extension=ext in _SUSPICIOUS_ATTACHMENT_EXTS,
                    )
                )
            elif ctype == "text/plain":
                plain_parts.append(_decode_payload_safely(payload, part.get_content_charset()))
            elif ctype == "text/html":
                html_parts.append(_decode_payload_safely(payload, part.get_content_charset()))
    else:
        ctype = str(msg.get_content_type() or "text/plain").lower()
        payload = msg.get_payload(decode=True)
        if payload is None:
            raw_str = str(msg.get_payload() or "")
        else:
            raw_str = _decode_payload_safely(payload, msg.get_content_charset())
        if ctype == "text/html":
            html_parts.append(raw_str)
        else:
            plain_parts.append(raw_str)

    # Fallback if raw text had no headers at all (user pasted plain message body)
    if not from_addr and not subject and not plain_parts and not html_parts and isinstance(raw_input, str):
        plain_parts.append(raw_input)

    html_joined = "\n".join(html_parts)
    plain_text_body = "\n".join(plain_parts).strip()
    if not plain_text_body and html_joined:
        plain_text_body = strip_html_safely(html_joined)

    # Extract URLs safely
    links_seen = set()
    extracted_links: List[ExtractedLink] = []

    if html_joined:
        parser = _SafeAnchorExtractor()
        try:
            parser.feed(html_joined)
        except Exception:
            pass
        for href, anchor_text in parser.anchors:
            if href in links_seen:
                continue
            links_seen.add(href)
            lower_href = href.lower().strip()
            unsafe = lower_href.startswith(("javascript:", "data:", "vbscript:", "file:"))
            extracted_links.append(
                ExtractedLink(
                    url=sanitize_display_text(href, 500),
                    anchor_text=sanitize_display_text(anchor_text, 200),
                    source="html_href",
                    text_href_mismatch=_check_anchor_mismatch(href, anchor_text),
                    scheme_unsafe=unsafe,
                )
            )

    for match in _URL_RE.findall(plain_text_body + "\n" + html_joined):
        cleaned_url = match.rstrip(".,;)>\"'")
        if cleaned_url not in links_seen:
            links_seen.add(cleaned_url)
            extracted_links.append(
                ExtractedLink(
                    url=sanitize_display_text(cleaned_url, 500),
                    anchor_text="",
                    source="plain_text",
                    text_href_mismatch=False,
                    scheme_unsafe=False,
                )
            )

    combined_text = f"{subject}\n{plain_text_body}".strip()
    lower_combined = combined_text.lower()

    urgency_hits = sum(1 for p in URGENCY_PATTERNS if re.search(p, lower_combined))
    cred_hits = sum(1 for p in CREDENTIAL_PATTERNS if re.search(p, lower_combined))
    fin_hits = sum(1 for p in FINANCIAL_PATTERNS if re.search(p, lower_combined))

    alpha_chars = [c for c in combined_text if c.isalpha()]
    upper_ratio = round(
        sum(1 for c in alpha_chars if c.isupper()) / max(len(alpha_chars), 1),
        4,
    )

    has_ip_url = 0.0
    for lnk in extracted_links:
        if not lnk.scheme_unsafe:
            try:
                if parse_url_safely(lnk.url).is_ip_hostname:
                    has_ip_url = 1.0
                    break
            except ValueError:
                pass

    reply_mismatch = 1.0 if (from_domain and reply_to_domain and from_domain != reply_to_domain) else 0.0
    return_mismatch = 1.0 if (from_domain and return_path_domain and from_domain != return_path_domain) else 0.0
    mismatched_anchors = sum(1 for l in extracted_links if l.text_href_mismatch)
    susp_att = sum(1 for a in attachments if a.suspicious_extension)

    features: Dict[str, float] = {
        "url_count": float(len(extracted_links)),
        "has_ip_url": has_ip_url,
        "sender_reply_to_mismatch": reply_mismatch,
        "return_path_mismatch": return_mismatch,
        "urgency_keyword_count": float(urgency_hits),
        "credential_keyword_count": float(cred_hits),
        "financial_keyword_count": float(fin_hits),
        "uppercase_ratio": upper_ratio,
        "exclamation_count": float(combined_text.count("!")),
        "html_part_present": 1.0 if html_parts else 0.0,
        "mismatched_anchor_count": float(mismatched_anchors),
        "suspicious_attachment_ext_count": float(susp_att),
        "auth_spf_fail": 1.0 if auth.spf in ("fail", "softfail", "permerror") else 0.0,
        "auth_dmarc_fail": 1.0 if auth.dmarc in ("fail", "permerror") else 0.0,
    }

    return ParsedEmail(
        from_display=sanitize_display_text(from_display, 180),
        from_address=from_addr,
        from_domain=from_domain,
        to_addresses=to_addresses[:10],
        reply_to_address=reply_to_addr,
        reply_to_domain=reply_to_domain,
        return_path_address=return_path_addr,
        return_path_domain=return_path_domain,
        subject=subject,
        date_header=date_header,
        message_id=message_id,
        auth=auth,
        received_hops=received_hops,
        plain_text_body=plain_text_body,
        html_part_present=bool(html_parts),
        links=extracted_links[:50],
        attachments=attachments[:20],
        features=features,
        combined_ml_text=combined_text[:15000],
    )
