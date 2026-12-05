"""Deterministic, offline-safe URL parsing and lexical feature extraction."""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional
from urllib.parse import parse_qsl, urlparse

import tldextract

# Force offline bundled public suffix snapshot (never performs network calls)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=None)

UNSAFE_SCHEMES = {"javascript", "data", "vbscript", "file", "about"}
SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "work", "zip", "mov",
    "loan", "men", "bid", "win", "review", "country", "stream", "download", "icu", "buzz",
}
SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly", "rb.gy", "cutt.ly",
    "shorturl.at", "tiny.cc", "soo.gd",
}
PROTECTED_BRANDS = {
    "paypal": "paypal.com",
    "microsoft": "microsoft.com",
    "office365": "office.com",
    "outlook": "outlook.com",
    "apple": "apple.com",
    "icloud": "icloud.com",
    "google": "google.com",
    "gmail": "gmail.com",
    "amazon": "amazon.com",
    "netflix": "netflix.com",
    "chase": "chase.com",
    "bankofamerica": "bankofamerica.com",
    "wellsfargo": "wellsfargo.com",
    "citibank": "citi.com",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
    "usps": "usps.com",
    "ups": "ups.com",
    "coinbase": "coinbase.com",
    "binance": "binance.com",
    "dropbox": "dropbox.com",
    "linkedin": "linkedin.com",
    "github": "github.com",
    "adobe": "adobe.com",
}

URL_LEXICAL_FEATURE_NAMES: List[str] = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "subdomain_count",
    "dot_count",
    "hyphen_count",
    "underscore_count",
    "slash_count",
    "question_mark_count",
    "equal_count",
    "at_symbol_count",
    "percent_encoding_count",
    "digit_ratio",
    "has_ip_hostname",
    "is_https",
    "suspicious_tld_flag",
    "punycode_flag",
    "has_port",
    "brand_keyword_mismatch",
    "shortener_domain_flag",
    "hostname_entropy",
    "sensitive_path_token_count",
]

_SENSITIVE_PATH_TOKENS = (
    "login", "signin", "sign-in", "verify", "verification", "secure", "security",
    "update", "password", "passwd", "credential", "wallet", "confirm", "webscr",
    "account", "auth", "sso", "invoice", "billing", "unlock",
)


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 4)


def _is_ip_literal(host: str) -> bool:
    if not host:
        return False
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


@dataclass
class ParsedURL:
    original_url: str
    normalized_url: str
    scheme: str
    scheme_assumed: bool
    hostname: str
    registered_domain: str
    subdomain: str
    tld: str
    port: Optional[int]
    path: str
    query: str
    fragment: str
    query_param_keys: List[str]
    is_ip_hostname: bool
    is_punycode: bool
    features: Dict[str, float]

    def to_dict(self) -> dict:
        return asdict(self)


def parse_url_safely(raw_url: str) -> ParsedURL:
    """Parse and validate an untrusted URL without performing any network request."""
    if not raw_url or not isinstance(raw_url, str):
        raise ValueError("URL input must be a non-empty string.")
    cleaned = raw_url.strip()
    if len(cleaned) > 4096:
        raise ValueError("URL exceeds maximum allowed length of 4096 characters.")
    if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        raise ValueError("URL contains disallowed control or newline characters.")

    lowered = cleaned.lower()
    for bad in UNSAFE_SCHEMES:
        if lowered.startswith(f"{bad}:"):
            raise ValueError(f"Unsafe or non-web URL scheme '{bad}:' is not allowed.")

    scheme_assumed = False
    candidate = cleaned
    if "://" not in candidate:
        # Reject unknown explicit schemes like ftp:foo or custom:bar
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", candidate) and not re.match(r"^https?:", candidate, re.I):
            scheme_prefix = candidate.split(":", 1)[0].lower()
            if scheme_prefix not in {"http", "https"}:
                raise ValueError(f"Unsupported URL scheme '{scheme_prefix}'. Only http and https are supported.")
        candidate = f"http://{candidate}"
        scheme_assumed = True

    parsed = urlparse(candidate)
    scheme = (parsed.scheme or "http").lower()
    if scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme '{scheme}'. Only http and https are supported.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError("URL is missing a valid hostname.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in URL: {exc}") from exc

    is_ip = _is_ip_literal(hostname)
    ext = _TLD_EXTRACTOR(hostname) if not is_ip else None
    registered_domain = ext.top_domain_under_public_suffix if (ext and ext.top_domain_under_public_suffix) else hostname
    subdomain = ext.subdomain if ext else ""
    tld = (ext.suffix or "").lower() if ext else ""
    subdomain_count = len([p for p in subdomain.split(".") if p]) if subdomain else 0

    path = parsed.path or "/"
    query = parsed.query or ""
    fragment = parsed.fragment or ""
    query_param_keys = [k[:80] for k, _ in parse_qsl(query, keep_blank_values=True)][:30]

    is_punycode = "xn--" in hostname
    percent_count = len(re.findall(r"%[0-9a-fA-F]{2}", cleaned))
    digit_count = sum(1 for c in cleaned if c.isdigit())
    digit_ratio = round(digit_count / max(len(cleaned), 1), 4)

    lower_sub_path = f"{subdomain}.{path}.{query}".lower()
    brand_mismatch = 0
    for brand, official_domain in PROTECTED_BRANDS.items():
        if brand in lower_sub_path and registered_domain != official_domain:
            brand_mismatch = 1
            break

    sensitive_hits = sum(1 for tok in _SENSITIVE_PATH_TOKENS if tok in f"{path} {query}".lower())

    features: Dict[str, float] = {
        "url_length": float(len(cleaned)),
        "hostname_length": float(len(hostname)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "subdomain_count": float(subdomain_count),
        "dot_count": float(cleaned.count(".")),
        "hyphen_count": float(cleaned.count("-")),
        "underscore_count": float(cleaned.count("_")),
        "slash_count": float(cleaned.count("/")),
        "question_mark_count": float(cleaned.count("?")),
        "equal_count": float(cleaned.count("=")),
        "at_symbol_count": float(cleaned.count("@")),
        "percent_encoding_count": float(percent_count),
        "digit_ratio": float(digit_ratio),
        "has_ip_hostname": 1.0 if is_ip else 0.0,
        "is_https": 1.0 if (scheme == "https" and not scheme_assumed) else 0.0,
        "suspicious_tld_flag": 1.0 if tld in SUSPICIOUS_TLDS else 0.0,
        "punycode_flag": 1.0 if is_punycode else 0.0,
        "has_port": 1.0 if port is not None else 0.0,
        "brand_keyword_mismatch": float(brand_mismatch),
        "shortener_domain_flag": 1.0 if registered_domain in SHORTENER_DOMAINS else 0.0,
        "hostname_entropy": shannon_entropy(hostname),
        "sensitive_path_token_count": float(sensitive_hits),
    }

    return ParsedURL(
        original_url=cleaned,
        normalized_url=candidate,
        scheme=scheme,
        scheme_assumed=scheme_assumed,
        hostname=hostname,
        registered_domain=registered_domain,
        subdomain=subdomain,
        tld=tld,
        port=port,
        path=path,
        query=query,
        fragment=fragment,
        query_param_keys=query_param_keys,
        is_ip_hostname=is_ip,
        is_punycode=is_punycode,
        features=features,
    )
