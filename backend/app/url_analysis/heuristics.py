"""Rule-based heuristic evidence extraction for URLs."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import List, Tuple

from app.url_analysis.parser import PROTECTED_BRANDS, ParsedURL, SHORTENER_DOMAINS, SUSPICIOUS_TLDS

_HOMOGLYPH_SUBS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a"})


@dataclass
class HeuristicIndicator:
    rule_id: str
    category: str
    severity: str  # Informational | Low | Medium | High | Critical
    title: str
    evidence: str
    score_contribution: float
    provenance: str = "url_heuristics_v1"

    def to_dict(self) -> dict:
        return asdict(self)


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if len(b) == 0:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            ins = prev[j + 1] + 1
            dele = curr[j] + 1
            sub = prev[j] + (0 if ca == cb else 1)
            curr.append(min(ins, dele, sub))
        prev = curr
    return prev[-1]


def _detect_lookalike_brand(registered_domain: str) -> Optional[Tuple[str, str]]:
    """Detect common typosquatting / homoglyph spoofs against protected brands."""
    sld = registered_domain.split(".")[0].lower() if registered_domain else ""
    if not sld or len(sld) < 4:
        return None
    normalized_sld = sld.replace("rn", "m").replace("vv", "w").translate(_HOMOGLYPH_SUBS)

    for brand, official in PROTECTED_BRANDS.items():
        if registered_domain == official:
            continue
        if brand == normalized_sld and sld != brand:
            return brand, f"Domain label '{sld}' uses visual digit/character substitution resembling '{brand}' ({official})."
        if abs(len(sld) - len(brand)) <= 1 and len(brand) >= 5:
            dist = _levenshtein(sld, brand)
            if dist == 1:
                return brand, f"Domain label '{sld}' has edit distance 1 from protected brand '{brand}' ({official})."
    return None


def evaluate_url_heuristics(parsed: ParsedURL) -> Tuple[float, List[HeuristicIndicator]]:
    """Evaluate deterministic URL structural and lexical rules. Returns (score 0..100, indicators)."""
    indicators: List[HeuristicIndicator] = []
    f = parsed.features

    if parsed.is_ip_hostname:
        indicators.append(
            HeuristicIndicator(
                rule_id="URL_IP_HOSTNAME",
                category="Infrastructure Obfuscation",
                severity="High",
                title="Direct IP address used as hostname",
                evidence=f"Hostname '{parsed.hostname}' is an IP literal instead of a registered domain name.",
                score_contribution=28.0,
            )
        )

    if f["at_symbol_count"] > 0:
        indicators.append(
            HeuristicIndicator(
                rule_id="URL_AT_USERINFO",
                category="Authority Deception",
                severity="High",
                title="'@' userinfo delimiter present in URL",
                evidence="URLs containing '@' can mislead readers about the true destination host resolved after '@'.",
                score_contribution=25.0,
            )
        )

    if parsed.is_punycode:
        indicators.append(
            HeuristicIndicator(
                rule_id="URL_PUNYCODE_IDN",
                category="Lookalike / Homograph",
                severity="Medium",
                title="Punycode (xn--) internationalized domain label",
                evidence=f"Hostname '{parsed.hostname}' contains punycode encoding, which can mask visually similar Unicode characters.",
                score_contribution=20.0,
            )
        )

    lookalike = _detect_lookalike_brand(parsed.registered_domain)
    if lookalike:
        _brand, msg = lookalike
        indicators.append(
            HeuristicIndicator(
                rule_id="URL_LOOKALIKE_DOMAIN",
                category="Brand Impersonation",
                severity="High",
                title="Potential typosquatting or homoglyph lookalike domain",
                evidence=msg,
                score_contribution=26.0,
            )
        )

    if f["brand_keyword_mismatch"] > 0:
        indicators.append(
            HeuristicIndicator(
                rule_id="URL_BRAND_IN_SUBDOMAIN_OR_PATH",
                category="Brand Impersonation",
                severity="High",
                title="Brand keyword found outside official domain",
                evidence=f"Subdomain/path references a known brand while registered domain is '{parsed.registered_domain}'.",
                score_contribution=22.0,
            )
        )

    if f["subdomain_count"] >= 3:
        indicators.append(
            HeuristicIndicator(
                rule_id="URL_EXCESSIVE_SUBDOMAINS",
                category="Structural Anomaly",
                severity="Medium",
                title="Excessive subdomain depth",
                evidence=f"Detected {int(f['subdomain_count'])} subdomain labels ('{parsed.subdomain}').",
                score_contribution=15.0,
            )
        )

    if parsed.tld in SUSPICIOUS_TLDS:
        indicators.append(
            HeuristicIndicator(
                rule_id="URL_HIGH_ABUSE_TLD",
                category="Domain Context",
                severity="Low",
                title=f"Low-reputation / frequently abused TLD (.{parsed.tld})",
                evidence=f"Registered domain ends in '.{parsed.tld}', a TLD observed disproportionately in disposable campaigns (not proof on its own).",
                score_contribution=12.0,
            )
        )

    if parsed.registered_domain in SHORTENER_DOMAINS:
        indicators.append(
            HeuristicIndicator(
                rule_id="URL_SHORTENER_SERVICE",
                category="Destination Masking",
                severity="Low",
                title="URL shortener obscures final destination",
                evidence=f"Domain '{parsed.registered_domain}' is a link-shortening service.",
                score_contribution=12.0,
            )
        )

    if f["url_length"] > 150:
        indicators.append(
            HeuristicIndicator(
                rule_id="URL_VERY_LONG",
                category="Structural Anomaly",
                severity="Medium",
                title="Unusually long URL string",
                evidence=f"Total URL length is {int(f['url_length'])} characters, often used to hide parameters or destination hosts.",
                score_contribution=16.0,
            )
        )
    elif f["url_length"] > 90:
        indicators.append(
            HeuristicIndicator(
                rule_id="URL_ELEVATED_LENGTH",
                category="Structural Anomaly",
                severity="Low",
                title="Elevated URL length",
                evidence=f"Total URL length is {int(f['url_length'])} characters.",
                score_contribution=8.0,
            )
        )

    if "%25" in parsed.original_url or f["percent_encoding_count"] >= 4:
        indicators.append(
            HeuristicIndicator(
                rule_id="URL_OBFUSCATED_ENCODING",
                category="Encoding Anomaly",
                severity="Medium",
                title="Heavy or nested percent-encoding detected",
                evidence=f"Found {int(f['percent_encoding_count'])} percent-encoded sequences in the URL.",
                score_contribution=14.0,
            )
        )

    if f["is_https"] == 0.0:
        indicators.append(
            HeuristicIndicator(
                rule_id="URL_NO_HTTPS",
                category="Transport Security",
                severity="Low",
                title="Unencrypted HTTP scheme (or omitted HTTPS)",
                evidence="URL does not explicitly use HTTPS transport.",
                score_contribution=10.0,
            )
        )

    if parsed.port is not None and parsed.port not in (80, 443):
        indicators.append(
            HeuristicIndicator(
                rule_id="URL_NON_STANDARD_PORT",
                category="Infrastructure Anomaly",
                severity="Medium",
                title=f"Non-standard TCP port ({parsed.port})",
                evidence=f"URL targets port {parsed.port} instead of standard web ports 80/443.",
                score_contribution=12.0,
            )
        )

    if f["sensitive_path_token_count"] >= 2:
        indicators.append(
            HeuristicIndicator(
                rule_id="URL_CREDENTIAL_LURE_TOKENS",
                category="Social Engineering Signal",
                severity="Medium",
                title="Multiple credential/account-action keywords in path or query",
                evidence=f"Matched {int(f['sensitive_path_token_count'])} sensitive action terms (e.g., login/verify/update).",
                score_contribution=12.0,
            )
        )
    elif f["sensitive_path_token_count"] == 1:
        indicators.append(
            HeuristicIndicator(
                rule_id="URL_SENSITIVE_ACTION_TOKEN",
                category="Social Engineering Signal",
                severity="Informational",
                title="Account or authentication keyword in URL path",
                evidence="Path/query contains an authentication keyword (common on legitimate portals as well).",
                score_contribution=5.0,
            )
        )

    if re.search(r"--|-{3,}", parsed.hostname):
        indicators.append(
            HeuristicIndicator(
                rule_id="URL_MULTI_HYPHEN_HOST",
                category="Structural Anomaly",
                severity="Low",
                title="Multiple consecutive or excessive hyphens in hostname",
                evidence=f"Hostname '{parsed.hostname}' contains repeated hyphenation.",
                score_contribution=8.0,
            )
        )

    total = min(100.0, round(sum(ind.score_contribution for ind in indicators), 2))
    return total, indicators
