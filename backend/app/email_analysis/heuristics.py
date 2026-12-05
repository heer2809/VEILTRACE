"""Forensic rule-based heuristics for email inspection."""

from __future__ import annotations

import re
from typing import List, Tuple

from app.email_analysis.parser import ParsedEmail
from app.url_analysis.heuristics import HeuristicIndicator, evaluate_url_heuristics
from app.url_analysis.parser import PROTECTED_BRANDS, parse_url_safely


def evaluate_email_heuristics(parsed: ParsedEmail) -> Tuple[float, List[HeuristicIndicator]]:
    """Evaluate deterministic forensic rules on headers, links, attachments, and language."""
    indicators: List[HeuristicIndicator] = []
    f = parsed.features

    if f["sender_reply_to_mismatch"] > 0:
        indicators.append(
            HeuristicIndicator(
                rule_id="EMAIL_REPLY_TO_MISMATCH",
                category="Sender Anomaly",
                severity="High",
                title="From and Reply-To domains do not match",
                evidence=f"From domain '{parsed.from_domain}' differs from Reply-To domain '{parsed.reply_to_domain}'.",
                score_contribution=24.0,
                provenance="email_heuristics_v1",
            )
        )

    if f["return_path_mismatch"] > 0:
        indicators.append(
            HeuristicIndicator(
                rule_id="EMAIL_RETURN_PATH_MISMATCH",
                category="Sender Anomaly",
                severity="Medium",
                title="Return-Path domain differs from From domain",
                evidence=f"Return-Path '{parsed.return_path_domain}' differs from From '{parsed.from_domain}' (can occur with third-party mailers or spoofing).",
                score_contribution=12.0,
                provenance="email_heuristics_v1",
            )
        )

    # Display name spoofing check (brand keyword or embedded email in display name)
    if parsed.from_display and parsed.from_domain:
        disp_lower = parsed.from_display.lower()
        embedded_email = re.search(r"[\w.+-]+@([a-z0-9.-]+\.[a-z]{2,})", disp_lower)
        if embedded_email and embedded_email.group(1) != parsed.from_domain:
            indicators.append(
                HeuristicIndicator(
                    rule_id="EMAIL_DISPLAY_NAME_SPOOF",
                    category="Impersonation",
                    severity="High",
                    title="Display name embeds a different email domain",
                    evidence=f"Display name '{parsed.from_display}' references '{embedded_email.group(1)}' while actual sender domain is '{parsed.from_domain}'.",
                    score_contribution=26.0,
                    provenance="email_heuristics_v1",
                )
            )
        else:
            for brand, official in PROTECTED_BRANDS.items():
                if brand in disp_lower and parsed.from_domain != official and not parsed.from_domain.endswith(f".{official}"):
                    indicators.append(
                        HeuristicIndicator(
                            rule_id="EMAIL_BRAND_DISPLAY_IMPERSONATION",
                            category="Brand Impersonation",
                            severity="High",
                            title=f"Sender display name references '{brand}' from unrelated domain",
                            evidence=f"Display name '{parsed.from_display}' mentions '{brand}' while sender domain is '{parsed.from_domain}'.",
                            score_contribution=24.0,
                            provenance="email_heuristics_v1",
                        )
                    )
                    break

    # Authentication header signals (only when headers actually exist)
    if parsed.auth.headers_present:
        if parsed.auth.spf in ("fail", "softfail", "permerror"):
            indicators.append(
                HeuristicIndicator(
                    rule_id="EMAIL_AUTH_SPF_FAIL",
                    category="Header Authentication",
                    severity="High",
                    title=f"SPF header indicates '{parsed.auth.spf}'",
                    evidence="Received-SPF / Authentication-Results header reported an SPF failure.",
                    score_contribution=18.0,
                    provenance="email_heuristics_v1",
                )
            )
        if parsed.auth.dmarc in ("fail", "permerror"):
            indicators.append(
                HeuristicIndicator(
                    rule_id="EMAIL_AUTH_DMARC_FAIL",
                    category="Header Authentication",
                    severity="High",
                    title=f"DMARC header indicates '{parsed.auth.dmarc}'",
                    evidence="Authentication-Results header reported a DMARC failure.",
                    score_contribution=20.0,
                    provenance="email_heuristics_v1",
                )
            )
        if parsed.auth.dkim == "fail":
            indicators.append(
                HeuristicIndicator(
                    rule_id="EMAIL_AUTH_DKIM_FAIL",
                    category="Header Authentication",
                    severity="High",
                    title="DKIM header indicates verification failure",
                    evidence="Authentication-Results header reported DKIM=fail.",
                    score_contribution=16.0,
                    provenance="email_heuristics_v1",
                )
            )

    if f["urgency_keyword_count"] >= 2:
        indicators.append(
            HeuristicIndicator(
                rule_id="EMAIL_URGENCY_LANGUAGE",
                category="Social Engineering",
                severity="Medium",
                title="High-urgency coercion phrasing detected",
                evidence=f"Matched {int(f['urgency_keyword_count'])} urgency/suspension phrases in subject or body.",
                score_contribution=15.0,
                provenance="email_heuristics_v1",
            )
        )
    elif f["urgency_keyword_count"] == 1:
        indicators.append(
            HeuristicIndicator(
                rule_id="EMAIL_MILD_URGENCY",
                category="Social Engineering",
                severity="Low",
                title="Urgency phrase detected",
                evidence="Matched 1 urgency term in message content.",
                score_contribution=6.0,
                provenance="email_heuristics_v1",
            )
        )

    if f["credential_keyword_count"] >= 2 or (f["credential_keyword_count"] >= 1 and f["financial_keyword_count"] >= 1):
        indicators.append(
            HeuristicIndicator(
                rule_id="EMAIL_CREDENTIAL_OR_PAYMENT_LURE",
                category="Social Engineering",
                severity="Medium",
                title="Credential or financial-action request detected",
                evidence=f"Matched {int(f['credential_keyword_count'])} credential and {int(f['financial_keyword_count'])} financial lure terms.",
                score_contribution=16.0,
                provenance="email_heuristics_v1",
            )
        )

    if f["mismatched_anchor_count"] > 0:
        indicators.append(
            HeuristicIndicator(
                rule_id="EMAIL_MISMATCHED_HYPERLINK",
                category="Link Deception",
                severity="High",
                title="Visible hyperlink text disagrees with destination URL",
                evidence=f"Found {int(f['mismatched_anchor_count'])} HTML link(s) whose anchor text shows a different domain than the href target.",
                score_contribution=24.0,
                provenance="email_heuristics_v1",
            )
        )

    if any(l.scheme_unsafe for l in parsed.links):
        indicators.append(
            HeuristicIndicator(
                rule_id="EMAIL_UNSAFE_LINK_SCHEME",
                category="Link Deception",
                severity="High",
                title="Non-HTTP script/data URI scheme in email link",
                evidence="Message contains a javascript:, data:, vbscript:, or file: link target.",
                score_contribution=24.0,
                provenance="email_heuristics_v1",
            )
        )

    # Evaluate embedded HTTP(S) links using URL heuristics
    max_url_score = 0.0
    flagged_url = ""
    for lnk in parsed.links[:10]:
        if lnk.scheme_unsafe:
            continue
        try:
            u_parsed = parse_url_safely(lnk.url)
            u_score, _ = evaluate_url_heuristics(u_parsed)
            if u_score > max_url_score:
                max_url_score = u_score
                flagged_url = lnk.url
        except ValueError:
            continue

    if max_url_score >= 35.0:
        indicators.append(
            HeuristicIndicator(
                rule_id="EMAIL_SUSPICIOUS_EMBEDDED_URL",
                category="Link Evidence",
                severity="High" if max_url_score >= 55.0 else "Medium",
                title="Embedded URL triggered structural risk indicators",
                evidence=f"Highest-risk embedded URL scored {max_url_score:.1f}/100 ({flagged_url[:100]}).",
                score_contribution=min(25.0, round(max_url_score * 0.35, 1)),
                provenance="email_heuristics_v1",
            )
        )

    if f["suspicious_attachment_ext_count"] > 0:
        bad_names = [a.filename for a in parsed.attachments if a.suspicious_extension]
        indicators.append(
            HeuristicIndicator(
                rule_id="EMAIL_SUSPICIOUS_ATTACHMENT_META",
                category="Attachment Metadata",
                severity="High",
                title="Potentially risky attachment file extension (metadata only)",
                evidence=f"Attachment metadata flagged: {', '.join(bad_names[:3])}. Attachments are never executed.",
                score_contribution=22.0,
                provenance="email_heuristics_v1",
            )
        )

    total = min(100.0, round(sum(ind.score_contribution for ind in indicators), 2))
    return total, indicators
