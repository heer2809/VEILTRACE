"""Safe DNS resolution for domain intelligence (A, AAAA, MX, NS, TXT, SPF, DMARC)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import dns.exception
import dns.resolver


def lookup_domain_dns(domain: str, timeout: float = 3.5) -> Dict[str, Any]:
    """Query DNS records safely with strict timeouts. Never fabricates missing records."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout

    def _query(qname: str, rdtype: str) -> List[str]:
        try:
            ans = resolver.resolve(qname, rdtype)
            return [str(r).strip() for r in ans]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout, Exception):
            return []

    try:
        a_records = _query(domain, "A")
        aaaa_records = _query(domain, "AAAA")
        mx_records = _query(domain, "MX")
        ns_records = _query(domain, "NS")
        txt_records = _query(domain, "TXT")
        dmarc_records = _query(f"_dmarc.{domain}", "TXT")
    except Exception as exc:
        return {
            "status": "unavailable",
            "a_records": [],
            "aaaa_records": [],
            "mx_records": [],
            "ns_records": [],
            "txt_records": [],
            "spf_present": False,
            "dmarc_present": False,
            "dmarc_policy": None,
            "notes": f"DNS lookup failed safely: {type(exc).__name__}",
        }

    spf_present = any("v=spf1" in rec.lower() for rec in txt_records)
    dmarc_present = any("v=dmarc1" in rec.lower() for rec in dmarc_records)
    dmarc_policy: Optional[str] = None
    for rec in dmarc_records:
        lower = rec.lower()
        if "p=reject" in lower:
            dmarc_policy = "reject"
        elif "p=quarantine" in lower:
            dmarc_policy = "quarantine"
        elif "p=none" in lower:
            dmarc_policy = "none"

    any_found = bool(a_records or aaaa_records or mx_records or ns_records or txt_records or dmarc_records)
    status = "available" if any_found else "unavailable"
    notes = (
        "Live DNS records retrieved via resolver."
        if any_found
        else "No DNS records returned (domain may not exist or DNS resolver is offline)."
    )

    return {
        "status": status,
        "a_records": a_records[:10],
        "aaaa_records": aaaa_records[:10],
        "mx_records": mx_records[:10],
        "ns_records": ns_records[:10],
        "txt_records": [r[:200] for r in txt_records[:10]],
        "spf_present": spf_present,
        "dmarc_present": dmarc_present,
        "dmarc_policy": dmarc_policy,
        "notes": notes,
    }
