"""Optional external threat-intelligence reputation adapters (never spoofed)."""

from __future__ import annotations

from typing import Any, Dict, List

import httpx

from app.core.config import settings


def query_external_reputation(domain: str, timeout: float = 4.5) -> Dict[str, Any]:
    """
    Query configured external threat-intelligence APIs (VirusTotal, URLhaus, AbuseIPDB).
    Unconfigured providers explicitly report 'not_configured' and never return synthetic data.
    """
    providers: List[Dict[str, Any]] = []
    statuses_found: List[str] = []

    # 1. VirusTotal Domain API v3
    if not settings.virustotal_api_key.strip():
        providers.append(
            {
                "provider": "VirusTotal (Domain v3)",
                "status": "not_configured",
                "summary": "VIRUSTOTAL_API_KEY is not configured.",
                "details": None,
            }
        )
    else:
        try:
            with httpx.Client(timeout=timeout) as client:
                r = client.get(
                    f"https://www.virustotal.com/api/v3/domains/{domain}",
                    headers={"x-apikey": settings.virustotal_api_key.strip()},
                )
                if r.status_code == 200:
                    stats = r.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                    mal = int(stats.get("malicious", 0))
                    susp = int(stats.get("suspicious", 0))
                    if mal > 0:
                        st = "confirmed_malicious"
                    elif susp > 0:
                        st = "suspicious"
                    else:
                        st = "unknown"
                    statuses_found.append(st)
                    providers.append(
                        {
                            "provider": "VirusTotal (Domain v3)",
                            "status": st,
                            "summary": f"Malicious: {mal}, Suspicious: {susp}, Harmless: {stats.get('harmless', 0)}",
                            "details": stats,
                        }
                    )
                else:
                    providers.append(
                        {
                            "provider": "VirusTotal (Domain v3)",
                            "status": "unavailable",
                            "summary": f"Returned HTTP {r.status_code}.",
                            "details": None,
                        }
                    )
        except Exception as exc:
            providers.append(
                {
                    "provider": "VirusTotal (Domain v3)",
                    "status": "unavailable",
                    "summary": f"Query failed: {type(exc).__name__}",
                    "details": None,
                }
            )

    # 2. URLhaus Host Lookup (abuse.ch)
    if not settings.urlhaus_auth_key.strip():
        providers.append(
            {
                "provider": "URLhaus (abuse.ch)",
                "status": "not_configured",
                "summary": "URLHAUS_AUTH_KEY is not configured.",
                "details": None,
            }
        )
    else:
        try:
            with httpx.Client(timeout=timeout) as client:
                r = client.post(
                    "https://urlhaus-api.abuse.ch/v1/host/",
                    data={"host": domain},
                    headers={"Auth-Key": settings.urlhaus_auth_key.strip()},
                )
                if r.status_code == 200:
                    body = r.json()
                    qstatus = body.get("query_status")
                    if qstatus == "ok" and int(body.get("url_count", 0)) > 0:
                        st = "confirmed_malicious"
                        summary = f"Matched {body.get('url_count')} reported payload URL(s)."
                    else:
                        st = "unknown"
                        summary = f"Query status: {qstatus}"
                    statuses_found.append(st)
                    providers.append(
                        {
                            "provider": "URLhaus (abuse.ch)",
                            "status": st,
                            "summary": summary,
                            "details": {"query_status": qstatus},
                        }
                    )
                else:
                    providers.append(
                        {
                            "provider": "URLhaus (abuse.ch)",
                            "status": "unavailable",
                            "summary": f"Returned HTTP {r.status_code}.",
                            "details": None,
                        }
                    )
        except Exception as exc:
            providers.append(
                {
                    "provider": "URLhaus (abuse.ch)",
                    "status": "unavailable",
                    "summary": f"Query failed: {type(exc).__name__}",
                    "details": None,
                }
            )

    # 3. AbuseIPDB (optional IP reputation adapter)
    if not settings.abuseipdb_api_key.strip():
        providers.append(
            {
                "provider": "AbuseIPDB",
                "status": "not_configured",
                "summary": "ABUSEIPDB_API_KEY is not configured.",
                "details": None,
            }
        )
    else:
        providers.append(
            {
                "provider": "AbuseIPDB",
                "status": "unknown",
                "summary": "API key present; IP-level lookup runs when investigating resolved host IPs.",
                "details": None,
            }
        )

    if "confirmed_malicious" in statuses_found:
        overall = "confirmed_malicious"
    elif "suspicious" in statuses_found:
        overall = "suspicious"
    elif any(p["status"] == "unknown" for p in providers):
        overall = "unknown"
    elif all(p["status"] == "not_configured" for p in providers):
        overall = "not_configured"
    else:
        overall = "unavailable"

    return {
        "overall_status": overall,
        "providers": providers,
    }
