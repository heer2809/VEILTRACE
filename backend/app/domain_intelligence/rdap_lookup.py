"""Public RDAP domain registration lookup (never fabricates domain age)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional

import httpx


def lookup_domain_rdap(domain: str, timeout: float = 4.5) -> Dict[str, Any]:
    """Query public RDAP bootstrap endpoint for registration date and registrar."""
    url = f"https://rdap.org/domain/{domain}"
    try:
        with httpx.Client(follow_redirects=True, timeout=timeout) as client:
            resp = client.get(url, headers={"Accept": "application/rdap+json, application/json"})
            if resp.status_code != 200:
                return {
                    "status": "unavailable",
                    "registrar": None,
                    "created_date": None,
                    "domain_age_days": None,
                    "notes": f"RDAP returned HTTP {resp.status_code}; registration age unavailable.",
                }
            data = resp.json()
    except Exception as exc:
        return {
            "status": "unavailable",
            "registrar": None,
            "created_date": None,
            "domain_age_days": None,
            "notes": f"RDAP query unavailable: {type(exc).__name__}.",
        }

    created_date: Optional[str] = None
    domain_age_days: Optional[int] = None
    for evt in data.get("events", []):
        if evt.get("eventAction") == "registration" and evt.get("eventDate"):
            created_date = str(evt["eventDate"])
            try:
                iso_str = created_date.replace("Z", "+00:00")
                dt = datetime.fromisoformat(iso_str)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                domain_age_days = max(0, (datetime.now(timezone.utc) - dt).days)
            except ValueError:
                domain_age_days = None
            break

    registrar: Optional[str] = None
    for ent in data.get("entities", []):
        roles = ent.get("roles", [])
        if "registrar" in roles:
            vcard = ent.get("vcardArray", [])
            if len(vcard) == 2 and isinstance(vcard[1], list):
                for prop in vcard[1]:
                    if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                        registrar = str(prop[3])
                        break
        if registrar:
            break

    if not created_date and not registrar:
        return {
            "status": "unavailable",
            "registrar": None,
            "created_date": None,
            "domain_age_days": None,
            "notes": "RDAP response did not disclose registrar or registration date.",
        }

    return {
        "status": "available",
        "registrar": registrar,
        "created_date": created_date,
        "domain_age_days": domain_age_days,
        "notes": "Retrieved directly from public RDAP registry.",
    }
