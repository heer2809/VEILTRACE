"""Domain intelligence API endpoint."""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.security import validate_outbound_url_ssrf
from app.database.engine import get_db
from app.database.repository import record_audit_event
from app.domain_intelligence.dns_lookup import lookup_domain_dns
from app.domain_intelligence.rdap_lookup import lookup_domain_rdap
from app.domain_intelligence.reputation import query_external_reputation
from app.domain_intelligence.tls_inspector import inspect_domain_tls

router = APIRouter(prefix="/api/v1/domain", tags=["domain-intelligence"])

_DOMAIN_RE = re.compile(r"^(?=.{3,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


class DomainInspectRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=255)


@router.post("/inspect")
def inspect_domain_endpoint(payload: DomainInspectRequest, db: Session = Depends(get_db)):
    """Inspect DNS, TLS certificate metadata, public RDAP age, and optional reputation providers safely."""
    dom = payload.domain.strip().lower().rstrip(".")
    if dom.startswith(("http://", "https://")):
        from urllib.parse import urlparse
        dom = (urlparse(dom).hostname or "").lower()

    if not _DOMAIN_RE.match(dom):
        raise HTTPException(status_code=400, detail="Please enter a valid public domain name (e.g., example.org).")

    ssrf_pre = validate_outbound_url_ssrf(f"https://{dom}", resolve_dns=False)
    if not ssrf_pre.allowed:
        raise HTTPException(status_code=400, detail=ssrf_pre.reason)

    dns_info = lookup_domain_dns(dom)
    tls_info = inspect_domain_tls(dom)
    rdap_info = lookup_domain_rdap(dom)
    rep_info = query_external_reputation(dom)

    record_audit_event(
        db,
        event_type="domain_inspected",
        resource_type="domain",
        resource_id=dom,
        summary=f"Domain inspection on '{dom}' (dns={dns_info['status']}, tls={tls_info['status']}, rdap={rdap_info['status']})",
    )
    db.commit()

    return {
        "domain": dom,
        "dns": dns_info,
        "tls": tls_info,
        "rdap": rdap_info,
        "reputation": rep_info,
    }
