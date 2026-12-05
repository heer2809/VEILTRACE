"""Bounded, SSRF-protected redirect chain tracer for URL investigations."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import List, Optional
from urllib.parse import urljoin, urlparse

import httpx

from app.core.config import settings
from app.core.security import validate_outbound_url_ssrf


@dataclass
class RedirectHop:
    hop_number: int
    url: str
    hostname: str
    status_code: int
    location: Optional[str] = None


@dataclass
class RedirectTraceResult:
    status: str  # completed | blocked_ssrf | disabled | unreachable | skipped
    hops: List[RedirectHop] = field(default_factory=list)
    final_url: Optional[str] = None
    cross_domain_redirect: bool = False
    notes: str = ""

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "hops": [asdict(h) for h in self.hops],
            "final_url": self.final_url,
            "cross_domain_redirect": self.cross_domain_redirect,
            "notes": self.notes,
        }


def trace_redirects_safely(
    url: str,
    enabled: bool = True,
    max_hops: Optional[int] = None,
    timeout_seconds: Optional[float] = None,
) -> RedirectTraceResult:
    """
    Follow HTTP redirects in a strictly bounded, SSRF-guarded manner.
    Never executes scripts, never renders HTML, and validates every hop against private/internal IPs.
    """
    if not enabled or not settings.allow_active_url_redirect_trace:
        return RedirectTraceResult(
            status="skipped",
            notes="Active redirect tracing was disabled by request or system policy.",
        )

    hop_limit = max_hops if max_hops is not None else settings.http_max_redirects
    timeout = timeout_seconds if timeout_seconds is not None else settings.http_fetch_timeout_seconds

    current_url = url
    initial_host = (urlparse(url).hostname or "").lower()
    hops: List[RedirectHop] = []

    try:
        with httpx.Client(
            follow_redirects=False,
            timeout=httpx.Timeout(timeout),
            headers={"User-Agent": "VEILTRACE-SafeInspector/1.0 (+non-executing)"},
            verify=True,
        ) as client:
            for idx in range(1, hop_limit + 1):
                ssrf_check = validate_outbound_url_ssrf(current_url, resolve_dns=True)
                if not ssrf_check.allowed:
                    return RedirectTraceResult(
                        status="blocked_ssrf",
                        hops=hops,
                        final_url=current_url,
                        notes=f"Blocked hop {idx}: {ssrf_check.reason}",
                    )

                resp = client.head(current_url)
                if resp.status_code == 405:
                    # Fallback to bounded GET without reading large body
                    with client.stream("GET", current_url) as stream_resp:
                        status_code = stream_resp.status_code
                        location = stream_resp.headers.get("location")
                else:
                    status_code = resp.status_code
                    location = resp.headers.get("location")

                hop_host = (urlparse(current_url).hostname or "").lower()
                hops.append(
                    RedirectHop(
                        hop_number=idx,
                        url=current_url,
                        hostname=hop_host,
                        status_code=status_code,
                        location=location,
                    )
                )

                if status_code in (301, 302, 303, 307, 308) and location:
                    next_url = urljoin(current_url, location)
                    current_url = next_url
                    continue
                break

        final_host = (urlparse(current_url).hostname or "").lower()
        cross_domain = bool(initial_host and final_host and initial_host != final_host)
        return RedirectTraceResult(
            status="completed",
            hops=hops,
            final_url=current_url,
            cross_domain_redirect=cross_domain,
            notes=f"Traced {len(hops)} hop(s) safely within SSRF and redirect bounds.",
        )
    except httpx.TimeoutException:
        return RedirectTraceResult(
            status="unreachable",
            hops=hops,
            final_url=current_url,
            notes=f"Connection timed out after {timeout}s.",
        )
    except httpx.HTTPError as exc:
        return RedirectTraceResult(
            status="unreachable",
            hops=hops,
            final_url=current_url,
            notes=f"Network fetch unavailable or refused: {type(exc).__name__}.",
        )
