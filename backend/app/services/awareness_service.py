"""Educational phishing-awareness simulations and quiz grading (100% synthetic, zero outbound mail)."""

from __future__ import annotations

from typing import Any, Dict, List

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database.models import AwarenessQuizResult
from app.database.repository import record_audit_event

SCENARIOS: List[Dict[str, Any]] = [
    {
        "id": "lab-impersonation-01",
        "title": "IT Helpdesk MFA Reset Impersonation",
        "category": "Impersonation & Reply-To Mismatch",
        "difficulty": "Intermediate",
        "channel": "email",
        "sender_display": "Campus IT Security Desk",
        "sender_address": "helpdesk@campus-auth-support.xyz",
        "reply_to": "collector-box@external-mail-drop.top",
        "subject": "Mandatory MFA Token Re-Enrollment",
        "body_preview": (
            "Hello User, our security team detected an expired MFA token on your profile. "
            "Reply or click the verification portal below to avoid mailbox lock."
        ),
        "displayed_link_text": "https://sso.university.edu/mfa-reset",
        "actual_destination_url": "http://198.51.100.77/sso/university-login",
        "question": "Which combination of forensic signals most strongly indicates deception in this fictional sample?",
        "options": [
            {"id": "a", "label": "Lookalike sender domain, external Reply-To mismatch, and IP-literal link destination"},
            {"id": "b", "label": "The email mentions multi-factor authentication"},
            {"id": "c", "label": "The subject line contains capital letters"},
            {"id": "d", "label": "The message is addressed to 'Hello User' alone"},
        ],
        "correct_option_id": "a",
        "explanation": (
            "The visible link text pretends to point to sso.university.edu, while the actual destination is a raw IPv4 address over unencrypted HTTP. "
            "Combined with the .xyz sender domain and unrelated Reply-To address, this exhibits classic credential-harvesting patterns."
        ),
        "red_flags": [
            "Sender domain 'campus-auth-support.xyz' does not match the official institution domain.",
            "Reply-To routes responses to an unrelated external domain.",
            "Displayed link text masks an unencrypted IP-based HTTP destination.",
        ],
    },
    {
        "id": "lab-delivery-02",
        "title": "Fake Courier Customs Fee Notice",
        "category": "Fake Delivery & Urgency",
        "difficulty": "Beginner",
        "channel": "email",
        "sender_display": "DHL Express Parcel Desk",
        "sender_address": "tracking@dh1-parcel-notice.click",
        "reply_to": None,
        "subject": "FINAL NOTICE: Package #884129 held at customs — pay fee within 12 hours",
        "body_preview": (
            "Your international parcel cannot be delivered due to an unpaid $2.95 customs clearance charge. "
            "Confirm shipping details immediately before return-to-sender."
        ),
        "displayed_link_text": "Track Parcel Status",
        "actual_destination_url": "https://dh1-parcel-notice.click/dhl/billing/confirm",
        "question": "What deceptive domain technique is demonstrated by 'dh1-parcel-notice.click'?",
        "options": [
            {"id": "a", "label": "Homoglyph digit substitution ('1' for 'l') combined with urgent financial pressure"},
            {"id": "b", "label": "Using HTTPS automatically proves the courier site is legitimate"},
            {"id": "c", "label": "Legitimate couriers always use .click domains for customs"},
            {"id": "d", "label": "The tracking number has six digits"},
        ],
        "correct_option_id": "a",
        "explanation": (
            "Attackers frequently swap visually similar characters ('dh1' instead of 'dhl') and use HTTPS certificates on attacker-controlled domains. "
            "HTTPS only encrypts transit—it does not verify brand ownership."
        ),
        "red_flags": [
            "Typosquatting / homoglyph 'dh1' substituting digit '1' for letter 'l'.",
            "Artificial 12-hour deadline paired with a small fee payment lure.",
            "Brand keyword 'dhl' placed inside the URL path of a third-party domain.",
        ],
    },
    {
        "id": "lab-urgency-03",
        "title": "Executive Payroll Direct-Deposit Change",
        "category": "Urgency & Business Email Compromise",
        "difficulty": "Intermediate",
        "channel": "email",
        "sender_display": "CFO Office <cfo@company.com>",
        "sender_address": "payroll-relay@mail-office-support.top",
        "reply_to": "direct-finance@mail-office-support.top",
        "subject": "URGENT: Quick wire / payroll update needed before 4 PM",
        "body_preview": (
            "I am in a board meeting and cannot take calls. Please process the attached vendor bank update immediately and confirm once sent."
        ),
        "displayed_link_text": "View Finance Portal",
        "actual_destination_url": "https://docs-share.mail-office-support.top/invoice/login",
        "question": "Why does the sender display name appear trustworthy while the headers indicate impersonation?",
        "options": [
            {"id": "a", "label": "Display names are free-form text and can embed a fake email address that differs from the actual From address"},
            {"id": "b", "label": "The email lacks an attachment"},
            {"id": "c", "label": "Board meetings never happen before 4 PM"},
            {"id": "d", "label": "The URL uses HTTPS"},
        ],
        "correct_option_id": "a",
        "explanation": (
            "Email clients often highlight the display name while hiding the underlying address. Embedding 'cfo@company.com' inside the display name "
            "while sending from 'mail-office-support.top' is a common executive-impersonation tactic."
        ),
        "red_flags": [
            "Display name embeds an internal address unrelated to the actual From domain.",
            "Urgency and isolation tactic ('in a meeting, cannot take calls') discouraging out-of-band verification.",
            "Credential lure path '/invoice/login' on an unrelated domain.",
        ],
    },
    {
        "id": "lab-legit-04",
        "title": "Legitimate Open-Source Security Advisory",
        "category": "Benign Baseline Recognition",
        "difficulty": "Beginner",
        "channel": "url",
        "sender_display": "Python Security Response",
        "sender_address": "security@python.org",
        "reply_to": "security@python.org",
        "subject": "Monthly Release & Advisory Digest",
        "body_preview": (
            "Routine release notes and documentation links for Python 3.11 maintenance updates. No password or urgent payment action is requested."
        ),
        "displayed_link_text": "https://docs.python.org/3/whatsnew/3.11.html",
        "actual_destination_url": "https://docs.python.org/3/whatsnew/3.11.html",
        "question": "How should an analyst classify this fictional notification?",
        "options": [
            {"id": "a", "label": "Legitimate / Informational — sender, displayed link, and destination domain align with no coercion"},
            {"id": "b", "label": "Critical Phishing — every email with a URL is malicious"},
            {"id": "c", "label": "Brand Impersonation — because 'python' appears in the subdomain"},
            {"id": "d", "label": "Confirmed Malware — because it mentions security updates"},
        ],
        "correct_option_id": "a",
        "explanation": (
            "Good triage avoids false positives! Here the From address, Reply-To, displayed link text, and actual destination all belong to the official python.org domain, "
            "and there is no urgency or credential request."
        ),
        "red_flags": [
            "No red flags observed: matching domain alignment across From, Reply-To, and destination URL.",
        ],
    },
]

_SCENARIO_MAP = {s["id"]: s for s in SCENARIOS}


def get_awareness_catalog_and_stats(db: Session) -> Dict[str, Any]:
    total = db.scalar(select(func.count(AwarenessQuizResult.id))) or 0
    correct = (
        db.scalar(select(func.count(AwarenessQuizResult.id)).where(AwarenessQuizResult.is_correct.is_(True)))
        or 0
    )
    accuracy = round((correct / total) * 100.0, 1) if total > 0 else 0.0

    public_scenarios = [
        {
            k: v
            for k, v in s.items()
            if k not in ("correct_option_id", "explanation", "red_flags")
        }
        for s in SCENARIOS
    ]
    return {
        "scenarios": public_scenarios,
        "stats": {
            "total_attempts": int(total),
            "total_correct": int(correct),
            "accuracy_pct": accuracy,
        },
    }


def grade_awareness_submission(db: Session, scenario_id: str, selected_option_id: str) -> Dict[str, Any]:
    scenario = _SCENARIO_MAP.get(scenario_id)
    if not scenario:
        raise ValueError(f"Unknown awareness scenario '{scenario_id}'.")

    is_correct = selected_option_id.strip().lower() == scenario["correct_option_id"]
    score_delta = 10 if is_correct else 0

    db.add(
        AwarenessQuizResult(
            scenario_id=scenario_id,
            selected_answer=selected_option_id.strip().lower(),
            is_correct=is_correct,
            score_delta=score_delta,
        )
    )
    record_audit_event(
        db,
        event_type="awareness_quiz_submitted",
        resource_type="awareness_lab",
        resource_id=scenario_id,
        summary=f"Completed educational scenario '{scenario_id}' (correct={is_correct})",
    )
    db.commit()

    stats = get_awareness_catalog_and_stats(db)["stats"]
    return {
        "scenario_id": scenario_id,
        "is_correct": is_correct,
        "correct_option_id": scenario["correct_option_id"],
        "explanation": scenario["explanation"],
        "red_flags": scenario["red_flags"],
        "score_delta": score_delta,
        **stats,
    }
