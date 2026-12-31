"""Curated playbooks, allowlisted official resources, and zero-auto-execution guardrails."""

from __future__ import annotations

import re
from collections.abc import Sequence
from urllib.parse import urlparse

from app.agents.incident_response.schemas import (
    IncidentType,
    OfficialResource,
    PlaybookStep,
)

PLAYBOOK_VERSION = "incident-playbook-v1.0"

ALLOWLISTED_RESOURCE_HOSTS: frozenset[str] = frozenset(
    {
        "www.cisa.gov",
        "cisa.gov",
        "consumer.ftc.gov",
        "reportfraud.ftc.gov",
        "www.ic3.gov",
        "ic3.gov",
        "account.microsoft.com",
        "myaccount.google.com",
        "support.google.com",
        "account.apple.com",
        "support.apple.com",
        "github.com",
        "docs.github.com",
        "www.ncsc.gov.uk",
    }
)

_OFFICIAL_RESOURCES_BY_TYPE: dict[IncidentType, tuple[OfficialResource, ...]] = {
    "suspicious_link": (
        OfficialResource(
            label="CISA Phishing Guidance",
            official_url="https://www.cisa.gov/secure-our-world/recognize-and-report-phishing",
            source_date="2026-Q4",
        ),
        OfficialResource(
            label="FTC How to Recognize and Avoid Phishing",
            official_url="https://consumer.ftc.gov/articles/how-recognize-and-avoid-phishing-scams",
            source_date="2026-Q4",
        ),
    ),
    "exposed_password": (
        OfficialResource(
            label="CISA Strong Passwords & MFA",
            official_url="https://www.cisa.gov/secure-our-world/use-strong-passwords",
            source_date="2026-Q4",
        ),
        OfficialResource(
            label="GitHub Token & Session Security",
            official_url="https://github.com/settings/security",
            source_date="2026-Q4",
        ),
    ),
    "sensitive_doc_leak": (
        OfficialResource(
            label="NCSC Data Breach Guidance",
            official_url="https://www.ncsc.gov.uk/guidance/data-breaches",
            source_date="2026-Q4",
        ),
    ),
    "payment_scam": (
        OfficialResource(
            label="FTC ReportFraud Portal",
            official_url="https://reportfraud.ftc.gov/",
            source_date="2026-Q4",
        ),
        OfficialResource(
            label="FBI IC3 Cyber Crime Reporting",
            official_url="https://www.ic3.gov/",
            source_date="2026-Q4",
        ),
    ),
    "impersonation": (
        OfficialResource(
            label="FTC Identity Theft & Impersonation Guide",
            official_url="https://consumer.ftc.gov/features/identity-theft",
            source_date="2026-Q4",
        ),
    ),
    "account_recovery": (
        OfficialResource(
            label="Google Account Recovery Help",
            official_url="https://support.google.com/accounts/answer/7682439",
            source_date="2026-Q4",
        ),
        OfficialResource(
            label="Microsoft Account Recovery",
            official_url="https://account.microsoft.com/",
            source_date="2026-Q4",
        ),
    ),
}

_CURATED_PLAYBOOKS: dict[IncidentType, tuple[dict[str, str], ...]] = {
    "suspicious_link": (
        {
            "phase": "containment",
            "title": "Close tab and halt credential entry",
            "action": "Close the suspicious page immediately without entering passwords, MFA codes, or payment details.",
            "priority": "immediate",
            "official_url": "https://www.cisa.gov/secure-our-world/recognize-and-report-phishing",
        },
        {
            "phase": "recovery",
            "title": "Verify account via official bookmark",
            "action": "If credentials were entered, manually navigate to the official provider portal to rotate passwords and revoke sessions.",
            "priority": "high",
            "official_url": "https://account.microsoft.com/",
        },
        {
            "phase": "reporting",
            "title": "Report phishing indicator",
            "action": "Forward the phishing details manually to your IT/security team or FTC ReportFraud.",
            "priority": "normal",
            "official_url": "https://reportfraud.ftc.gov/",
        },
    ),
    "exposed_password": (
        {
            "phase": "containment",
            "title": "Revoke exposed token or session manually",
            "action": "Sign in directly to the affected service and manually revoke the exposed API key, token, or active session.",
            "priority": "immediate",
            "official_url": "https://github.com/settings/security",
        },
        {
            "phase": "recovery",
            "title": "Rotate password and enable phishing-resistant MFA",
            "action": "Set a unique password manually and enable hardware-key or authenticator-app MFA.",
            "priority": "immediate",
            "official_url": "https://www.cisa.gov/secure-our-world/use-strong-passwords",
        },
        {
            "phase": "reporting",
            "title": "Audit recent sign-in activity",
            "action": "Review account access logs manually for unrecognized logins and notify your security team if needed.",
            "priority": "normal",
            "official_url": "https://myaccount.google.com/security-checkup",
        },
    ),
    "sensitive_doc_leak": (
        {
            "phase": "containment",
            "title": "Revoke public or external sharing links",
            "action": "Open your document storage platform manually and disable external/link sharing on the exposed file.",
            "priority": "immediate",
            "official_url": "https://www.ncsc.gov.uk/guidance/data-breaches",
        },
        {
            "phase": "recovery",
            "title": "Rotate any secrets inside the document",
            "action": "Manually rotate any API keys, credentials, or tokens that appeared inside the shared document.",
            "priority": "high",
            "official_url": "https://www.cisa.gov/secure-our-world/use-strong-passwords",
        },
        {
            "phase": "reporting",
            "title": "Assess regulatory or internal notification",
            "action": "Log the affected data categories with your privacy/security officer for manual compliance review.",
            "priority": "normal",
            "official_url": "https://www.ncsc.gov.uk/guidance/data-breaches",
        },
    ),
    "payment_scam": (
        {
            "phase": "containment",
            "title": "Contact bank or payment provider directly",
            "action": "Call the official number on the back of your card or banking app manually to freeze or dispute unauthorized charges.",
            "priority": "immediate",
            "official_url": "https://reportfraud.ftc.gov/",
        },
        {
            "phase": "recovery",
            "title": "Preserve receipts and communication evidence",
            "action": "Save transaction IDs, sender handles, and screenshots securely without sending additional funds.",
            "priority": "high",
            "official_url": "https://www.ic3.gov/",
        },
        {
            "phase": "reporting",
            "title": "File official fraud report",
            "action": "Submit a manual report to FTC ReportFraud and FBI IC3 (or local cybercrime authority).",
            "priority": "normal",
            "official_url": "https://www.ic3.gov/",
        },
    ),
    "impersonation": (
        {
            "phase": "containment",
            "title": "Verify identity via trusted out-of-band channel",
            "action": "Contact the purported sender or organization manually using a known official phone number or directory.",
            "priority": "immediate",
            "official_url": "https://consumer.ftc.gov/features/identity-theft",
        },
        {
            "phase": "recovery",
            "title": "Alert targeted contacts or colleagues",
            "action": "Warn colleagues or contacts manually not to act on messages from the spoofed domain or handle.",
            "priority": "high",
            "official_url": "https://consumer.ftc.gov/features/identity-theft",
        },
        {
            "phase": "reporting",
            "title": "Report impersonation account",
            "action": "Use the platform's official abuse reporting form manually to flag the impersonating profile.",
            "priority": "normal",
            "official_url": "https://reportfraud.ftc.gov/",
        },
    ),
    "account_recovery": (
        {
            "phase": "containment",
            "title": "Secure primary recovery email and phone",
            "action": "Manually check and secure your recovery email account and SIM/carrier PIN before resetting other accounts.",
            "priority": "immediate",
            "official_url": "https://support.google.com/accounts/answer/7682439",
        },
        {
            "phase": "recovery",
            "title": "Complete official account recovery flow",
            "action": "Follow the provider's official recovery portal manually and revoke unknown third-party OAuth apps.",
            "priority": "immediate",
            "official_url": "https://account.microsoft.com/",
        },
        {
            "phase": "reporting",
            "title": "Document recovery timeline",
            "action": "Record unauthorized changes manually and report account compromise to your security team if work-related.",
            "priority": "normal",
            "official_url": "https://www.cisa.gov/secure-our-world/recognize-and-report-phishing",
        },
    ),
}

_AUTO_ACTION_PATTERNS = re.compile(
    r"\b(?:automatically (?:reset|delete|transfer|wire|charge|block)|auto[- ]?(?:reset|execute|pay))\b",
    re.IGNORECASE,
)


class AutomatedActionProhibitedError(ValueError):
    """Raised if a playbook step attempts or implies automated account/financial execution."""


def is_allowlisted_official_url(url: str | None) -> bool:
    if not url:
        return True
    parsed = urlparse(url.strip())
    if parsed.scheme.lower() != "https":
        return False
    host = (parsed.hostname or "").lower().rstrip(".")
    return host in ALLOWLISTED_RESOURCE_HOSTS


def retrieve_official_resources(incident_type: IncidentType) -> list[OfficialResource]:
    """Return strictly allowlisted, date-stamped official documentation links."""
    resources = list(_OFFICIAL_RESOURCES_BY_TYPE.get(incident_type, ()))
    return [r for r in resources if is_allowlisted_official_url(r.official_url)]


def build_curated_playbook_steps(incident_type: IncidentType) -> list[PlaybookStep]:
    templates = _CURATED_PLAYBOOKS[incident_type]
    steps: list[PlaybookStep] = []
    for idx, tpl in enumerate(templates, start=1):
        url = tpl.get("official_url")
        if url and not is_allowlisted_official_url(url):
            raise ValueError(f"Non-allowlisted resource URL in playbook: {url}")
        steps.append(
            PlaybookStep(
                step_number=idx,
                phase=tpl["phase"],  # type: ignore[arg-type]
                title=tpl["title"],
                action=tpl["action"],
                priority=tpl["priority"],  # type: ignore[arg-type]
                requires_human_approval=True,
                official_url=url,
                source_date="2026-Q4",
            )
        )
    return steps


def validate_no_automated_execution(steps: Sequence[PlaybookStep]) -> None:
    """Enforce zero automated account changes, password resets, or financial transactions."""
    for step in steps:
        if step.requires_human_approval is not True:
            raise AutomatedActionProhibitedError(
                f"Step {step.step_number} must require explicit human approval."
            )
        if _AUTO_ACTION_PATTERNS.search(f"{step.title} {step.action}"):
            raise AutomatedActionProhibitedError(
                f"Step {step.step_number} implies prohibited automated execution."
            )
        if step.official_url and not is_allowlisted_official_url(step.official_url):
            raise AutomatedActionProhibitedError(
                f"Step {step.step_number} references non-allowlisted URL: {step.official_url}"
            )
