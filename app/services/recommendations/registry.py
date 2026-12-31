"""Curated, versioned registry of verified official website & AI alternatives."""

from __future__ import annotations

from app.services.recommendations.schemas import (
    HTTPS_NOT_TRUST_NOTE,
    NO_100_SAFE_AI_NOTE,
    AiAlternativeOption,
    AlternativeEvidence,
    WebsiteAlternativeOption,
    WebsitePurposeCategory,
)

REGISTRY_VERSION = "rec-registry-v1.0"
REGISTRY_LAST_REVIEWED_AT = "2026-12-28"

OFFICIAL_RECOMMENDATION_DOMAINS: frozenset[str] = frozenset(
    {
        "www.chase.com",
        "drive.google.com",
        "proton.me",
        "github.com",
        "gitlab.com",
        "mail.google.com",
        "account.microsoft.com",
        "bitwarden.com",
        "1password.com",
        "ollama.com",
        "www.anthropic.com",
        "openai.com",
        "ai.google.dev",
        "www.cisa.gov",
        "privacy.microsoft.com",
    }
)


def _ev(name: str, url: str) -> AlternativeEvidence:
    return AlternativeEvidence(
        source_name=name,
        source_url=url,
        retrieved_at=REGISTRY_LAST_REVIEWED_AT,
        verified=True,
        limitations=HTTPS_NOT_TRUST_NOTE,
    )


WEBSITE_ALTERNATIVES_REGISTRY: dict[WebsitePurposeCategory, tuple[WebsiteAlternativeOption, ...]] = {
    "banking": (
        WebsiteAlternativeOption(
            name="Chase Official Banking Portal",
            official_url="https://www.chase.com/",
            purpose_match="banking",
            reputation_summary="Official institutional portal (verify your own bank's saved bookmark).",
            privacy_summary="Financial institution governed by banking privacy disclosures.",
            tradeoffs="Always navigate via your bank's official app or typed bookmark.",
            evidence=[_ev("Chase Official Site", "https://www.chase.com/")],
        ),
    ),
    "cloud_storage": (
        WebsiteAlternativeOption(
            name="Proton Drive",
            official_url="https://proton.me/drive",
            purpose_match="cloud_storage",
            reputation_summary="End-to-end encrypted cloud file storage.",
            privacy_summary="Zero-access encryption for stored files; Swiss privacy jurisdiction.",
            tradeoffs="Smaller free quota and fewer third-party office integrations.",
            evidence=[_ev("Proton Official", "https://proton.me/drive")],
        ),
        WebsiteAlternativeOption(
            name="Google Drive",
            official_url="https://drive.google.com/",
            purpose_match="cloud_storage",
            reputation_summary="Widely used collaborative cloud storage.",
            privacy_summary="Enterprise Workspace tiers offer stronger admin/DLP controls than free accounts.",
            tradeoffs="Consumer accounts are subject to standard Google account privacy terms.",
            evidence=[_ev("Google Drive", "https://drive.google.com/")],
        ),
    ),
    "code_hosting": (
        WebsiteAlternativeOption(
            name="GitHub",
            official_url="https://github.com/",
            purpose_match="code_hosting",
            reputation_summary="Primary source-code hosting platform with secret scanning & 2FA.",
            privacy_summary="Private repositories restrict public access; secret scanning alerts on leaks.",
            tradeoffs="Review organization billing/telemetry settings for private repos.",
            evidence=[_ev("GitHub Official", "https://github.com/")],
        ),
        WebsiteAlternativeOption(
            name="GitLab",
            official_url="https://gitlab.com/",
            purpose_match="code_hosting",
            reputation_summary="Integrated DevSecOps platform with self-hosted option.",
            privacy_summary="Supports self-managed instances for strict data residency.",
            tradeoffs="Self-managed hosting requires dedicated maintenance.",
            evidence=[_ev("GitLab Official", "https://gitlab.com/")],
        ),
    ),
    "email": (
        WebsiteAlternativeOption(
            name="Proton Mail",
            official_url="https://proton.me/mail",
            purpose_match="email",
            reputation_summary="Encrypted email provider with phishing link confirmation.",
            privacy_summary="Zero-access encryption at rest; minimal metadata retention.",
            tradeoffs="PGP/external recipients require password-protected messages for E2EE.",
            evidence=[_ev("Proton Mail", "https://proton.me/mail")],
        ),
        WebsiteAlternativeOption(
            name="Gmail",
            official_url="https://mail.google.com/",
            purpose_match="email",
            reputation_summary="Major webmail provider with automated phishing & Safe Browsing checks.",
            privacy_summary="Google Workspace accounts provide enterprise admin retention controls.",
            tradeoffs="Subject to Google Workspace/consumer terms depending on account tier.",
            evidence=[_ev("Gmail Official", "https://mail.google.com/")],
        ),
    ),
    "productivity": (
        WebsiteAlternativeOption(
            name="Microsoft Account Portal",
            official_url="https://account.microsoft.com/",
            purpose_match="productivity",
            reputation_summary="Official portal for Microsoft 365 account & security management.",
            privacy_summary="Enterprise M365 tenants offer contractual data residency and DLP.",
            tradeoffs="Always check exact domain spelling before signing in.",
            evidence=[_ev("Microsoft Account", "https://account.microsoft.com/")],
        ),
    ),
    "security_tool": (
        WebsiteAlternativeOption(
            name="Bitwarden Password Manager",
            official_url="https://bitwarden.com/",
            purpose_match="security_tool",
            reputation_summary="Open-source, audited password & passkey manager.",
            privacy_summary="Zero-knowledge client-side vault encryption; self-hosting available.",
            tradeoffs="Master password recovery is impossible if lost without emergency access.",
            evidence=[_ev("Bitwarden Official", "https://bitwarden.com/")],
        ),
        WebsiteAlternativeOption(
            name="CISA Cyber Guidance",
            official_url="https://www.cisa.gov/",
            purpose_match="security_tool",
            reputation_summary="Authoritative public cybersecurity advisories and checklists.",
            privacy_summary="Static public reference portal requiring no account sign-in.",
            tradeoffs="General guidance rather than organization-specific incident triage.",
            evidence=[_ev("CISA Official", "https://www.cisa.gov/")],
        ),
    ),
}

AI_ALTERNATIVES_REGISTRY: tuple[AiAlternativeOption, ...] = (
    AiAlternativeOption(
        platform_name="Local Open-Weight Models (Ollama)",
        tier="enterprise",
        official_policy_url="https://ollama.com/",
        training_policy="Local execution; prompts do not leave your machine by default.",
        retention_policy="Controlled strictly by your local disk/log configuration.",
        opt_out_available=True,
        deletion_policy="Delete local session history/logs directly on host.",
        file_handling_policy="Processed locally without external cloud upload.",
        retrieved_at=REGISTRY_LAST_REVIEWED_AT,
        limitations=f"Verify model checksums and host security. {NO_100_SAFE_AI_NOTE}",
        never_100_percent_safe=True,
    ),
    AiAlternativeOption(
        platform_name="Anthropic Commercial / API",
        tier="enterprise",
        official_policy_url="https://www.anthropic.com/legal/privacy",
        training_policy="Commercial/API inputs excluded from model training by default.",
        retention_policy="Limited retention for trust/safety; ZDR available for eligible enterprise tiers.",
        opt_out_available=True,
        deletion_policy="Standard API log purge windows; check current DPA.",
        file_handling_policy="Processed per commercial data-processing addendum.",
        retrieved_at=REGISTRY_LAST_REVIEWED_AT,
        limitations=NO_100_SAFE_AI_NOTE,
        never_100_percent_safe=True,
    ),
    AiAlternativeOption(
        platform_name="OpenAI Enterprise / API",
        tier="enterprise",
        official_policy_url="https://openai.com/enterprise-privacy/",
        training_policy="API and Enterprise inputs are not used for training by default.",
        retention_policy="30-day abuse monitoring default; Zero Data Retention available upon approval.",
        opt_out_available=True,
        deletion_policy="Configurable retention windows for Enterprise workspaces.",
        file_handling_policy="Encrypted in transit and at rest per Enterprise privacy terms.",
        retrieved_at=REGISTRY_LAST_REVIEWED_AT,
        limitations=NO_100_SAFE_AI_NOTE,
        never_100_percent_safe=True,
    ),
    AiAlternativeOption(
        platform_name="Gemini API (Paid / Enterprise)",
        tier="enterprise",
        official_policy_url="https://ai.google.dev/gemini-api/terms",
        training_policy="Paid Gemini API prompts are not used to improve Google products.",
        retention_policy="Free-tier API differs from Paid-tier retention; verify billing tier.",
        opt_out_available=True,
        deletion_policy="Governed by Google Cloud / Gemini API data terms.",
        file_handling_policy="Uploaded files expire automatically after temporary API window.",
        retrieved_at=REGISTRY_LAST_REVIEWED_AT,
        limitations=NO_100_SAFE_AI_NOTE,
        never_100_percent_safe=True,
    ),
)
