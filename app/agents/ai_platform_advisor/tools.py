"""Safe official policy fetcher/parser and pgvector chunk retrieval wrapper for Agent 6."""

from __future__ import annotations

from dataclasses import dataclass

from app.agents.ai_platform_advisor.schemas import (
    NEVER_100_SAFE_NOTE,
    PlatformTier,
    PolicyClauseEvidence,
)
from app.integrations.safe_fetcher import UnsafeTargetError, safe_fetch_url
from app.repositories.policy_repo import PolicyChunkStore
from app.services.rag_ingestion import (
    OptionalDependencyError,
    PolicyChunk,
    chunk_policy_document,
    parse_html_policy,
    parse_pdf_policy,
)


@dataclass(frozen=True)
class PolicySnapshot:
    platform_id: str
    name: str
    tier: PlatformTier
    source_url: str
    source_date: str
    data_retention: str
    training_usage: str
    opt_out_controls: str
    deletion_policy: str
    uploaded_file_handling: str
    risk_baseline: float
    limitations: str = NEVER_100_SAFE_NOTE


# Curated, source-dated baseline snapshots (zero unverified scraping).
DEFAULT_POLICY_SNAPSHOTS: dict[str, PolicySnapshot] = {
    "enterprise-api-zdr": PolicySnapshot(
        platform_id="enterprise-api-zdr",
        name="Enterprise Zero-Retention API",
        tier="enterprise",
        source_url="https://docs.example-enterprise-ai.invalid/privacy-snapshot",
        source_date="2026-Q4",
        data_retention="Zero data retention option available via contractual addendum.",
        training_usage="No training on API payloads by default.",
        opt_out_controls="Enabled by default under enterprise agreement.",
        deletion_policy="Abuse-monitoring logs auto-purged per DPA window.",
        uploaded_file_handling="Encrypted in transit; ephemeral workspace file TTL.",
        risk_baseline=22.0,
    ),
    "consumer-chat-optout": PolicySnapshot(
        platform_id="consumer-chat-optout",
        name="Consumer AI Chat (Opt-Out On)",
        tier="consumer",
        source_url="https://docs.example-consumer-ai.invalid/privacy-snapshot",
        source_date="2026-Q4",
        data_retention="Conversation history retained up to 30+ days unless deleted.",
        training_usage="May train on prompts unless user explicitly toggles opt-out.",
        opt_out_controls="Manual account setting toggle required.",
        deletion_policy="User deletion removes UI history; backup purge lags.",
        uploaded_file_handling="Uploaded files retained with thread until deleted.",
        risk_baseline=56.0,
    ),
    "free-unverified-wrapper": PolicySnapshot(
        platform_id="free-unverified-wrapper",
        name="Free Unverified AI Wrapper",
        tier="consumer",
        source_url="unknown",
        source_date="unverified",
        data_retention="Unknown / undisclosed retention terms.",
        training_usage="Unknown / no documented opt-out guarantee.",
        opt_out_controls="Not documented.",
        deletion_policy="Not documented.",
        uploaded_file_handling="Third-party sub-processor handling undisclosed.",
        risk_baseline=84.0,
        limitations=f"Policy source unverified. {NEVER_100_SAFE_NOTE}",
    ),
}


async def fetch_and_parse_official_policy(
    url: str,
    *,
    platform_id: str,
    name: str,
    source_date: str,
    max_bytes: int = 256_000,
) -> tuple[list[PolicyChunk], str | None]:
    """Single SSRF-safe fetch + HTML (BeautifulSoup) or PDF (PyMuPDF) parse.

    Returns ``(chunks, error_note)`` — never loops or scrapes unverified links.
    """
    try:
        fetched = await safe_fetch_url(url, max_redirects=3, timeout_seconds=5.0, max_bytes=max_bytes)
    except UnsafeTargetError as exc:
        return [], f"Policy fetch blocked by SSRF guard: {exc}"
    except Exception as exc:  # noqa: BLE001
        return [], f"Policy fetch failed: {type(exc).__name__}"

    is_pdf = fetched.body_preview.startswith(b"%PDF-") or url.lower().endswith(".pdf")
    try:
        sections = (
            parse_pdf_policy(fetched.body_preview)
            if is_pdf
            else parse_html_policy(fetched.body_preview.decode("utf-8", errors="ignore"))
        )
    except OptionalDependencyError as exc:
        return [], str(exc)

    if not sections:
        return [], "Fetched policy document contained no readable sections."

    chunks = chunk_policy_document(
        platform_id=platform_id,
        name=name,
        source_url=fetched.final_url,
        source_date=source_date,
        sections=sections,
        limitations=NEVER_100_SAFE_NOTE,
    )
    return chunks, None


def retrieve_policy_clauses(
    query_text: str,
    *,
    chunk_store: PolicyChunkStore | None,
    platform_id: str | None = None,
    top_k: int = 4,
) -> list[PolicyClauseEvidence]:
    """Retrieve grounded policy clauses from pgvector/mirror with empty fallback."""
    if chunk_store is None or not query_text.strip():
        return []
    hits = chunk_store.search(query_text, top_k=top_k, platform_id=platform_id)
    return [
        PolicyClauseEvidence(
            chunk_id=h.chunk_id,
            platform_id=h.platform_id,
            topic=h.section_title,
            snippet=h.snippet,
            source_url=h.source_url,
            retrieved_at=h.retrieved_at,
            source_date=h.source_date,
            score=round(min(1.0, max(0.0, h.score)), 4),
            limitations=h.limitations or NEVER_100_SAFE_NOTE,
        )
        for h in hits
    ]
