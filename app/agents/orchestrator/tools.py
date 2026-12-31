"""Execution guardrails enforcing SSRF isolation, human approval, and unknown propagation."""

from __future__ import annotations

from typing import Any

from app.agents.orchestrator.schemas import (
    NO_GUARANTEE_LIMITATION,
    AgentFinding,
    EvidenceItem,
)
from app.core.logging import get_logger, scrub_text
from app.integrations.safe_fetcher import (
    SafeFetchResult,
    UnsafeTargetError,
    safe_fetch_url,
    validate_public_url,
)
from app.services.redaction_guard import RedactionResult, redaction_guard

logger = get_logger("cyberguard.orchestrator.guard")

SENSITIVE_ACTIONS = frozenset(
    {
        "account_reset",
        "password_change",
        "email_delete",
        "email_reply",
        "payment_reversal",
        "financial_transaction",
        "external_block",
        "data_purge",
        "integration_disconnect",
    }
)


class UnsafeNetworkError(ValueError):
    """Raised when an agent attempts an SSRF-unsafe or restricted network operation."""


class HumanApprovalRequiredError(PermissionError):
    """Raised when a sensitive action is attempted without explicit human approval."""


class ExecutionGuard:
    """Central runtime guardrail used by the orchestrator and every AG-01..AG-12 node."""

    def __init__(self, *, max_redirects: int = 5, timeout_seconds: float = 6.0) -> None:
        self._max_redirects = max_redirects
        self._timeout_seconds = timeout_seconds

    def sanitize_input(self, raw_text: str) -> RedactionResult:
        """Mandatory secret/PII masking before agent inspection or external LLM calls."""
        return redaction_guard.redact(raw_text)

    def validate_network_target(self, raw_url: str) -> str:
        """Enforce public-only HTTP(S) targets via safe_fetcher (blocks SSRF/private/metadata)."""
        try:
            return validate_public_url(raw_url)
        except UnsafeTargetError as exc:
            logger.warning(
                "orchestrator.guard.ssrf_blocked",
                extra={"extra_fields": {"reason": type(exc).__name__}},
            )
            raise UnsafeNetworkError(str(exc)) from exc

    async def safe_fetch(self, raw_url: str, *, max_bytes: int = 65_536) -> SafeFetchResult:
        """Route all outbound agent URL fetches exclusively through safe_fetcher."""
        try:
            return await safe_fetch_url(
                raw_url,
                max_redirects=self._max_redirects,
                timeout_seconds=self._timeout_seconds,
                max_bytes=max_bytes,
            )
        except UnsafeTargetError as exc:
            raise UnsafeNetworkError(str(exc)) from exc

    def require_human_approval(
        self,
        action_name: str,
        *,
        approved: bool = False,
        approver_id: str | None = None,
    ) -> dict[str, Any]:
        """Hard gate blocking unapproved sensitive account, financial, or external actions."""
        normalized = action_name.strip().lower()
        is_sensitive = normalized in SENSITIVE_ACTIONS or normalized.startswith("external_")
        if is_sensitive and not (approved and approver_id and approver_id.strip()):
            logger.warning(
                "orchestrator.guard.approval_blocked",
                extra={"extra_fields": {"action": normalized}},
            )
            raise HumanApprovalRequiredError(
                f"Action '{normalized}' requires explicit human approval and approver_id."
            )
        return {
            "action": normalized,
            "sensitive": is_sensitive,
            "approved": bool(approved),
            "approverId": approver_id.strip() if approver_id else None,
        }

    def make_unknown_finding(
        self,
        agent_code: str,
        reason: str,
        *,
        duration_ms: int = 0,
        evidence: list[EvidenceItem] | None = None,
    ) -> AgentFinding:
        """Preserve explicit unknown state instead of fabricating findings or claiming 'safe'."""
        safe_reason = scrub_text(reason.strip()) or "Required evidence unavailable."
        return AgentFinding(
            agent_code=agent_code,
            status="unknown",
            duration_ms=max(0, duration_ms),
            risk_signal=None,
            confidence=None,
            evidence_citations=list(evidence or []),
            unknowns=[safe_reason],
            limitations=[NO_GUARANTEE_LIMITATION],
            summary=f"Unable to verify target ({safe_reason}). Status preserved as unknown.",
        )

    def make_failed_finding(
        self,
        agent_code: str,
        error: Exception | str,
        *,
        duration_ms: int = 0,
    ) -> AgentFinding:
        """Convert agent errors/timeouts into explicit failed findings (never 'safe')."""
        detail = error if isinstance(error, str) else f"{type(error).__name__}: {error}"
        safe_detail = scrub_text(detail.strip()) or "Unexpected agent execution error."
        return AgentFinding(
            agent_code=agent_code,
            status="failed",
            duration_ms=max(0, duration_ms),
            risk_signal=None,
            confidence=None,
            evidence_citations=[],
            unknowns=[f"Agent did not complete: {safe_detail}"],
            limitations=[
                NO_GUARANTEE_LIMITATION,
                "Incomplete agent execution must never be interpreted as safe.",
            ],
            summary=f"Agent execution failed ({safe_detail}).",
        )

    def check_url_or_unknown(
        self,
        agent_code: str,
        raw_url: str,
        *,
        duration_ms: int = 0,
    ) -> tuple[str | None, AgentFinding | None]:
        """Validate URL; if SSRF-blocked, return (None, explicit unknown AgentFinding)."""
        try:
            normalized = self.validate_network_target(raw_url)
            return normalized, None
        except UnsafeNetworkError as exc:
            finding = self.make_unknown_finding(
                agent_code,
                f"Network access blocked by SSRF policy: {exc}",
                duration_ms=duration_ms,
            )
            return None, finding
