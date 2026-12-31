"""Orchestration service for Agent 1 (URL & Website Intelligence)."""

from __future__ import annotations

from app.agents.orchestrator.schemas import EvidenceItem
from app.agents.url_intelligence.schemas import (
    HTTPS_SAFETY_NOTE,
    DnsRecordSummary,
    RdapSummary,
    UrlFindingOutput,
    UrlScanInput,
)
from app.agents.url_intelligence.tools import (
    extract_behavior_indicators,
    lookup_dns_summary,
    lookup_rdap_summary,
    normalize_url_safe,
    trace_redirects_safe,
    validate_target_ssrf_safe,
)
from app.core.logging import get_logger
from app.integrations.safe_fetcher import UnsafeTargetError

logger = get_logger("cyberguard.url_intelligence.service")


class UrlIntelligenceService:
    """Runs normalize -> SSRF guard -> DNS/RDAP -> redirect trace -> behavior cues."""

    async def analyze(self, inp: UrlScanInput) -> UrlFindingOutput:
        try:
            info = normalize_url_safe(inp.url)
        except UnsafeTargetError as exc:
            return UrlFindingOutput(
                status="unknown",
                normalized_url="[INVALID_OR_UNSAFE_URL]",
                risk_signal=None,
                confidence=None,
                unknowns=[f"URL normalization rejected target: {exc}"],
                limitations=[HTTPS_SAFETY_NOTE],
                summary="Unable to normalize URL safely; preserved as unknown.",
            )

        logger.info(
            "url_intel.analyze.start",
            extra={
                "extra_fields": {
                    "task_id": inp.task_id,
                    "host": info.ascii_hostname,
                    "query_secrets_redacted": info.query_secrets_redacted,
                }
            },
        )

        # Hard SSRF gate prior to DNS/RDAP/HTTP probes.
        try:
            validate_target_ssrf_safe(info.normalized_url, resolve_dns=inp.include_dns)
        except UnsafeTargetError as exc:
            return UrlFindingOutput(
                status="unknown",
                normalized_url=info.normalized_url,
                registered_domain=info.registered_domain,
                risk_signal=None,
                confidence=None,
                unknowns=[f"Target blocked by SSRF safety boundary: {exc}"],
                limitations=[HTTPS_SAFETY_NOTE],
                behavior=extract_behavior_indicators(info),
                summary="Network probe blocked by SSRF guard; target preserved as unknown.",
            )

        unknowns: list[str] = []
        evidence: list[EvidenceItem] = []

        dns = (
            lookup_dns_summary(info.ascii_hostname, timeout_seconds=inp.timeout_seconds)
            if inp.include_dns
            else DnsRecordSummary(status="unknown", note="DNS lookup skipped.")
        )
        if dns.status != "ok":
            unknowns.append(f"DNS metadata incomplete ({dns.note or dns.status}).")

        rdap = (
            lookup_rdap_summary(info.registered_domain, timeout_seconds=inp.timeout_seconds)
            if inp.include_rdap
            else RdapSummary(status="unknown", domain=info.registered_domain, note="RDAP lookup skipped.")
        )
        if rdap.status != "ok":
            unknowns.append(f"RDAP registration age unavailable ({rdap.note or 'unknown'}).")

        trace = (
            await trace_redirects_safe(
                info.normalized_url,
                max_redirects=inp.max_redirects,
                timeout_seconds=inp.timeout_seconds,
            )
            if inp.fetch_page_preview
            else None
        )
        hops = trace.hops if trace else []
        body_preview = trace.body_preview if trace else b""
        if trace and trace.blocked_reason:
            unknowns.append(trace.blocked_reason)

        behavior = extract_behavior_indicators(info, body_preview)

        score = 10.0
        if info.has_punycode or info.has_mixed_script:
            score += 35.0
            evidence.append(
                EvidenceItem(
                    id=f"ev-{inp.task_id}-idna",
                    label="Punycode / mixed-script hostname",
                    detail="Hostname contains IDNA punycode or mixed character scripts (lookalike risk).",
                    severity="high",
                    source="AG-02",
                    reliability="A",
                )
            )
        if info.has_at_symbol:
            score += 25.0
            evidence.append(
                EvidenceItem(
                    id=f"ev-{inp.task_id}-at",
                    label="Credential userinfo '@' obfuscation",
                    detail="URL contained '@' userinfo prefix, commonly used to disguise the real host.",
                    severity="high",
                    source="AG-02",
                    reliability="A",
                )
            )
        if info.has_ip_literal:
            score += 20.0
            evidence.append(
                EvidenceItem(
                    id=f"ev-{inp.task_id}-ip",
                    label="Raw IP literal host",
                    detail="Direct IP URLs bypass standard domain-name trust cues.",
                    severity="medium",
                    source="AG-02",
                    reliability="B",
                )
            )
        if info.has_suspicious_tld:
            score += 15.0
        if behavior.has_password_input and not behavior.uses_https:
            score += 30.0
            evidence.append(
                EvidenceItem(
                    id=f"ev-{inp.task_id}-pwd-http",
                    label="Password field over unencrypted HTTP",
                    detail="Page HTML contains a password input served without TLS.",
                    severity="critical",
                    source="AG-02",
                    reliability="A",
                )
            )
        if rdap.domain_age_days is not None and rdap.domain_age_days < 30:
            score += 25.0
            evidence.append(
                EvidenceItem(
                    id=f"ev-{inp.task_id}-new-domain",
                    label="Newly registered domain",
                    detail=f"Domain age is approximately {rdap.domain_age_days} days.",
                    severity="medium",
                    source="AG-02",
                    reliability="B",
                )
            )

        capped_score = min(100.0, score)
        return UrlFindingOutput(
            status="complete",
            normalized_url=info.normalized_url,
            registered_domain=info.registered_domain,
            risk_signal=round(capped_score, 1),
            confidence=75.0 if not unknowns else 58.0,
            evidence_citations=evidence,
            unknowns=unknowns,
            limitations=[HTTPS_SAFETY_NOTE],
            redirect_chain=hops,
            dns=dns,
            rdap=rdap,
            behavior=behavior,
            summary=(
                f"Analyzed {info.ascii_hostname} ({len(evidence)} risk indicator(s); "
                "HTTPS alone does not prove safety)."
            ),
        )
