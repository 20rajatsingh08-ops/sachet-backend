"""Routes NormalizedIntakeItem payloads into comms_scan, website_scan, or media_scan."""

from __future__ import annotations

from typing import Literal
from uuid import uuid4

from app.agents.orchestrator.schemas import InputModality, OrchestratorState
from app.core.logging import scrub_text
from app.integrations.connectors.base import extract_urls, log_connector_event
from app.integrations.connectors.schemas import (
    ConnectorResult,
    IntegrationPlatform,
    NormalizedIntakeItem,
)
from app.workflows.comms_scan import run_comms_scan_workflow
from app.workflows.media_scan import run_media_scan_workflow
from app.workflows.website_scan import run_website_scan_workflow

NO_MATCH_AND_HTTPS_GUARDRAIL = (
    "Absence of threat-feed matches or presence of HTTPS never proves safety; "
    "unknowns remain unverified."
)


def select_workflow_for_item(
    item: NormalizedIntakeItem,
) -> tuple[Literal["comms_scan", "website_scan", "media_scan"], InputModality]:
    """Determine target SACHET workflow and Orchestrator InputModality."""
    has_text = bool(item.text_content.strip())
    has_sender = bool(item.sender_handle.strip() or item.sender_display_name.strip())
    urls = item.extracted_urls or extract_urls(item.text_content)

    # Media-only / media-first intake routes to media_scan.
    if item.media_refs and not (has_text and has_sender):
        return "media_scan", "media"

    # Message / email with sender context routes to comms_scan.
    if has_text and (
        has_sender
        or item.platform
        in {
            IntegrationPlatform.GMAIL,
            IntegrationPlatform.OUTLOOK,
            IntegrationPlatform.SMS,
            IntegrationPlatform.WHATSAPP,
        }
    ):
        modality: InputModality = (
            "email"
            if item.platform in {IntegrationPlatform.GMAIL, IntegrationPlatform.OUTLOOK}
            else "sms"
        )
        return "comms_scan", modality

    # Standalone URLs or YouTube/video metadata route to website_scan.
    if urls or item.platform == IntegrationPlatform.YOUTUBE:
        return "website_scan", "url"

    # Fallback: if text exists without sender, still treat as comms_scan; otherwise media_scan.
    if has_text:
        return "comms_scan", "sms"
    return "media_scan", "media"


async def dispatch_intake_item(item: NormalizedIntakeItem) -> ConnectorResult:
    """Validate consent, normalize target payload, run workflow, and preserve trust guardrails."""
    if not item.consent_verified:
        raise PermissionError(
            f"Explicit user consent is required before scanning {item.platform.value} content."
        )

    workflow_name, modality = select_workflow_for_item(item)
    urls = item.extracted_urls or extract_urls(item.text_content)
    task_id = f"conn_{item.platform.value}_{uuid4().hex[:8]}"

    if workflow_name == "website_scan":
        sanitized_payload = scrub_text(urls[0] if urls else item.text_content or item.external_message_id)
    elif workflow_name == "media_scan":
        sanitized_payload = scrub_text(item.media_refs[0] if item.media_refs else item.text_content)
    else:
        sanitized_payload = scrub_text(item.text_content or (urls[0] if urls else ""))

    log_connector_event(
        "connector.dispatch.start",
        platform=item.platform,
        extra={
            "task_id": task_id,
            "workflow": workflow_name,
            "modality": modality,
            "url_count": len(urls),
            "media_count": len(item.media_refs),
        },
    )

    state = OrchestratorState(
        task_id=task_id,
        user_id=item.user_id or f"ext_{item.platform.value}_anon",
        modality=modality,
        sanitized_payload=sanitized_payload,
        metadata={
            "platform": item.platform.value,
            "external_message_id": item.external_message_id,
            "sender_handle": scrub_text(item.sender_handle)[:120],
            "sender_display_name": scrub_text(item.sender_display_name)[:120],
        },
    )

    if workflow_name == "comms_scan":
        report, _ = await run_comms_scan_workflow(state)
    elif workflow_name == "website_scan":
        report, _ = await run_website_scan_workflow(state)
    else:
        report, _ = await run_media_scan_workflow(state)

    limitations = list(report.limitations)
    if NO_MATCH_AND_HTTPS_GUARDRAIL not in limitations:
        limitations.append(NO_MATCH_AND_HTTPS_GUARDRAIL)

    unknowns = list(report.unknowns)
    if report.risk_summary.risk_level == "unknown" and not unknowns:
        unknowns.append("Insufficient live evidence; unknown never implies safe.")

    conf_str = (
        f"{round(report.confidence_percent)}% ({report.risk_summary.confidence_band})"
        if report.confidence_percent is not None
        else "Unverified"
    )
    reply_text = (
        f"[{item.platform.value.upper()}] Risk: {report.risk_summary.risk_level.upper()} | "
        f"Confidence: {conf_str}\n"
        f"{scrub_text(report.title)}\n"
        f"Note: {NO_MATCH_AND_HTTPS_GUARDRAIL}"
    )

    return ConnectorResult(
        platform=item.platform,
        workflow_used=workflow_name,
        scan_id=report.id,
        risk_level=report.risk_summary.risk_level,
        confidence_percent=report.confidence_percent,
        confidence_band=report.risk_summary.confidence_band,
        summary=scrub_text(report.title),
        unknowns=unknowns,
        limitations=limitations,
        reply_text=reply_text,
    )
