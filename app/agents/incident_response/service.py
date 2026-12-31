"""Service layer for Agent 11 (Incident Response) with user-scoped persistence."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Protocol

from app.agents.incident_response.schemas import (
    ZERO_AUTO_EXECUTION_NOTE,
    IncidentInput,
    IncidentResponseOutput,
    PlaybookStep,
)
from app.agents.incident_response.tools import (
    PLAYBOOK_VERSION,
    build_curated_playbook_steps,
    retrieve_official_resources,
    validate_no_automated_execution,
)
from app.core.logging import get_logger
from app.services.redaction_guard import redaction_guard

logger = get_logger("cyberguard.incident_response.service")


class IncidentRepositoryProtocol(Protocol):
    """User-scoped persistence hook mirroring incidents & incident_actions tables."""

    def save_incident(
        self,
        user_id: str,
        incident_row: dict[str, Any],
        action_rows: list[dict[str, Any]],
    ) -> None: ...


class InMemoryIncidentRepository:
    """Tenant-isolated in-memory mirror of incidents and incident_actions."""

    def __init__(self) -> None:
        self._incidents: dict[str, tuple[str, dict[str, Any]]] = {}
        self._actions: dict[str, tuple[str, list[dict[str, Any]]]] = {}

    def save_incident(
        self,
        user_id: str,
        incident_row: dict[str, Any],
        action_rows: list[dict[str, Any]],
    ) -> None:
        inc_id = str(incident_row["id"])
        self._incidents[inc_id] = (user_id, dict(incident_row))
        self._actions[inc_id] = (user_id, [dict(a) for a in action_rows])

    def get_incident(
        self, incident_id: str, *, user_id: str
    ) -> tuple[dict[str, Any], list[dict[str, Any]]] | None:
        entry = self._incidents.get(incident_id)
        if entry is None:
            return None
        owner_id, inc = entry
        if owner_id != user_id:
            raise PermissionError("Cross-user access to incident record denied.")
        _, actions = self._actions.get(incident_id, (owner_id, []))
        return inc, actions


def _safe_uuid_str(raw: str) -> str:
    try:
        return str(uuid.UUID(raw))
    except ValueError:
        return str(uuid.uuid5(uuid.NAMESPACE_URL, f"cyberguard:{raw}"))


class IncidentResponseService:
    """Tailors curated playbooks from incident type + risk findings & persists safely."""

    def generate_playbook(
        self,
        inp: IncidentInput,
        *,
        repo: IncidentRepositoryProtocol | None = None,
    ) -> IncidentResponseOutput:
        steps: list[PlaybookStep] = build_curated_playbook_steps(inp.incident_type)
        validate_no_automated_execution(steps)

        resources = retrieve_official_resources(inp.incident_type)
        safe_summary = redaction_guard.redact(inp.summary.strip()).sanitized_text
        safe_asset = redaction_guard.redact(inp.affected_asset.strip() or "unspecified").sanitized_text

        unknowns: list[str] = []
        for f in inp.risk_findings:
            for u in f.unknowns:
                safe_u = redaction_guard.redact(u).sanitized_text
                if safe_u not in unknowns:
                    unknowns.append(safe_u)
        if not safe_summary:
            unknowns.append("Minimal incident description supplied; verify affected accounts manually.")

        incident_id = _safe_uuid_str(f"{inp.user_id}:{inp.task_id}:{inp.incident_type}")
        user_uuid = _safe_uuid_str(inp.user_id)
        now_iso = datetime.now(timezone.utc).isoformat()

        if repo is not None:
            incident_row = {
                "id": incident_id,
                "user_id": user_uuid,
                "report_id": _safe_uuid_str(inp.linked_scan_id) if inp.linked_scan_id else None,
                "incident_type": inp.incident_type,
                "title": f"{inp.incident_type.replace('_', ' ').title()} Response Plan",
                "summary": safe_summary or f"Manual playbook generated for {inp.incident_type}.",
                "severity": inp.severity,
                "status": "open",
                "affected_asset": safe_asset,
                "confidence_percent": 82.0 if inp.risk_findings else 68.0,
                "created_at": now_iso,
            }
            action_rows = [
                {
                    "id": _safe_uuid_str(f"{incident_id}:step:{s.step_number}"),
                    "user_id": user_uuid,
                    "incident_id": incident_id,
                    "step_order": s.step_number,
                    "label": s.title,
                    "detail": s.action,
                    "resource_url": s.official_url,
                    "status": "todo",
                    "requires_human_approval": True,
                }
                for s in steps
            ]
            repo.save_incident(inp.user_id, incident_row, action_rows)

        logger.info(
            "incident_response.playbook.generated",
            extra={
                "extra_fields": {
                    "task_id": inp.task_id,
                    "incident_type": inp.incident_type,
                    "severity": inp.severity,
                    "step_count": len(steps),
                }
            },
        )

        return IncidentResponseOutput(
            status="complete",
            incident_id=incident_id,
            incident_type=inp.incident_type,
            severity=inp.severity,
            playbook_version=PLAYBOOK_VERSION,
            zero_automated_execution=True,
            playbook_steps=steps,
            official_resources=resources,
            confidence=82.0 if inp.risk_findings else 68.0,
            unknowns=unknowns,
            limitations=[ZERO_AUTO_EXECUTION_NOTE],
            summary=(
                f"Prepared {len(steps)}-step manual recovery playbook for '{inp.incident_type}' "
                f"(severity={inp.severity})."
            ),
        )
