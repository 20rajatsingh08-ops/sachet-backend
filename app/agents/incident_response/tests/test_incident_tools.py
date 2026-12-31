"""Unit tests for Agent 11 (Incident Response): all 6 playbooks, guardrails, and persistence."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

ALL_6_TYPES = (
    "suspicious_link",
    "exposed_password",
    "sensitive_doc_leak",
    "payment_scam",
    "impersonation",
    "account_recovery",
)


def test_all_six_playbooks_ordered_and_official_links_allowlisted() -> None:
    pytest.importorskip("pydantic")
    from app.agents.incident_response import (
        ZERO_AUTO_EXECUTION_NOTE,
        IncidentInput,
        IncidentResponseService,
        is_allowlisted_official_url,
    )

    svc = IncidentResponseService()
    for inc_type in ALL_6_TYPES:
        out = svc.generate_playbook(
            IncidentInput(
                task_id=f"t-{inc_type}",
                user_id="alice",
                incident_type=inc_type,  # type: ignore[arg-type]
                severity="high",
                summary="Test incident",
            )
        )
        assert out.status == "complete"
        assert out.zero_automated_execution is True
        assert ZERO_AUTO_EXECUTION_NOTE in out.limitations
        assert [s.phase for s in out.playbook_steps] == ["containment", "recovery", "reporting"]
        assert all(s.requires_human_approval is True for s in out.playbook_steps)
        assert all(is_allowlisted_official_url(s.official_url) for s in out.playbook_steps)
        assert out.official_resources
        assert all(
            is_allowlisted_official_url(r.official_url) and r.source_date
            for r in out.official_resources
        )


def test_human_approval_guardrail_and_tenant_scoped_persistence() -> None:
    pytest.importorskip("pydantic")
    from app.agents.incident_response import (
        AutomatedActionProhibitedError,
        IncidentInput,
        IncidentResponseService,
        InMemoryIncidentRepository,
        PlaybookStep,
        is_allowlisted_official_url,
        validate_no_automated_execution,
    )

    # Guardrail rejects implied auto-execution or unallowlisted URLs.
    with pytest.raises(AutomatedActionProhibitedError):
        validate_no_automated_execution(
            [
                PlaybookStep(
                    step_number=1,
                    phase="containment",
                    title="Auto reset",
                    action="Automatically reset the user password immediately.",
                )
            ]
        )

    with pytest.raises(AutomatedActionProhibitedError):
        validate_no_automated_execution(
            [
                PlaybookStep(
                    step_number=1,
                    phase="containment",
                    title="Bad link",
                    action="Open unverified portal manually.",
                    official_url="https://unverified-evil.example/reset",
                )
            ]
        )

    assert is_allowlisted_official_url("http://www.cisa.gov/test") is False  # non-HTTPS rejected

    # Tenant-scoped persistence + zero raw secrets stored.
    repo = InMemoryIncidentRepository()
    svc = IncidentResponseService()
    secret = "sk-live-1234567890abcdefghijklmnop"
    out = svc.generate_playbook(
        IncidentInput(
            task_id="inc-persist-1",
            user_id="alice-tenant",
            incident_type="exposed_password",
            severity="critical",
            linked_scan_id="scan-123",
            summary=f"Leaked API key {secret} in commit.",
            affected_asset="github-repo",
        ),
        repo=repo,
    )

    stored = repo.get_incident(out.incident_id, user_id="alice-tenant")
    assert stored is not None
    inc_row, action_rows = stored
    assert inc_row["severity"] == "critical"
    assert len(action_rows) == 3
    assert all(a["requires_human_approval"] is True for a in action_rows)
    assert secret not in json.dumps(inc_row)

    with pytest.raises(PermissionError):
        repo.get_incident(out.incident_id, user_id="bob-tenant")
