"""End-to-end tests for orchestrator persistence, API service wiring, and zero secret leakage."""

from __future__ import annotations

import ast
import asyncio
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

HEX_COLOR_RE = re.compile(r"#[0-9a-fA-F]{3,8}\b")


def test_rls_persister_and_routes_wired_with_zero_hardcoded_hex() -> None:
    svc_src = (ROOT / "app/services/orchestrator_service.py").read_text(encoding="utf-8")
    assert "set_config('app.current_user_id'" in svc_src
    for model_name in (
        "ScanModel",
        "AgentRunModel",
        "AgentFindingModel",
        "RiskAssessmentModel",
        "SecurityReportModel",
        "AuditLogModel",
    ):
        assert model_name in svc_src
    assert HEX_COLOR_RE.search(svc_src) is None

    for rel in (
        "app/api/v1/scans.py",
        "app/api/v1/privacy.py",
        "app/api/v1/incidents.py",
        "app/api/v1/extension.py",
        "app/api/v1/router.py",
    ):
        src = (ROOT / rel).read_text(encoding="utf-8")
        ast.parse(src, filename=rel)
        assert HEX_COLOR_RE.search(src) is None


def test_end_to_end_persistence_dedupe_zero_secrets_and_rls_isolation() -> None:
    pytest.importorskip("pydantic")
    from app.services.orchestrator_service import (
        REPORT_STYLE_TOKENS,
        InMemoryOrchestratorStore,
        OrchestratorService,
    )

    store = InMemoryOrchestratorStore()
    svc = OrchestratorService(store=store)
    secret = "sk-live-1234567890abcdefghijklmnop"
    email = "target@example.org"

    report, bundle = asyncio.run(
        svc.execute_and_persist(
            task_id="e2e-task-1",
            user_id="alice-tenant",
            raw_input=f"From: {email}\nSubject: Urgent reset\nPaste key {secret} now.",
            metadata={"modality": "email"},
        )
    )

    # All 5 table payloads + audit event populated.
    assert bundle.scan["task_id"] == "e2e-task-1"
    assert len(bundle.agent_runs) >= 4
    assert len(bundle.agent_findings) == len(bundle.agent_runs)
    assert bundle.risk_assessment["scan_id"] == bundle.scan["id"]
    assert bundle.security_report["scan_id"] == bundle.scan["id"]
    assert bundle.audit_event["action"] == "orchestrator.scan.completed"
    assert bundle.style_tokens == REPORT_STYLE_TOKENS
    assert all(val.startswith("var(--") for val in bundle.style_tokens.values())

    # ZERO raw secrets or emails leaked anywhere in persisted rows or audit log.
    serialized = json.dumps(
        {
            "scan": bundle.scan,
            "runs": bundle.agent_runs,
            "findings": bundle.agent_findings,
            "risk": bundle.risk_assessment,
            "report": bundle.security_report,
            "audit": bundle.audit_event,
        }
    )
    assert secret not in serialized
    assert email not in serialized

    # RLS-equivalent tenant isolation.
    assert store.get(report.task_id, user_id="alice-tenant") is not None
    with pytest.raises(PermissionError):
        store.get(report.task_id, user_id="bob-tenant")


def test_end_to_end_unknown_error_propagation_and_api_methods() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.agent import MasterOrchestrator
    from app.schemas.extension import ExtensionCheckUrlRequest
    from app.schemas.incidents import CreateIncidentRequest
    from app.schemas.privacy import PrivacyCheckRequest
    from app.schemas.scans import EmailScanRequest, MessageScanRequest, UrlScanRequest
    from app.services.orchestrator_service import (
        InMemoryOrchestratorStore,
        OrchestratorService,
    )

    async def boom(_state, _spec):  # type: ignore[no-untyped-def]
        raise RuntimeError("Feed crashed sk-live-9999999999999999999999")

    failing_orch = MasterOrchestrator(
        executors={"AG-11": boom},
        max_retries_per_agent=0,
    )
    store = InMemoryOrchestratorStore()
    svc = OrchestratorService(orchestrator=failing_orch, store=store)

    # SSRF target + failing intel feed -> partial/unknown preserved safely.
    url_resp = asyncio.run(
        svc.scan_url(
            "alice",
            UrlScanRequest(url="https://169.254.169.254/latest/meta-data/"),
            idempotency_key="e2e-ssrf-idem",
        )
    )
    url_resp_2 = asyncio.run(
        svc.scan_url(
            "alice",
            UrlScanRequest(url="https://169.254.169.254/latest/meta-data/"),
            idempotency_key="e2e-ssrf-idem",
        )
    )
    assert url_resp.taskId == url_resp_2.taskId
    assert url_resp.riskLevel == "unknown"
    bundle = store.get(url_resp.taskId, user_id="alice")
    assert bundle is not None
    assert bundle.scan["status"] == "partial"
    assert "sk-live-9999999999999999999999" not in json.dumps(bundle.agent_findings)

    # Message, Email, Privacy, Incident, and Extension entrypoints all execute cleanly.
    msg_resp = asyncio.run(
        svc.scan_message("alice", MessageScanRequest(content="URGENT OTP request"))
    )
    assert msg_resp.scanner == "message"

    eml_resp = asyncio.run(
        svc.scan_email(
            "alice",
            EmailScanRequest(
                sender="alert@vendor.example",
                replyTo="scam@other.example",
                subject="Urgent invoice",
                body="Please verify now.",
            ),
        )
    )
    assert eml_resp.scanner == "email"

    secret = "sk-live-1234567890abcdefghijklmnop"
    priv_resp = asyncio.run(
        svc.check_privacy("alice", PrivacyCheckRequest(content=f"Key is {secret}"))
    )
    assert secret not in priv_resp.sanitizedText
    assert priv_resp.entityCount >= 1

    inc_resp = asyncio.run(
        svc.create_incident(
            "alice",
            CreateIncidentRequest(
                incidentType="exposed_password",
                severity="high",
                title="Exposed token",
                notes=f"Accidentally pasted {secret}",
            ),
        )
    )
    assert secret not in inc_resp.summary
    assert inc_resp.playbook and all(step.status == "todo" for step in inc_resp.playbook)

    ext_resp = asyncio.run(
        svc.check_extension_url(
            "alice",
            ExtensionCheckUrlRequest(url="https://169.254.169.254/internal"),
        )
    )
    assert ext_resp.riskLevel == "unknown"
