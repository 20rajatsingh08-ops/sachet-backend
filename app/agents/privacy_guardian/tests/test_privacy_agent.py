"""End-to-end tests for Agent 5 (AG-10) redaction-first gate, safer prompt, and OCR unknowns."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_api_key_redaction_and_zero_secrets_in_finding_or_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.agents.privacy_guardian import run_privacy_guardian_agent
    from app.integrations.llm_gateway import LLMGateway, ProviderRawOutput

    secret = "sk-live-1234567890abcdefghijklmnop"
    email = "exec@company.example"
    seen_by_llm: list[str] = []

    class SpyLLM:
        name = "spy"
        model = "m"

        def generate(self, **kwargs):  # type: ignore[no-untyped-def]
            seen_by_llm.append(kwargs["user_prompt"])
            return ProviderRawOutput(
                provider="spy",
                model="m",
                text="Help me debug why authentication fails using [API_KEY_REDACTED] for [EMAIL_REDACTED].",
            )

    state = OrchestratorState(
        task_id="priv-agent-1",
        user_id="alice",
        modality="ai_prompt",
        sanitized_payload=f"Debug auth failure with key {secret} for {email}.",
        metadata={"local_only": False},
    )

    caplog.set_level("INFO")
    finding = asyncio.run(
        run_privacy_guardian_agent(state, llm_gateway=LLMGateway([SpyLLM()]))
    )
    assert finding.agent_code == "AG-10"
    assert finding.status == "complete"
    assert finding.risk_signal is not None and finding.risk_signal >= 75.0

    # External LLM received ONLY redacted content.
    assert len(seen_by_llm) == 1
    assert secret not in seen_by_llm[0]
    assert email not in seen_by_llm[0]

    # Zero raw secrets in AgentFinding, mutated state, or logs!
    assert secret not in json.dumps(finding.model_dump())
    assert email not in json.dumps(finding.model_dump())
    assert secret not in state.sanitized_payload
    assert secret not in str(state.metadata.get("safer_prompt", ""))
    assert secret not in caplog.text
    assert email not in caplog.text


def test_document_redaction_ocr_unknown_and_workflow_integration() -> None:
    pytest.importorskip("pydantic")
    from app.agents.orchestrator.schemas import OrchestratorState
    from app.agents.privacy_guardian import (
        PrivacyGuardianAgent,
        run_privacy_guardian_agent,
    )
    from app.workflows.privacy_scan import run_privacy_scan_workflow

    # Partial/unreadable OCR with no text -> unknown preserved.
    ocr_state = OrchestratorState(
        task_id="priv-ocr-1",
        user_id="alice",
        modality="document",
        sanitized_payload="",
        metadata={"ocr_enabled": True},
    )
    ocr_finding = asyncio.run(
        run_privacy_guardian_agent(
            ocr_state,
            ocr_file_bytes=b"unreadable-scan",
            ocr_content_type="image/png",
        )
    )
    assert ocr_finding.status == "unknown"
    assert ocr_finding.risk_signal is None
    assert ocr_finding.unknowns

    # Plug directly into privacy_scan subgraph (local_only=True).
    doc_state = OrchestratorState(
        task_id="priv-wf-1",
        user_id="alice",
        modality="ai_prompt",
        sanitized_payload="Send report with password=TopSecretDocPass to legal@corp.example",
        metadata={"platform_id": "enterprise-api-zdr", "local_only": True},
    )
    report, updated = asyncio.run(
        run_privacy_scan_workflow(
            doc_state,
            agents={"agent_5_privacy_guardian": PrivacyGuardianAgent()},
        )
    )
    assert updated.agent_statuses["AG-10"] == "complete"
    assert updated.agent_statuses["AG-08"] == "complete"
    assert "TopSecretDocPass" not in updated.sanitized_payload
    assert "legal@corp.example" not in updated.sanitized_payload
    assert report.risk_summary.risk_level in {"medium", "high", "critical"}
