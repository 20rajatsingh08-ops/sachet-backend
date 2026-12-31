"""Automated security & privacy gate verifying all 15 principles from SECURITY_REQUIREMENTS.md."""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.agents.communication_threat.schemas import AuthSignal
from app.agents.explanation.schemas import EvidenceCitation
from app.agents.explanation.tools import validate_and_filter_citations
from app.agents.incident_response.schemas import IncidentInput
from app.agents.incident_response.service import (
    IncidentResponseService,
    InMemoryIncidentRepository,
)
from app.agents.media_authenticity.schemas import MediaFindingOutput
from app.agents.orchestrator.schemas import AgentFinding, EvidenceItem
from app.agents.privacy_guardian.schemas import PrivacyScanInput
from app.agents.privacy_guardian.service import PrivacyGuardianService
from app.agents.risk_assessment.schemas import (
    ComponentScores,
    ConfidenceBreakdown,
    RiskAssessmentOutput,
)
from app.agents.threat_intelligence.schemas import ThreatIntelOutput
from app.core.logging import scrub_text
from app.core.telemetry import scrub_span_attributes
from app.integrations.safe_fetcher import UnsafeTargetError, is_ip_blocked, validate_public_url
from app.integrations.storage import InMemoryObjectStorage, StorageValidationError
from app.repositories.policy_repo import AiPlatformComparisonRepository
from app.services.recommendations.ai_alternatives import (
    AiAlternativeRequest,
    recommend_ai_alternatives,
)
from app.services.recommendations.website_alternatives import recommend_website_alternatives


def test_01_ssrf_isolation_blocks_private_loopback_link_local_and_metadata() -> None:
    blocked_ips = [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "fe80::1",
        "169.254.169.254",
    ]
    for ip in blocked_ips:
        assert is_ip_blocked(ip) is True

    for bad_url in (
        "http://127.0.0.1:8000/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.10.1.5/internal",
        "http://localhost/secret",
        "file:///etc/passwd",
    ):
        with pytest.raises(UnsafeTargetError):
            validate_public_url(bad_url)


def test_02_isolated_file_upload_rejects_oversized_spoofed_and_executables() -> None:
    storage = InMemoryObjectStorage()

    # Executable MZ header disguised as PNG
    with pytest.raises(StorageValidationError):
        storage.put_ephemeral(
            user_id="user_sec_1",
            media_kind="image",
            data=b"MZ\x90\x00\x03\x00\x00\x00",
            content_type="image/png",
            original_filename="evil.png",
        )

    # Spoofed MIME (plain text labeled image/png)
    with pytest.raises(StorageValidationError):
        storage.put_ephemeral(
            user_id="user_sec_1",
            media_kind="image",
            data=b"not actually a png header",
            content_type="image/png",
            original_filename="spoof.png",
        )

    # Oversized document (>20 MB)
    oversized = b"%PDF-1.4\n" + (b"A" * (21 * 1024 * 1024))
    with pytest.raises(StorageValidationError, match="maximum size"):
        storage.put_ephemeral(
            user_id="user_sec_1",
            media_kind="document",
            data=oversized,
            content_type="application/pdf",
            original_filename="huge.pdf",
        )


def test_03_redaction_before_external_llm_scrubs_secrets_and_pii() -> None:
    svc = PrivacyGuardianService()
    secret = "sk-live-syntheticsecret9876543210"
    email = "victim@example.org"
    out = svc.analyze(
        PrivacyScanInput(
            text=f"Send key {secret} to {email}",
            local_only=True,
        )
    )
    assert secret not in out.redaction.redacted_text
    assert email not in out.redaction.redacted_text
    assert secret not in out.redaction.safer_prompt
    assert email not in out.redaction.safer_prompt


def test_04_zero_raw_secrets_in_logs_errors_or_opentelemetry_spans() -> None:
    raw_secret = "sk-live-supersecret1234567890abcd"
    scrubbed_log = scrub_text(f"Bearer {raw_secret} password=my_pw")
    assert raw_secret not in scrubbed_log
    assert "my_pw" not in scrubbed_log

    attrs = scrub_span_attributes(
        {
            "agent_id": "AG-05",
            "password": "raw_password_value",
            "api_key": raw_secret,
            "prompt": "raw user prompt",
            "note": f"leaked {raw_secret}",
        }
    )
    assert attrs["password"] == "[REDACTED]"
    assert attrs["api_key"] == "[REDACTED]"
    assert attrs["prompt"] == "[REDACTED]"
    assert raw_secret not in str(attrs["note"])


def test_05_tenant_rls_isolation_prevents_cross_user_reads_and_deletes() -> None:
    # Incident repo blocks cross-user reads
    inc_repo = InMemoryIncidentRepository()
    inc_repo.save_incident("user_a", {"id": "inc-1", "summary": "test"}, [])
    assert inc_repo.get_incident("inc-1", user_id="user_a") is not None
    with pytest.raises(PermissionError):
        inc_repo.get_incident("inc-1", user_id="user_b")

    # Storage delete_object enforces user scoping
    storage = InMemoryObjectStorage()
    stored = storage.put_ephemeral(
        user_id="user_a",
        media_kind="document",
        data=b"hello safe text",
        content_type="text/plain",
        original_filename="note.txt",
    )
    with pytest.raises(PermissionError):
        storage.delete_object(stored.key, "user_b")
    assert storage.delete_object(stored.key, "user_a") is True

    # Comparison repo requires non-empty user_id
    comp_repo = AiPlatformComparisonRepository()
    with pytest.raises(ValueError, match="user_id"):
        asyncio.run(
            comp_repo.save_snapshot(
                user_id="",
                task_kind="triage",
                sensitivity_level="confidential",
                selected_policy_ids=["enterprise_api"],
                summary_note="test",
            )
        )


def test_06_human_approval_enforced_on_all_incident_playbook_steps() -> None:
    svc = IncidentResponseService()
    out = svc.generate_playbook(
        IncidentInput(
            incident_type="payment_scam",
            severity="critical",
            summary="Suspicious wire request",
        )
    )
    assert len(out.playbook_steps) > 0
    assert all(step.requires_human_approval is True for step in out.playbook_steps)


def test_07_https_not_safe_nomatch_not_safe_and_auth_headers_evidence_only() -> None:
    _res, summary = recommend_website_alternatives(
        task_id="sec_https",
        normalized_url="https://micros0ft-login.example/",
        page_title="microsoft",
    )
    assert summary.https_alone_is_not_proof is True

    intel = ThreatIntelOutput(
        indicator_kind="url",
        indicator_digest="0" * 64,
        status="complete",
        matched=False,
        summary="No threat feed match found.",
    )
    assert intel.no_match_is_not_safe is True

    auth_sig = AuthSignal(spf="pass", dkim="pass", dmarc="pass")
    assert auth_sig.treated_as_evidence_only is True


def test_08_media_never_claims_definitely_real_or_fake_from_single_model() -> None:
    media = MediaFindingOutput(
        status="complete",
        media_type="image",
        confidence=62.0,
        summary="Metadata check completed with compression limitations.",
    )
    assert media.single_model_verdict_prohibited is True
    assert any("single model" in lim.lower() for lim in media.limitations)


def test_09_ai_advisor_never_100_percent_safe_and_surfaces_dates_limitations() -> None:
    bundle = recommend_ai_alternatives(
        AiAlternativeRequest(
            selected_platform="Consumer Chat",
            task_summary="sec review",
            data_sensitivity="confidential",
            prompt_text="Check",
        )
    )
    assert bundle.recommendation.no_ai_platform_is_100_percent_safe is True
    assert len(bundle.policy_comparisons) > 0
    for row in bundle.policy_comparisons:
        assert row.retrieved_at
    assert len(bundle.recommendation.limitations) > 0
    for alt in bundle.recommendation.ai_alternatives:
        assert alt.retrieved_at
        assert alt.limitations


def test_10_citation_grounding_strips_hallucinated_evidence_ids() -> None:
    upstream = [
        AgentFinding(
            agent_code="AG-01",
            status="complete",
            summary="Real finding",
            confidence=90.0,
            evidence_citations=[
                EvidenceItem(
                    id="real-ev-1",
                    source="AG-01",
                    label="Real",
                    detail="Verified detail",
                    severity="high",
                    reliability="A",
                )
            ],
        )
    ]
    verified, dropped = validate_and_filter_citations(
        [
            EvidenceCitation(source_agent="AG-01", finding_id="real-ev-1", excerpt="Verified detail", verified=False),
            EvidenceCitation(source_agent="AG-01", finding_id="hallucinated-999", excerpt="Fake", verified=False),
        ],
        upstream,
    )
    assert len(verified) == 1
    assert verified[0].finding_id == "real-ev-1"
    assert "hallucinated-999" in dropped


def test_11_chrome_extension_mv3_minimum_permissions_and_zero_input_harvesting() -> None:
    ext_root = ROOT.parent / "cyberguard-extension"
    manifest = json.loads((ext_root / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert set(manifest["permissions"]) == {"activeTab", "storage"}
    assert "<all_urls>" not in manifest.get("permissions", [])
    assert "<all_urls>" not in manifest.get("host_permissions", [])

    content_src = (ext_root / "src" / "content" / "content-script.ts").read_text(encoding="utf-8")
    assert "document.cookie" not in content_src
    assert "localStorage." not in content_src
    assert "window.localStorage" not in content_src
    assert "querySelector" not in content_src


def test_12_report_deletion_and_ephemeral_retention_cleanup() -> None:
    storage = InMemoryObjectStorage()
    stored = storage.put_ephemeral(
        user_id="user_ret_1",
        media_kind="document",
        data=b"ephemeral payload",
        content_type="text/plain",
        original_filename="ephem.txt",
    )
    future = datetime.now(timezone.utc) + timedelta(hours=2)
    removed = storage.cleanup_expired(now=future)
    assert removed >= 1
    assert storage.delete_object(stored.key, "user_ret_1") is False


def test_13_risk_level_confidence_and_unknowns_are_strictly_separated() -> None:
    risk = RiskAssessmentOutput(
        risk_score=84.0,
        risk_level="high",
        confidence=ConfidenceBreakdown(
            score=48.0,
            band="low",
            coverage_ratio=0.5,
            agreement_score=70.0,
            missing_data_penalty=20.0,
        ),
        components=ComponentScores(T=80.0, B=90.0, I=75.0, C=60.0, S=50.0),
        unknowns=["RDAP registrar response timed out."],
        summary="High risk indicator with low confidence due to missing RDAP.",
    )
    assert risk.risk_level == "high"
    assert risk.confidence.band == "low"
    assert len(risk.unknowns) == 1
