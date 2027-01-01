"""Verification tests for Step 3 schemas, service layer, auth guards, and /api/v1/* endpoints."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

EXPECTED_SCHEMA_MODULES = (
    "__init__.py",
    "agents.py",
    "auth.py",
    "dashboard.py",
    "scans.py",
    "privacy.py",
    "ai_advisor.py",
    "incidents.py",
    "reports.py",
    "history.py",
    "extension.py",
)

EXPECTED_ROUTE_DECORATORS = {
    'app/api/v1/auth.py': ('"/register"', '"/login"'),
    'app/api/v1/dashboard.py': ('""',),
    'app/api/v1/scans.py': ('"/url"', '"/message"', '"/email"', '"/media"'),
    'app/api/v1/privacy.py': ('"/check"',),
    'app/api/v1/ai_advisor.py': ('"/analyze"', '"/compare"'),
    'app/api/v1/resources.py': ('"/{incident_id}"', '"/{report_id}"', '"/settings"', '"/check-url"'),
}


def test_step3_schema_modules_exist_and_parse() -> None:
    schemas_dir = ROOT / "app" / "schemas"
    for filename in EXPECTED_SCHEMA_MODULES:
        path = schemas_dir / filename
        assert path.is_file(), f"Missing schema module: {path}"
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def test_step3_routes_declared_in_api_v1() -> None:
    for rel_path, tokens in EXPECTED_ROUTE_DECORATORS.items():
        source = (ROOT / rel_path).read_text(encoding="utf-8")
        ast.parse(source, filename=rel_path)
        for token in tokens:
            assert token in source, f"Expected route {token} in {rel_path}"


def test_idempotency_store_user_scoping_and_ttl() -> None:
    from app.services.idempotency import IdempotencyStore

    store = IdempotencyStore(ttl_seconds=60)
    store.set("user-a", "req-1", {"taskId": "web_aaa"})
    store.set("user-b", "req-1", {"taskId": "web_bbb"})

    assert store.get("user-a", "req-1") == {"taskId": "web_aaa"}
    assert store.get("user-b", "req-1") == {"taskId": "web_bbb"}
    assert store.get("user-c", "req-1") is None
    assert store.get("user-a", None) is None

    expired_store = IdempotencyStore(ttl_seconds=-1)
    expired_store.set("user-a", "req-expired", {"taskId": "web_old"})
    assert expired_store.get("user-a", "req-expired") is None


def test_agent_and_api_schemas_validate_required_trust_fields() -> None:
    pydantic = pytest.importorskip("pydantic")
    from app.schemas.agents import (
        AgentFinding,
        AgentInput,
        EvidenceItem,
        FinalReport,
        RiskAssessment,
    )
    from app.schemas.auth import AuthLoginRequest, AuthRegisterRequest
    from app.schemas.extension import ExtensionCheckUrlRequest
    from app.schemas.incidents import CreateIncidentRequest
    from app.schemas.scans import UrlScanRequest

    evidence = EvidenceItem(
        id="ev-1",
        label="Lookalike domain match",
        detail="Homoglyph substitution detected.",
        severity="high",
        source="AG-02",
        observed_at="2026-12-27T00:00:00+00:00",
    )
    inp = AgentInput(
        task_id="web_1234",
        workspace_id="ws-1",
        modality="url",
        sanitized_payload="https://example.com",
    )
    finding = AgentFinding(
        agent_code="AG-02",
        status="complete",
        duration_ms=42,
        risk_signal=78.0,
        confidence=85.0,
        evidence_citations=[evidence],
        unknowns=["Full redirect chain unverified."],
        limitations=["HTTPS alone does not prove trustworthiness."],
        summary="Heuristic check complete.",
    )
    assessment = RiskAssessment(
        risk_level="high",
        experimental_score=72.5,
        confidence=85.0,
        confidence_band="high",
        trust_status="evidence-only",
    )
    report = FinalReport(
        id="rpt-1",
        title="Website Check",
        scanner="website",
        target_preview="https://example.com",
        assessment=assessment,
        evidence_citations=[evidence],
        unknowns=finding.unknowns,
        limitations=finding.limitations,
        recommendations=["Verify domain out-of-band."],
        agent_trace=[finding],
    )

    assert inp.modality == "url"
    assert report.assessment.confidence == 85.0
    assert report.unknowns and report.limitations and report.evidence_citations

    with pytest.raises(pydantic.ValidationError):
        AuthRegisterRequest(name="A", email="x@y.com", password="short")
    with pytest.raises(pydantic.ValidationError):
        AuthLoginRequest(email="a@b.c", password="123")
    with pytest.raises(pydantic.ValidationError):
        UrlScanRequest(url="ab")
    with pytest.raises(pydantic.ValidationError):
        CreateIncidentRequest(title="x")
    with pytest.raises(pydantic.ValidationError):
        ExtensionCheckUrlRequest(url="a")


def test_scan_service_idempotency_ssrf_and_secret_masking(monkeypatch: pytest.MonkeyPatch) -> None:
    pytest.importorskip("pydantic")
    from app.schemas.ai_advisor import AiAdvisorAnalyzeRequest
    from app.schemas.privacy import PrivacyCheckRequest
    from app.schemas.scans import MessageScanRequest, UrlScanRequest
    from app.services import scan_service as scan_service_mod
    from app.services.scan_service import ScanService

    svc = ScanService()

    # SSRF metadata IP must always fail closed to unknown/unverified.
    ssrf = svc.scan_url(
        "user-a",
        UrlScanRequest(url="https://169.254.169.254/latest/meta-data/"),
    )
    assert ssrf.riskLevel == "unknown"
    assert ssrf.confidencePercent is None
    assert ssrf.trustStatus == "unknown"

    # Mock DNS/public URL validation to test heuristic scoring & idempotency offline.
    monkeypatch.setattr(scan_service_mod, "validate_public_url", lambda url: url)

    first = svc.scan_url(
        "user-a",
        UrlScanRequest(url="https://micros0ft-verify-auth.example/login"),
        idempotency_key="idem-step3-test",
    )
    second = svc.scan_url(
        "user-a",
        UrlScanRequest(url="https://micros0ft-verify-auth.example/login"),
        idempotency_key="idem-step3-test",
    )
    assert first.taskId == second.taskId
    assert first.riskLevel == "critical"

    other_user = svc.scan_url(
        "user-b",
        UrlScanRequest(url="https://example.com"),
        idempotency_key="idem-step3-test",
    )
    assert other_user.taskId != first.taskId

    secret_token = "sk-live-1234567890abcdefghijklmnop"
    msg = svc.scan_message(
        "user-a",
        MessageScanRequest(content=f"URGENT share OTP and key {secret_token}"),
    )
    assert msg.riskLevel == "high"
    assert secret_token not in msg.summary
    assert msg.maskedCount == 1

    priv = svc.check_privacy(PrivacyCheckRequest(content=f"My key is {secret_token}"))
    assert secret_token not in priv.sanitizedText
    assert secret_token not in priv.saferPrompt
    assert priv.entityCount >= 1

    advisor = svc.analyze_ai_prompt(
        AiAdvisorAnalyzeRequest(prompt=f"Debug token {secret_token}", sensitivity="high")
    )
    assert advisor.safeToSendAsIs is False
    assert secret_token not in advisor.maskedPreview


def test_workspace_service_scoping_and_404() -> None:
    fastapi = pytest.importorskip("fastapi")
    from app.schemas.incidents import CreateIncidentRequest
    from app.services.workspace_service import WorkspaceService

    svc = WorkspaceService()
    created = svc.create_incident(
        "owner-1",
        CreateIncidentRequest(
            incidentType="exposed_password",
            severity="high",
            title="Leaked CI token",
            affectedAsset="github-repo",
            notes="Token sk-live-1234567890abcdefghijklmnop pasted in issue.",
        ),
    )
    assert "sk-live-1234567890abcdefghijklmnop" not in created.summary
    assert svc.get_incident("owner-1", created.id).id == created.id

    with pytest.raises(fastapi.HTTPException) as forbidden:
        svc.get_incident("other-user", created.id)
    assert forbidden.value.status_code == 403

    with pytest.raises(fastapi.HTTPException) as not_found:
        svc.get_incident("owner-1", "inc-does-not-exist")
    assert not_found.value.status_code == 404

    with pytest.raises(fastapi.HTTPException) as rpt_missing:
        svc.get_report("owner-1", "rpt-does-not-exist")
    assert rpt_missing.value.status_code == 404


def test_api_v1_endpoints_auth_guards_and_scoping() -> None:
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    pytest.importorskip("pydantic_settings")
    pytest.importorskip("jwt")
    pytest.importorskip("cryptography")
    from fastapi.testclient import TestClient

    from app.core.config import Settings, get_settings
    from app.core.security import AuthenticatedUser, get_current_user
    from app.main import app

    user_a = AuthenticatedUser(
        user_id="user-a-id",
        email="alice@cyberguard.ai",
        role="analyst",
        workspace_id="ws-a",
        raw_claims_sub="user-a-id",
    )
    user_b = AuthenticatedUser(
        user_id="user-b-id",
        email="bob@cyberguard.ai",
        role="analyst",
        workspace_id="ws-b",
        raw_claims_sub="user-b-id",
    )
    current_user = {"user": user_a}

    app.dependency_overrides[get_current_user] = lambda: current_user["user"]
    try:
        client = TestClient(app)

        reg = client.post(
            "/api/v1/auth/register",
            json={
                "name": "Alice Tester",
                "email": "alice@example.com",
                "password": "StrongPassword!123",
                "acceptedTerms": True,
            },
        )
        assert reg.status_code == 201
        assert reg.json()["user"]["email"] == "alice@example.com"

        login = client.post(
            "/api/v1/auth/login",
            json={"email": "demo@cyberguard.ai", "password": "StrongPassword!123"},
        )
        assert login.status_code == 200
        assert login.json()["tokenType"] == "bearer"

        assert client.get("/api/v1/dashboard").status_code == 200

        url_scan = client.post(
            "/api/v1/scans/url",
            json={"url": "https://example.com"},
            headers={"Idempotency-Key": "tc-idem-1"},
        )
        assert url_scan.status_code == 200
        url_alias = client.post(
            "/api/v1/scans/website",
            json={"url": "https://example.com"},
            headers={"Idempotency-Key": "tc-idem-1"},
        )
        assert url_alias.status_code == 200
        assert url_scan.json()["taskId"] == url_alias.json()["taskId"]

        assert client.post("/api/v1/scans/message", json={"content": "Hello safe text"}).status_code == 200
        assert (
            client.post(
                "/api/v1/scans/email",
                json={
                    "sender": "billing@vendor.com",
                    "replyTo": "scam@other.example",
                    "subject": "Invoice",
                    "body": "Please pay now.",
                },
            ).status_code
            == 200
        )

        media = client.post(
            "/api/v1/scans/media",
            files={"file": ("sample.png", b"\x89PNG\r\n\x1a\n", "image/png")},
            data={"media_kind": "image", "transport": "sse"},
        )
        assert media.status_code == 202
        assert "taskId" in media.json() and "streamUrl" in media.json()

        assert client.post("/api/v1/privacy/check", json={"content": "test prompt"}).status_code == 200
        assert (
            client.post(
                "/api/v1/ai-advisor/analyze",
                json={"prompt": "Summarize notes", "sensitivity": "low"},
            ).status_code
            == 200
        )
        assert client.post("/api/v1/ai-advisor/compare", json={}).status_code == 200
        assert client.get("/api/v1/ai-advisor/compare").status_code == 200

        created = client.post(
            "/api/v1/incidents",
            json={"incidentType": "suspicious_link", "severity": "high", "title": "Phish click"},
        )
        assert created.status_code == 201
        inc_id = created.json()["id"]
        assert client.get(f"/api/v1/incidents/{inc_id}").status_code == 200

        current_user["user"] = user_b
        assert client.get(f"/api/v1/incidents/{inc_id}").status_code == 403
        assert client.get("/api/v1/incidents/missing").status_code == 404

        assert client.get("/api/v1/reports/missing").status_code == 404
        assert client.delete("/api/v1/reports/missing").status_code == 404
        assert client.get("/api/v1/history").status_code == 200
        assert client.get("/api/v1/history").json()["total"] == 0

        # Switch back to user_a and verify completed scans appear in history and /reports/{id}.
        current_user["user"] = user_a
        history_res = client.get("/api/v1/history")
        assert history_res.status_code == 200
        history_json = history_res.json()
        assert history_json["total"] >= 3
        url_report_id = url_scan.json()["reportId"]
        assert url_report_id
        assert any(item["reportId"] == url_report_id for item in history_json["items"])
        report_res = client.get(f"/api/v1/reports/{url_report_id}")
        assert report_res.status_code == 200
        assert report_res.json()["id"] == url_report_id
        assert isinstance(report_res.json()["agentTrace"], list)

        # Cross-user access to user_a's report must be denied.
        current_user["user"] = user_b
        assert client.get(f"/api/v1/reports/{url_report_id}").status_code == 403

        # Purge user_a's history and confirm empty.
        current_user["user"] = user_a
        assert client.delete("/api/v1/history").status_code == 200
        assert client.get("/api/v1/history").json()["total"] == 0

        assert client.get("/api/v1/extension/settings").status_code == 200
        patched = client.patch("/api/v1/extension/settings", json={"blockLookalikes": False})
        assert patched.status_code == 200
        assert patched.json()["settings"]["blockLookalikes"] is False
        ext_check = client.post("/api/v1/extension/check-url", json={"url": "https://example.com"})
        assert ext_check.status_code == 200
        assert ext_check.json()["riskLevel"] == "unknown"
    finally:
        app.dependency_overrides.clear()

    # Verify strict 401 guard when mock auth fallback is disabled.
    app.dependency_overrides[get_settings] = lambda: Settings(
        app_env="production",
        use_mock_ai=False,
    )
    try:
        unauth_client = TestClient(app)
        assert unauth_client.get("/api/v1/dashboard").status_code == 401
    finally:
        app.dependency_overrides.clear()
