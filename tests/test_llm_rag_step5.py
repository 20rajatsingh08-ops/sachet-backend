"""Verification tests for Step 5: redaction guard, LLM gateway, and RAG/pgvector repository."""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_step5_modules_exist_and_parse() -> None:
    expected = (
        "app/services/redaction_guard.py",
        "app/integrations/llm_gateway.py",
        "app/services/rag_ingestion.py",
        "app/repositories/policy_repo.py",
    )
    for rel in expected:
        path = ROOT / rel
        assert path.is_file(), f"Missing Step 5 module: {rel}"
        ast.parse(path.read_text(encoding="utf-8"), filename=rel)

    repo_src = (ROOT / "app/repositories/policy_repo.py").read_text(encoding="utf-8")
    assert "cosine_distance" in repo_src
    assert "AiPlatformPolicyModel" in repo_src


def test_redaction_guard_scrubs_secrets_pii_and_telemetry() -> None:
    from app.services.redaction_guard import RedactionGuard, UnredactedSecretError

    guard = RedactionGuard()
    api_key = "sk-live-1234567890abcdefghijklmnop"
    email = "victim@example.org"
    phone = "+1-555-234-5678"
    ssn = "123-45-6789"
    card = "4111-2222-3333-4444"
    raw = (
        f"Email {email}, call {phone}, SSN {ssn}, card {card}, "
        f"password=SuperSecretValue99, key {api_key}, ip 203.0.113.42"
    )

    result = guard.redact(raw)
    assert result.redacted is True
    assert result.total_count >= 7
    for leaked in (api_key, email, phone, ssn, card, "SuperSecretValue99", "203.0.113.42"):
        assert leaked not in result.sanitized_text

    meta_json = json.dumps(result.to_metadata_dict())
    for leaked in (api_key, email, phone, ssn, card, "SuperSecretValue99"):
        assert leaked not in meta_json

    telemetry = guard.redact_for_telemetry(
        {
            "authorization": f"Bearer {api_key}",
            "nested": [{"note": f"contact {email}"}],
        }
    )
    assert telemetry["authorization"] == "[REDACTED]"
    assert email not in telemetry["nested"][0]["note"]

    with pytest.raises(UnredactedSecretError):
        guard.assert_no_raw_secrets(f"token {api_key}")
    guard.assert_no_raw_secrets(result.sanitized_text)


def test_llm_gateway_redacts_before_call_falls_back_and_tracks_cost() -> None:
    from app.integrations.llm_gateway import (
        ABSOLUTE_SAFETY_DISCLAIMER,
        LLMGateway,
        LLMGatewayError,
        LLMRequest,
        ProviderRawOutput,
    )

    captured_prompts: list[str] = []

    class FailingProvider:
        name = "primary_timeout"
        model = "m1"

        def generate(self, **kwargs):  # type: ignore[no-untyped-def]
            captured_prompts.append(kwargs["user_prompt"])
            raise TimeoutError("upstream timeout")

    class BadJsonProvider:
        name = "secondary_bad_json"
        model = "m2"

        def generate(self, **kwargs):  # type: ignore[no-untyped-def]
            captured_prompts.append(kwargs["user_prompt"])
            return ProviderRawOutput(provider=self.name, model=self.model, text="not-json-at-all")

    class GoodProvider:
        name = "tertiary_ok"
        model = "m3"

        def generate(self, **kwargs):  # type: ignore[no-untyped-def]
            captured_prompts.append(kwargs["user_prompt"])
            return ProviderRawOutput(
                provider=self.name,
                model=self.model,
                text=json.dumps({"verdict": "This tool is 100% safe to use", "confidence": "low"}),
                input_tokens=100,
                output_tokens=50,
                cost_per_1k_input_usd=0.001,
                cost_per_1k_output_usd=0.002,
            )

    gateway = LLMGateway([FailingProvider(), BadJsonProvider(), GoodProvider()])
    secret = "sk-live-9876543210fedcba9876543210"
    email = "alice@secret.example"

    resp = gateway.invoke(
        LLMRequest(
            system_prompt="You are a security advisor.",
            user_prompt=f"Check this key {secret} sent by {email}",
            expect_json=True,
        ),
        json_validator=lambda obj: obj["verdict"],
    )

    # Every provider received ONLY redacted prompts.
    assert len(captured_prompts) == 3
    for seen in captured_prompts:
        assert secret not in seen
        assert email not in seen

    assert resp.fallback_used is True
    assert resp.attempts == 3
    assert resp.provider == "tertiary_ok"
    assert resp.redaction.total_count == 2
    assert "100% safe" not in resp.content
    assert ABSOLUTE_SAFETY_DISCLAIMER in resp.limitations
    assert resp.usage.estimated_cost_usd == pytest.approx(0.0002)
    assert gateway.total_input_tokens == 100
    assert gateway.total_output_tokens == 50

    # All-failing gateway raises LLMGatewayError cleanly.
    dead_gateway = LLMGateway([FailingProvider()])
    with pytest.raises(LLMGatewayError):
        dead_gateway.invoke(LLMRequest(system_prompt="s", user_prompt="u"))


def test_rag_ingestion_pgvector_retrieval_and_citation_validation() -> None:
    from app.repositories.policy_repo import PolicyChunkStore
    from app.services.rag_ingestion import (
        EMBEDDING_DIM,
        NO_100_PERCENT_SAFE_NOTICE,
        OptionalDependencyError,
        chunk_policy_document,
        parse_html_policy,
        parse_pdf_policy,
        validate_policy_answer_citations,
    )

    sample_html = """
    <html>
      <head><style>.hidden{display:none}</style></head>
      <body>
        <nav>Skip navigation menu</nav>
        <script>console.log("ignore me")</script>
        <h1>Data Retention</h1>
        <p>Enterprise API inputs are deleted within zero retention windows unless flagged for abuse.</p>
        <h2>Model Training Opt-Out</h2>
        <p>Consumer chat plans may train on prompts unless the user disables training in settings.</p>
        <footer>Copyright 2026</footer>
      </body>
    </html>
    """
    sections = parse_html_policy(sample_html)
    joined = " ".join(s.text for s in sections)
    assert "ignore me" not in joined
    assert "Skip navigation" not in joined
    assert "zero retention" in joined.lower()

    chunks = chunk_policy_document(
        platform_id="enterprise-api",
        name="Enterprise API",
        source_url="https://vendor.example/privacy",
        source_date="2026-12-01",
        sections=sections,
    )
    assert len(chunks) == 2
    assert len(chunks[0].embedding) == EMBEDDING_DIM
    assert chunks[0].source_url == "https://vendor.example/privacy"
    assert chunks[0].limitations == NO_100_PERCENT_SAFE_NOTICE

    store = PolicyChunkStore()
    store.upsert_chunks(chunks)

    hits = store.search("training opt out consumer prompts", top_k=2)
    assert len(hits) == 2
    assert "training" in hits[0].section_title.lower()
    citation_dict = hits[0].to_dict()
    assert citation_dict["sourceDate"] == "2026-12-01"
    assert citation_dict["notice"] == NO_100_PERCENT_SAFE_NOTICE

    valid_ids = {c.chunk_id for c in chunks}
    ok = validate_policy_answer_citations(
        f"Training can be disabled [chunk:{hits[0].chunk_id}].",
        valid_ids,
    )
    assert ok.valid is True
    assert ok.fabricated_ids == ()

    bad_citation = validate_policy_answer_citations(
        "Guaranteed rule [chunk:fabricated-999] makes it 100% safe.",
        valid_ids,
    )
    assert bad_citation.valid is False
    assert bad_citation.fabricated_ids == ("fabricated-999",)
    assert bad_citation.has_safety_overclaim is True

    # Verify PDF parser fails explicitly with OptionalDependencyError when fitz is absent.
    try:
        import fitz  # noqa: F401
    except ImportError:
        with pytest.raises(OptionalDependencyError):
            parse_pdf_policy(b"%PDF-1.4")
