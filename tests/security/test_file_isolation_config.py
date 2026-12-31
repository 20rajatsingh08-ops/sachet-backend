"""Security tests for file upload isolation, ClamAV/YARA bounds, Docker hardening, and OTLP gating."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.core.config import Settings
from app.core.telemetry import TelemetryTracer
from app.integrations.malware_scanner import ClamAVClient
from app.integrations.storage import InMemoryObjectStorage, StorageValidationError


def test_storage_rejects_oversized_disallowed_mime_and_executables() -> None:
    storage = InMemoryObjectStorage(settings=Settings(max_upload_document_mb=1))

    with pytest.raises(StorageValidationError, match="exceeds"):
        storage.put_ephemeral(
            user_id="user-1",
            media_kind="document",
            original_filename="big.txt",
            content_type="text/plain",
            data=b"A" * (1024 * 1024 + 10),
        )

    with pytest.raises(StorageValidationError, match="not allowed"):
        storage.put_ephemeral(
            user_id="user-1",
            media_kind="document",
            original_filename="evil.html",
            content_type="text/html",
            data=b"<html><script>alert(1)</script></html>",
        )

    with pytest.raises(StorageValidationError, match="(?i)executable|active"):
        storage.put_ephemeral(
            user_id="user-1",
            media_kind="document",
            original_filename="fake.pdf",
            content_type="application/pdf",
            data=b"MZ\x90\x00executable-payload",
        )


def test_clamav_client_fails_closed_on_oversized_and_unreachable_socket() -> None:
    client = ClamAVClient(host="127.0.0.1", port=39999, timeout_seconds=0.1, max_bytes=64)

    status_big, sigs_big, err_big = client.scan_bytes(b"X" * 128)
    assert status_big == "unknown"
    assert sigs_big == []
    assert err_big is not None and "exceeds" in err_big

    status_down, _, err_down = client.scan_bytes(b"hello")
    assert status_down == "unknown"
    assert err_down is not None


def test_prod_compose_enforces_isolated_scanner_and_resource_limits() -> None:
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.prod.yml"
    text = compose_path.read_text(encoding="utf-8")
    assert "scanner_isolated:" in text
    assert "internal: true" in text
    assert "read_only: true" in text
    assert "/run/clamav" in text
    assert "memory: 2048M" in text
    assert "memory: 1536M" in text


def test_telemetry_otlp_disabled_safely_when_env_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    tracer = TelemetryTracer()
    assert tracer.otlp_enabled is False
    assert tracer._otel_tracer is None
