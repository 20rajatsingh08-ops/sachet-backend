"""Verification tests for Step 4: isolated storage, Redis cache/rate-limit, durable jobs, and streams."""

from __future__ import annotations

import ast
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32


def test_step4_modules_exist_and_parse() -> None:
    expected = (
        "app/integrations/storage.py",
        "app/integrations/redis_client.py",
        "app/core/rate_limit.py",
        "app/workers/celery_app.py",
        "app/workers/job_store.py",
        "app/workers/tasks.py",
        "app/api/v1/streams.py",
    )
    for rel in expected:
        path = ROOT / rel
        assert path.is_file(), f"Missing Step 4 module: {rel}"
        ast.parse(path.read_text(encoding="utf-8"), filename=rel)

    streams_src = (ROOT / "app/api/v1/streams.py").read_text(encoding="utf-8")
    assert '"/{task_id}"' in streams_src
    assert '"/{task_id}/events"' in streams_src
    assert '"/{task_id}/ws"' in streams_src
    assert '"/{task_id}/cancel"' in streams_src


def test_isolated_storage_validation_prefix_and_quarantine() -> None:
    from app.integrations.storage import (
        InMemoryObjectStorage,
        QuarantineReason,
        StorageValidationError,
        build_user_object_key,
    )

    storage = InMemoryObjectStorage(bucket="test-bucket")

    stored = storage.put_ephemeral(
        user_id="alice-1",
        media_kind="image",
        data=PNG_BYTES,
        content_type="image/png",
        original_filename="../../evil.png",
    )
    assert stored.key.startswith("uploads/user_alice-1/")
    assert stored.key.endswith(".png")
    assert ".." not in stored.key
    assert stored.quarantined is False

    # Cross-user read/quarantine/delete must fail.
    with pytest.raises(PermissionError):
        storage.get_metadata(stored.key, "bob-2")
    with pytest.raises(PermissionError):
        storage.delete_object(stored.key, "bob-2")

    # Path traversal user ID rejected.
    with pytest.raises(StorageValidationError):
        build_user_object_key("../admin", ".png")

    # Magic-byte spoofing (executable masquerading as PNG) rejected.
    with pytest.raises(StorageValidationError):
        storage.put_ephemeral(
            user_id="alice-1",
            media_kind="image",
            data=b"MZ\x90\x00fake-exe",
            content_type="image/png",
        )

    # Disallowed MIME type (HTML/SVG) rejected.
    with pytest.raises(StorageValidationError):
        storage.put_ephemeral(
            user_id="alice-1",
            media_kind="document",
            data=b"<html><script>alert(1)</script></html>",
            content_type="text/html",
        )

    # Oversized upload rejected.
    with pytest.raises(StorageValidationError):
        storage.put_ephemeral(
            user_id="alice-1",
            media_kind="image",
            data=PNG_BYTES + b"\x00" * (16 * 1024 * 1024),
            content_type="image/png",
        )

    # Quarantine moves object out of uploads/ prefix and cleanup removes expired objects.
    quarantined = storage.quarantine_object(stored.key, "alice-1", QuarantineReason.MIME_MISMATCH)
    assert quarantined.quarantined is True
    assert quarantined.key.startswith("quarantine/user_alice-1/")
    assert storage.get_metadata(stored.key, "alice-1") is None

    future = datetime.now(timezone.utc) + timedelta(hours=2)
    removed = storage.cleanup_expired(now=future)
    assert removed == 1


def test_redis_cache_quota_safe_keys_and_ttl() -> None:
    from app.integrations.redis_client import (
        InMemoryCacheClient,
        ai_policy_key,
        dashboard_key,
        threat_intel_key,
    )

    secret_url = "https://phish.example/reset?token=sk-live-secret-999"
    key = threat_intel_key("virustotal", secret_url)
    assert secret_url not in key
    assert "sk-live" not in key
    assert key.startswith("cg:intel:virustotal:")
    assert ai_policy_key("openai", "2026-q4") == "cg:policy:openai:2026-q4"
    assert dashboard_key("user-1").startswith("cg:dash:")

    cache = InMemoryCacheClient()
    cache.set_json(key, {"hit": False, "stale": False}, ttl_seconds=60)
    assert cache.get_json(key) == {"hit": False, "stale": False}
    cache.delete(key)
    assert cache.get_json(key) is None


def test_durable_job_lifecycle_retries_cancel_and_resume() -> None:
    from app.integrations.redis_client import InMemoryCacheClient
    from app.workers.job_store import DurableJobStore, InvalidTransitionError
    from app.workers.tasks import execute_media_scan_pipeline

    cache = InMemoryCacheClient()
    store = DurableJobStore(cache=cache)

    # Happy path via pipeline execution + event replay (tab-refresh resume).
    job = store.create_job(user_id="alice", modality="image", transport="sse", max_retries=2)
    assert job.state == "pending"
    result = execute_media_scan_pipeline(job.taskId, store=store)
    assert result["state"] == "complete"
    assert result["progress"] == 100
    assert "userId" not in result
    assert "objectKey" not in result

    all_events = store.list_events_since(job.taskId, after_seq=0, user_id="alice")
    resumed_events = store.list_events_since(job.taskId, after_seq=2, user_id="alice")
    assert len(all_events) >= 5
    assert len(resumed_events) == len(all_events) - 2

    # Simulated reload from Redis cache (new DurableJobStore sharing same cache).
    reloaded_store = DurableJobStore(cache=cache)
    reloaded = reloaded_store.get_job(job.taskId, user_id="alice")
    assert reloaded is not None and reloaded.state == "complete"

    # Cross-user access denied.
    with pytest.raises(PermissionError):
        reloaded_store.get_job(job.taskId, user_id="mallory")

    # Cancellation prevents late worker overwrite.
    cancel_job = store.create_job(user_id="alice", modality="video", transport="websocket")
    store.transition(cancel_job.taskId, new_state="running", stage="intake", progress=20)
    cancelled = store.request_cancel(cancel_job.taskId, user_id="alice")
    assert cancelled.state == "cancelled"
    assert cancelled.cancelRequested is True

    with pytest.raises(InvalidTransitionError):
        store.transition(cancel_job.taskId, new_state="complete", stage="done", progress=100)

    # Pipeline sees cancellation and leaves state untouched.
    after_pipeline = execute_media_scan_pipeline(cancel_job.taskId, store=store)
    assert after_pipeline["state"] == "cancelled"

    # Retry limit transitions to failed once attempts > maxRetries.
    retry_job = store.create_job(user_id="alice", modality="audio", max_retries=1)
    store.transition(retry_job.taskId, new_state="running", stage="intake", progress=10)
    r1 = store.record_retry(
        retry_job.taskId,
        error="transient timeout sk-live-1234567890abcdefghijklmnop",
    )
    assert r1.state == "running" and r1.attempts == 1
    assert "sk-live-1234567890abcdefghijklmnop" not in (r1.error or "")
    r2 = store.record_retry(retry_job.taskId, error="permanent failure")
    assert r2.state == "failed" and r2.attempts == 2


def test_rate_limiter_enforces_429_boundary() -> None:
    pytest.importorskip("fastapi")
    from app.core.rate_limit import RateLimiter
    from app.integrations.redis_client import InMemoryCacheClient

    limiter = RateLimiter(InMemoryCacheClient())
    assert limiter.check(scope="job_poll", principal="user-1", limit=2, window_seconds=60).allowed is True
    assert limiter.check(scope="job_poll", principal="user-1", limit=2, window_seconds=60).allowed is True
    blocked = limiter.check(scope="job_poll", principal="user-1", limit=2, window_seconds=60)
    assert blocked.allowed is False
    assert blocked.remaining == 0
    assert blocked.retry_after >= 1


def test_stream_endpoints_auth_cancel_sse_and_websocket() -> None:
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    pytest.importorskip("pydantic_settings")
    pytest.importorskip("jwt")
    pytest.importorskip("cryptography")
    from fastapi.testclient import TestClient
    from starlette.websockets import WebSocketDisconnect

    from app.core.config import Settings, get_settings
    from app.core.security import AuthenticatedUser, get_current_user
    from app.main import app
    from app.workers.job_store import job_store

    alice = AuthenticatedUser(
        user_id="stream-alice",
        email="alice@cyberguard.ai",
        role="analyst",
        workspace_id="ws-a",
        raw_claims_sub="stream-alice",
    )
    bob = AuthenticatedUser(
        user_id="stream-bob",
        email="bob@cyberguard.ai",
        role="analyst",
        workspace_id="ws-b",
        raw_claims_sub="stream-bob",
    )

    job = job_store.create_job(user_id=alice.user_id, modality="image", transport="sse")
    job_store.transition(job.taskId, new_state="running", stage="metadata_check", progress=40, message="Scanning")

    current = {"user": alice}
    app.dependency_overrides[get_current_user] = lambda: current["user"]
    app.dependency_overrides[get_settings] = lambda: Settings(app_env="test", use_mock_ai=True)
    try:
        client = TestClient(app)

        # Polling status (owner OK).
        poll = client.get(f"/api/v1/scans/jobs/{job.taskId}")
        assert poll.status_code == 200
        assert poll.json()["state"] == "running"
        assert poll.json()["progress"] == 40

        # Cross-user polling rejected with 403.
        current["user"] = bob
        assert client.get(f"/api/v1/scans/jobs/{job.taskId}").status_code == 403
        assert client.post(f"/api/v1/scans/jobs/{job.taskId}/cancel").status_code == 403
        assert client.get(f"/api/v1/scans/jobs/{job.taskId}/events").status_code == 403

        # Cancel by owner terminates job cleanly and SSE replays events then exits.
        current["user"] = alice
        cancelled = client.post(f"/api/v1/scans/jobs/{job.taskId}/cancel")
        assert cancelled.status_code == 200
        assert cancelled.json()["state"] == "cancelled"

        sse = client.get(f"/api/v1/scans/jobs/{job.taskId}/events")
        assert sse.status_code == 200
        assert "event: cancelled" in sse.text

        # WebSocket snapshot on completed/cancelled job closes normally.
        with client.websocket_connect(f"/api/v1/scans/jobs/{job.taskId}/ws") as ws:
            snapshot = ws.receive_json()
            assert snapshot["type"] == "snapshot"
            assert snapshot["job"]["state"] == "cancelled"
    finally:
        app.dependency_overrides.clear()

    # Unauthorized polling, SSE, and WebSocket must be rejected in production mode.
    app.dependency_overrides[get_settings] = lambda: Settings(app_env="production", use_mock_ai=False)
    try:
        unauth_client = TestClient(app)
        assert unauth_client.get(f"/api/v1/scans/jobs/{job.taskId}").status_code == 401
        assert unauth_client.get(f"/api/v1/scans/jobs/{job.taskId}/events").status_code == 401
        with pytest.raises(WebSocketDisconnect) as exc_info:
            with unauth_client.websocket_connect(f"/api/v1/scans/jobs/{job.taskId}/ws"):
                pass
        assert exc_info.value.code == 1008
    finally:
        app.dependency_overrides.clear()
