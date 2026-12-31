"""Tests for Replayable Demo & Offline Showcase Mode endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.main import app


def test_demo_scenarios_list_and_replay() -> None:
    client = TestClient(app)

    list_resp = client.get("/api/v1/demo/scenarios")
    assert list_resp.status_code == 200
    scenarios = list_resp.json()
    assert len(scenarios) == 5
    assert all(s["simulated"] is True for s in scenarios)
    assert all("Simulated" in s["badge"] for s in scenarios)

    replay = client.post("/api/v1/demo/replay/demo-phishing-url")
    assert replay.status_code == 200
    data = replay.json()
    assert data["simulated"] is True
    assert data["doesNotTouchHistory"] is True
    assert data["riskLevel"] == "critical"
    assert data["confidencePercent"] == 95.0
    assert len(data["unknowns"]) >= 1
    assert len(data["agentSteps"]) == 12

    missing = client.post("/api/v1/demo/replay/does-not-exist")
    assert missing.status_code == 404


def test_demo_disabled_in_production_by_default() -> None:
    app.dependency_overrides[get_settings] = lambda: Settings(
        app_env="production",
        enable_demo_replay=False,
    )
    try:
        client = TestClient(app)
        assert client.get("/api/v1/demo/scenarios").status_code == 403
        assert client.post("/api/v1/demo/replay/demo-phishing-url").status_code == 403
    finally:
        app.dependency_overrides.pop(get_settings, None)
