"""Full-Stack Contract & Smoke Harness for CyberGuard AI.

Runs against FastAPI TestClient by default, or against a live server with --base-url.
Outputs a concise JSON + Markdown summary with zero raw secrets or PII logged.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def run_smoke_checks(*, base_url: str | None = None) -> dict[str, Any]:
    results: list[dict[str, Any]] = []

    if base_url:
        import httpx

        client: Any = httpx.Client(base_url=base_url.rstrip("/"), timeout=10.0)
        is_test_client = False
    else:
        from fastapi.testclient import TestClient

        from app.core.config import Settings, get_settings
        from app.core.security import AuthenticatedUser, get_current_user
        from app.main import app

        client = TestClient(app)
        is_test_client = True

    def _record(name: str, passed: bool, detail: str) -> None:
        results.append({"check": name, "status": "PASS" if passed else "FAIL", "detail": detail})
        if not passed:
            raise AssertionError(f"Smoke check failed [{name}]: {detail}")

    # 1. Auth flow & 401 guard
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "name": "Smoke User",
            "email": "smoke@example.test",
            "password": "SmokePassword!123",
            "acceptedTerms": True,
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "smoke@example.test", "password": "SmokePassword!123"},
    )
    _record(
        "auth_flow",
        reg.status_code == 201 and login.status_code == 200 and "tokenType" in login.json(),
        f"register={reg.status_code}, login={login.status_code}",
    )

    if is_test_client:
        from app.core.config import Settings, get_settings
        from app.core.security import AuthenticatedUser, get_current_user
        from app.main import app

        app.dependency_overrides[get_settings] = lambda: Settings(
            app_env="production",
            use_mock_ai=False,
            enable_demo_replay=False,
        )
        try:
            unauth = client.get("/api/v1/dashboard")
            demo_blocked = client.get("/api/v1/demo/scenarios")
            _record(
                "auth_401_and_demo_prod_gate",
                unauth.status_code == 401 and demo_blocked.status_code == 403,
                f"unauth={unauth.status_code}, demo_prod={demo_blocked.status_code}",
            )
        finally:
            app.dependency_overrides.clear()

        user_a = AuthenticatedUser(
            user_id="smoke-user-a",
            email="a@example.test",
            role="analyst",
            workspace_id="ws-a",
            raw_claims_sub="smoke-user-a",
        )
        app.dependency_overrides[get_current_user] = lambda: user_a

    try:
        # 2. URL, Message & Privacy endpoints
        r_url = client.post("/api/v1/scans/url", json={"url": "https://example.com/"})
        r_msg = client.post("/api/v1/scans/message", json={"content": "Verify your account now"})
        r_priv = client.post(
            "/api/v1/privacy/check",
            json={"content": "Key sk-live-smoke000000000001 for smoke@example.test"},
        )
        priv_json = r_priv.json() if r_priv.status_code == 200 else {}
        redacted_ok = (
            r_priv.status_code == 200
            and "sk-live-smoke000000000001" not in priv_json.get("sanitizedText", "")
        )
        _record(
            "scans_and_privacy",
            r_url.status_code == 200 and r_msg.status_code == 200 and redacted_ok,
            f"url={r_url.status_code}, msg={r_msg.status_code}, privacy={r_priv.status_code}",
        )

        # 3. History delete ownership / 404 isolation
        r_del = client.delete("/api/v1/history/foreign-or-missing-id")
        _record(
            "history_delete_isolation",
            r_del.status_code in {403, 404},
            f"foreign_delete_status={r_del.status_code}",
        )

        # 4. Threat Intel endpoint
        r_intel = client.get("/api/v1/threat-intel")
        _record(
            "threat_intel_schema",
            r_intel.status_code == 200 and isinstance(r_intel.json(), list),
            f"status={r_intel.status_code}",
        )

        # 5. Extension URL check (sanitized)
        r_ext = client.post(
            "/api/v1/extension/check-url",
            json={"url": "https://example.com/", "source": "manual-test"},
        )
        _record(
            "extension_check_url",
            r_ext.status_code == 200 and "riskLevel" in r_ext.json(),
            f"status={r_ext.status_code}",
        )

        # 6. Dashboard telemetry fields from Upgrade 4
        r_dash = client.get("/api/v1/dashboard")
        dash_json = r_dash.json() if r_dash.status_code == 200 else {}
        tele = dash_json.get("telemetry", {})
        tele_ok = all(
            k in tele
            for k in (
                "cache_hit_ratio",
                "avg_provider_latency_ms",
                "fallback_count",
                "total_estimated_cost_usd",
            )
        )
        _record(
            "dashboard_telemetry",
            r_dash.status_code == 200 and tele_ok,
            f"status={r_dash.status_code}, telemetry_keys={sorted(tele.keys())}",
        )

        # 7. Demo scenarios in dev/test mode
        r_demo = client.get("/api/v1/demo/scenarios")
        _record(
            "demo_scenarios_dev",
            r_demo.status_code == 200 and len(r_demo.json()) == 5,
            f"status={r_demo.status_code}, count={len(r_demo.json()) if r_demo.status_code == 200 else 0}",
        )
    finally:
        if is_test_client:
            from app.main import app

            app.dependency_overrides.clear()

    return {
        "mode": "live" if base_url else "testclient",
        "passed": len(results),
        "checks": results,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="CyberGuard AI E2E Contract Smoke Harness")
    parser.add_argument("--base-url", default=None, help="Optional live FastAPI base URL")
    args = parser.parse_args()

    summary = run_smoke_checks(base_url=args.base_url)
    print(json.dumps(summary, indent=2))
    print("\n| Check | Status | Detail |\n| :--- | :---: | :--- |")
    for item in summary["checks"]:
        print(f"| {item['check']} | {item['status']} | {item['detail']} |")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
