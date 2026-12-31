"""Polling, SSE, and WebSocket progress endpoints for durable scan jobs."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Request,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from fastapi.responses import StreamingResponse

from app.core.config import Settings, get_settings
from app.core.rate_limit import rate_limit_dependency
from app.core.security import AuthenticatedUser, get_current_user, verify_jwt_token
from app.workers.job_store import TERMINAL_STATES, JobRecord, job_store

router = APIRouter(prefix="/scans/jobs", tags=["scan-jobs"])

SSE_POLL_INTERVAL_S = 0.25
SSE_MAX_WAIT_CYCLES = 240  # ~60 seconds max per SSE connection before clean reconnect hint


def _load_owned_job(task_id: str, user_id: str) -> JobRecord:
    try:
        record = job_store.get_job(task_id, user_id=user_id)
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this scan job.",
        ) from exc
    if record is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found.",
        )
    return record


def _format_sse_event(event: dict[str, Any]) -> str:
    seq = event.get("seq", 0)
    event_name = str(event.get("state", "progress"))
    payload = json.dumps(event, default=str)
    return f"id: {seq}\nevent: {event_name}\ndata: {payload}\n\n"


def _authenticate_websocket(websocket: WebSocket, settings: Settings) -> AuthenticatedUser | None:
    """Authenticate WebSocket using Bearer header, cookie, or query token."""
    overrides = getattr(websocket.app, "dependency_overrides", {})
    override = overrides.get(get_current_user)
    if callable(override):
        resolved = override()
        if isinstance(resolved, AuthenticatedUser):
            return resolved
        return None

    token: str | None = None
    auth_header = websocket.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip() or None
    if not token:
        token = websocket.cookies.get(settings.auth_cookie_name)
    if not token:
        token = websocket.query_params.get("token")

    if not token:
        if settings.app_env in {"development", "test"} and settings.use_mock_ai:
            return AuthenticatedUser(
                user_id="00000000-0000-0000-0000-000000000001",
                email="demo@cyberguard.ai",
                role="analyst",
                workspace_id="00000000-0000-0000-0000-0000000000aa",
                raw_claims_sub="mock-dev-user",
            )
        return None

    try:
        return verify_jwt_token(token, settings)
    except HTTPException:
        return None


@router.get(
    "/{task_id}",
    dependencies=[Depends(rate_limit_dependency("job_poll", limit=120))],
)
async def get_job_status(
    task_id: str,
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Polling status endpoint returning durable job state (supports tab-refresh resume)."""
    record = _load_owned_job(task_id, user.user_id)
    return record.to_public_dict()


@router.post("/{task_id}/cancel")
async def cancel_job(
    task_id: str,
    user: AuthenticatedUser = Depends(get_current_user),
) -> dict[str, Any]:
    """Request safe cancellation of an active scan job."""
    try:
        record = job_store.request_cancel(task_id, user_id=user.user_id)
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this scan job.",
        ) from exc
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scan job not found.",
        ) from exc
    return record.to_public_dict()


@router.get(
    "/{task_id}/events",
    dependencies=[Depends(rate_limit_dependency("job_sse", limit=30))],
)
async def stream_job_events(
    task_id: str,
    request: Request,
    last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
    user: AuthenticatedUser = Depends(get_current_user),
) -> StreamingResponse:
    """Server-Sent Events progress channel supporting Last-Event-ID resume."""
    _load_owned_job(task_id, user.user_id)
    try:
        cursor = int(last_event_id) if last_event_id and last_event_id.isdigit() else 0
    except ValueError:
        cursor = 0

    async def event_generator() -> AsyncIterator[str]:
        nonlocal cursor
        yield "retry: 2000\n\n"
        for _ in range(SSE_MAX_WAIT_CYCLES):
            if await request.is_disconnected():
                return

            events = job_store.list_events_since(task_id, after_seq=cursor, user_id=user.user_id)
            for ev in events:
                cursor = int(ev.get("seq", cursor))
                yield _format_sse_event(ev)

            current = job_store.get_job(task_id, user_id=user.user_id)
            if current is None or current.state in TERMINAL_STATES:
                return

            await asyncio.sleep(SSE_POLL_INTERVAL_S)

        # Graceful timeout hint allowing client EventSource to reconnect cleanly.
        yield ": reconnect\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.websocket("/{task_id}/ws")
async def websocket_job_progress(
    websocket: WebSocket,
    task_id: str,
    settings: Settings = Depends(get_settings),
) -> None:
    """WebSocket progress channel with auth check, heartbeat, resume, and cancel."""
    user = _authenticate_websocket(websocket, settings)
    if user is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Unauthorized")
        return

    try:
        record = job_store.get_job(task_id, user_id=user.user_id)
    except PermissionError:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Forbidden")
        return

    if record is None:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Job not found")
        return

    await websocket.accept()
    cursor = 0

    try:
        # Initial snapshot supports immediate tab-refresh resume.
        await websocket.send_json({"type": "snapshot", "job": record.to_public_dict()})
        events = job_store.list_events_since(task_id, after_seq=cursor, user_id=user.user_id)
        for ev in events:
            cursor = int(ev.get("seq", cursor))
            await websocket.send_json({"type": "event", "data": ev})

        if record.state in TERMINAL_STATES:
            await websocket.close(code=status.WS_1000_NORMAL_CLOSURE)
            return

        while True:
            try:
                raw_msg = await asyncio.wait_for(websocket.receive_text(), timeout=1.0)
                msg = json.loads(raw_msg) if raw_msg else {}
                msg_type = str(msg.get("type", "")).lower()
                if msg_type == "ping":
                    await websocket.send_json({"type": "pong"})
                elif msg_type == "resume":
                    cursor = max(0, int(msg.get("lastSeq", cursor)))
                elif msg_type == "cancel":
                    cancelled = job_store.request_cancel(task_id, user_id=user.user_id)
                    await websocket.send_json({"type": "cancelled", "job": cancelled.to_public_dict()})
                    await websocket.close(code=status.WS_1000_NORMAL_CLOSURE)
                    return
            except TimeoutError:
                pass
            except json.JSONDecodeError:
                await websocket.send_json({"type": "error", "detail": "Invalid JSON message."})

            events = job_store.list_events_since(task_id, after_seq=cursor, user_id=user.user_id)
            for ev in events:
                cursor = int(ev.get("seq", cursor))
                await websocket.send_json({"type": "event", "data": ev})

            latest = job_store.get_job(task_id, user_id=user.user_id)
            if latest is None or latest.state in TERMINAL_STATES:
                await websocket.close(code=status.WS_1000_NORMAL_CLOSURE)
                return
    except WebSocketDisconnect:
        return
