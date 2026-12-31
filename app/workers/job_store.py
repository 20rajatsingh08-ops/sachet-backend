"""Durable taskId job store persisting state across PostgreSQL hook + Redis progress cache."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Protocol
from uuid import uuid4

from app.core.logging import scrub_text
from app.integrations.redis_client import (
    JOB_STATE_TTL_S,
    CacheClientProtocol,
    InMemoryCacheClient,
    job_channel_name,
    job_events_key,
    job_progress_key,
)

JobState = Literal["pending", "running", "complete", "failed", "cancelled", "unknown"]

TERMINAL_STATES: frozenset[JobState] = frozenset({"complete", "failed", "cancelled"})

ALLOWED_TRANSITIONS: dict[JobState, frozenset[JobState]] = {
    "pending": frozenset({"running", "cancelled", "failed", "unknown"}),
    "running": frozenset({"running", "complete", "failed", "cancelled", "unknown"}),
    "unknown": frozenset({"running", "complete", "failed", "cancelled", "unknown"}),
    "complete": frozenset(),
    "failed": frozenset(),
    "cancelled": frozenset(),
}

MAX_EVENTS_PER_JOB = 100


class InvalidTransitionError(ValueError):
    """Raised when attempting an illegal job state transition."""


class JobPersistenceHook(Protocol):
    """Optional PostgreSQL persistence adapter mirroring ScanModel rows."""

    def save_job_snapshot(self, record: dict[str, Any]) -> None: ...
    def load_job_snapshot(self, task_id: str) -> dict[str, Any] | None: ...


@dataclass
class JobEvent:
    seq: int
    taskId: str
    state: JobState
    stage: str
    progress: int
    message: str
    timestamp: str


@dataclass
class JobRecord:
    taskId: str
    userId: str
    modality: str
    transport: str = "sse"
    state: JobState = "pending"
    stage: str = "queued"
    progress: int = 0
    message: str = "Job queued for isolated worker processing."
    attempts: int = 0
    maxRetries: int = 2
    cancelRequested: bool = False
    objectKey: str | None = None
    result: dict[str, Any] | None = None
    error: str | None = None
    createdAt: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updatedAt: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expiresAt: str = field(
        default_factory=lambda: (datetime.now(timezone.utc) + timedelta(seconds=JOB_STATE_TTL_S)).isoformat()
    )

    def to_public_dict(self) -> dict[str, Any]:
        """Return API-safe job dict (never exposes internal objectKey paths to clients)."""
        data = asdict(self)
        data.pop("userId", None)
        data.pop("objectKey", None)
        return data

    def to_storage_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_storage_dict(cls, raw: dict[str, Any]) -> JobRecord:
        return cls(**raw)


class DurableJobStore:
    """Stores durable job state in PostgreSQL (via hook) + fast Redis progress mirror."""

    def __init__(
        self,
        cache: CacheClientProtocol | None = None,
        persistence: JobPersistenceHook | None = None,
    ) -> None:
        self._cache: CacheClientProtocol = cache or InMemoryCacheClient()
        self._persistence = persistence
        self._records: dict[str, JobRecord] = {}
        self._events: dict[str, list[dict[str, Any]]] = {}

    def _persist(self, record: JobRecord) -> None:
        record.updatedAt = datetime.now(timezone.utc).isoformat()
        payload = record.to_storage_dict()
        self._records[record.taskId] = record
        self._cache.set_json(job_progress_key(record.taskId), payload, ttl_seconds=JOB_STATE_TTL_S)
        if self._persistence is not None:
            self._persistence.save_job_snapshot(payload)

    def _append_event(self, record: JobRecord, message: str) -> JobEvent:
        events = self._events.get(record.taskId)
        if events is None:
            cached = self._cache.get_json(job_events_key(record.taskId))
            events = list(cached) if isinstance(cached, list) else []
            self._events[record.taskId] = events

        seq = (events[-1]["seq"] + 1) if events else 1
        event = JobEvent(
            seq=seq,
            taskId=record.taskId,
            state=record.state,
            stage=record.stage,
            progress=record.progress,
            message=scrub_text(message),
            timestamp=record.updatedAt,
        )
        event_dict = asdict(event)
        events.append(event_dict)
        if len(events) > MAX_EVENTS_PER_JOB:
            del events[: len(events) - MAX_EVENTS_PER_JOB]
        self._cache.set_json(job_events_key(record.taskId), events, ttl_seconds=JOB_STATE_TTL_S)
        self._cache.publish_event(job_channel_name(record.taskId), event_dict)
        return event

    def _load(self, task_id: str) -> JobRecord | None:
        if task_id in self._records:
            return self._records[task_id]
        cached = self._cache.get_json(job_progress_key(task_id))
        if isinstance(cached, dict):
            rec = JobRecord.from_storage_dict(cached)
            self._records[task_id] = rec
            return rec
        if self._persistence is not None:
            snap = self._persistence.load_job_snapshot(task_id)
            if isinstance(snap, dict):
                rec = JobRecord.from_storage_dict(snap)
                self._records[task_id] = rec
                return rec
        return None

    def create_job(
        self,
        *,
        user_id: str,
        modality: str,
        transport: str = "sse",
        object_key: str | None = None,
        task_id: str | None = None,
        max_retries: int = 2,
    ) -> JobRecord:
        prefix = modality[:3].lower() if modality else "job"
        tid = task_id or f"{prefix}_{uuid4().hex[:10]}"
        record = JobRecord(
            taskId=tid,
            userId=user_id,
            modality=modality,
            transport=transport,
            objectKey=object_key,
            maxRetries=max(0, max_retries),
        )
        self._persist(record)
        self._append_event(record, record.message)
        return record

    def get_job(self, task_id: str, *, user_id: str | None = None) -> JobRecord | None:
        record = self._load(task_id)
        if record is None:
            return None
        if user_id is not None and record.userId != user_id:
            raise PermissionError("Cross-user access to scan job is denied.")
        return record

    def transition(
        self,
        task_id: str,
        *,
        new_state: JobState,
        stage: str | None = None,
        progress: int | None = None,
        message: str | None = None,
        result: dict[str, Any] | None = None,
        error: str | None = None,
        user_id: str | None = None,
        allow_noop_if_terminal: bool = False,
    ) -> JobRecord:
        record = self.get_job(task_id, user_id=user_id)
        if record is None:
            raise KeyError(f"Job not found: {task_id}")

        if record.state in TERMINAL_STATES:
            if allow_noop_if_terminal:
                return record
            raise InvalidTransitionError(
                f"Cannot transition job {task_id} from terminal state '{record.state}' to '{new_state}'."
            )

        if new_state not in ALLOWED_TRANSITIONS[record.state]:
            raise InvalidTransitionError(
                f"Illegal transition for {task_id}: '{record.state}' -> '{new_state}'."
            )

        record.state = new_state
        if stage is not None:
            record.stage = stage
        if progress is not None:
            record.progress = max(0, min(100, int(progress)))
        if message is not None:
            record.message = scrub_text(message)
        if result is not None:
            record.result = result
        if error is not None:
            record.error = scrub_text(error)
        if new_state == "complete":
            record.progress = 100

        self._persist(record)
        self._append_event(record, record.message)
        return record

    def record_retry(self, task_id: str, *, error: str) -> JobRecord:
        """Increment retry counter; fail permanently when retry limit is exceeded."""
        record = self._load(task_id)
        if record is None:
            raise KeyError(f"Job not found: {task_id}")
        if record.state in TERMINAL_STATES:
            return record

        safe_err = scrub_text(error)
        record.attempts += 1
        record.error = safe_err
        if record.attempts > record.maxRetries:
            return self.transition(
                task_id,
                new_state="failed",
                stage="failed",
                message=f"Job failed after exhausting {record.maxRetries} retries.",
                error=safe_err,
            )

        record.message = f"Transient failure; retrying ({record.attempts}/{record.maxRetries})."
        self._persist(record)
        self._append_event(record, record.message)
        return record

    def request_cancel(self, task_id: str, *, user_id: str) -> JobRecord:
        """Cancel a job safely (idempotent if already cancelled)."""
        record = self.get_job(task_id, user_id=user_id)
        if record is None:
            raise KeyError(f"Job not found: {task_id}")
        record.cancelRequested = True
        if record.state == "cancelled":
            return record
        if record.state in TERMINAL_STATES:
            self._persist(record)
            return record
        return self.transition(
            task_id,
            new_state="cancelled",
            stage="cancelled",
            message="Scan cancelled by user request.",
        )

    def list_events_since(
        self,
        task_id: str,
        *,
        after_seq: int = 0,
        user_id: str | None = None,
    ) -> list[dict[str, Any]]:
        record = self.get_job(task_id, user_id=user_id)
        if record is None:
            raise KeyError(f"Job not found: {task_id}")
        events = self._events.get(task_id)
        if events is None:
            cached = self._cache.get_json(job_events_key(task_id))
            events = list(cached) if isinstance(cached, list) else []
            self._events[task_id] = events
        return [ev for ev in events if int(ev.get("seq", 0)) > after_seq]


job_store = DurableJobStore()
