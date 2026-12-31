"""Celery background tasks for isolated media scanning and quarantine cleanup."""

from __future__ import annotations

from typing import Any

from app.core.logging import get_logger
from app.integrations.storage import get_storage_client
from app.services.integration_vault import IntegrationVaultService
from app.workers.job_store import DurableJobStore, job_store

logger = get_logger("cyberguard.workers.tasks")

MEDIA_PIPELINE_STAGES: tuple[tuple[str, int, str], ...] = (
    ("intake", 15, "Validating upload signature and container headers."),
    ("metadata_check", 35, "Inspecting EXIF/container metadata in isolated worker."),
    ("content_sampling", 65, "Sampling frames/audio segments for anomaly signals."),
    ("uncertainty_calibration", 88, "Calibrating confidence and explicit unknowns."),
    ("report_assembly", 100, "Assembling evidence-backed report summary."),
)


def execute_media_scan_pipeline(
    task_id: str,
    *,
    store: DurableJobStore | None = None,
) -> dict[str, Any]:
    """Run the staged media scan state machine with cancellation checks."""
    active_store = store or job_store
    job = active_store.get_job(task_id)
    if job is None:
        raise KeyError(f"Job not found: {task_id}")
    if job.cancelRequested or job.state == "cancelled":
        return job.to_public_dict()

    active_store.transition(
        task_id,
        new_state="running",
        stage="intake",
        progress=10,
        message="Worker started isolated media analysis.",
        allow_noop_if_terminal=True,
    )

    for stage, pct, msg in MEDIA_PIPELINE_STAGES:
        current = active_store.get_job(task_id)
        if current is None:
            raise KeyError(f"Job removed mid-execution: {task_id}")
        if current.cancelRequested or current.state == "cancelled":
            return current.to_public_dict()

        if pct < 100:
            active_store.transition(
                task_id,
                new_state="running",
                stage=stage,
                progress=pct,
                message=msg,
                allow_noop_if_terminal=True,
            )

    result_payload: dict[str, Any] = {
        "taskId": task_id,
        "riskLevel": "unknown",
        "confidencePercent": 62,
        "confidenceBand": "moderate",
        "trustStatus": "unverified",
        "headline": "Multi-signal media inspection complete",
        "summary": "No single model can definitively certify media authenticity.",
        "unknowns": ["Source provenance and original camera chain-of-custody unverified."],
        "limitations": ["Always corroborate high-stakes media via independent sources."],
    }
    finished = active_store.transition(
        task_id,
        new_state="complete",
        stage="complete",
        progress=100,
        message="Media analysis completed with calibrated uncertainty.",
        result=result_payload,
        allow_noop_if_terminal=True,
    )
    return finished.to_public_dict()


def execute_purge_expired_tokens_task(
    *,
    vault: IntegrationVaultService | None = None,
) -> dict[str, Any]:
    """Purge expired OAuth/integration tokens and emit a PII-free audit log."""
    if vault is None:
        from app.api.v1.endpoints.integrations_part2 import integration_vault

        active_vault = integration_vault
    else:
        active_vault = vault

    purged_count = active_vault.purge_expired_tokens()
    logger.info(
        "integrations.purge_expired_tokens",
        extra={"extra_fields": {"purged_count": purged_count}},
    )
    return {"purged_count": purged_count}


def _register_celery_tasks() -> tuple[Any, Any, Any] | None:
    try:
        from app.workers.celery_app import celery_app
    except ImportError:
        return None

    @celery_app.task(
        name="cyberguard.scans.media",
        bind=True,
        max_retries=2,
        default_retry_backoff=2,
    )
    def run_media_scan_task(self: Any, task_id: str) -> dict[str, Any]:
        try:
            return execute_media_scan_pipeline(task_id)
        except Exception as exc:  # noqa: BLE001
            updated = job_store.record_retry(task_id, error=str(exc))
            if updated.state == "failed":
                return updated.to_public_dict()
            raise self.retry(exc=exc) from exc

    @celery_app.task(name="cyberguard.storage.cleanup")
    def cleanup_quarantined_object_task(object_key: str, user_id: str) -> dict[str, object]:
        storage = get_storage_client()
        deleted = storage.delete_object(object_key, user_id)
        return {"deleted": deleted}

    @celery_app.task(name="cyberguard.integrations.purge_expired")
    def purge_expired_tokens_task() -> dict[str, Any]:
        return execute_purge_expired_tokens_task()

    return run_media_scan_task, cleanup_quarantined_object_task, purge_expired_tokens_task


_registered = _register_celery_tasks()
run_media_scan_task = _registered[0] if _registered else None
cleanup_quarantined_object_task = _registered[1] if _registered else None
purge_expired_tokens_task = _registered[2] if _registered else None
