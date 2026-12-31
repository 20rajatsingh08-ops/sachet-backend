"""Celery application configuration for isolated SACHET workers."""

from celery import Celery

from app.core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "cyberguard_workers",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
    include=["app.workers.tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    task_time_limit=120,
    task_soft_time_limit=105,
    broker_transport_options={"visibility_timeout": 300},
    task_routes={
        "cyberguard.scans.media": {"queue": "media_sandbox"},
        "cyberguard.storage.cleanup": {"queue": "maintenance"},
        "cyberguard.integrations.purge_expired": {"queue": "maintenance"},
        "cyberguard.health.ping": {"queue": "default"},
    },
    beat_schedule={
        "purge-expired-integration-tokens": {
            "task": "cyberguard.integrations.purge_expired",
            "schedule": 3600.0,
        },
    },
)


@celery_app.task(name="cyberguard.health.ping")
def ping() -> dict[str, str]:
    """Minimal worker healthcheck task."""
    return {"status": "ok"}
