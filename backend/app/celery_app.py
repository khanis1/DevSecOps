"""Celery application and isolated scanner queues."""
import os
from celery import Celery
BROKER = os.getenv("REDIS_URL", "redis://redis:6379/0")
celery_app = Celery("sentinel", broker=BROKER, backend=os.getenv("CELERY_RESULT_BACKEND", BROKER),
                    include=["app.worker_tasks"])
celery_app.conf.update(task_serializer="json", result_serializer="json", accept_content=["json"],
    task_acks_late=True, worker_prefetch_multiplier=1,
    task_time_limit=int(os.getenv("SCAN_TASK_TIME_LIMIT", "1800")),
    task_soft_time_limit=int(os.getenv("SCAN_TASK_SOFT_TIME_LIMIT", "1700")),
    task_routes={"sentinel.repository_scan": {"queue": "repository"}, "sentinel.dast_scan": {"queue": "dast"}},
    task_default_queue="repository", task_reject_on_worker_lost=True)
