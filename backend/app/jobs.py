"""Dispatch scanner execution to Celery workers with authenticated tenant context."""
from typing import Callable
from .celery_app import celery_app
from .db import current_tenant

def submit_job(function: Callable, *args) -> str | None:
    task_names = {"_execute_repository_job": "sentinel.repository_scan", "_execute_dast_job": "sentinel.dast_scan"}
    task_name = task_names.get(getattr(function, "__name__", ""))
    if task_name is None:
        raise ValueError("Unsupported Sentinel background task.")
    try:
        result = celery_app.send_task(task_name, args=[*args, current_tenant()])
        return result.id
    except Exception:
        return None
