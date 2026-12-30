"""Dispatch scanner execution to Celery workers."""
from typing import Callable
from .celery_app import celery_app

def submit_job(function: Callable, *args) -> bool:
    task_names = {"_execute_repository_job": "sentinel.repository_scan", "_execute_dast_job": "sentinel.dast_scan"}
    task_name = task_names.get(getattr(function, "__name__", ""))
    if task_name is None:
        raise ValueError("Unsupported Sentinel background task.")
    try:
        celery_app.send_task(task_name, args=list(args))
        return True
    except Exception:
        return False
