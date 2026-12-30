"""Celery entry points with tenant context, bounded retries and worker-loss redelivery."""
import subprocess
import httpx
from celery import shared_task
from .db import set_tenant, reset_tenant

_RETRYABLE = (TimeoutError, ConnectionError, subprocess.TimeoutExpired, httpx.TransportError)


def _run_with_retries(task, job_id, runner):
    try:
        runner()
    except _RETRYABLE as exc:
        if task.request.retries >= task.max_retries:
            from .storage import update_job
            update_job(job_id, "failed", error=f"Transient failure; retries exhausted: {str(exc)[:800]}")
            raise
        from .storage import update_job
        update_job(job_id, "running", error=f"Transient failure; retry {task.request.retries + 1}/{task.max_retries}: {str(exc)[:800]}")
        raise task.retry(exc=exc, countdown=min(30, 2 ** (task.request.retries + 1)))


@shared_task(name="sentinel.repository_scan", bind=True, max_retries=2)
def repository_scan(self, job_id: int, payload: dict, tenant_id: str = "default"):
    token = set_tenant(tenant_id)
    try:
        from .main import _execute_repository_job
        _run_with_retries(self, job_id, lambda: _execute_repository_job(job_id, payload))
    finally:
        reset_tenant(token)


@shared_task(name="sentinel.dast_scan", bind=True, max_retries=1)
def dast_scan(self, job_id: int, payload: dict, tenant_id: str = "default"):
    token = set_tenant(tenant_id)
    try:
        from .main import _execute_dast_job
        _run_with_retries(self, job_id, lambda: _execute_dast_job(job_id, payload))
    finally:
        reset_tenant(token)
