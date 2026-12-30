"""Celery entry points; scanner adapters remain unchanged."""
from celery import shared_task
from .db import set_tenant, reset_tenant

@shared_task(name="sentinel.repository_scan", bind=True, max_retries=2,
             autoretry_for=(TimeoutError, ConnectionError), retry_backoff=True, retry_jitter=True)
def repository_scan(self, job_id: int, payload: dict, tenant_id: str = "default"):
    token = set_tenant(tenant_id)
    try:
        from .main import _execute_repository_job
        _execute_repository_job(job_id, payload)
    finally:
        reset_tenant(token)

@shared_task(name="sentinel.dast_scan", bind=True, max_retries=1,
             autoretry_for=(TimeoutError, ConnectionError), retry_backoff=True, retry_jitter=True)
def dast_scan(self, job_id: int, payload: dict, tenant_id: str = "default"):
    token = set_tenant(tenant_id)
    try:
        from .main import _execute_dast_job
        _execute_dast_job(job_id, payload)
    finally:
        reset_tenant(token)
