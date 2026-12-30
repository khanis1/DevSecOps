from app import jobs
from app.db import set_tenant, reset_tenant


def test_submit_job_routes_task_and_propagates_tenant(monkeypatch):
    captured = {}
    class Result:
        id = "celery-123"
    def fake_send_task(name, args):
        captured["name"] = name
        captured["args"] = args
        return Result()
    monkeypatch.setattr(jobs.celery_app, "send_task", fake_send_task)
    token = set_tenant("tenant-blue")
    try:
        result = jobs.submit_job(lambda: None)
        assert result is None  # unknown task callables are not accepted
        def _execute_repository_job(job_id, payload): pass
        result = jobs.submit_job(_execute_repository_job, 9, {"scanners": ["semgrep"]})
    finally:
        reset_tenant(token)
    assert result == "celery-123"
    assert captured["name"] == "sentinel.repository_scan"
    assert captured["args"] == [9, {"scanners": ["semgrep"]}, "tenant-blue"]


def test_submit_job_returns_none_when_broker_is_unavailable(monkeypatch):
    def fail(*args, **kwargs):
        raise ConnectionError("redis unavailable")
    monkeypatch.setattr(jobs.celery_app, "send_task", fail)
    def _execute_dast_job(job_id, payload): pass
    assert jobs.submit_job(_execute_dast_job, 4, {}) is None
