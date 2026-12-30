from app import storage, main


def test_scan_job_persists_completed_lifecycle(configured_settings, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", configured_settings.DB_PATH)
    storage.initialize()
    job_id = storage.create_job("repository", "sample-project", {"branch": "main"})
    queued = storage.get_job(job_id)
    assert queued["status"] == "queued"
    assert queued["request"] == {"branch": "main"}

    storage.update_job(job_id, "running")
    storage.update_job(job_id, "completed", scan_id=42)
    completed = storage.get_job(job_id)
    assert completed["status"] == "completed"
    assert completed["scan_id"] == 42


def test_dispatcher_cannot_regress_fast_worker_state(configured_settings, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", configured_settings.DB_PATH)
    storage.initialize()
    job_id = storage.create_job("repository", "sample-project", {})
    storage.update_job(job_id, "running")
    storage.update_job(job_id, "queued", task_id="celery-task")
    item = storage.get_job(job_id)
    assert item["status"] == "running"
    assert item["task_id"] == "celery-task"
    storage.update_job(job_id, "completed", scan_id=19)
    storage.update_job(job_id, "running")
    item = storage.get_job(job_id)
    assert item["status"] == "completed"
    assert item["scan_id"] == 19


def test_api_startup_does_not_fail_another_workers_active_job(configured_settings, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", configured_settings.DB_PATH)
    storage.initialize()
    job_id = storage.create_job("dast", "https://staging.example.com", {})
    storage.update_job(job_id, "running")
    monkeypatch.setattr(main, "initialize", lambda: None)
    main.startup()
    assert storage.get_job(job_id)["status"] == "running"


def test_cancelled_or_completed_jobs_are_not_reexecuted(configured_settings, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", configured_settings.DB_PATH)
    storage.initialize()
    cancelled = storage.create_job("repository", "cancelled-project", {})
    storage.update_job(cancelled, "cancelled")
    completed = storage.create_job("repository", "completed-project", {})
    storage.update_job(completed, "completed")

    def must_not_run(*args, **kwargs):
        raise AssertionError("terminal jobs must not execute scanner adapters")

    monkeypatch.setattr(main, "run_repository_scans", must_not_run)
    main._execute_repository_job(cancelled, {})
    main._execute_repository_job(completed, {})
    assert storage.get_job(cancelled)["status"] == "cancelled"
    assert storage.get_job(completed)["status"] == "completed"
