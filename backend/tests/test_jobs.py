from app import storage


def test_scan_job_persists_lifecycle(configured_settings, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", configured_settings.DB_PATH)
    storage.initialize()
    job_id = storage.create_job("repository", "sample-project", {"branch": "main"})
    queued = storage.get_job(job_id)
    assert queued["status"] == "queued"
    assert queued["request"] == {"branch": "main"}

    storage.update_job(job_id, "running")
    storage.update_job(job_id, "succeeded", scan_id=42)
    completed = storage.get_job(job_id)
    assert completed["status"] == "succeeded"
    assert completed["scan_id"] == 42


def test_restart_marks_running_jobs_failed(configured_settings, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", configured_settings.DB_PATH)
    storage.initialize()
    job_id = storage.create_job("dast", "https://staging.example.com", {})
    storage.update_job(job_id, "running")
    storage.recover_interrupted_jobs()
    item = storage.get_job(job_id)
    assert item["status"] == "failed"
    assert "restarted" in item["error"]
