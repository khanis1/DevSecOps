import time

from fastapi.testclient import TestClient

from app import main, storage
from app.scanners import ScanResult


def test_repository_scan_is_queued_and_persisted(tmp_path, configured_settings, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", configured_settings.DB_PATH)
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.delenv("API_ACCESS_TOKEN", raising=False)
    workspace = tmp_path / "workspace"
    project = workspace / "demo"
    project.mkdir(parents=True)
    monkeypatch.setenv("SCAN_WORKSPACE", str(workspace))
    monkeypatch.setattr(
        main,
        "run_repository_scans",
        lambda root, selected, progress_callback=None: [ScanResult("semgrep", "completed", 0.01, [])],
    )

    with TestClient(main.app) as client:
        response = client.post(
            "/api/v1/scans/repository",
            json={"repository_path": str(project), "scanners": ["semgrep"]},
        )
        assert response.status_code == 202
        job_id = response.json()["job_id"]

        result = None
        for _ in range(100):
            result = client.get(f"/api/v1/jobs/{job_id}").json()
            if result["job"]["status"] in {"completed", "failed", "rejected"}:
                break
            time.sleep(0.02)

        assert result["job"]["status"] == "completed"
        assert result["scan"] is not None
        assert result["scan"]["status"] == "completed"


def test_scan_job_persists_stage_and_execution_logs(tmp_path, configured_settings, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", configured_settings.DB_PATH)
    job_id = storage.create_job("repository", "fixture/repo", {})
    storage.update_job(job_id, "running", stage="semgrep: running", progress=0,
                       log="semgrep: running")
    storage.update_job(job_id, "running", stage="semgrep: completed", progress=100,
                       log="semgrep: completed · 1 findings · 0.2s")
    job = storage.get_job(job_id)
    assert job["stage"] == "semgrep: completed"
    assert job["progress"] == 100
    assert [entry["message"] for entry in job["logs"]] == [
        "semgrep: running", "semgrep: completed · 1 findings · 0.2s"
    ]
