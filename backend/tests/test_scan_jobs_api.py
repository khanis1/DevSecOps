import time

from fastapi.testclient import TestClient

from app import main, storage
from app.scanners import ScanResult


def test_repository_scan_is_queued_and_persisted(tmp_path, configured_settings, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", configured_settings.DB_PATH)
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.setattr(main, "submit_job", lambda fn, *args: "test-task")
    monkeypatch.delenv("API_ACCESS_TOKEN", raising=False)
    workspace = tmp_path / "workspace"
    project = workspace / "demo"
    project.mkdir(parents=True)
    monkeypatch.setenv("SCAN_WORKSPACE", str(workspace))
    monkeypatch.setattr(
        main,
        "run_repository_scans",
        lambda root, selected: [ScanResult("semgrep", "completed", 0.01, [])],
    )

    with TestClient(main.app) as client:
        response = client.post(
            "/api/v1/scans/repository",
            json={"repository_path": str(project), "scanners": ["semgrep"]},
        )
        assert response.status_code == 202
        job_id = response.json()["job_id"]
        main._execute_repository_job(job_id, {"repository_path": str(project), "scanners": ["semgrep"]})

        result = None
        for _ in range(100):
            result = client.get(f"/api/v1/jobs/{job_id}").json()
            if result["job"]["status"] in {"completed", "partial", "failed"}:
                break
            time.sleep(0.02)

        assert result["job"]["status"] == "completed"
        assert result["scan"] is not None
        assert result["scan"]["status"] == "completed"
