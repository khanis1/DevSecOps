from fastapi.testclient import TestClient
from app import main, storage


def test_asset_and_normalized_finding_api_are_persisted(configured_settings, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", configured_settings.DB_PATH)
    monkeypatch.delenv("API_ACCESS_TOKEN", raising=False)
    monkeypatch.delenv("TENANT_API_TOKENS", raising=False)
    with TestClient(main.app) as client:
        asset_response = client.post("/api/v1/assets", json={
            "type": "repo", "identifier": "https://github.com/example/payments",
            "owner_team": "payments", "environment": "production",
            "tags": {"criticality": "high"},
        })
        assert asset_response.status_code == 201
        asset_id = asset_response.json()["id"]
        finding_response = client.post("/api/v1/normalized-findings", json={
            "asset_id": asset_id, "scanner": "semgrep", "rule_id": "python.lang.security.audit",
            "title": "Unsafe subprocess invocation", "severity": "HIGH",
            "fingerprint": "a" * 64, "file_path": "src/app.py", "line": 42,
            "raw_evidence": {"message": "test evidence"},
        })
        assert finding_response.status_code == 201
        assert finding_response.json()["asset_id"] == asset_id
        assert finding_response.json()["status"] == "open"
        assert len(client.get("/api/v1/assets").json()["items"]) == 1
        assert len(client.get("/api/v1/normalized-findings").json()["items"]) == 1
