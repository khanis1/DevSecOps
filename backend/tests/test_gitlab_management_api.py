from fastapi.testclient import TestClient
import httpx
from app import main, settings, storage


def test_gitlab_project_inventory_and_access_token_revoke_api(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "sentinel.db")
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.delenv("API_ACCESS_TOKEN", raising=False)
    calls = []

    def fake_request(method, endpoint, params=None):
        calls.append((method, endpoint, params))
        if method == "GET" and endpoint == "/api/v4/projects":
            return httpx.Response(200, json=[{
                "id": 42, "name": "Payments API",
                "path_with_namespace": "platform/payments-api",
                "web_url": "https://gitlab.example.com/platform/payments-api",
                "visibility": "private",
                "permissions": {"project_access": {"access_level": 40}},
            }], headers={"X-Next-Page": "2"})
        if method == "GET" and endpoint == "/api/v4/projects/42/access_tokens":
            return httpx.Response(200, json=[{
                "id": 9, "name": "deploy-bot", "scopes": ["read_repository"],
                "created_at": "2026-12-01T10:00:00Z", "expires_at": "2027-01-01",
                "active": True, "revoked": False, "access_level": 30,
            }])
        if method == "DELETE" and endpoint == "/api/v4/projects/42/access_tokens/9":
            return httpx.Response(204)
        raise AssertionError((method, endpoint))

    monkeypatch.setattr(settings, "gitlab_api_request", fake_request)
    with TestClient(main.app) as client:
        projects = client.get("/api/v1/gitlab/projects?page=1&per_page=50")
        assert projects.status_code == 200
        assert projects.json()["items"][0]["path_with_namespace"] == "platform/payments-api"
        assert projects.json()["next_page"] == "2"

        tokens = client.get("/api/v1/gitlab/projects/42/access-tokens")
        assert tokens.status_code == 200
        assert tokens.json()["items"][0]["name"] == "deploy-bot"
        assert "token" not in tokens.json()["items"][0]

        revoked = client.delete("/api/v1/gitlab/projects/42/access-tokens/9")
        assert revoked.status_code == 200
        assert revoked.json()["revoked"] is True

    assert calls[-1][0:2] == ("DELETE", "/api/v4/projects/42/access_tokens/9")
