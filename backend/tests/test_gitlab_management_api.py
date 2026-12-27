from fastapi.testclient import TestClient
import httpx
from app import main, settings, storage


def test_gitlab_project_inventory_and_access_token_revoke_api(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "sentinel.db")
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.delenv("API_ACCESS_TOKEN", raising=False)
    calls = []

    def fake_request(method, endpoint, params=None, credential_id=None):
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


def test_multi_gitlab_credentials_selection_and_remote_revoke(configured_settings, tmp_path, monkeypatch):
    import httpx
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "sentinel-multi-credentials.db")
    monkeypatch.setenv("APP_ENV", "development")
    monkeypatch.delenv("API_ACCESS_TOKEN", raising=False)
    calls = []

    def fake_request(method, url, **kwargs):
        calls.append((method, url, kwargs))
        if method == "GET" and url.endswith("/api/v4/user"):
            return httpx.Response(200, json={"username": "operator", "name": "API Operator"},
                                  request=httpx.Request(method, url))
        if method == "GET" and url.endswith("/api/v4/projects"):
            return httpx.Response(200, json=[{"id": 77, "name": "Platform"}],
                                  request=httpx.Request(method, url))
        if method == "DELETE" and url.endswith("/api/v4/personal_access_tokens/self"):
            return httpx.Response(204, request=httpx.Request(method, url))
        raise AssertionError((method, url))

    monkeypatch.setattr(settings.httpx, "request", fake_request)
    with TestClient(main.app) as client:
        first = client.post("/api/v1/gitlab/credentials", json={
            "name": "Production", "url": "https://gitlab.prod.example.com",
            "token": "glpat-prod-secret", "token_type": "personal",
        })
        assert first.status_code == 200
        first_id = first.json()["credential"]["id"]

        second = client.post("/api/v1/gitlab/credentials", json={
            "name": "Staging", "url": "https://gitlab.stg.example.com",
            "token": "glpat-stg-secret", "token_type": "personal",
        })
        assert second.status_code == 200
        second_id = second.json()["credential"]["id"]
        assert second.json()["active_credential_id"] == second_id

        inventory = client.get("/api/v1/gitlab/credentials").json()
        assert len(inventory["items"]) == 2
        assert all("token" not in item for item in inventory["items"])
        assert inventory["active_credential_id"] == second_id

        projects = client.get("/api/v1/gitlab/projects?credential_id=" + first_id)
        assert projects.status_code == 200
        assert calls[-1][1] == "https://gitlab.prod.example.com/api/v4/projects"

        selected = client.post("/api/v1/gitlab/credentials/" + first_id + "/select")
        assert selected.status_code == 200
        dynamic_projects = client.get("/api/v1/gitlab/projects")
        assert dynamic_projects.status_code == 200
        assert calls[-1][1] == "https://gitlab.prod.example.com/api/v4/projects"

        tested = client.post("/api/v1/gitlab/credentials/" + first_id + "/test")
        assert tested.status_code == 200
        assert tested.json()["username"] == "operator"

        revoked = client.post("/api/v1/gitlab/credentials/" + second_id + "/revoke")
        assert revoked.status_code == 200
        assert revoked.json()["revoked_in_gitlab"] is True
        assert revoked.json()["removed_locally"] is True
        assert calls[-1][1] == "https://gitlab.stg.example.com/api/v4/personal_access_tokens/self"

        remaining = client.get("/api/v1/gitlab/credentials").json()
        assert [item["id"] for item in remaining["items"]] == [first_id]
        disabled = client.put("/api/v1/gitlab/credentials/" + first_id, json={"enabled": False})
        assert disabled.status_code == 200
        assert disabled.json()["credential"]["enabled"] is False
        rejected = client.post("/api/v1/gitlab/credentials/" + first_id + "/select")
        assert rejected.status_code == 404
        enabled = client.put("/api/v1/gitlab/credentials/" + first_id, json={"enabled": True})
        assert enabled.status_code == 200
        assert enabled.json()["credential"]["enabled"] is True
        removed = client.delete("/api/v1/gitlab/credentials/" + first_id)
        assert removed.status_code == 200
        assert removed.json()["deleted_locally"] is True
