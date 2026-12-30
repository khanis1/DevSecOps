import sqlite3
import pytest
from app import settings


def test_tokens_are_encrypted_and_never_returned(configured_settings):
    cfg = configured_settings
    result = cfg.update_settings({
        "gitlab_url": "https://gitlab.example.com",
        "gitlab_token": "glpat-super-secret",
        "git_allowed_hosts": ["gitlab.example.com"],
    })
    assert result["gitlab_token_configured"] is True
    assert "gitlab_token" not in result
    with sqlite3.connect(cfg.DB_PATH) as db:
        stored = db.execute("SELECT payload FROM app_settings").fetchone()[0]
    assert b"glpat-super-secret" not in stored
    assert cfg.gitlab_credentials_for_host("gitlab.example.com")[1] == "glpat-super-secret"

def test_dast_target_must_be_allowlisted(configured_settings):
    with pytest.raises(ValueError, match="allowlist"):
        configured_settings.update_settings({"dast_target_url": "https://staging.example.com"})
    result = configured_settings.update_settings({
        "dast_allowed_hosts": ["staging.example.com"],
        "dast_target_url": "https://staging.example.com",
    })
    assert result["dast_target_url"] == "https://staging.example.com"

def test_gitlab_instance_must_be_https_origin(configured_settings):
    with pytest.raises(ValueError, match="HTTPS origin"):
        configured_settings.update_settings({"gitlab_url": "http://gitlab.example.com"})


def test_gitlab_api_client_uses_saved_token_and_returns_response(configured_settings, monkeypatch):
    import httpx

    configured_settings.update_settings({
        "gitlab_url": "https://gitlab.example.com",
        "gitlab_token": "glpat-test-secret",
        "git_allowed_hosts": ["gitlab.example.com"],
    })
    captured = {}
    def fake_request(method, url, **kwargs):
        captured.update(method=method, url=url, **kwargs)
        return httpx.Response(200, json=[{"id": 17}], request=httpx.Request(method, url))
    monkeypatch.setattr(settings.httpx, "request", fake_request)
    response = configured_settings.gitlab_api_request("GET", "/api/v4/projects", {"page": 1})
    assert response.json() == [{"id": 17}]
    assert captured["headers"]["PRIVATE-TOKEN"] == "glpat-test-secret"
    assert captured["url"] == "https://gitlab.example.com/api/v4/projects"
    assert captured["params"] == {"page": 1}


def test_gitlab_api_client_rejects_path_traversal(configured_settings):
    configured_settings.update_settings({
        "gitlab_url": "https://gitlab.example.com",
        "gitlab_token": "glpat-test-secret",
        "git_allowed_hosts": ["gitlab.example.com"],
    })
    with pytest.raises(ValueError, match="Invalid GitLab API endpoint"):
        configured_settings.gitlab_api_request("GET", "/api/v4/../user")


def test_legacy_settings_migrate_only_to_default_tenant(configured_settings, monkeypatch):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app import db, models

    configured_settings.update_settings({
        "gitlab_url": "https://gitlab.example.com",
        "gitlab_token": "glpat-legacy-secret",
        "git_allowed_hosts": ["gitlab.example.com"],
    })
    with sqlite3.connect(configured_settings.DB_PATH) as legacy_db:
        legacy_payload = legacy_db.execute("SELECT payload FROM app_settings WHERE id=1").fetchone()[0]

    database_url = "sqlite:///" + str(configured_settings.DB_PATH)
    engine = create_engine(database_url, connect_args={"check_same_thread": False})
    db.Base.metadata.create_all(engine)
    monkeypatch.setattr(db, "SessionLocal", sessionmaker(bind=engine, expire_on_commit=False))
    monkeypatch.setenv("DATABASE_URL", database_url)
    monkeypatch.setenv("DEFAULT_TENANT_ID", "default")

    token = db.set_tenant("default")
    try:
        migrated = settings._read_encrypted_payload()
        assert migrated == legacy_payload
    finally:
        db.reset_tenant(token)

    token = db.set_tenant("tenant-other")
    try:
        assert settings._read_encrypted_payload() is None
    finally:
        db.reset_tenant(token)
