import sqlite3
import pytest
from cryptography.fernet import Fernet
from app import settings

@pytest.fixture
def configured_settings(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "DB_PATH", tmp_path / "settings.db")
    monkeypatch.setenv("SETTINGS_ENCRYPTION_KEY", Fernet.generate_key().decode())
    return settings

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
