import pytest
from cryptography.fernet import Fernet
from app import settings

@pytest.fixture
def configured_settings(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "DB_PATH", tmp_path / "settings.db")
    monkeypatch.setenv("SETTINGS_ENCRYPTION_KEY", Fernet.generate_key().decode())
    return settings

@pytest.fixture(autouse=True)
def local_development_auth(monkeypatch):
    monkeypatch.setenv("ALLOW_UNAUTHENTICATED", "true")
