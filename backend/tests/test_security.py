import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.security import enforce_api_access


def make_client():
    app = FastAPI()
    app.middleware("http")(enforce_api_access)

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/api/v1/scans")
    def scans():
        return {"items": []}

    return TestClient(app)


def test_development_allows_api_without_token(monkeypatch):
    monkeypatch.delenv("API_ACCESS_TOKEN", raising=False)
    monkeypatch.setenv("APP_ENV", "development")
    response = make_client().get("/api/v1/scans")
    assert response.status_code == 200


def test_missing_token_is_closed_by_default(monkeypatch):
    monkeypatch.delenv("API_ACCESS_TOKEN", raising=False)
    monkeypatch.delenv("ALLOW_UNAUTHENTICATED", raising=False)
    monkeypatch.setenv("APP_ENV", "development")
    assert make_client().get("/api/v1/scans").status_code == 503


def test_production_fails_closed_without_token(monkeypatch):
    monkeypatch.delenv("API_ACCESS_TOKEN", raising=False)
    monkeypatch.setenv("APP_ENV", "production")
    response = make_client().get("/api/v1/scans")
    assert response.status_code == 503


def test_protected_api_requires_bearer_token(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("API_ACCESS_TOKEN", "a" * 48)
    client = make_client()
    assert client.get("/api/v1/scans").status_code == 401
    assert client.get("/api/v1/scans", headers={"Authorization": "Bearer " + "a" * 48}).status_code == 200


def test_health_remains_available(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("API_ACCESS_TOKEN", raising=False)
    assert make_client().get("/health").status_code == 200
