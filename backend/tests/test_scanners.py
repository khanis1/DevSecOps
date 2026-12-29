import os
import pytest
from pathlib import Path
from app.scanners import validate_dast_target, _severity, _finding

def test_severity_normalization():
    assert _severity("critical") == "CRITICAL"
    assert _severity("nonsense") == "INFO"
    assert _severity("ERROR") == "HIGH"
    assert _severity("WARNING") == "MEDIUM"

def test_finding_id_is_deterministic():
    a = _finding("semgrep", "SAST", "SQL injection", "desc", file_path="a.py", line=4, rule_id="x")
    b = _finding("semgrep", "SAST", "SQL injection", "desc", file_path="a.py", line=4, rule_id="x")
    assert a.id == b.id

def test_dast_requires_explicit_allowlist(monkeypatch):
    monkeypatch.setenv("DAST_ALLOWED_HOSTS", "staging.example.com")
    monkeypatch.setattr("app.scanners.socket.getaddrinfo", lambda *a, **k: [(None,None,None,None,("93.184.216.34",0))])
    assert validate_dast_target("https://staging.example.com") == "https://staging.example.com"

def test_dast_rejects_unapproved_host(monkeypatch):
    monkeypatch.setenv("DAST_ALLOWED_HOSTS", "staging.example.com")
    with pytest.raises(ValueError):
        validate_dast_target("https://example.org")

def test_dast_rejects_local_ip(monkeypatch):
    monkeypatch.setenv("DAST_ALLOWED_HOSTS", "127.0.0.1")
    with pytest.raises(ValueError):
        validate_dast_target("http://127.0.0.1")


def test_scanner_environment_is_strict_allowlist(monkeypatch):
    from app.scanners import _scanner_env
    monkeypatch.setenv("PATH", "/usr/bin")
    monkeypatch.setenv("DATABASE_URL", "postgres://user:password@db/app")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "must-not-leak")
    monkeypatch.setenv("GITLAB_TOKEN", "must-not-leak")
    monkeypatch.setenv("SEMGREP_SETTINGS_FILE", "/tmp/semgrep.yml")
    env = _scanner_env()
    assert env["PATH"] == "/usr/bin"
    assert env["SEMGREP_SETTINGS_FILE"] == "/tmp/semgrep.yml"
    assert "DATABASE_URL" not in env
    assert "AWS_ACCESS_KEY_ID" not in env
    assert "GITLAB_TOKEN" not in env
