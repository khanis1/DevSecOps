import pytest
from fastapi import HTTPException
from app.main import DastScanRequest, scan_dast

def test_active_dast_requires_explicit_authorization(monkeypatch):
    monkeypatch.setenv('DAST_ACTIVE_ENABLED', 'true')
    with pytest.raises(HTTPException) as error:
        scan_dast(DastScanRequest(target_url='https://staging.example.com', mode='active', confirm_authorized=False))
    assert error.value.status_code == 400

def test_active_dast_is_disabled_by_operator_by_default(monkeypatch):
    monkeypatch.setenv('DAST_ACTIVE_ENABLED', 'false')
    with pytest.raises(HTTPException) as error:
        scan_dast(DastScanRequest(target_url='https://staging.example.com', mode='active', confirm_authorized=True))
    assert error.value.status_code == 403

def test_private_dast_targets_require_explicit_opt_in(configured_settings, monkeypatch):
    from app.scanners import validate_dast_target
    cfg = configured_settings
    cfg.update_settings({"dast_allowed_hosts": ["10.20.30.40"]})
    with pytest.raises(ValueError, match="Private-network targets are blocked"):
        validate_dast_target("https://10.20.30.40")
    cfg.update_settings({"dast_allow_private_targets": True})
    assert validate_dast_target("https://10.20.30.40") == "https://10.20.30.40"

def test_loopback_is_blocked_even_with_private_opt_in(configured_settings):
    from app.scanners import validate_dast_target
    cfg = configured_settings
    cfg.update_settings({"dast_allowed_hosts": ["127.0.0.1"], "dast_allow_private_targets": True})
    with pytest.raises(ValueError, match="Loopback"):
        validate_dast_target("http://127.0.0.1")


def test_zap_scope_regex_matches_only_exact_target_host_and_port():
    import re
    from app.scanners import _dast_scope_regex

    pattern = _dast_scope_regex("https://staging.example.com")
    assert re.match(pattern, "https://staging.example.com")
    assert re.match(pattern, "https://staging.example.com/login")
    assert not re.match(pattern, "https://evil.staging.example.com")
    assert not re.match(pattern, "https://staging.example.com.evil.test")

    custom_port = _dast_scope_regex("https://staging.example.com:8443")
    assert re.match(custom_port, "https://staging.example.com:8443")
    assert not re.match(custom_port, "https://staging.example.com")


def test_dast_request_supports_optional_ajax_spider():
    request = DastScanRequest(target_url="https://staging.example.com")
    assert request.ajax_spider is False
    enabled = DastScanRequest(target_url="https://staging.example.com", ajax_spider=True)
    assert enabled.ajax_spider is True


def test_dast_active_timeout_is_configurable_and_bounded(monkeypatch):
    from app.scanners import _dast_active_timeout_seconds

    monkeypatch.setenv("DAST_ACTIVE_TIMEOUT_SECONDS", "7200")
    assert _dast_active_timeout_seconds() == 7200
    monkeypatch.setenv("DAST_ACTIVE_TIMEOUT_SECONDS", "10")
    assert _dast_active_timeout_seconds() == 300
    monkeypatch.setenv("DAST_ACTIVE_TIMEOUT_SECONDS", "99999")
    assert _dast_active_timeout_seconds() == 14400


def test_dast_active_timeout_rejects_non_integer_configuration(monkeypatch):
    from app.scanners import _dast_active_timeout_seconds

    monkeypatch.setenv("DAST_ACTIVE_TIMEOUT_SECONDS", "unlimited")
    with pytest.raises(ValueError, match="must be an integer"):
        _dast_active_timeout_seconds()
