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
