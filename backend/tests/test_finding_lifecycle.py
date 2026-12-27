import json
from app import storage


def test_finding_triage_state_roundtrip(configured_settings, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", configured_settings.DB_PATH)
    scan_id = storage.save_scan(
        "sample/repository",
        "abc123",
        "completed",
        [{"scanner": "semgrep", "findings": [
            {"id": "finding-123", "title": "SQL injection", "severity": "HIGH",
             "scanner": "semgrep", "category": "SAST", "file_path": "app/db.py"}
        ]}],
    )
    assert scan_id > 0
    items = storage.list_findings()
    assert len(items) == 1
    assert items[0]["status"] == "Open"

    state = storage.update_finding_state(
        "sample/repository", "finding-123", "Risk Accepted",
        "security-owner", "Mitigating control in place.", "2027-06-30",
    )
    assert state["status"] == "Risk Accepted"
    refreshed = storage.list_findings()
    assert refreshed[0]["assignee"] == "security-owner"
    assert refreshed[0]["risk_acceptance_until"] == "2027-06-30"
    assert refreshed[0]["triage_note"] == "Mitigating control in place."


def test_status_change_preserves_existing_owner_and_note(configured_settings, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", configured_settings.DB_PATH)
    storage.save_scan("sample/repository", "abc123", "completed", [
        {"scanner": "semgrep", "findings": [
            {"id": "finding-456", "title": "Unsafe eval", "severity": "HIGH",
             "scanner": "semgrep", "category": "SAST"}
        ]}
    ])
    storage.update_finding_state(
        "sample/repository", "finding-456", "Risk Accepted",
        "security-owner", "Temporary exception with mitigation.", "2027-06-30",
    )
    updated = storage.update_finding_state(
        "sample/repository", "finding-456", "Resolved", None, None, None,
    )
    assert updated["status"] == "Resolved"
    assert updated["assignee"] == "security-owner"
    assert updated["note"] == "Temporary exception with mitigation."
    assert updated["risk_acceptance_until"] is None
