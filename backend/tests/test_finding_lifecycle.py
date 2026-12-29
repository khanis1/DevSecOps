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
        "security-owner", "Mitigating control in place.", "2027-06-30", "abc123",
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
        "security-owner", "Temporary exception with mitigation.", "2027-06-30", "abc123",
    )
    updated = storage.update_finding_state(
        "sample/repository", "finding-456", "Resolved", None, None, None, "abc123",
    )
    assert updated["status"] == "Resolved"
    assert updated["assignee"] == "security-owner"
    assert updated["note"] == "Temporary exception with mitigation."
    assert updated["risk_acceptance_until"] is None


def test_finding_triage_isolated_by_branch(configured_settings, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", configured_settings.DB_PATH)
    for revision in ("main", "develop"):
        storage.save_scan("sample/repository", revision, "completed", [{
            "scanner": "semgrep", "status": "completed", "findings": [{
                "id": "same-finding", "title": "SQL injection", "severity": "HIGH",
                "scanner": "semgrep", "category": "SAST"
            }]
        }])
    storage.update_finding_state(
        "sample/repository", "same-finding", "Resolved", "main-owner", "Fixed on main.", None, "main"
    )
    items = {(item["revision"]): item for item in storage.list_findings()}
    assert items["main"]["status"] == "Resolved"
    assert items["main"]["assignee"] == "main-owner"
    assert items["develop"]["status"] == "Open"
    assert items["develop"]["assignee"] is None


def test_legacy_project_wide_triage_migrates_to_default_revision(tmp_path, monkeypatch):
    import sqlite3
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "legacy.db")
    with sqlite3.connect(storage.DB_PATH) as db:
        db.execute("""CREATE TABLE finding_states(
            project TEXT NOT NULL, finding_id TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'Open',
            assignee TEXT, note TEXT, risk_acceptance_until TEXT, updated_at TEXT NOT NULL,
            PRIMARY KEY(project,finding_id))""")
        db.execute("INSERT INTO finding_states VALUES(?,?,?,?,?,?,?)",
                   ("sample/repository", "legacy-id", "Resolved", "owner", "old note", None, "2026-01-01"))
    storage.initialize()
    state = storage.update_finding_state(
        "sample/repository", "legacy-id", "Resolved", None, None, None, ""
    )
    assert state["revision"] == ""
    assert state["assignee"] == "owner"
    assert state["note"] == "old note"
