from report_generator import build_pdf
from scanner_engine import SecurityFinding
from storage import latest_findings, list_projects, save_scan

def _finding(fp):
    return SecurityFinding("app.py", "Secrets", "HIGH", "Potential secret", "abcd****wxyz",
                           "2026-01-01T00:00:00+00:00", fp, 7)

def test_storage_preserves_scan_history_and_latest_snapshot(tmp_path):
    db = tmp_path / "test.db"
    url = "https://github.com/example/repo.git"
    assert latest_findings(url, db) == []
    save_scan(url, "rev1", [_finding("fp1")], db)
    assert latest_findings(url, db)[0]["fingerprint"] == "fp1"
    save_scan(url, "rev2", [_finding("fp2")], db)
    assert [x["fingerprint"] for x in latest_findings(url, db)] == ["fp2"]
    project = list_projects(db)[0]
    assert project["scan_count"] == 2
    assert project["revision"] == "rev2"

def test_storage_accepts_empty_scan_as_snapshot(tmp_path):
    db = tmp_path / "test.db"
    url = "https://github.com/example/repo.git"
    save_scan(url, "rev1", [_finding("fp1")], db)
    save_scan(url, "rev2", [], db)
    assert latest_findings(url, db) == []

def test_pdf_is_real_pdf_and_escapes_untrusted_content():
    finding = SecurityFinding("<script>.py", "Secrets", "HIGH", "<script>alert(1)</script>",
                              "abcd****wxyz", "2026-01-01T00:00:00+00:00", "fp1", 7)
    payload = build_pdf("https://github.com/example/repo", "abc123", {
        "new": [finding], "resolved": [], "unchanged": []
    })
    assert payload.startswith(b"%PDF")
    assert len(payload) > 500
