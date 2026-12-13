from scanner_engine import SecurityFinding, _validate_repository_url, compare_scans, scan_directory
import pytest

def test_scan_detects_and_redacts_api_key(tmp_path):
    (tmp_path / "settings.py").write_text('API_KEY = "abcdefghijklmnop1234"\n')
    findings = scan_directory(tmp_path)
    assert len(findings) == 1
    assert findings[0].file_path == "settings.py"
    assert findings[0].line_number == 1
    assert "abcdefghijklmnop1234" not in findings[0].match_value
    assert findings[0].fingerprint

def test_scan_detects_multiple_findings_in_one_file(tmp_path):
    (tmp_path / "config.env").write_text('API_KEY=abcdefghijklmnop1234\npassword="supersecretpassword"\n')
    findings = scan_directory(tmp_path)
    assert len(findings) == 2
    assert {item.severity for item in findings} == {"HIGH"}

def test_scan_ignores_placeholders_and_git_directory(tmp_path):
    (tmp_path / "config.py").write_text('API_KEY="your_api_key"\n')
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text('password="supersecretpassword"')
    assert scan_directory(tmp_path) == []

def test_scan_skips_binary_and_oversized_files(tmp_path):
    (tmp_path / "binary.bin").write_bytes(b"\x00API_KEY=abcdefghijklmnop1234")
    (tmp_path / "large.txt").write_text('API_KEY="abcdefghijklmnop1234"')
    assert scan_directory(tmp_path, max_file_bytes=10) == []

def test_scan_rejects_missing_directory(tmp_path):
    with pytest.raises(ValueError):
        scan_directory(tmp_path / "missing")

def test_compare_scans_handles_multiple_findings_and_resolution():
    current = SecurityFinding("app.py", "Secrets", "HIGH", "secret", "abcd****wxyz", "now", "fp-1", 3)
    previous = [{"fingerprint": "fp-1", "file_path": "app.py"}, {"fingerprint": "fp-2", "file_path": "other.py"}]
    result = compare_scans([current], previous)
    assert [item.fingerprint for item in result["unchanged"]] == ["fp-1"]
    assert result["new"] == []
    assert result["resolved"][0]["fingerprint"] == "fp-2"

def test_fingerprint_changes_when_secret_changes(tmp_path):
    file = tmp_path / "settings.py"
    file.write_text('API_KEY="abcdefghijklmnop1234"')
    first = scan_directory(tmp_path)[0].fingerprint
    file.write_text('API_KEY="zzzzzzzzzzzzzzzz5678"')
    second = scan_directory(tmp_path)[0].fingerprint
    assert first != second

def test_repository_url_allowlist_and_credential_rejection():
    assert _validate_repository_url("https://github.com/example/project.git")
    assert _validate_repository_url("git@github.com:example/project.git")
    with pytest.raises(ValueError):
        _validate_repository_url("https://user:token@github.com/example/project.git")
    with pytest.raises(ValueError):
        _validate_repository_url("https://127.0.0.1/private/repo.git")

def test_symlink_is_not_followed(tmp_path):
    outside = tmp_path.parent / "outside-secret.txt"
    outside.write_text('password="supersecretpassword"')
    (tmp_path / "linked.txt").symlink_to(outside)
    assert scan_directory(tmp_path) == []
