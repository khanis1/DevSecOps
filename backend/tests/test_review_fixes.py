from pathlib import Path

import pytest

import app.scanners as scanners
from app import storage


def test_token_is_required_again_when_gitlab_url_changes(configured_settings):
    item = configured_settings.add_gitlab_credential(
        {"name": "p", "url": "https://gitlab.example.com", "token": "glpat-test"})["credential"]
    with pytest.raises(ValueError, match="token again"):
        configured_settings.update_gitlab_credential(item["id"], {"url": "https://other.example.com"})
    assert configured_settings.gitlab_credentials_for_host("gitlab.example.com")[1] == "glpat-test"


@pytest.mark.parametrize("url", ["https://127.0.0.1", "https://169.254.169.254", "https://localhost"])
def test_loopback_and_metadata_addresses_are_blocked(configured_settings, url):
    with pytest.raises(ValueError, match="blocked"):
        configured_settings.add_gitlab_credential({"name": "x", "url": url, "token": "t"})


def _fake_ruff(seen):
    def run(root):
        seen.append(sorted(p.name for p in root.iterdir()))
        finding = scanners._finding("ruff", "CODE_QUALITY", "unused import", "F401",
                                    file_path=str(root / "app.py"), line=len((root / "app.py").read_text().splitlines()),
                                    rule_id="F401")
        return scanners.ScanResult("ruff", "completed", 0, [finding])
    return run


def test_ids_survive_new_paths_and_moved_lines_and_ignore_files_are_not_applied(tmp_path, monkeypatch):
    seen, ids = [], []
    monkeypatch.setattr(scanners, "run_ruff", _fake_ruff(seen))
    for name, source in [("one", "import os\n"), ("two", "\n\nimport os\n")]:
        repo = tmp_path / name
        repo.mkdir()
        (repo / "app.py").write_text(source)
        (repo / "ruff.toml").write_text('exclude=["*.py"]\n')
        results = scanners.run_repository_scans(repo, ["ruff"])
        assert results[0].findings[0].file_path == "app.py"
        assert results[-1].findings[0].file_path == "ruff.toml"
        assert (repo / "ruff.toml").exists()  # the original is never modified
        ids.append(results[0].findings[0].id)
    assert ids[0] == ids[1]
    assert seen == [["app.py"], ["app.py"]]


def test_radon_skips_unparsable_files(tmp_path, monkeypatch):
    responses = iter([({"bad.py": {"error": "invalid syntax"}}, "", 0), ({"bad.py": {"error": "x"}}, "", 0)])
    monkeypatch.setattr(scanners, "_run_json", lambda *a, **k: next(responses))
    result = scanners.run_radon(tmp_path)
    assert result.status == "partial" and "bad.py" in result.error


def test_scanners_do_not_inherit_platform_secrets(monkeypatch):
    monkeypatch.setenv("SETTINGS_ENCRYPTION_KEY", "k")
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    env = scanners._scanner_env()
    assert "SETTINGS_ENCRYPTION_KEY" not in env and "GITHUB_TOKEN" not in env and "PATH" in env


def test_fixed_findings_resolve_only_after_a_completed_scan(configured_settings, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", configured_settings.DB_PATH)
    finding = {"id": "abc", "title": "t"}

    def scan(status, findings, branch="main"):
        storage.save_scan("p", branch, status, [{"scanner": "s", "status": status, "findings": findings}])
        return storage.list_findings()[0]["status"]

    assert scan("completed", [finding]) == "Open"
    assert scan("failed", []) == "Open"
    assert scan("completed", [], branch="dev") == "Open"
    assert scan("completed", []) == "Resolved"
    assert scan("completed", [finding]) == "Open"
