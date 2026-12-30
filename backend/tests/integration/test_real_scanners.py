"""Opt-in integration tests against installed scanner CLIs.

These tests use a disposable, deliberately vulnerable fixture repository and
synthetic credentials only. They never scan a remote target or use real secrets.
"""
import shutil

import pytest

from app.scanners import run_repository_scans


pytestmark = pytest.mark.integration


@pytest.fixture
def crafted_repository(tmp_path):
    root = tmp_path / "fixture"
    root.mkdir()
    (root / "unsafe.py").write_text(
        'import subprocess\\n'
        'def execute(user_input):\\n'
        '    return subprocess.run(user_input, shell=True)\\n'
        'def evaluate(user_input):\\n'
        '    return eval(user_input)\\n',
        encoding="utf-8",
    )
    # Synthetically shaped GitHub token; this value is intentionally fake.
    (root / "secrets.py").write_text(
        'DEMO_GITHUB_TOKEN = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcd"\n',
        encoding="utf-8",
    )
    # Sentinel must remove scanner suppression files before invoking tools.
    (root / ".semgrepignore").write_text("unsafe.py\n", encoding="utf-8")
    (root / ".gitleaksignore").write_text("secrets.py\n", encoding="utf-8")
    return root


@pytest.mark.skipif(not shutil.which("semgrep"), reason="Semgrep CLI is not installed")
def test_real_semgrep_detects_fixture_and_ignores_repository_suppression(crafted_repository):
    results = run_repository_scans(crafted_repository, ["semgrep"])
    semgrep = next(item for item in results if item.scanner == "semgrep")
    assert semgrep.status in {"completed", "partial"}
    assert any(f.rule_id == "sentinel.python.dynamic-eval" for f in semgrep.findings)
    policy = next(item for item in results if item.scanner == "sentinel-policy")
    assert {f.file_path for f in policy.findings} >= {".semgrepignore", ".gitleaksignore"}


@pytest.mark.skipif(not shutil.which("gitleaks"), reason="Gitleaks CLI is not installed")
def test_real_gitleaks_detects_synthetic_secret_despite_repository_suppression(crafted_repository):
    results = run_repository_scans(crafted_repository, ["gitleaks"])
    gitleaks = next(item for item in results if item.scanner == "gitleaks")
    assert gitleaks.status == "completed"
    assert any(f.file_path == "secrets.py" for f in gitleaks.findings)
