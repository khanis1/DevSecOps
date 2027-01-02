from pathlib import Path
import app.scanners as scanners

def test_semgrep_json_normalization(tmp_path, monkeypatch):
    payload = {'results':[{'check_id':'python.lang.security.audit.sql-injection','path':'src/db.py','start':{'line':22},'extra':{'message':'Possible SQL injection','severity':'ERROR','lines':'query(user_input)'}}]}
    monkeypatch.setattr(scanners, '_run_json', lambda *a, **k: (payload, '', 1.25))
    result = scanners.run_semgrep(tmp_path)
    assert result.status == 'completed'
    assert len(result.findings) == 1
    assert result.findings[0].category == 'SAST'
    assert result.findings[0].line == 22

def test_trivy_json_normalization_and_sbom(tmp_path, monkeypatch):
    payload = {'Results':[{'Target':'requirements.txt','Vulnerabilities':[{'VulnerabilityID':'CVE-2025-1234','PkgName':'demo','InstalledVersion':'1.0','FixedVersion':'1.2','Severity':'HIGH','Title':'Demo vulnerability'}]}]}
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}
    responses = iter([(payload, '', 2.0), (sbom, '', 0.4)])
    monkeypatch.setattr(scanners, '_run_json', lambda *a, **k: next(responses))
    result = scanners.run_trivy(tmp_path)
    assert result.status == 'completed'
    assert result.findings[0].cve == 'CVE-2025-1234'
    assert result.findings[0].fixed_version == '1.2'
    assert result.artifacts["sbom_cyclonedx"]["bomFormat"] == "CycloneDX"

def test_gitleaks_normalization_does_not_store_secret(tmp_path, monkeypatch):
    payload = [{'RuleID':'generic-api-key','Description':'Generic API Key','File':'config.env','StartLine':4,'Secret':'very-secret-token','Match':'TOKEN=very-secret-token'}]
    monkeypatch.setattr(scanners, '_run_json', lambda *a, **k: (payload, '', 1.0))
    result = scanners.run_gitleaks(tmp_path)
    assert result.status == 'completed'
    assert 'very-secret-token' not in str(result.findings[0].to_dict())


def test_scanner_invalid_json_is_not_treated_as_clean(tmp_path, monkeypatch):
    import subprocess
    import pytest

    monkeypatch.setattr(scanners.shutil, "which", lambda _name: "/usr/bin/fake-scanner")
    monkeypatch.setattr(
        scanners.subprocess,
        "run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, "not-json", ""),
    )
    with pytest.raises(RuntimeError, match="valid JSON"):
        scanners._run_json("FakeScanner", ["fake-scanner", "--json"], tmp_path)


def test_scanner_unexpected_exit_code_is_failure_even_with_report(tmp_path, monkeypatch):
    import subprocess
    import pytest

    monkeypatch.setattr(scanners.shutil, "which", lambda _name: "/usr/bin/fake-scanner")
    def fake_run(command, **kwargs):
        report = next(arg for arg in command if arg.endswith("report.json"))
        Path(report).write_text('{"findings":[]}', encoding="utf-8")
        return subprocess.CompletedProcess(command, 2, "", "scanner crashed")
    monkeypatch.setattr(scanners.subprocess, "run", fake_run)
    with pytest.raises(RuntimeError, match="exited with code 2"):
        scanners._run_json(
            "FakeScanner", ["fake-scanner", "--output", "{report}"], tmp_path
        )


def test_bandit_json_normalization(tmp_path, monkeypatch):
    payload = {"results": [{
        "issue_text": "Use of insecure MD5 hash",
        "issue_severity": "HIGH",
        "issue_confidence": "HIGH",
        "test_id": "B324",
        "filename": "src/crypto.py",
        "line_number": 42,
        "more_info": "https://bandit.readthedocs.io/",
        "code": "hashlib.md5(value)",
    }]}
    monkeypatch.setattr(scanners, "_run_json", lambda *a, **k: (payload, "", 0.8))
    result = scanners.run_bandit(tmp_path)
    assert result.status == "completed"
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.scanner == "bandit"
    assert finding.category == "SAST"
    assert finding.severity == "HIGH"
    assert finding.rule_id == "B324"
    assert finding.file_path == "src/crypto.py"
    assert finding.line == 42
    assert "bandit" in str(finding.to_dict()).lower()


def test_semgrep_keeps_successful_rule_packs_when_one_registry_pack_fails(tmp_path, monkeypatch):
    monkeypatch.setenv("SEMGREP_CONFIGS", "p/default,p/security-audit,p/owasp-top-ten")
    calls = []

    def fake_run(scanner, command, cwd, timeout=600):
        configs = [command[index + 1] for index, value in enumerate(command[:-1]) if value == "--config"]
        calls.append(configs)
        if len(calls) == 1:
            raise RuntimeError("one registry pack could not be resolved")
        config = configs[0]
        return {"results": [{
            "check_id": config + ".sample-rule",
            "path": "src/app.py",
            "start": {"line": len(calls)},
            "extra": {"message": "Security rule matched", "severity": "WARNING"},
        }]}, "", 0.5

    monkeypatch.setattr(scanners, "_run_json", fake_run)
    result = scanners.run_semgrep(tmp_path)
    assert result.status == "completed"
    assert len(result.findings) == 3
    assert {finding.rule_id for finding in result.findings} == {
        "p/default.sample-rule", "p/security-audit.sample-rule", "p/owasp-top-ten.sample-rule"
    }
    assert len(calls) == 4
