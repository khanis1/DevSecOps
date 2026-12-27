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
