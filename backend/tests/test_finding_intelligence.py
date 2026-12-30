from app.correlation import build_finding_intelligence


def test_correlates_same_cve_across_scanners_and_scores_context():
    assets = [{"id": 1, "type": "host", "identifier": "api.example.test",
               "environment": "production", "tags": {"internet_facing": True}}]
    findings = [
        {"id": 10, "asset_id": 1, "scanner": "trivy", "title": "CVE-2025-12345",
         "severity": "HIGH", "status": "open", "raw_evidence": {"cve": "CVE-2025-12345"}},
        {"id": 11, "asset_id": 1, "scanner": "grype", "title": "Vulnerability found",
         "severity": "CRITICAL", "status": "open", "raw_evidence": {"vulnerability_id": "CVE-2025-12345", "known_exploited": True}},
    ]
    result = build_finding_intelligence(assets, findings)
    assert result["summary"]["correlation_groups"] == 1
    group = result["correlations"][0]
    assert group["scanners"] == ["grype", "trivy"]
    assert group["finding_ids"] == [10, 11]
    assert result["findings"][0]["risk_score"] == 100
    assert result["summary"]["candidate_attack_paths"] == 1
    assert result["attack_paths"][0]["confidence"] == "candidate"


def test_does_not_correlate_across_assets_or_single_scanner_duplicates():
    assets = [{"id": 1, "type": "repo", "identifier": "a", "environment": "dev", "tags": {}},
              {"id": 2, "type": "repo", "identifier": "b", "environment": "dev", "tags": {}}]
    findings = [
        {"id": 1, "asset_id": 1, "scanner": "semgrep", "title": "CVE-2025-99999", "severity": "LOW", "status": "open", "raw_evidence": {}},
        {"id": 2, "asset_id": 1, "scanner": "semgrep", "title": "CVE-2025-99999", "severity": "LOW", "status": "open", "raw_evidence": {}},
        {"id": 3, "asset_id": 2, "scanner": "trivy", "title": "CVE-2025-99999", "severity": "LOW", "status": "open", "raw_evidence": {}},
    ]
    result = build_finding_intelligence(assets, findings)
    assert result["correlations"] == []
    assert result["attack_paths"] == []


def test_scores_business_criticality_and_sensitive_data_context():
    assets = [{
        "id": 7, "type": "repo", "identifier": "billing-api",
        "environment": "staging",
        "tags": {"critical_service": True, "contains_sensitive_data": True},
    }]
    findings = [{
        "id": 70, "asset_id": 7, "scanner": "semgrep",
        "title": "Insecure authorization check", "severity": "MEDIUM",
        "status": "open", "raw_evidence": {},
    }]
    result = build_finding_intelligence(assets, findings)
    assert result["findings"][0]["risk_score"] == 72
    assert "business-critical service" in result["findings"][0]["risk_factors"]
    assert "sensitive-data asset" in result["findings"][0]["risk_factors"]
