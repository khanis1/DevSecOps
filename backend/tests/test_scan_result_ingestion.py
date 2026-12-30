from app import main, storage


def test_scan_output_is_ingested_into_normalized_inventory(configured_settings, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", configured_settings.DB_PATH)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    results = [{
        "scanner": "trivy",
        "status": "completed",
        "findings": [{
            "id": "stable-trivy-id",
            "scanner": "trivy",
            "category": "SCA",
            "severity": "HIGH",
            "title": "Example vulnerable dependency",
            "description": "A dependency has a known CVE.",
            "rule_id": "CVE-2026-12345",
            "cve": "CVE-2026-12345",
            "package": "example-package",
            "installed_version": "1.0.0",
            "fixed_version": "1.0.1",
            "references": ["https://example.invalid/advisory"],
        }],
    }]

    count = main._ingest_normalized_findings("https://gitlab.example/acme/app", results)
    assert count == 1
    assets = storage.list_assets()
    findings = storage.list_normalized_findings()
    assert len(assets) == 1
    assert assets[0]["identifier"] == "https://gitlab.example/acme/app"
    assert len(findings) == 1
    assert findings[0]["scanner"] == "trivy"
    assert findings[0]["package"] == "example-package"
    assert findings[0]["raw_evidence"]["cve"] == "CVE-2026-12345"
    assert findings[0]["raw_evidence"]["id"] == "stable-trivy-id"
    metadata = storage.update_asset_metadata(assets[0]["id"], {
        "environment": "production",
        "tags": {"internet_facing": True, "critical_service": True},
        "owner_team": "AppSec",
    })
    assert metadata["environment"] == "production"

    # Re-ingestion refreshes scanner-owned evidence without creating duplicates.
    results[0]["findings"][0]["severity"] = "MEDIUM"
    results[0]["findings"][0]["description"] = "Updated advisory description."
    assert main._ingest_normalized_findings("https://gitlab.example/acme/app", results) == 1
    refreshed = storage.list_normalized_findings()
    assert len(refreshed) == 1
    assert refreshed[0]["severity"] == "MEDIUM"
    assert refreshed[0]["description"] == "Updated advisory description."
    refreshed_asset = storage.list_assets()[0]
    assert refreshed_asset["environment"] == "production"
    assert refreshed_asset["tags"]["internet_facing"] is True
    assert refreshed_asset["owner_team"] == "AppSec"

    # Legacy analyst triage state is reflected in the normalized risk inventory.
    storage.update_finding_state(
        "https://gitlab.example/acme/app", "stable-trivy-id",
        "Resolved", "AppSec", "Patch deployed.", None,
    )
    triaged = storage.list_normalized_findings()
    assert triaged[0]["status"] == "resolved"
    assert triaged[0]["owner"] == "AppSec"
    assert triaged[0]["analyst_note"] == "Patch deployed."
