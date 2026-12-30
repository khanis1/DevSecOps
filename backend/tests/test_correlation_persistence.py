from app import storage
from app.db import set_tenant, reset_tenant


def test_correlation_groups_keep_analyst_state_and_are_tenant_scoped(tmp_path, monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "correlations.db")
    tenant_a = set_tenant("tenant-a")
    try:
        asset = storage.create_asset("repo", "https://gitlab.example/acme/app")
        group = {
            "correlation_id": "0123456789abcdefabcd",
            "asset_id": asset["id"],
            "correlation_key": "cve:CVE-2026-12345",
            "finding_ids": [11, 12],
            "scanners": ["semgrep", "trivy"],
            "max_risk_score": 95,
            "title": "Shared CVE",
        }
        storage.persist_finding_correlations([group])
        updated = storage.update_finding_correlation(
            group["correlation_id"], "confirmed", "AppSec", "Validated across scanners."
        )
        assert updated["status"] == "confirmed"
    finally:
        reset_tenant(tenant_a)

    tenant_b = set_tenant("tenant-b")
    try:
        assert storage.update_finding_correlation(
            group["correlation_id"], "false_positive", "Other", "Not this tenant."
        ) is None
        assert storage.update_asset_metadata(asset["id"], {
            "environment": "production", "tags": {"internet_facing": True}
        }) is None
        assert storage.persist_finding_correlations([]) == {}
    finally:
        reset_tenant(tenant_b)

    tenant_a = set_tenant("tenant-a")
    try:
        state = storage.persist_finding_correlations([group])[group["correlation_id"]]
        assert state["status"] == "confirmed"
        assert state["assignee"] == "AppSec"
        assert state["note"] == "Validated across scanners."
        assert state["active"] is True
        assert storage.persist_finding_correlations([])[group["correlation_id"]]["active"] is False
    finally:
        reset_tenant(tenant_a)
