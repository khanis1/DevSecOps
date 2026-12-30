from app import storage
from app.db import set_tenant, reset_tenant


def test_scan_records_are_isolated_by_tenant(tmp_path, monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "tenant-isolation.db")
    storage.initialize()

    token = set_tenant("tenant-a")
    try:
        scan_a = storage.save_scan("repo-a", "main", "completed", [])
    finally:
        reset_tenant(token)

    token = set_tenant("tenant-b")
    try:
        assert storage.get_scan(scan_a) is None
        assert storage.list_scans() == []
        scan_b = storage.save_scan("repo-b", "main", "completed", [])
        assert storage.get_scan(scan_b)["project"] == "repo-b"
    finally:
        reset_tenant(token)

    token = set_tenant("tenant-a")
    try:
        assert storage.get_scan(scan_a)["project"] == "repo-a"
        assert storage.get_scan(scan_b) is None
    finally:
        reset_tenant(token)
