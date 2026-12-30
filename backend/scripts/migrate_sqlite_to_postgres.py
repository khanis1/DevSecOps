"""One-time import of the legacy SQLite scan/job/triage data into PostgreSQL.

Run after `alembic upgrade head` and before switching the API to PostgreSQL.
The original SQLite file is read-only and is never modified.
"""
from __future__ import annotations
import json
import os
import sqlite3
from pathlib import Path
from sqlalchemy import create_engine, text

SOURCE = Path(os.getenv("LEGACY_SQLITE_PATH", "/data/devsecops.db"))
TARGET = os.environ["DATABASE_URL"]
TENANT = os.getenv("MIGRATION_TENANT_ID", "default")


def main():
    if not SOURCE.is_file():
        raise SystemExit(f"Legacy SQLite database not found: {SOURCE}")
    source = sqlite3.connect(f"file:{SOURCE}?mode=ro", uri=True)
    source.row_factory = sqlite3.Row
    engine = create_engine(TARGET, pool_pre_ping=True)
    with engine.begin() as dest:
        dest.execute(text("SELECT set_config('sentinel.tenant_id', :tenant, true)"), {"tenant": TENANT})
        for row in source.execute("SELECT * FROM scans ORDER BY id"):
            dest.execute(text("""
                INSERT INTO scans(id, tenant_id, project, revision, created_at, status, results)
                VALUES (:id, :tenant, :project, :revision, :created, :status, CAST(:results AS jsonb))
                ON CONFLICT (id) DO NOTHING
            """), {"id": row["id"], "tenant": TENANT, "project": row["project"],
                   "revision": row["revision"], "created": row["created_at"],
                   "status": row["status"], "results": row["results_json"]})
        for row in source.execute("SELECT * FROM scan_jobs ORDER BY id"):
            status = {"completed": "succeeded", "interrupted": "failed", "rejected": "failed"}.get(row["status"], row["status"])
            dest.execute(text("""
                INSERT INTO scan_jobs(id, tenant_id, kind, project, status, request, created_at, updated_at, scan_id, error)
                VALUES (:id, :tenant, :kind, :project, :status, CAST(:request AS jsonb), :created, :updated, :scan_id, :error)
                ON CONFLICT (id) DO NOTHING
            """), {"id": row["id"], "tenant": TENANT, "kind": row["kind"], "project": row["project"],
                   "status": status, "request": row["request_json"], "created": row["created_at"],
                   "updated": row["updated_at"], "scan_id": row["scan_id"], "error": row["error"]})
        for row in source.execute("SELECT * FROM finding_states"):
            dest.execute(text("""
                INSERT INTO finding_states(tenant_id, project, finding_id, status, assignee, note, risk_acceptance_until, updated_at)
                VALUES (:tenant, :project, :finding_id, :status, :assignee, :note, :expiry, :updated)
                ON CONFLICT (tenant_id, project, finding_id) DO NOTHING
            """), {"tenant": TENANT, "project": row["project"], "finding_id": row["finding_id"],
                   "status": row["status"], "assignee": row["assignee"], "note": row["note"],
                   "expiry": row["risk_acceptance_until"], "updated": row["updated_at"]})
        for table in ("scans", "scan_jobs"):
            dest.execute(text(f"SELECT setval(pg_get_serial_sequence('{table}', 'id'), "
                              f"GREATEST(COALESCE((SELECT MAX(id) FROM {table}), 1), 1), true)"))
    source.close()
    engine.dispose()
    print(f"Imported legacy scan/job/triage data into tenant '{TENANT}' from {SOURCE}")


if __name__ == "__main__":
    main()
