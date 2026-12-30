"""PostgreSQL RLS smoke test used by CI after Alembic migration."""
import os
import psycopg


def main():
    dsn = os.environ["DATABASE_URL"].replace("postgresql+psycopg://", "postgresql://")
    with psycopg.connect(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user")
            role = cur.fetchone()
            assert role == (False, False), (
                f"RLS smoke test must use a non-superuser, non-BYPASSRLS role; got {role}"
            )
            cur.execute("SELECT set_config('sentinel.tenant_id', 'rls-tenant-a', true)")
            cur.execute(
                "INSERT INTO assets (tenant_id, type, identifier, tags, first_seen, last_seen) "
                "VALUES ('rls-tenant-a', 'repo', 'rls-smoke-repository', '{}'::jsonb, now(), now()) "
                "RETURNING id"
            )
            asset_id = cur.fetchone()[0]
            cur.execute(
                "INSERT INTO scans (tenant_id, project, revision, created_at, status, results) "
                "VALUES ('rls-tenant-a', 'rls-smoke-repository', 'main', now(), 'completed', '[]'::jsonb)"
            )
            cur.execute(
                "INSERT INTO scan_jobs (tenant_id, kind, project, status, request, created_at, updated_at) "
                "VALUES ('rls-tenant-a', 'repository', 'rls-smoke-repository', 'queued', '{}'::jsonb, now(), now())"
            )
            cur.execute(
                "INSERT INTO findings (tenant_id, asset_id, scanner, title, severity, first_seen, "
                "last_seen, status, raw_evidence, fingerprint) "
                "VALUES ('rls-tenant-a', %s, 'semgrep', 'RLS smoke finding', 'HIGH', now(), now(), "
                "'open', '{}'::jsonb, repeat('a', 64))",
                (asset_id,),
            )
            cur.execute(
                "INSERT INTO finding_states (tenant_id, project, finding_id, status, updated_at) "
                "VALUES ('rls-tenant-a', 'rls-smoke-repository', 'rls-finding-1', 'Open', now())"
            )
            cur.execute(
                "INSERT INTO tenant_integration_settings (tenant_id, payload, updated_at) "
                "VALUES ('rls-tenant-a', %s, now())",
                (b"encrypted-tenant-a-settings",),
            )
            cur.execute(
                "INSERT INTO finding_correlations "
                "(tenant_id, correlation_id, asset_id, correlation_key, finding_ids, scanners, "
                "max_risk_score, title, status, active, first_seen, last_seen, updated_at) "
                "VALUES ('rls-tenant-a', 'aaaaaaaaaaaaaaaaaaaa', %s, 'cve:CVE-2026-11111', "
                "'[1,2]'::jsonb, '[\"semgrep\",\"trivy\"]'::jsonb, 95, 'Smoke correlation', "
                "'open', true, now(), now(), now())",
                (asset_id,),
            )
        conn.commit()

        tables = {
            "assets": "identifier='rls-smoke-repository'",
            "scans": "project='rls-smoke-repository'",
            "scan_jobs": "project='rls-smoke-repository'",
            "findings": "fingerprint=repeat('a', 64)",
            "finding_states": "project='rls-smoke-repository'",
            "tenant_integration_settings": "tenant_id='rls-tenant-a'",
            "finding_correlations": "correlation_id='aaaaaaaaaaaaaaaaaaaa'",
        }
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('sentinel.tenant_id', 'rls-tenant-b', true)")
            for table, predicate in tables.items():
                cur.execute(f"SELECT count(*) FROM {table} WHERE {predicate}")
                assert cur.fetchone()[0] == 0, f"RLS exposed tenant-a row in {table} to tenant-b"

            cur.execute("SELECT set_config('sentinel.tenant_id', 'rls-tenant-a', true)")
            for table, predicate in tables.items():
                cur.execute(f"SELECT count(*) FROM {table} WHERE {predicate}")
                assert cur.fetchone()[0] == 1, f"RLS hid tenant-a row in {table} from its owner"
            cur.execute("DELETE FROM finding_correlations WHERE correlation_id='aaaaaaaaaaaaaaaaaaaa'")
            cur.execute("DELETE FROM tenant_integration_settings WHERE tenant_id='rls-tenant-a'")
            cur.execute("DELETE FROM finding_states WHERE project='rls-smoke-repository'")
            cur.execute("DELETE FROM findings WHERE fingerprint=repeat('a', 64)")
            cur.execute("DELETE FROM scan_jobs WHERE project='rls-smoke-repository'")
            cur.execute("DELETE FROM scans WHERE project='rls-smoke-repository'")
            cur.execute("DELETE FROM assets WHERE identifier='rls-smoke-repository'")
        conn.commit()


    # Exercise the application's own SQLAlchemy storage session factory.
    # create_job() commits and refreshes the row, which starts a second
    # transaction; tenant context must be re-applied for that RLS-protected read.
    from app import storage
    from app.db import set_tenant, reset_tenant

    tenant_token = set_tenant("rls-tenant-a")
    try:
        job_id = storage.create_job(
            "repository", "rls-storage-session-regression", {"branch": "main"}
        )
        created = storage.get_job(job_id)
        assert created is not None and created["status"] == "queued", (
            "Storage could not read back its newly-created job under PostgreSQL RLS"
        )

        other_tenant_token = set_tenant("rls-tenant-b")
        try:
            assert storage.get_job(job_id) is None, (
                "Storage exposed a tenant-a job to tenant-b"
            )
        finally:
            reset_tenant(other_tenant_token)
    finally:
        reset_tenant(tenant_token)

    with psycopg.connect(dsn) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('sentinel.tenant_id', 'rls-tenant-a', true)")
            cur.execute(
                "DELETE FROM scan_jobs WHERE project='rls-storage-session-regression'"
            )
        conn.commit()


if __name__ == "__main__":
    main()
