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
                "VALUES ('rls-tenant-a', 'repo', 'rls-smoke-repository', '{}'::jsonb, now(), now())"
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
                "SELECT 'rls-tenant-a', 'aaaaaaaaaaaaaaaaaaaa', id, 'cve:CVE-2026-11111', "
                "'[1,2]'::jsonb, '[\"semgrep\",\"trivy\"]'::jsonb, 95, 'Smoke correlation', "
                "'open', true, now(), now(), now() FROM assets WHERE identifier='rls-smoke-repository'"
            )
        conn.commit()
        with conn.cursor() as cur:
            cur.execute("SELECT set_config('sentinel.tenant_id', 'rls-tenant-b', true)")
            cur.execute("SELECT count(*) FROM assets WHERE identifier='rls-smoke-repository'")
            assert cur.fetchone()[0] == 0, "RLS exposed tenant-a asset to tenant-b"
            cur.execute("SELECT count(*) FROM tenant_integration_settings WHERE tenant_id='rls-tenant-a'")
            assert cur.fetchone()[0] == 0, "RLS exposed tenant-a integration settings to tenant-b"
            cur.execute("SELECT count(*) FROM finding_correlations WHERE tenant_id='rls-tenant-a'")
            assert cur.fetchone()[0] == 0, "RLS exposed tenant-a correlation groups to tenant-b"
            cur.execute("SELECT set_config('sentinel.tenant_id', 'rls-tenant-a', true)")
            cur.execute("SELECT count(*) FROM assets WHERE identifier='rls-smoke-repository'")
            assert cur.fetchone()[0] == 1, "RLS hid tenant-a asset from its owner"
            cur.execute("SELECT payload FROM tenant_integration_settings WHERE tenant_id='rls-tenant-a'")
            assert cur.fetchone()[0] == b"encrypted-tenant-a-settings", (
                "RLS hid tenant-a settings from its owner"
            )
            cur.execute("SELECT count(*) FROM finding_correlations WHERE correlation_id='aaaaaaaaaaaaaaaaaaaa'")
            assert cur.fetchone()[0] == 1, "RLS hid tenant-a correlation group from its owner"
            cur.execute("DELETE FROM finding_correlations WHERE correlation_id='aaaaaaaaaaaaaaaaaaaa'")
            cur.execute("DELETE FROM tenant_integration_settings WHERE tenant_id='rls-tenant-a'")
            cur.execute("DELETE FROM assets WHERE identifier='rls-smoke-repository'")
        conn.commit()


if __name__ == "__main__":
    main()
