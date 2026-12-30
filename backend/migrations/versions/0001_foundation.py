"""Initial tenant-aware Sentinel schema."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
revision = "0001_foundation"
down_revision = None
branch_labels = None
depends_on = None
def upgrade():
    op.create_table("scans", sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.String(64), nullable=False, server_default="default"),
        sa.Column("project", sa.String(2048), nullable=False), sa.Column("revision", sa.String(200)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("status", sa.String(24), nullable=False),
        sa.Column("results", postgresql.JSONB(), nullable=False))
    op.create_index("ix_scans_tenant_id", "scans", ["tenant_id"])
    op.create_table("scan_jobs", sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.String(64), nullable=False, server_default="default"),
        sa.Column("kind", sa.String(32), nullable=False), sa.Column("project", sa.String(2048), nullable=False),
        sa.Column("status", sa.String(24), nullable=False), sa.Column("request", postgresql.JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False), sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("scan_id", sa.Integer(), sa.ForeignKey("scans.id")), sa.Column("error", sa.Text()), sa.Column("task_id", sa.String(128), unique=True))
    op.create_index("ix_scan_jobs_tenant_id", "scan_jobs", ["tenant_id"])
    op.create_table("assets", sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.String(64), nullable=False, server_default="default"), sa.Column("type", sa.String(32), nullable=False),
        sa.Column("identifier", sa.String(2048), nullable=False), sa.Column("owner_team", sa.String(200)),
        sa.Column("environment", sa.String(100)), sa.Column("tags", postgresql.JSONB(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False), sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "type", "identifier", name="uq_asset_tenant_identifier"))
    op.create_index("ix_assets_tenant_id", "assets", ["tenant_id"])
    op.create_table("findings", sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.String(64), nullable=False, server_default="default"),
        sa.Column("asset_id", sa.Integer(), sa.ForeignKey("assets.id"), nullable=False),
        sa.Column("scanner", sa.String(64), nullable=False), sa.Column("rule_id", sa.String(512)),
        sa.Column("title", sa.String(1000), nullable=False), sa.Column("description", sa.Text()), sa.Column("severity", sa.String(24), nullable=False),
        sa.Column("cvss_vector", sa.String(512)), sa.Column("cwe", sa.String(64)), sa.Column("file_path", sa.String(2048)),
        sa.Column("line", sa.Integer()), sa.Column("package", sa.String(512)), sa.Column("version", sa.String(256)),
        sa.Column("fixed_version", sa.String(256)), sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False), sa.Column("status", sa.String(32), nullable=False),
        sa.Column("owner", sa.String(200)), sa.Column("sla_due", sa.DateTime(timezone=True)),
        sa.Column("raw_evidence", postgresql.JSONB(), nullable=False), sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.UniqueConstraint("tenant_id", "fingerprint", name="uq_finding_tenant_fingerprint"))
    op.create_index("ix_findings_tenant_id", "findings", ["tenant_id"])
    op.create_index("ix_findings_tenant_asset_status", "findings", ["tenant_id", "asset_id", "status"])
    op.create_table("finding_states", sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.String(64), nullable=False, server_default="default"),
        sa.Column("project", sa.String(2048), nullable=False), sa.Column("finding_id", sa.String(512), nullable=False),
        sa.Column("status", sa.String(32), nullable=False), sa.Column("assignee", sa.String(200)),
        sa.Column("note", sa.Text()), sa.Column("risk_acceptance_until", sa.String(32)),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "project", "finding_id", name="uq_finding_state_tenant_key"))
    op.create_index("ix_finding_states_tenant_id", "finding_states", ["tenant_id"])
    for table in ("scans", "scan_jobs", "assets", "findings", "finding_states"):
        op.execute(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE "{table}" FORCE ROW LEVEL SECURITY')
        op.execute(f"""CREATE POLICY tenant_isolation ON "{table}"
            USING (tenant_id = current_setting('sentinel.tenant_id', true))
            WITH CHECK (tenant_id = current_setting('sentinel.tenant_id', true))""")
def downgrade():
    for table in ("finding_states", "findings", "assets", "scan_jobs", "scans"): op.drop_table(table)
