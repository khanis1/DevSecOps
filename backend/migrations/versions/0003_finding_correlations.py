"""Persist cross-scanner correlation groups and analyst decisions."""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0003_finding_correlations"
down_revision = "0002_tenant_integration_settings"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "finding_correlations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.String(64), nullable=False),
        sa.Column("correlation_id", sa.String(64), nullable=False),
        sa.Column("asset_id", sa.Integer(), sa.ForeignKey("assets.id"), nullable=False),
        sa.Column("correlation_key", sa.String(1024), nullable=False),
        sa.Column("finding_ids", postgresql.JSONB(), nullable=False),
        sa.Column("scanners", postgresql.JSONB(), nullable=False),
        sa.Column("max_risk_score", sa.Integer(), nullable=False),
        sa.Column("title", sa.String(1000), nullable=False),
        sa.Column("status", sa.String(32), nullable=False, server_default="open"),
        sa.Column("assignee", sa.String(200)),
        sa.Column("note", sa.Text()),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "correlation_id", name="uq_correlation_tenant_id"),
    )
    op.create_index("ix_finding_correlations_tenant_id", "finding_correlations", ["tenant_id"])
    op.execute('ALTER TABLE "finding_correlations" ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE "finding_correlations" FORCE ROW LEVEL SECURITY')
    op.execute("""CREATE POLICY tenant_isolation ON "finding_correlations"
        USING (tenant_id = current_setting('sentinel.tenant_id', true))
        WITH CHECK (tenant_id = current_setting('sentinel.tenant_id', true))""")


def downgrade():
    op.drop_table("finding_correlations")
