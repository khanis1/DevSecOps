"""Tenant-isolated encrypted integration settings."""
from alembic import op
import sqlalchemy as sa

revision = "0002_tenant_integration_settings"
down_revision = "0001_foundation"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "tenant_integration_settings",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("tenant_id", sa.String(64), nullable=False),
        sa.Column("payload", sa.LargeBinary(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", name="uq_tenant_integration_settings_tenant"),
    )
    op.create_index("ix_tenant_integration_settings_tenant_id",
                    "tenant_integration_settings", ["tenant_id"])
    op.execute('ALTER TABLE "tenant_integration_settings" ENABLE ROW LEVEL SECURITY')
    op.execute('ALTER TABLE "tenant_integration_settings" FORCE ROW LEVEL SECURITY')
    op.execute("""CREATE POLICY tenant_isolation ON "tenant_integration_settings"
        USING (tenant_id = current_setting('sentinel.tenant_id', true))
        WITH CHECK (tenant_id = current_setting('sentinel.tenant_id', true))""")


def downgrade():
    op.drop_table("tenant_integration_settings")
