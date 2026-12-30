"""Let administrators retire PatchMon hosts, and delete retired ones without them coming back.

Adds two nullable columns to hosts and a small table of deleted hosts, so that later imports
skip them. Additive only: every existing host stays active and keeps its evidence. After a
downgrade, retired hosts are active again and deleted ones can be imported again.
"""

from alembic import op
import sqlalchemy as sa

revision = "20261230_01"
down_revision = "20261223_01"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("security_centre_patchmon_hosts") as batch:
        batch.add_column(sa.Column("retired_at", sa.DateTime(), nullable=True))
        batch.add_column(sa.Column("reported_again_at", sa.DateTime(), nullable=True))
    op.create_table(
        "security_centre_deleted_hosts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_id", sa.Integer(), sa.ForeignKey("security_centre_sources.id", ondelete="CASCADE"), nullable=False),
        sa.Column("provider_host_id", sa.String(length=120), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("deleted_at", sa.DateTime(), nullable=False),
        sa.Column("reported_again_at", sa.DateTime(), nullable=True),
        sa.UniqueConstraint("source_id", "provider_host_id", name="uq_sc_deleted_hosts_source_provider"),
    )


def downgrade() -> None:
    op.drop_table("security_centre_deleted_hosts")
    with op.batch_alter_table("security_centre_patchmon_hosts") as batch:
        batch.drop_column("reported_again_at")
        batch.drop_column("retired_at")
