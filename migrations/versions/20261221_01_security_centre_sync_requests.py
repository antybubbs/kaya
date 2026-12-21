"""Record manual synchronisation requests and progress on the existing sync state."""

from alembic import op
import sqlalchemy as sa

revision = "20261221_01"
down_revision = "20261107_04"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("security_centre_sync_states") as batch_op:
        batch_op.add_column(sa.Column("requested_at", sa.DateTime(), nullable=True))
        batch_op.add_column(sa.Column("progress_done", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("progress_total", sa.Integer(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("security_centre_sync_states") as batch_op:
        batch_op.drop_column("progress_total")
        batch_op.drop_column("progress_done")
        batch_op.drop_column("requested_at")
