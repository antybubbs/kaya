"""Preserve unknown PatchMon counts and durable poll backoff state."""

from alembic import op
import sqlalchemy as sa

revision = "20261107_04"
down_revision = "20261107_03"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("security_centre_sync_states") as batch_op:
        batch_op.add_column(sa.Column("failure_count", sa.Integer(), nullable=False, server_default="0"))
        batch_op.add_column(sa.Column("next_attempt_at", sa.DateTime(), nullable=True))
        batch_op.create_index("ix_security_centre_sync_states_next_attempt_at", ["next_attempt_at"])
    with op.batch_alter_table("security_centre_patchmon_snapshots") as batch_op:
        batch_op.alter_column("up_to_date_count", existing_type=sa.Integer(), nullable=True, existing_server_default="0")
        batch_op.alter_column("outdated_count", existing_type=sa.Integer(), nullable=True, existing_server_default="0")
        batch_op.alter_column("security_update_count", existing_type=sa.Integer(), nullable=True, existing_server_default="0")


def downgrade() -> None:
    with op.batch_alter_table("security_centre_patchmon_snapshots") as batch_op:
        batch_op.alter_column("security_update_count", existing_type=sa.Integer(), nullable=False, existing_server_default="0")
        batch_op.alter_column("outdated_count", existing_type=sa.Integer(), nullable=False, existing_server_default="0")
        batch_op.alter_column("up_to_date_count", existing_type=sa.Integer(), nullable=False, existing_server_default="0")
    with op.batch_alter_table("security_centre_sync_states") as batch_op:
        batch_op.drop_index("ix_security_centre_sync_states_next_attempt_at")
        batch_op.drop_column("next_attempt_at")
        batch_op.drop_column("failure_count")
