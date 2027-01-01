"""Add automatic Network Scan schedules and dismissed observations.

Additive only. No schedule is created, so automatic scanning stays off until an administrator turns it on.
Downgrading removes schedules, and shows dismissed addresses again. Managed records are not involved.
"""

from alembic import op
import sqlalchemy as sa

revision = "20270101_02"
down_revision = "20270101_01"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "network_scan_schedules",
        sa.Column("vlan_id", sa.Integer(), sa.ForeignKey("vlans.id", ondelete="CASCADE"), primary_key=True, autoincrement=False),
        sa.Column("interval_hours", sa.Integer(), nullable=False),
        sa.Column("start_address", sa.String(45), nullable=False, server_default=""),
        sa.Column("end_address", sa.String(45), nullable=False, server_default=""),
        sa.Column("next_run_at", sa.DateTime(), nullable=False),
        sa.Column("skipped_at", sa.DateTime(), nullable=True),
        sa.Column("skip_reason", sa.String(300), nullable=True),
    )
    op.create_index("ix_network_scan_schedules_next_run_at", "network_scan_schedules", ["next_run_at"])
    op.add_column("network_scan_observations", sa.Column("dismissed_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("network_scan_observations") as batch:
        batch.drop_column("dismissed_at")
    op.drop_table("network_scan_schedules")
