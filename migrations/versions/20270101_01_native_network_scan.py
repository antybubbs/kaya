"""Add Native Network Scan: VLAN authorisation, scans and their observations.

Additive only. No VLAN is authorised for scanning by the upgrade, and no existing row changes meaning.
Downgrading removes scan history and observations, which are evidence only and never managed records.
"""

from alembic import op
import sqlalchemy as sa

revision = "20270101_01"
down_revision = "20261230_02"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("vlans", sa.Column("scan_enabled", sa.Boolean(), nullable=False, server_default=sa.false()))
    op.create_table(
        "network_scans",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("vlan_id", sa.Integer(), sa.ForeignKey("vlans.id", ondelete="CASCADE"), nullable=False),
        sa.Column("subnet_cidr", sa.String(80), nullable=False),
        sa.Column("start_address", sa.String(45), nullable=False),
        sa.Column("end_address", sa.String(45), nullable=False),
        sa.Column("trigger", sa.String(20), nullable=False),
        sa.Column("requested_by", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("active_slot", sa.String(20), nullable=True, unique=True),
        sa.Column("cancel_requested", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("stage", sa.String(20), nullable=True),
        sa.Column("stage_done", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("stage_total", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("total", sa.Integer(), nullable=False),
        sa.Column("checked", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("responded", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("errors", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("message", sa.String(300), nullable=True),
        sa.Column("queued_at", sa.DateTime(), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=True),
        sa.Column("heartbeat_at", sa.DateTime(), nullable=True),
        sa.Column("completed_at", sa.DateTime(), nullable=True),
    )
    op.create_index("ix_network_scans_vlan_queued", "network_scans", ["vlan_id", "queued_at"])
    op.create_index("ix_network_scans_requested_by", "network_scans", ["requested_by"])
    op.create_index("ix_network_scans_status", "network_scans", ["status"])
    op.create_table(
        "network_scan_observations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("vlan_id", sa.Integer(), sa.ForeignKey("vlans.id", ondelete="CASCADE"), nullable=False),
        sa.Column("address", sa.String(45), nullable=False),
        sa.Column("address_number", sa.BigInteger(), nullable=False),
        sa.Column("hostname", sa.String(253), nullable=True),
        sa.Column("method", sa.String(24), nullable=False),
        sa.Column("latency_ms", sa.Float(), nullable=True),
        sa.Column("last_result", sa.String(20), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(), nullable=False),
        sa.Column("last_checked_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("vlan_id", "address", name="uq_network_scan_observations_vlan_address"),
    )
    op.create_index("ix_network_scan_observations_vlan_number", "network_scan_observations", ["vlan_id", "address_number"])


def downgrade() -> None:
    op.drop_table("network_scan_observations")
    op.drop_table("network_scans")
    with op.batch_alter_table("vlans") as batch:
        batch.drop_column("scan_enabled")
