"""Let Network Traffic remember which asset held an address.

Additive only: one new, empty table. The network assignment purge fills it, so that
stored usage keeps its asset after the assignment is removed. Downgrading removes the
table: usage stays, but usage from purged assignments no longer shows its asset.
"""

from alembic import op
import sqlalchemy as sa

revision = "20270102_01"
down_revision = "20270101_02"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "traffic_address_owners",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("asset_id", sa.Integer(), sa.ForeignKey("hardware_assets.id", ondelete="SET NULL"), nullable=True),
        sa.Column("address", sa.String(80), nullable=False),
        sa.Column("vlan_id", sa.Integer(), sa.ForeignKey("vlans.id", ondelete="SET NULL"), nullable=True),
        sa.Column("network_cidr", sa.String(80), nullable=True),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("ended_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_traffic_address_owners_address", "traffic_address_owners", ["address", "started_at"])
    op.create_index("ix_traffic_address_owners_asset_id", "traffic_address_owners", ["asset_id"])
    op.create_index("ix_traffic_address_owners_ended_at", "traffic_address_owners", ["ended_at"])


def downgrade() -> None:
    op.drop_table("traffic_address_owners")
