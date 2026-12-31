"""Remember which hosts still have to be matched against vulnerability advisories.

Matching kept that list in memory, so hosts it hadn't reached when it was interrupted could be missed.
Every existing host starts as pending and is checked once more, which also repairs any host that was
missed before. Additive only: findings and their history are untouched.
"""

from alembic import op
import sqlalchemy as sa

revision = "20261230_02"
down_revision = "20261230_01"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("security_inventory_subjects") as batch:
        batch.add_column(sa.Column("findings_pending", sa.Boolean(), nullable=False, server_default=sa.true()))


def downgrade() -> None:
    with op.batch_alter_table("security_inventory_subjects") as batch:
        batch.drop_column("findings_pending")
