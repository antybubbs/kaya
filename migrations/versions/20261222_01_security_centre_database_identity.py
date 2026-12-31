"""Remember which database Security Centre last ran in, so a restored or copied one is noticed.

Adds one nullable column. It stays empty until Kaya next starts, which records the current
database without fencing anything, so upgrading never asks for revalidation.
"""

from alembic import op
import sqlalchemy as sa

revision = "20261222_01"
down_revision = "20261221_03"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("security_centre_configurations") as batch:
        batch.add_column(sa.Column("database_identity", sa.String(length=100), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("security_centre_configurations") as batch:
        batch.drop_column("database_identity")
