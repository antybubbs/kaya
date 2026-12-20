"""Add the additive Security Centre Phase 1A foundation tables."""

from datetime import datetime

from alembic import op
import sqlalchemy as sa

revision = "20261107_02"
down_revision = "20261107_01"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "security_centre_configurations",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("lifecycle_state", sa.String(length=30), nullable=False, server_default="disabled"),
        sa.Column("configuration_generation", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("sync_interval_seconds", sa.Integer(), nullable=False, server_default="3600"),
        sa.Column("retention_days", sa.Integer(), nullable=False, server_default="90"),
        sa.Column("updated_by_user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="SET NULL"), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_security_centre_configurations_lifecycle_state", "security_centre_configurations", ["lifecycle_state"])
    op.create_table(
        "security_centre_sources",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_key", sa.String(length=80), nullable=False),
        sa.Column("provider_key", sa.String(length=40), nullable=False),
        sa.Column("display_name", sa.String(length=120), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("validation_state", sa.String(length=30), nullable=False, server_default="not_configured"),
        sa.Column("validation_method", sa.String(length=30), nullable=True),
        sa.Column("capabilities_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("encrypted_credentials", sa.Text(), nullable=True),
        sa.Column("last_validated_at", sa.DateTime(), nullable=True),
        sa.Column("validation_error", sa.String(length=500), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("source_key", name="uq_security_centre_sources_source_key"),
    )
    op.create_index("ix_security_centre_sources_source_key", "security_centre_sources", ["source_key"])
    op.create_index("ix_security_centre_sources_provider_key", "security_centre_sources", ["provider_key"])
    op.create_index("ix_security_centre_sources_is_enabled", "security_centre_sources", ["is_enabled"])
    op.create_index("ix_security_centre_sources_validation_state", "security_centre_sources", ["validation_state"])
    op.create_table(
        "security_centre_sync_states",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_id", sa.Integer(), sa.ForeignKey("security_centre_sources.id", ondelete="CASCADE"), nullable=False),
        sa.Column("checkpoint_cursor", sa.String(length=500), nullable=True),
        sa.Column("worker_id", sa.String(length=120), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(), nullable=True),
        sa.Column("lease_generation", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("configuration_generation", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("last_started_at", sa.DateTime(), nullable=True),
        sa.Column("last_completed_at", sa.DateTime(), nullable=True),
        sa.Column("last_error_code", sa.String(length=80), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("source_id", name="uq_security_centre_sync_states_source"),
    )
    op.create_index("ix_security_centre_sync_states_source_id", "security_centre_sync_states", ["source_id"])
    op.create_index("ix_security_centre_sync_states_worker_id", "security_centre_sync_states", ["worker_id"])
    op.create_index("ix_security_centre_sync_states_lease_expires_at", "security_centre_sync_states", ["lease_expires_at"])
    op.bulk_insert(
        sa.table(
            "security_centre_configurations",
            sa.column("id", sa.Integer()),
            sa.column("lifecycle_state", sa.String()),
            sa.column("configuration_generation", sa.Integer()),
            sa.column("sync_interval_seconds", sa.Integer()),
            sa.column("retention_days", sa.Integer()),
            sa.column("created_at", sa.DateTime()),
            sa.column("updated_at", sa.DateTime()),
        ),
        [{"id": 1, "lifecycle_state": "disabled", "configuration_generation": 1, "sync_interval_seconds": 3600, "retention_days": 90, "created_at": datetime.utcnow(), "updated_at": datetime.utcnow()}],
    )


def downgrade() -> None:
    op.drop_table("security_centre_sync_states")
    op.drop_table("security_centre_sources")
    op.drop_table("security_centre_configurations")
