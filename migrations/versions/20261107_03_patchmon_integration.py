"""Additive PatchMon integration records for Security Centre Phase 1B."""

from alembic import op
import sqlalchemy as sa

revision = "20261107_03"
down_revision = "20261107_02"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("security_centre_sources") as batch_op:
        batch_op.add_column(sa.Column("endpoint_url", sa.String(length=500), nullable=True))
        batch_op.add_column(sa.Column("network_scope_json", sa.Text(), nullable=False, server_default="[]"))
        batch_op.add_column(sa.Column("encrypted_ca_bundle", sa.Text(), nullable=True))
        batch_op.add_column(sa.Column("last_success_at", sa.DateTime(), nullable=True))

    op.create_table(
        "security_centre_patchmon_hosts",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_id", sa.Integer(), sa.ForeignKey("security_centre_sources.id", ondelete="CASCADE"), nullable=False),
        sa.Column("provider_host_id", sa.String(length=120), nullable=False),
        sa.Column("hostname", sa.String(length=255), nullable=True),
        sa.Column("friendly_name", sa.String(length=255), nullable=True),
        sa.Column("ip_address", sa.String(length=80), nullable=True),
        sa.Column("os_type", sa.String(length=120), nullable=True),
        sa.Column("os_version", sa.String(length=120), nullable=True),
        sa.Column("agent_version", sa.String(length=120), nullable=True),
        sa.Column("config_version", sa.String(length=120), nullable=True),
        sa.Column("status", sa.String(length=40), nullable=True),
        sa.Column("effective_status", sa.String(length=40), nullable=True),
        sa.Column("reporting_state", sa.String(length=40), nullable=True),
        sa.Column("host_groups_json", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("system_info_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("stats_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("last_update_at", sa.DateTime(), nullable=True),
        sa.Column("last_seen_at", sa.DateTime(), nullable=True),
        sa.Column("last_synced_at", sa.DateTime(), nullable=True),
        sa.Column("asset_id", sa.Integer(), sa.ForeignKey("hardware_assets.id", ondelete="SET NULL"), nullable=True),
        sa.Column("mapping_state", sa.String(length=30), nullable=False, server_default="unmatched"),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("source_id", "provider_host_id", name="uq_sc_patchmon_hosts_source_provider"),
    )
    op.create_index("ix_security_centre_patchmon_hosts_source_id", "security_centre_patchmon_hosts", ["source_id"])
    op.create_index("ix_sc_patchmon_hosts_source_status", "security_centre_patchmon_hosts", ["source_id", "effective_status"])
    op.create_index("ix_sc_patchmon_hosts_source_last_update", "security_centre_patchmon_hosts", ["source_id", "last_update_at"])
    op.create_index("ix_security_centre_patchmon_hosts_hostname", "security_centre_patchmon_hosts", ["hostname"])
    op.create_index("ix_security_centre_patchmon_hosts_ip_address", "security_centre_patchmon_hosts", ["ip_address"])
    op.create_index("ix_security_centre_patchmon_hosts_asset_id", "security_centre_patchmon_hosts", ["asset_id"])
    op.create_index("ix_security_centre_patchmon_hosts_mapping_state", "security_centre_patchmon_hosts", ["mapping_state"])

    op.create_table(
        "security_centre_patchmon_snapshots",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source_id", sa.Integer(), sa.ForeignKey("security_centre_sources.id", ondelete="CASCADE"), nullable=False),
        sa.Column("started_at", sa.DateTime(), nullable=False),
        sa.Column("completed_at", sa.DateTime(), nullable=True),
        sa.Column("status", sa.String(length=30), nullable=False, server_default="running"),
        sa.Column("host_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("up_to_date_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("outdated_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("security_update_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_code", sa.String(length=80), nullable=True),
        sa.Column("error_message", sa.String(length=500), nullable=True),
    )
    op.create_index("ix_security_centre_patchmon_snapshots_source_id", "security_centre_patchmon_snapshots", ["source_id"])
    op.create_index("ix_security_centre_patchmon_snapshots_status", "security_centre_patchmon_snapshots", ["status"])
    op.create_index("ix_sc_patchmon_snapshots_source_completed", "security_centre_patchmon_snapshots", ["source_id", "completed_at"])

    op.create_table(
        "security_centre_patchmon_packages",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("snapshot_id", sa.Integer(), sa.ForeignKey("security_centre_patchmon_snapshots.id", ondelete="CASCADE"), nullable=False),
        sa.Column("host_id", sa.Integer(), sa.ForeignKey("security_centre_patchmon_hosts.id", ondelete="CASCADE"), nullable=False),
        sa.Column("package_name", sa.String(length=255), nullable=False),
        sa.Column("installed_version", sa.String(length=255), nullable=True),
        sa.Column("available_version", sa.String(length=255), nullable=True),
        sa.Column("package_type", sa.String(length=80), nullable=True),
        sa.Column("is_security_update", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("evidence_json", sa.Text(), nullable=False, server_default="{}"),
        sa.Column("observed_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_security_centre_patchmon_packages_snapshot_id", "security_centre_patchmon_packages", ["snapshot_id"])
    op.create_index("ix_security_centre_patchmon_packages_host_id", "security_centre_patchmon_packages", ["host_id"])
    op.create_index("ix_security_centre_patchmon_packages_is_security_update", "security_centre_patchmon_packages", ["is_security_update"])
    op.create_index("ix_security_centre_patchmon_packages_observed_at", "security_centre_patchmon_packages", ["observed_at"])
    op.create_index("ix_sc_patchmon_packages_host_snapshot", "security_centre_patchmon_packages", ["host_id", "snapshot_id"])
    op.create_index("ix_sc_patchmon_packages_security", "security_centre_patchmon_packages", ["snapshot_id", "is_security_update"])


def downgrade() -> None:
    op.drop_table("security_centre_patchmon_packages")
    op.drop_table("security_centre_patchmon_snapshots")
    op.drop_table("security_centre_patchmon_hosts")
    with op.batch_alter_table("security_centre_sources") as batch_op:
        batch_op.drop_column("last_success_at")
        batch_op.drop_column("encrypted_ca_bundle")
        batch_op.drop_column("network_scope_json")
        batch_op.drop_column("endpoint_url")
