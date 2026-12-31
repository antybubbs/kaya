"""Record each host in each PatchMon import, so an unchanged package list can be stored once.

Adds one table and fills it from the package rows already stored. Nothing is deleted or changed.
"""

from alembic import op
import sqlalchemy as sa

revision = "20261221_03"
down_revision = "20261221_02"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "security_centre_patchmon_host_imports",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("snapshot_id", sa.Integer(), nullable=False),
        sa.Column("host_id", sa.Integer(), nullable=False),
        sa.Column("packages_snapshot_id", sa.Integer(), nullable=False),
        sa.Column("inventory_digest", sa.String(length=64), nullable=True),
        sa.Column("package_count", sa.Integer(), nullable=False),
        sa.Column("update_count", sa.Integer(), nullable=False),
        sa.Column("security_count", sa.Integer(), nullable=False),
        sa.ForeignKeyConstraint(["snapshot_id"], ["security_centre_patchmon_snapshots.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["host_id"], ["security_centre_patchmon_hosts.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["packages_snapshot_id"], ["security_centre_patchmon_snapshots.id"]),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("snapshot_id", "host_id", name="uq_sc_patchmon_host_imports_snapshot_host"),
    )
    op.create_index("ix_sc_patchmon_host_imports_host_snapshot", "security_centre_patchmon_host_imports", ["host_id", "snapshot_id"])
    op.create_index("ix_sc_patchmon_host_imports_packages", "security_centre_patchmon_host_imports", ["packages_snapshot_id", "host_id"])
    # The same counts History showed before, from the same rows. Every stored import keeps its own package rows.
    op.get_bind().execute(sa.text("""
        INSERT INTO security_centre_patchmon_host_imports
            (snapshot_id, host_id, packages_snapshot_id, inventory_digest, package_count, update_count, security_count)
        SELECT snapshot_id, host_id, snapshot_id, NULL, COUNT(*),
               SUM(CASE WHEN evidence_json LIKE :needs_update THEN 1 ELSE 0 END),
               SUM(CASE WHEN evidence_json LIKE :needs_update AND is_security_update THEN 1 ELSE 0 END)
        FROM security_centre_patchmon_packages
        GROUP BY snapshot_id, host_id
    """), {"needs_update": '%"needs_update":true%'})


def downgrade() -> None:
    # Rows shared by later imports belong to the import that first stored them. Give each later import its own copy
    # again, so the earlier schema, where every import holds its own rows, still has complete evidence.
    op.execute("""
        INSERT INTO security_centre_patchmon_packages
            (snapshot_id, host_id, package_name, installed_version, available_version, package_type, is_security_update, evidence_json, observed_at)
        SELECT i.snapshot_id, p.host_id, p.package_name, p.installed_version, p.available_version, p.package_type,
               p.is_security_update, p.evidence_json, p.observed_at
        FROM security_centre_patchmon_host_imports i
        JOIN security_centre_patchmon_packages p ON p.snapshot_id = i.packages_snapshot_id AND p.host_id = i.host_id
        WHERE i.packages_snapshot_id <> i.snapshot_id
    """)
    op.drop_index("ix_sc_patchmon_host_imports_packages", table_name="security_centre_patchmon_host_imports")
    op.drop_index("ix_sc_patchmon_host_imports_host_snapshot", table_name="security_centre_patchmon_host_imports")
    op.drop_table("security_centre_patchmon_host_imports")
