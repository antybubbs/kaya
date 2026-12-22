"""Fence Security Centre when Kaya can't confirm its database is the one it last ran in.

The fence discards stored leases and queued work and makes every integration be tested
again before anything is polled or downloaded. It runs in three cases:

- **The PostgreSQL database changed.** Kaya records the cluster's system identifier and
  the database's OID. A restore into a newly created database gets a new OID, and a copy
  on another server has another system identifier. An ordinary restart, a PostgreSQL
  patch upgrade or a failover to the same database keeps both.
- **No database was recorded yet.** That is the first start after upgrading to a Kaya
  that records it, or a restore of a backup made before then. Neither can be told apart
  from the other, so a configured Security Centre is fenced once. A fresh installation
  only records the database.
- **A restore procedure asked for it.** ``python -m app.db.cli
  --require-security-centre-revalidation`` stores a marker that fences on the next start,
  on any database. Supported procedures use it wherever the identity can't show a
  restore: SQLite file restores, restoring over an existing database, and physical
  recovery of the same cluster.

The identity is read with Kaya's ordinary database role. If it can't be read, Security
Centre fails closed: the check returns ``failed`` and its background work waits, while
the rest of Kaya carries on.
"""
from __future__ import annotations

import logging

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import Session

from app.models.models import SecurityCentreConfiguration, SecurityCentreSource

logger = logging.getLogger(__name__)
RESTORE_MARKER = "restore-pending"
_failing = False  # log a failed check once, not every worker cycle


def database_identity(db: Session) -> str | None:
    """The PostgreSQL cluster and database Kaya is connected to, or None where that can't be told."""
    if db.get_bind().dialect.name != "postgresql":
        return None
    database = db.execute(text("SELECT oid::text FROM pg_database WHERE datname = current_database()")).scalar_one()
    try:
        with db.begin_nested():
            cluster = db.execute(text("SELECT system_identifier::text FROM pg_control_system()")).scalar_one()
    except DBAPIError:
        # A server that refuses this to ordinary roles still gives a new OID to every restored database.
        cluster = "unknown"
    return f"postgresql:{cluster}:{database}"


def identity_for_new_configuration(db: Session) -> str | None:
    """Stamp a configuration row as it is created, so setting Security Centre up later is never fenced."""
    if db.get_bind().dialect.name != "postgresql":
        return None
    try:
        with db.begin_nested():
            return database_identity(db)
    except Exception:  # noqa: BLE001 - left unset, a configured module is fenced once: closed, not open
        return None


def _configured(db: Session, configuration: SecurityCentreConfiguration) -> bool:
    """Whether there is anything a stale copy could act on: a saved integration, or the module switched on."""
    return (
        configuration.lifecycle_state != "disabled"
        or bool(configuration.intelligence_enabled)
        or db.query(SecurityCentreSource.id).first() is not None
    )


def check_database_identity(db: Session) -> str:
    """Fence Security Centre if its database may be a restore or copy. The caller commits.

    Returns unchanged, recorded (nothing to fence), fenced, not_applicable, or failed when
    the check couldn't run. After failed the session has been rolled back, and callers
    start no Security Centre work.
    """
    global _failing
    try:
        result = _check(db)
    except Exception as error:  # noqa: BLE001 - fail closed for this module only
        db.rollback()
        if not _failing:
            logger.warning("security_centre.identity_check_failed error=%s", type(error).__name__)
        _failing = True
        return "failed"
    if _failing:
        logger.info("security_centre.identity_check_recovered")
    _failing = False
    return result


def _check(db: Session) -> str:
    configuration = db.get(SecurityCentreConfiguration, 1)
    if configuration is None:
        return "not_applicable"  # never configured; a row is stamped when it is created
    identity = database_identity(db)
    if configuration.database_identity == identity:
        return "unchanged"
    if identity is None and configuration.database_identity != RESTORE_MARKER:
        return "not_applicable"  # SQLite: only an explicit marker fences
    from app.services.security_centre import locked_configuration, mark_restored_requires_revalidation

    configuration = locked_configuration(db)  # one process fences; the others wait here, then see its result
    stored = configuration.database_identity
    if stored == identity:
        return "unchanged"
    if stored is None and not _configured(db, configuration):
        configuration.database_identity = identity
        return "recorded"
    if stored == RESTORE_MARKER:
        reason = "restore_marked"
    elif stored is None:
        reason = "first_identity_check"
    elif identity is None:
        return "not_applicable"
    else:
        reason = "database_changed"
    mark_restored_requires_revalidation(db)
    from app.services.vulnerability.cleanup import repair_missing_data

    missing = repair_missing_data(db, force=True)
    configuration.database_identity = identity
    from app.services.audit import write_audit

    write_audit(
        db, None, "security_centre_restore_fence", "security_centre_configuration", "1",
        detail=DETAIL[reason], severity="warning",
        metadata={"reason": reason, "missing_feeds": sorted(missing)}, force=True, commit=False,
    )
    logger.warning("security_centre.restore_fence reason=%s missing_feeds=%s", reason, len(missing))
    return "fenced"


DETAIL = {
    "database_changed": "Database was restored or copied. Integrations need revalidation and background work is paused.",
    "first_identity_check": (
        "No database was recorded yet: first start after upgrading, or a restored older backup. "
        "Integrations need revalidation and background work is paused."
    ),
    "restore_marked": "A restore procedure required revalidation. Integrations need revalidation and background work is paused.",
}


def require_revalidation(db: Session) -> bool:
    """Make the next start fence Security Centre. For restore procedures the identity can't detect.

    Returns False when Security Centre was never set up in this database, so there is nothing to fence.
    The schema must be current; the caller commits.
    """
    updated = db.execute(
        text("UPDATE security_centre_configurations SET database_identity = :marker WHERE id = 1"),
        {"marker": RESTORE_MARKER},
    ).rowcount
    return bool(updated)
