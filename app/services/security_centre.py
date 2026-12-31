"""Phase 1A Security Centre foundations.

This module deliberately contains no provider connectivity.  It owns the
state machine, redacted configuration view and database-backed lease fencing
needed by later adapters.
"""
from __future__ import annotations

import json
import ipaddress
from dataclasses import dataclass
from datetime import datetime, timedelta
from urllib.parse import urlsplit
from sqlalchemy import exists, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.security import encrypt_secret
from app.models.models import (
    SecurityCentreConfiguration,
    SecurityCentreSource,
    SecurityCentreSyncState,
    User,
)

MODULE_KEY = "security_centre"
LIFECYCLE_STATES = {"disabled", "setup_required", "active", "degraded", "paused", "revalidation_required"}
SUPPORTED_PROVIDER_KEYS = {"patchmon", "wazuh", "graylog", "cve_catalogue"}
VALIDATION_STATES = {"not_configured", "pending", "validated", "failed"}
VALIDATION_METHODS = {"production_provider", "synthetic_test"}
MANUAL_SYNC_COOLDOWN = timedelta(seconds=60)


@dataclass(frozen=True)
class Lease:
    source_id: int
    worker_id: str
    lease_generation: int
    configuration_generation: int


def get_or_create_configuration(db: Session) -> SecurityCentreConfiguration:
    configuration = db.get(SecurityCentreConfiguration, 1)
    if configuration is None:
        from app.services.security_centre_restore import identity_for_new_configuration

        configuration = SecurityCentreConfiguration(id=1, database_identity=identity_for_new_configuration(db))
        db.add(configuration)
        db.flush()
    return configuration


def locked_configuration(db: Session) -> SecurityCentreConfiguration:
    """Serialize lifecycle writes and refresh the generation after provider I/O."""
    db.flush()
    return db.get(SecurityCentreConfiguration, 1, with_for_update=True, populate_existing=True) or get_or_create_configuration(db)


def lifecycle_state(db: Session) -> str:
    return get_or_create_configuration(db).lifecycle_state


def is_active(db: Session) -> bool:
    return lifecycle_state(db) == "active"


def normalise_provider_key(provider_key: str) -> str:
    provider_key = str(provider_key or "").strip().lower()
    if provider_key not in SUPPORTED_PROVIDER_KEYS:
        raise ValueError("Choose a supported Security Centre source.")
    return provider_key


def validate_source_origin(endpoint_url: str) -> str:
    """Only credential-free HTTPS origins may enter the plaintext endpoint column."""
    clean = endpoint_url.strip().rstrip("/")
    try:
        parsed = urlsplit(clean)
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid HTTPS origin.") from exc
    if parsed.scheme != "https" or not parsed.hostname or "@" in parsed.netloc:
        raise ValueError("Enter an HTTPS server URL without embedded credentials.")
    if len(clean) > 500 or parsed.path or parsed.query or parsed.fragment or any(
        char.isspace() or char in "%\\?#" for char in clean
    ):
        raise ValueError("Server URL must contain only the HTTPS origin.")
    if port not in (None, 443):
        raise ValueError("Connections must use HTTPS port 443.")
    return clean


def validate_source_input(provider_key: str, display_name: str, source_key: str) -> tuple[str, str, str]:
    provider_key = normalise_provider_key(provider_key)
    display_name = str(display_name or "").strip()
    source_key = str(source_key or "").strip().lower()
    if not 1 <= len(display_name) <= 120:
        raise ValueError("Source name must be between 1 and 120 characters.")
    if not 1 <= len(source_key) <= 80 or not source_key.replace("_", "").replace("-", "").isalnum():
        raise ValueError("Source key must contain only letters, numbers, hyphens and underscores.")
    return provider_key, display_name, source_key


def redacted_source(source: SecurityCentreSource) -> dict[str, object]:
    try:
        capabilities = json.loads(source.capabilities_json or "[]")
    except json.JSONDecodeError:
        capabilities = []
    try:
        network_scope = json.loads(source.network_scope_json or "[]")
    except json.JSONDecodeError:
        network_scope = []
    return {
        "id": source.id,
        "source_key": source.source_key,
        "provider_key": source.provider_key,
        "display_name": source.display_name,
        "is_enabled": source.is_enabled,
        "validation_state": source.validation_state,
        "validation_method": source.validation_method,
        "capabilities": capabilities if isinstance(capabilities, list) else [],
        "last_validated_at": source.last_validated_at,
        "has_credentials": bool(source.encrypted_credentials),
        "validation_error": source.validation_error,
        "endpoint_url": source.endpoint_url,
        "network_scope": network_scope if isinstance(network_scope, list) else [],
        "last_success_at": source.last_success_at,
    }


def save_source(
    db: Session,
    *,
    provider_key: str,
    display_name: str,
    source_key: str,
    enabled: bool,
    credentials: str,
    endpoint_url: str | None = None,
    network_scope: str | None = None,
    ca_bundle: str | None = None,
) -> SecurityCentreSource:
    provider_key, display_name, source_key = validate_source_input(provider_key, display_name, source_key)
    if endpoint_url and endpoint_url.strip():
        endpoint_url = validate_source_origin(endpoint_url)
    configuration = locked_configuration(db)
    source = db.query(SecurityCentreSource).filter_by(source_key=source_key).first()
    if source is None:
        source = SecurityCentreSource(source_key=source_key, provider_key=provider_key, display_name=display_name)
        db.add(source)
    source.provider_key = provider_key
    source.display_name = display_name
    source.is_enabled = bool(enabled)
    supplied_credentials = str(credentials or "")
    source.validation_state = "pending" if (supplied_credentials.strip() or source.encrypted_credentials) else "not_configured"
    source.validation_method = None
    source.validation_error = None
    if endpoint_url and endpoint_url.strip():
        source.endpoint_url = endpoint_url
    raw_scope = str(network_scope or "[]").strip()
    try:
        scope_values = json.loads(raw_scope)
    except json.JSONDecodeError:
        scope_values = [item.strip() for item in raw_scope.split(",") if item.strip()]
    if not isinstance(scope_values, list) or len(scope_values) > 32:
        raise ValueError("Network scope must contain at most 32 CIDR ranges.")
    normalised_scope = []
    for value in scope_values:
        try:
            normalised_scope.append(str(ipaddress.ip_network(str(value).strip(), strict=False)))
        except ValueError as exc:
            raise ValueError("Network scope contains an invalid CIDR range.") from exc
    source.network_scope_json = json.dumps(normalised_scope)
    if ca_bundle and ca_bundle.strip():
        source.encrypted_ca_bundle = encrypt_secret(ca_bundle.strip())
    if supplied_credentials.strip():
        if len(supplied_credentials) > 4096:
            raise ValueError("Credentials are too long.")
        source.encrypted_credentials = encrypt_secret(supplied_credentials)
    elif source.encrypted_credentials is None:
        source.encrypted_credentials = None
    source.last_success_at = None
    source.last_validated_at = None
    if source.validation_state != "validated":
        source.is_enabled = False
    configuration.configuration_generation += 1
    db.query(SecurityCentreSyncState).filter_by(source_id=source.id).update(
        {
            SecurityCentreSyncState.worker_id: None,
            SecurityCentreSyncState.lease_expires_at: None,
            SecurityCentreSyncState.lease_generation: SecurityCentreSyncState.lease_generation + 1,
            # New settings deserve a prompt attempt, not the old settings' retry delay.
            SecurityCentreSyncState.failure_count: 0,
            SecurityCentreSyncState.next_attempt_at: None,
        },
        synchronize_session=False,
    )
    db.flush()
    return source


def set_source_enabled(db: Session, source_id: int, enabled: bool) -> SecurityCentreSource:
    configuration = locked_configuration(db)
    source = db.get(SecurityCentreSource, source_id, populate_existing=True)
    if source is None:
        raise ValueError("Security Centre source not found.")
    if enabled and source.validation_state != "validated":
        raise ValueError("Validate the source successfully before enabling it.")
    source.is_enabled = bool(enabled)
    source.validation_error = None
    configuration.configuration_generation += 1
    db.query(SecurityCentreSyncState).filter_by(source_id=source.id).update(
        {
            SecurityCentreSyncState.worker_id: None,
            SecurityCentreSyncState.lease_expires_at: None,
            SecurityCentreSyncState.lease_generation: SecurityCentreSyncState.lease_generation + 1,
            # New settings deserve a prompt attempt, not the old settings' retry delay.
            SecurityCentreSyncState.failure_count: 0,
            SecurityCentreSyncState.next_attempt_at: None,
        },
        synchronize_session=False,
    )
    db.flush()
    return source


def update_configuration(
    db: Session, *, actor: User, sync_interval_seconds: int, retention_days: int, enabled: bool | None = None
) -> SecurityCentreConfiguration:
    if not 60 <= sync_interval_seconds <= 86400:
        raise ValueError("Synchronisation interval must be between 60 and 86400 seconds.")
    if not 1 <= retention_days <= 3650:
        raise ValueError("Retention must be between 1 and 3650 days.")
    configuration = locked_configuration(db)
    sources = db.query(SecurityCentreSource).filter(SecurityCentreSource.is_enabled.is_(True)).all()
    validated = any(
        source.provider_key == "patchmon"
        and source.validation_state == "validated"
        and source.validation_method == "production_provider"
        for source in sources
    )
    if enabled is True:
        # Public vulnerability intelligence needs no inventory, so it's enough by itself.
        if not validated and not configuration.intelligence_enabled:
            raise ValueError("Security Centre cannot activate until a supported source has been validated.")
        configuration.lifecycle_state = "active"
    elif enabled is False:
        configuration.lifecycle_state = "disabled"
    configuration.configuration_generation += 1
    configuration.sync_interval_seconds = sync_interval_seconds
    configuration.retention_days = retention_days
    configuration.updated_by = actor
    return configuration


def _locked_sync_state(db: Session, source_id: int) -> SecurityCentreSyncState | None:
    state = db.query(SecurityCentreSyncState).filter_by(source_id=source_id).with_for_update().first()
    if state is None:
        try:
            # A savepoint lets a concurrent first claimant lose only the
            # insert race, then lock and reuse the row created by its peer.
            with db.begin_nested():
                db.add(SecurityCentreSyncState(source_id=source_id))
                db.flush()
        except IntegrityError:
            pass
        state = db.query(SecurityCentreSyncState).filter_by(source_id=source_id).with_for_update().first()
    return state


def sync_is_running(state: SecurityCentreSyncState, generation: int, now: datetime) -> bool:
    return bool(
        state.worker_id and state.lease_expires_at and state.lease_expires_at > now
        and state.configuration_generation == generation
    )


def sync_is_requested(state: SecurityCentreSyncState, generation: int) -> bool:
    """A request made before the configuration last changed is cancelled, not queued."""
    return state.requested_at is not None and state.configuration_generation == generation


def request_sync(db: Session, source_id: int) -> str:
    """Ask the polling worker to synchronise one source. The caller commits.

    The request stays on the sync state until an attempt finishes, so it
    survives a worker that stops part-way through.
    """
    configuration = get_or_create_configuration(db)
    source = db.get(SecurityCentreSource, source_id)
    if (
        configuration.lifecycle_state != "active" or source is None or source.provider_key != "patchmon"
        or not source.is_enabled or source.validation_state != "validated"
    ):
        return "unavailable"
    state = _locked_sync_state(db, source_id)
    if state is None:
        return "unavailable"
    now, generation = datetime.utcnow(), configuration.configuration_generation
    if sync_is_running(state, generation, now):
        return "already_running"
    if sync_is_requested(state, generation):
        return "already_queued"
    if state.last_started_at and timedelta(0) <= now - state.last_started_at < MANUAL_SYNC_COOLDOWN:
        return "too_soon"
    state.requested_at = now
    state.configuration_generation = generation
    state.next_attempt_at = None
    db.flush()
    return "queued"


def acquire_lease(db: Session, source_id: int, worker_id: str, *, lease_seconds: int = 120) -> Lease | None:
    """Atomically claim a source lease, fencing any prior owner by generation."""
    if not 1 <= len(worker_id) <= 120:
        raise ValueError("Worker identity is invalid.")
    now = datetime.utcnow()
    configuration = get_or_create_configuration(db)
    if configuration.lifecycle_state != "active":
        return None
    source = db.get(SecurityCentreSource, source_id)
    if source is None or not source.is_enabled or source.validation_state != "validated":
        return None
    state = _locked_sync_state(db, source_id)
    if state is None:
        return None
    if state.next_attempt_at and state.next_attempt_at > now:
        return None
    if state.worker_id and state.lease_expires_at and state.lease_expires_at > now:
        return None
    if not sync_is_requested(state, configuration.configuration_generation):
        state.requested_at = None
    state.progress_done = state.progress_total = None
    state.worker_id = worker_id
    state.lease_generation += 1
    state.configuration_generation = configuration.configuration_generation
    state.lease_expires_at = now + timedelta(seconds=max(1, min(lease_seconds, 900)))
    state.last_started_at = now
    db.flush()
    return Lease(source_id, worker_id, state.lease_generation, state.configuration_generation)


def lease_is_current(db: Session, lease: Lease) -> bool:
    configuration = get_or_create_configuration(db)
    state = db.query(SecurityCentreSyncState).filter_by(source_id=lease.source_id).first()
    return bool(
        configuration.lifecycle_state == "active"
        and configuration.configuration_generation == lease.configuration_generation
        and state
        and state.worker_id == lease.worker_id
        and state.lease_generation == lease.lease_generation
        and state.lease_expires_at
        and state.lease_expires_at > datetime.utcnow()
    )


def _lease_fence(lease: Lease, now: datetime) -> tuple:
    """Match the sync state only while this lease still owns it and the configuration is unchanged."""
    return (
        SecurityCentreSyncState.source_id == lease.source_id,
        SecurityCentreSyncState.worker_id == lease.worker_id,
        SecurityCentreSyncState.lease_generation == lease.lease_generation,
        SecurityCentreSyncState.configuration_generation == lease.configuration_generation,
        SecurityCentreSyncState.lease_expires_at > now,
        exists(
            select(1).where(
                SecurityCentreConfiguration.id == 1,
                SecurityCentreConfiguration.lifecycle_state == "active",
                SecurityCentreConfiguration.configuration_generation == lease.configuration_generation,
            )
        ),
    )


def renew_lease(db: Session, lease: Lease, *, lease_seconds: int, progress: tuple[int, int] | None = None) -> bool:
    """Extend a lease that is still held. An expired, replaced or fenced lease is never revived."""
    now = datetime.utcnow()
    values: dict[str, object] = {"lease_expires_at": now + timedelta(seconds=max(1, min(lease_seconds, 900)))}
    if progress is not None:
        values["progress_done"], values["progress_total"] = progress
    result = db.execute(
        update(SecurityCentreSyncState)
        .where(*_lease_fence(lease, now))
        .values(**values)
    )
    return result.rowcount == 1


def release_lease(db: Session, lease: Lease) -> None:
    """Give up a fenced lease so the next attempt needn't wait for it to expire. Never touches a newer owner."""
    db.execute(
        update(SecurityCentreSyncState)
        .where(
            SecurityCentreSyncState.source_id == lease.source_id,
            SecurityCentreSyncState.worker_id == lease.worker_id,
            SecurityCentreSyncState.lease_generation == lease.lease_generation,
        )
        .values(worker_id=None, lease_expires_at=None, progress_done=None, progress_total=None)
    )


def complete_lease(db: Session, lease: Lease, *, checkpoint_cursor: str | None = None) -> bool:
    now = datetime.utcnow()
    values = {
        "last_completed_at": now,
        "worker_id": None,
        "lease_expires_at": None,
        "last_error_code": None,
        "failure_count": 0,
        "next_attempt_at": None,
        "requested_at": None,
        "progress_done": None,
        "progress_total": None,
    }
    if checkpoint_cursor:
        values["checkpoint_cursor"] = checkpoint_cursor[:500]
    result = db.execute(
        update(SecurityCentreSyncState)
        .where(*_lease_fence(lease, now))
        .values(**values)
    )
    return result.rowcount == 1


def has_validated_source(db: Session, *, excluding: int | None = None) -> bool:
    query = db.query(SecurityCentreSource.id).filter_by(
        provider_key="patchmon", is_enabled=True, validation_state="validated", validation_method="production_provider")
    return query.filter(SecurityCentreSource.id != excluding).first() is not None if excluding else query.first() is not None


def mark_restored_requires_revalidation(db: Session) -> SecurityCentreConfiguration:
    """Fence all future polling after a database restore until revalidated."""
    from app.services.vulnerability.feeds import fence_all

    configuration = locked_configuration(db)
    fence_all(db, forget_versions=True)
    if configuration.lifecycle_state not in {"disabled", "setup_required"}:
        # A module that was switched off stays off; it needs no revalidation to remain inactive.
        configuration.lifecycle_state = "revalidation_required"
    configuration.configuration_generation += 1
    db.query(SecurityCentreSyncState).update(
        {
            SecurityCentreSyncState.worker_id: None,
            SecurityCentreSyncState.lease_expires_at: None,
            SecurityCentreSyncState.lease_generation: SecurityCentreSyncState.lease_generation + 1,
        },
        synchronize_session=False,
    )
    db.query(SecurityCentreSource).update(
        {
            SecurityCentreSource.validation_state: "pending",
            SecurityCentreSource.validation_method: None,
            SecurityCentreSource.last_validated_at: None,
            SecurityCentreSource.last_success_at: None,
            SecurityCentreSource.validation_error: "Restore requires provider revalidation.",
        },
        synchronize_session=False,
    )
    return configuration
