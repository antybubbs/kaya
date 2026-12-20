"""Phase 1A Security Centre foundations.

This module deliberately contains no provider connectivity.  It owns the
state machine, redacted configuration view and database-backed lease fencing
needed by later adapters.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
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


@dataclass(frozen=True)
class Lease:
    source_id: int
    worker_id: str
    lease_generation: int
    configuration_generation: int


def get_or_create_configuration(db: Session) -> SecurityCentreConfiguration:
    configuration = db.get(SecurityCentreConfiguration, 1)
    if configuration is None:
        configuration = SecurityCentreConfiguration(id=1)
        db.add(configuration)
        db.flush()
    return configuration


def lifecycle_state(db: Session) -> str:
    return get_or_create_configuration(db).lifecycle_state


def is_active(db: Session) -> bool:
    return lifecycle_state(db) == "active"


def validate_source_input(provider_key: str, display_name: str, source_key: str) -> tuple[str, str, str]:
    provider_key = str(provider_key or "").strip().lower()
    display_name = str(display_name or "").strip()
    source_key = str(source_key or "").strip().lower()
    if provider_key not in SUPPORTED_PROVIDER_KEYS:
        raise ValueError("Choose a supported Security Centre source.")
    if not 1 <= len(display_name) <= 120:
        raise ValueError("Source name must be between 1 and 120 characters.")
    if not 1 <= len(source_key) <= 80 or not source_key.replace("_", "").replace("-", "").isalnum():
        raise ValueError("Source key must contain only letters, numbers, hyphens and underscores.")
    return provider_key, display_name, source_key


def redacted_source(source: SecurityCentreSource) -> dict[str, object]:
    return {
        "id": source.id,
        "source_key": source.source_key,
        "provider_key": source.provider_key,
        "display_name": source.display_name,
        "is_enabled": source.is_enabled,
        "validation_state": source.validation_state,
        "capabilities": json.loads(source.capabilities_json or "[]"),
        "last_validated_at": source.last_validated_at,
        "has_credentials": bool(source.encrypted_credentials),
        "validation_error": source.validation_error,
        "endpoint_url": source.endpoint_url,
        "network_scope": json.loads(source.network_scope_json or "[]"),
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
    source = db.query(SecurityCentreSource).filter_by(source_key=source_key).first()
    if source is None:
        source = SecurityCentreSource(source_key=source_key, provider_key=provider_key, display_name=display_name)
        db.add(source)
    source.provider_key = provider_key
    source.display_name = display_name
    source.is_enabled = bool(enabled)
    source.validation_state = "pending" if credentials.strip() else "not_configured"
    source.validation_method = None
    source.validation_error = None
    if endpoint_url and endpoint_url.strip():
        source.endpoint_url = endpoint_url.strip().rstrip("/")
    raw_scope = str(network_scope or "[]").strip()
    try:
        scope_values = json.loads(raw_scope)
    except json.JSONDecodeError:
        scope_values = [item.strip() for item in raw_scope.split(",") if item.strip()]
    if not isinstance(scope_values, list) or len(scope_values) > 32:
        raise ValueError("Network scope must contain at most 32 CIDR ranges.")
    source.network_scope_json = json.dumps(scope_values)
    if ca_bundle and ca_bundle.strip():
        source.encrypted_ca_bundle = encrypt_secret(ca_bundle.strip())
    if credentials.strip():
        if len(credentials) > 4096:
            raise ValueError("Credentials are too long.")
        source.encrypted_credentials = encrypt_secret(credentials)
    elif source.encrypted_credentials is None:
        source.encrypted_credentials = None
    source.last_validated_at = None
    db.flush()
    return source


def update_configuration(
    db: Session, *, actor: User, sync_interval_seconds: int, retention_days: int, enabled: bool = False
) -> SecurityCentreConfiguration:
    if not 60 <= sync_interval_seconds <= 86400:
        raise ValueError("Synchronisation interval must be between 60 and 86400 seconds.")
    if not 1 <= retention_days <= 3650:
        raise ValueError("Retention must be between 1 and 3650 days.")
    configuration = get_or_create_configuration(db)
    sources = db.query(SecurityCentreSource).filter(SecurityCentreSource.is_enabled.is_(True)).all()
    validated = any(
        source.provider_key == "patchmon"
        and source.validation_state == "validated"
        and source.validation_method == "production_provider"
        for source in sources
    )
    if enabled:
        if not validated:
            raise ValueError("Security Centre cannot activate until a supported source has been validated.")
        configuration.lifecycle_state = "active"
    elif configuration.lifecycle_state == "active":
        configuration.lifecycle_state = "paused"
    elif sources:
        configuration.lifecycle_state = "setup_required"
    else:
        configuration.lifecycle_state = "disabled"
    configuration.configuration_generation += 1
    configuration.sync_interval_seconds = sync_interval_seconds
    configuration.retention_days = retention_days
    configuration.updated_by = actor
    return configuration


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
        if state is None:
            return None
    if state.worker_id and state.lease_expires_at and state.lease_expires_at > now and state.worker_id != worker_id:
        return None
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


def complete_lease(db: Session, lease: Lease, *, checkpoint_cursor: str | None = None) -> bool:
    now = datetime.utcnow()
    values = {
        "last_completed_at": now,
        "worker_id": None,
        "lease_expires_at": None,
    }
    if checkpoint_cursor:
        values["checkpoint_cursor"] = checkpoint_cursor[:500]
    result = db.execute(
        update(SecurityCentreSyncState)
        .where(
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
        .values(**values)
    )
    return result.rowcount == 1


def mark_restored_requires_revalidation(db: Session) -> SecurityCentreConfiguration:
    """Fence all future polling after a database restore until revalidated."""
    configuration = get_or_create_configuration(db)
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
            SecurityCentreSource.validation_error: "Restore requires provider revalidation.",
        },
        synchronize_session=False,
    )
    return configuration
