"""Read-only, bounded PatchMon Integration API client and synchroniser."""

from __future__ import annotations

import asyncio
import base64
import hashlib
from datetime import datetime, timedelta
import http.client
import ipaddress
import json
import logging
import re
import socket
import ssl
import threading
import time
from urllib.parse import urlencode, urlsplit
from uuid import UUID

from sqlalchemy import case, exists, func, select, update
from sqlalchemy.orm import Session

from app.core.security import decrypt_secret, encrypt_secret
from app.models.models import (
    SecurityCentrePatchMonHost,
    SecurityCentrePatchMonHostImport,
    SecurityCentrePatchMonPackage,
    SecurityCentrePatchMonSnapshot,
    SecurityCentreConfiguration,
    SecurityCentreSource,
    SecurityCentreSyncState,
)
from app.services.security_centre_hosts import held_back, note_report
from app.services.security_centre import (
    acquire_lease, complete_lease, release_lease, renew_lease, sync_is_requested, validate_source_origin,
)

logger = logging.getLogger(__name__)

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_HOSTS = 500
MAX_PACKAGES_PER_HOST = 2000
# The first limit applies to each network read; the second to one whole request,
# so a server that trickles data cannot outlast the lease.
REQUEST_TIMEOUT_SECONDS = 20
REQUEST_LIMIT_SECONDS = 30
MAX_SYNC_SECONDS = 120
LEASE_SECONDS = 120
LEASE_RENEW_SECONDS = 2  # also how often progress is recorded
SAVE_LEASE_SECONDS = 300
POLL_SECONDS = 3
POLL_ERROR_SECONDS = 15
RETRY_SECONDS = 60
MAX_RETRY_SECONDS = 960


class PatchMonError(ValueError):
    """Safe, administrator-displayable PatchMon failure. Other users only see the summary for its code."""

    def __init__(self, message: str, code: str = "invalid_response"):
        super().__init__(message)
        self.code = code


def _network_scope(value: str | list[str] | None) -> list[ipaddress._BaseNetwork]:
    if value is None:
        return []
    if isinstance(value, list):
        values = value
    else:
        raw = str(value or "[]").strip()
        try:
            values = json.loads(raw)
        except json.JSONDecodeError:
            values = [item.strip() for item in raw.split(",") if item.strip()]
    if not isinstance(values, list) or len(values) > 32:
        raise PatchMonError("Network scope must contain at most 32 CIDR ranges.", "configuration_invalid")
    result = []
    for item in values:
        try:
            result.append(ipaddress.ip_network(str(item).strip(), strict=False))
        except ValueError as exc:
            raise PatchMonError("Network scope contains an invalid CIDR range.", "configuration_invalid") from exc
    return result


def _resolved_addresses(hostname: str) -> tuple[str, ...]:
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)}
    except OSError as exc:
        raise PatchMonError("PatchMon server DNS resolution failed.", "connection_failed") from exc
    if not addresses:
        raise PatchMonError("PatchMon server DNS resolution returned no addresses.", "connection_failed")
    return tuple(sorted(addresses))


def _validate_addresses(addresses: tuple[str, ...], network_scope: list[ipaddress._BaseNetwork]) -> None:
    for raw in addresses:
        try:
            address = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise PatchMonError("PatchMon server DNS returned an invalid address.", "connection_failed") from exc
        if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
            raise PatchMonError("PatchMon server resolves to a prohibited network address.", "address_blocked")
        if not address.is_global and not any(address in network for network in network_scope):
            raise PatchMonError("Non-global PatchMon addresses require an explicit approved network scope.", "address_blocked")


def validate_patchmon_endpoint(endpoint_url: str, network_scope: str | list[str] | None = None) -> str:
    try:
        clean = validate_source_origin(endpoint_url or "")
    except ValueError as exc:
        raise PatchMonError(str(exc), "configuration_invalid") from exc
    parsed = urlsplit(clean)
    allowed = _network_scope(network_scope)
    _validate_addresses(_resolved_addresses(parsed.hostname), allowed)
    return clean


def encode_patchmon_credentials(api_key: str, api_secret: str) -> str:
    api_key = str(api_key or "").strip()
    api_secret = str(api_secret or "")
    if not api_key.startswith("patchmon_ae_") or not 1 <= len(api_secret) <= 4096:
        raise PatchMonError("Enter the PatchMon API key and secret issued for host:get access.", "configuration_invalid")
    return encrypt_secret(json.dumps({"api_key": api_key, "api_secret": api_secret}, separators=(",", ":")))


def _credentials(source: SecurityCentreSource) -> tuple[str, str]:
    try:
        payload = json.loads(decrypt_secret(source.encrypted_credentials))
        key, secret = payload.get("api_key"), payload.get("api_secret")
    except (TypeError, ValueError, json.JSONDecodeError):
        key = secret = None
    if not isinstance(key, str) or not isinstance(secret, str) or not key.startswith("patchmon_ae_") or not secret:
        raise PatchMonError("PatchMon credentials are incomplete or invalid.", "configuration_invalid")
    return key, secret


def _ssl_context(source: SecurityCentreSource) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if source.encrypted_ca_bundle:
        ca_bundle = decrypt_secret(source.encrypted_ca_bundle)
        if not ca_bundle or ca_bundle == "[decryption failed]":
            raise PatchMonError("PatchMon certificate configuration could not be decrypted.", "configuration_invalid")
        try:
            context.load_verify_locations(cadata=ca_bundle)
        except (ssl.SSLError, ValueError) as exc:
            raise PatchMonError("PatchMon certificate configuration is invalid.", "configuration_invalid") from exc
    return context


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname: str, address: str, context: ssl.SSLContext):
        super().__init__(hostname, port=443, timeout=REQUEST_TIMEOUT_SECONDS, context=context)
        self._pinned_address = address
        self._transport: socket.socket | None = None
        self.expired = False

    def connect(self):
        sock = socket.create_connection((self._pinned_address, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host, do_handshake_on_connect=False)
            self._transport = self.sock
            if self.expired:
                raise TimeoutError
            self.sock.do_handshake()
        except Exception:
            (self.sock or sock).close()
            raise

    def expire(self):
        """Called from a timer: cut the connection so any blocked read ends."""
        self.expired = True
        if self._transport is not None:
            try:
                # Bypass SSLSocket.shutdown, which would drop the TLS state while it is being read.
                socket.socket.shutdown(self._transport, socket.SHUT_RDWR)
            except OSError:
                pass


class PatchMonClient:
    def __init__(self, source: SecurityCentreSource):
        self.source = source
        self.base_url = validate_patchmon_endpoint(source.endpoint_url or "", source.network_scope_json)
        parsed = urlsplit(self.base_url)
        self.hostname = parsed.hostname or ""
        self.network_scope = _network_scope(source.network_scope_json)
        self.approved_addresses = _resolved_addresses(self.hostname)
        _validate_addresses(self.approved_addresses, self.network_scope)
        key, secret = _credentials(source)
        self.authorization = "Basic " + base64.b64encode(f"{key}:{secret}".encode("utf-8")).decode("ascii")
        self.verify = _ssl_context(source)

    def _get_json(self, path: str, params: dict[str, str] | None = None) -> dict:
        if not path.startswith("/api/v1/api/") or ".." in path:
            raise PatchMonError("PatchMon requested an unsupported API path.")
        started = time.monotonic()
        try:
            current_addresses = _resolved_addresses(self.hostname)
            _validate_addresses(current_addresses, self.network_scope)
            if set(current_addresses) != set(self.approved_addresses):
                raise PatchMonError("PatchMon DNS resolution changed; connection rejected.", "address_blocked")
            query = f"?{urlencode(params)}" if params else ""
            connection = _PinnedHTTPSConnection(self.hostname, current_addresses[0], self.verify)
            timer = threading.Timer(max(0, started + REQUEST_LIMIT_SECONDS - time.monotonic()), connection.expire)
            timer.daemon = True
            timer.start()
            try:
                connection.request(
                    "GET",
                    f"{path}{query}",
                    headers={
                        "Accept": "application/json",
                        "Authorization": self.authorization,
                        "Connection": "close",
                    },
                )
                response = connection.getresponse()
                if response.status != 200:
                    raise PatchMonError(
                        f"PatchMon returned HTTP {response.status}.",
                        "credentials_rejected" if response.status in (401, 403) else "provider_error",
                    )
                length = response.getheader("content-length")
                if length:
                    try:
                        length_value = int(length)
                    except ValueError as exc:
                        raise PatchMonError("PatchMon returned an invalid response length.") from exc
                    if length_value > MAX_RESPONSE_BYTES:
                        raise PatchMonError("PatchMon response exceeded the configured size limit.")
                body = response.read(MAX_RESPONSE_BYTES + 1)
                if len(body) > MAX_RESPONSE_BYTES:
                    raise PatchMonError("PatchMon response exceeded the configured size limit.")
                if connection.expired:
                    raise TimeoutError
            finally:
                timer.cancel()
                connection.close()
        except PatchMonError:
            raise
        except ssl.SSLCertVerificationError as exc:
            raise PatchMonError("PatchMon's certificate could not be verified.", "certificate_error") from exc
        except (http.client.HTTPException, OSError, ValueError, ssl.SSLError) as exc:
            raise PatchMonError("PatchMon request failed; no provider details were retained.", "connection_failed") from exc
        try:
            payload = json.loads(body)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PatchMonError("PatchMon returned malformed JSON.") from exc
        if not isinstance(payload, dict):
            raise PatchMonError("PatchMon returned an unexpected response shape.")
        return payload

    def hosts(self) -> list[dict]:
        payload = self._get_json("/api/v1/api/hosts", {"include": "stats"})
        rows = payload.get("hosts")
        if not isinstance(rows, list) or len(rows) > MAX_HOSTS:
            raise PatchMonError("PatchMon returned an invalid or oversized host list.")
        if "total" in payload and _int_value(payload["total"]) != len(rows):
            raise PatchMonError("PatchMon returned an incomplete host list.")
        hosts = [_normalise_host(row) for row in rows]
        if len({host["id"] for host in hosts}) != len(hosts):
            raise PatchMonError("PatchMon returned duplicate host identifiers.")
        return hosts

    def packages(self, host_id: str) -> list[dict]:
        if not isinstance(host_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,120}", host_id):
            raise PatchMonError("PatchMon returned an invalid host identifier.")
        payload = self._get_json(f"/api/v1/api/hosts/{host_id}/packages")
        rows = payload.get("packages")
        if not isinstance(rows, list) or len(rows) > MAX_PACKAGES_PER_HOST:
            raise PatchMonError("PatchMon returned an invalid or oversized package list.")
        if "total" in payload and _int_value(payload["total"]) != len(rows):
            raise PatchMonError("PatchMon returned an incomplete package list.")
        if "host" in payload and (
            not isinstance(payload["host"], dict) or _host_id(payload["host"]) != host_id
        ):
            raise PatchMonError("PatchMon package evidence belongs to a different host.")
        return [_normalise_package(row) for row in rows]


def _text(row: dict, *keys: str, limit: int = 255) -> str | None:
    for key in keys:
        value = row.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()[:limit]
    return None


def _host_id(row: dict) -> str:
    value = _text(row, "id", "uuid", "host_id", limit=120)
    if not value:
        raise PatchMonError("PatchMon returned a host without an identifier.")
    try:
        return str(UUID(value))
    except (ValueError, AttributeError) as exc:
        raise PatchMonError("PatchMon returned an invalid host identifier.") from exc


def _parse_datetime(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def _package_rows(provider_id: str, packages: list[dict]) -> list[dict]:
    rows = []
    for package in packages:
        name = _text(package, "name", "package_name", limit=255)
        if not name:
            continue
        rows.append({
            "package_name": name,
            "installed_version": _text(package, "installed_version", "current_version", limit=255),
            "available_version": _text(package, "available_version", "new_version", limit=255),
            "package_type": _text(package, "type", "package_type", limit=80),
            "is_security_update": _security_update(package),
            # PatchMon's per-package check time isn't kept: it changes on every report, and the host's own time says the same.
            "evidence_json": _json_document({
                "source": "patchmon",
                "provider_host_id": provider_id,
                "needs_update": _needs_update(package),
                "is_security_update": _security_update(package),
            }, limit=1000, label="package evidence"),
        })
    rows.sort(key=lambda row: json.dumps(row, sort_keys=True))
    return rows


def _save_packages(db: Session, snapshot_id: int, host_id: int, provider_id: str, packages: list[dict]) -> None:
    """Store a host's packages, or point to the previous import's copy when nothing about them changed."""
    rows = _package_rows(provider_id, packages)
    if not rows:
        return  # no package evidence for this host in this import, as before
    digest = hashlib.sha256(json.dumps(rows, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    previous = db.query(SecurityCentrePatchMonHostImport).filter_by(host_id=host_id).order_by(
        SecurityCentrePatchMonHostImport.snapshot_id.desc()).first()
    updates = sum('"needs_update":true' in row["evidence_json"] for row in rows)
    security = sum('"needs_update":true' in row["evidence_json"] and row["is_security_update"] for row in rows)
    holder = snapshot_id
    if previous is not None and previous.inventory_digest == digest:
        holder = previous.packages_snapshot_id
    else:
        db.add_all(SecurityCentrePatchMonPackage(snapshot_id=snapshot_id, host_id=host_id, **row) for row in rows)
    db.add(SecurityCentrePatchMonHostImport(
        snapshot_id=snapshot_id, host_id=host_id, packages_snapshot_id=holder, inventory_digest=digest,
        package_count=len(rows), update_count=updates, security_count=security,
    ))


def keep_shared_packages(db: Session, expiring: list[int]) -> None:
    """Before imports are deleted, move package rows that newer imports still use to the oldest of those imports."""
    if not expiring:
        return
    link = SecurityCentrePatchMonHostImport
    shared = db.query(link.packages_snapshot_id, link.host_id, func.min(link.snapshot_id)).filter(
        link.packages_snapshot_id.in_(expiring), link.snapshot_id.notin_(expiring),
    ).group_by(link.packages_snapshot_id, link.host_id).all()
    for old, host_id, heir in shared:
        db.execute(update(SecurityCentrePatchMonPackage).where(
            SecurityCentrePatchMonPackage.snapshot_id == old, SecurityCentrePatchMonPackage.host_id == host_id,
        ).values(snapshot_id=heir))
        db.execute(update(link).where(
            link.packages_snapshot_id == old, link.host_id == host_id, link.snapshot_id.notin_(expiring),
        ).values(packages_snapshot_id=heir))
    db.flush()


def _security_update(row: dict) -> bool:
    return row.get("is_security_update") is True


def _needs_update(row: dict) -> bool | None:
    value = row.get("needs_update")
    if isinstance(value, bool):
        return value
    return None


def _required_bool(row: dict, key: str, label: str) -> bool:
    value = row.get(key)
    if not isinstance(value, bool):
        raise PatchMonError(f"PatchMon returned an incomplete {label} record.")
    return value


def _optional_count(row: dict, key: str) -> int | None:
    if key not in row:
        return None
    value = _int_value(row.get(key))
    if value is None:
        raise PatchMonError("PatchMon returned an invalid host statistic.")
    return value


def _optional_timestamp(row: dict, key: str) -> datetime | None:
    if key not in row or row.get(key) in (None, ""):
        return None
    value = _parse_datetime(row.get(key))
    if value is None:
        raise PatchMonError("PatchMon returned an invalid timestamp.")
    return value


def _normalise_host(row: object) -> dict:
    if not isinstance(row, dict):
        raise PatchMonError("PatchMon returned a host with an invalid shape.")
    provider_id = _host_id(row)
    hostname = _text(row, "hostname", limit=255)
    friendly_name = _text(row, "friendly_name", limit=255)
    if not hostname and not friendly_name:
        raise PatchMonError("PatchMon returned a host without a name.")
    update_state = row.get("update_state")
    if update_state is not None and update_state not in ("up_to_date", "updates_pending", "security_required"):
        raise PatchMonError("PatchMon returned an unknown update state.")
    effective_status = row.get("effective_status")
    if effective_status is not None and effective_status not in ("pending", "active", "inactive"):
        raise PatchMonError("PatchMon returned an unknown effective host status.")
    reporting_state = row.get("reporting_state")
    if reporting_state is not None and reporting_state not in ("reporting", "overdue", "stale"):
        raise PatchMonError("PatchMon returned an unknown reporting state.")
    status = row.get("status")
    if status is not None and status not in ("pending", "active"):
        raise PatchMonError("PatchMon returned an unknown host status.")
    groups = row.get("host_groups", [])
    if not isinstance(groups, list):
        raise PatchMonError("PatchMon returned invalid host groups.")
    host_groups = []
    seen = set()
    for group in groups:
        if not isinstance(group, dict) or not isinstance(group.get("id"), str):
            raise PatchMonError("PatchMon returned an invalid group.")
        name = group.get("name")
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 255:
            raise PatchMonError("PatchMon returned an invalid group name.")
        try:
            group_id = str(UUID(group["id"]))
        except ValueError as exc:
            raise PatchMonError("PatchMon returned an invalid group identifier.") from exc
        if group_id in seen:
            raise PatchMonError("PatchMon returned duplicate group membership.")
        seen.add(group_id)
        host_groups.append({"id": group_id, "name": name.strip()})
    _json_document(host_groups, limit=16000, label="host groups")
    stats = {
        "update_state": update_state,
        "needs_reboot": row.get("needs_reboot") if isinstance(row.get("needs_reboot"), bool) else None,
        "updates_count": _optional_count(row, "updates_count"),
        "security_updates_count": _optional_count(row, "security_updates_count"),
        "total_packages": _optional_count(row, "total_packages"),
    }
    updates, security = stats["updates_count"], stats["security_updates_count"]
    if updates is not None and security is not None and security > updates:
        raise PatchMonError("PatchMon returned inconsistent security counts.")
    if update_state == "up_to_date" and (updates or security):
        raise PatchMonError("PatchMon returned contradictory compliance evidence.")
    if "needs_reboot" in row and not isinstance(row.get("needs_reboot"), bool):
        raise PatchMonError("PatchMon returned an invalid reboot requirement.")
    return {
        "id": provider_id,
        "hostname": hostname,
        "friendly_name": friendly_name,
        "ip": _text(row, "ip", limit=80),
        "os_type": _text(row, "os_type", limit=120),
        "os_version": _text(row, "os_version", limit=120),
        "agent_version": _text(row, "agent_version", limit=120),
        "config_version": _text(row, "config_version", limit=120),
        "status": status,
        "effective_status": effective_status,
        "reporting_state": reporting_state,
        "host_groups": host_groups,
        "stats": stats,
        "last_update": _optional_timestamp(row, "last_update"),
    }


def _normalise_package(row: object) -> dict:
    if not isinstance(row, dict):
        raise PatchMonError("PatchMon returned a package with an invalid shape.")
    name = _text(row, "name", limit=255)
    current_version = _text(row, "current_version", limit=255)
    if not name or not current_version:
        raise PatchMonError("PatchMon returned an incomplete package record.")
    if "available_version" in row and row.get("available_version") is not None and not isinstance(row.get("available_version"), str):
        raise PatchMonError("PatchMon returned an invalid available package version.")
    return {
        "name": name,
        "current_version": current_version,
        "available_version": row.get("available_version"),
        "type": _text(row, "category", "type", limit=80),
        "needs_update": _required_bool(row, "needs_update", "package"),
        "is_security_update": _required_bool(row, "is_security_update", "package"),
        "last_checked": _optional_timestamp(row, "last_checked"),
    }


def _int_value(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _json_document(value: object, *, limit: int, label: str) -> str:
    try:
        encoded = json.dumps(value, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise PatchMonError(f"PatchMon returned invalid {label} data.") from exc
    if len(encoded.encode("utf-8")) > limit:
        raise PatchMonError(f"PatchMon returned oversized {label} data.")
    return encoded


def _retry_at(now: datetime, previous_failures: int) -> datetime:
    """Wait 1, 2, 4, 8, then 16 minutes after consecutive failures."""
    return now + timedelta(seconds=min(MAX_RETRY_SECONDS, RETRY_SECONDS * 2 ** max(0, previous_failures)))


def _retention_cutoff(db: Session, now: datetime) -> datetime:
    configuration = db.get(SecurityCentreConfiguration, 1)
    return now - timedelta(days=max(1, min(3650, configuration.retention_days if configuration else 90)))


def _keep_failed_attempt(db: Session, source_id: int, started_at: datetime | None, now: datetime, code: str) -> None:
    """Add a failed attempt to the import history: status, times and code only.

    Expired failures go at the same time, so a long outage can't outlast the
    retention setting. Successful evidence is never removed here.
    """
    db.add(SecurityCentrePatchMonSnapshot(
        source_id=source_id, status="failed", started_at=started_at or now, completed_at=now, error_code=code,
    ))
    db.query(SecurityCentrePatchMonSnapshot).filter(
        SecurityCentrePatchMonSnapshot.source_id == source_id,
        SecurityCentrePatchMonSnapshot.status == "failed",
        SecurityCentrePatchMonSnapshot.completed_at < _retention_cutoff(db, now),
    ).delete(synchronize_session=False)


def record_interrupted_syncs(db: Session) -> None:
    """Record runs whose worker stopped without finishing, so they are retried after the usual delay."""
    now = datetime.utcnow()
    for state in db.query(SecurityCentreSyncState).filter(
        SecurityCentreSyncState.worker_id.isnot(None), SecurityCentreSyncState.lease_expires_at <= now,
    ).all():
        # Matching the exact lease means only one Kaya process records it, and never over a newer run.
        recorded = db.execute(
            update(SecurityCentreSyncState)
            .where(
                SecurityCentreSyncState.id == state.id,
                SecurityCentreSyncState.worker_id == state.worker_id,
                SecurityCentreSyncState.lease_generation == state.lease_generation,
                SecurityCentreSyncState.lease_expires_at <= now,
            )
            .values(
                worker_id=None, lease_expires_at=None, requested_at=None, progress_done=None, progress_total=None,
                last_completed_at=now, last_error_code="interrupted", failure_count=min(5, state.failure_count + 1),
                next_attempt_at=_retry_at(now, state.failure_count),
            )
            .execution_options(synchronize_session=False)
        )
        if recorded.rowcount == 1:
            _keep_failed_attempt(db, state.source_id, state.last_started_at, now, "interrupted")
            db.query(SecurityCentreSource).filter_by(id=state.source_id).update(
                {"validation_error": "The sync worker stopped before the import finished."}, synchronize_session=False,
            )
    db.commit()


def _record_fenced_failure(db: Session, lease, message: str, code: str) -> None:
    now = datetime.utcnow()
    before = db.query(
        SecurityCentreSyncState.failure_count, SecurityCentreSyncState.last_started_at,
    ).filter_by(source_id=lease.source_id).one_or_none()
    failures = before.failure_count if before else 0
    result = db.execute(
        update(SecurityCentreSource)
        .where(
            SecurityCentreSource.id == lease.source_id,
            exists(select(1).where(
                SecurityCentreSyncState.source_id == lease.source_id,
                SecurityCentreSyncState.worker_id == lease.worker_id,
                SecurityCentreSyncState.lease_generation == lease.lease_generation,
                SecurityCentreSyncState.configuration_generation == lease.configuration_generation,
                SecurityCentreSyncState.lease_expires_at > now,
            )),
            exists(select(1).where(
                SecurityCentreConfiguration.id == 1,
                SecurityCentreConfiguration.lifecycle_state == "active",
                SecurityCentreConfiguration.configuration_generation == lease.configuration_generation,
            )),
        )
        .values(validation_error=message[:500])
    )
    state_result = db.execute(
        update(SecurityCentreSyncState)
        .where(
            SecurityCentreSyncState.source_id == lease.source_id,
            SecurityCentreSyncState.worker_id == lease.worker_id,
            SecurityCentreSyncState.lease_generation == lease.lease_generation,
            SecurityCentreSyncState.configuration_generation == lease.configuration_generation,
            SecurityCentreSyncState.lease_expires_at > now,
        )
        .values(
            last_completed_at=now,
            worker_id=None,
            lease_expires_at=None,
            last_error_code=code,
            requested_at=None,
            progress_done=None,
            progress_total=None,
            failure_count=case(
                (SecurityCentreSyncState.failure_count < 5, SecurityCentreSyncState.failure_count + 1),
                else_=5,
            ),
            next_attempt_at=_retry_at(now, failures),
        )
    )
    if result.rowcount == 1 and state_result.rowcount == 1:
        _keep_failed_attempt(db, lease.source_id, before.last_started_at, now, code)
        db.commit()
    else:
        _fenced(db, lease)


def _check_time_limit(deadline: float) -> None:
    if time.monotonic() >= deadline:
        raise PatchMonError("PatchMon synchronisation exceeded its time limit.", "time_limit")


def _keep_lease(
    db: Session, lease, deadline: float, lease_seconds: int, progress: tuple[int, int] | None = None,
) -> bool:
    """Renew the lease, but never for a run past its time limit. Returns False once ownership is lost."""
    _check_time_limit(deadline)
    held = renew_lease(db, lease, lease_seconds=lease_seconds, progress=progress)
    db.commit()
    return held


def _fenced(db: Session, lease) -> dict[str, object]:
    db.rollback()
    release_lease(db, lease)
    db.commit()
    return {"status": "fenced"}


def sync_patchmon_source(db: Session, source_id: int, worker_id: str) -> dict[str, object]:
    """Synchronise one source under the Phase 1A lease and transactional fence."""
    source = db.get(SecurityCentreSource, source_id)
    if source is None or source.provider_key != "patchmon":
        return {"status": "not_found"}
    lease = acquire_lease(db, source_id, worker_id, lease_seconds=LEASE_SECONDS)
    if lease is None:
        db.rollback()
        return {"status": "not_claimed"}
    try:
        # Make ownership durable first, so a failure to resolve credentials, TLS
        # or the destination is recorded like any other. The renewal then
        # confirms nothing changed before the first provider request, and final
        # writes are fenced by both generations.
        db.commit()
        deadline = time.monotonic() + MAX_SYNC_SECONDS
        client = PatchMonClient(source)
        if not _keep_lease(db, lease, deadline, LEASE_SECONDS):
            return _fenced(db, lease)
        hosts = client.hosts()
        if not _keep_lease(db, lease, deadline, LEASE_SECONDS, (0, len(hosts))):
            return _fenced(db, lease)
        renewed = time.monotonic()
        # Nothing is read for retired or deleted hosts beyond the host list itself.
        skipped = set(held_back(db, source_id))
        rows: list[tuple[dict, list[dict] | None]] = []
        for row in hosts:
            _check_time_limit(deadline)
            if time.monotonic() - renewed >= LEASE_RENEW_SECONDS:
                if not _keep_lease(db, lease, deadline, LEASE_SECONDS, (len(rows), len(hosts))):
                    return _fenced(db, lease)
                renewed = time.monotonic()
            provider_id = _host_id(row)
            rows.append((row, None if provider_id in skipped else client.packages(provider_id)))
        # The last renewal: saving has one fixed allowance and cannot extend it.
        if not _keep_lease(db, lease, deadline, SAVE_LEASE_SECONDS, (len(hosts), len(hosts))):
            return _fenced(db, lease)
        config = db.get(SecurityCentreConfiguration, 1, with_for_update=True, populate_existing=True)
        if config.configuration_generation != lease.configuration_generation or config.lifecycle_state != "active":
            return _fenced(db, lease)
        now = datetime.utcnow()
        snapshot = SecurityCentrePatchMonSnapshot(source_id=source_id, status="running")
        db.add(snapshot)
        db.flush()
        # Read again under the lock: an administrator may have retired, reinstated or deleted a host meanwhile.
        held = held_back(db, source_id)
        host_count = 0
        imported_provider_ids = set()
        update_counts: list[int | None] = []
        security_counts: list[int | None] = []
        up_to_date_values: list[bool | None] = []
        for row, packages in rows:
            provider_id = _host_id(row)
            imported_provider_ids.add(provider_id)
            if provider_id in held:
                note_report(db, held[provider_id], row.get("last_update"))
                continue
            if packages is None:
                continue  # reinstated while this import was reading; the next one has its packages
            host_count += 1
            host = db.query(SecurityCentrePatchMonHost).filter_by(source_id=source_id, provider_host_id=provider_id).one_or_none()
            if host is None:
                host = SecurityCentrePatchMonHost(source_id=source_id, provider_host_id=provider_id, mapping_state="unmatched")
                db.add(host)
            stats = row["stats"]
            outdated = stats.get("updates_count")
            security_count = stats.get("security_updates_count")
            update_counts.append(outdated)
            security_counts.append(security_count)
            up_to_date_values.append(
                stats.get("update_state") == "up_to_date"
                if stats.get("update_state") is not None else None
            )
            host.hostname = _text(row, "hostname", "host_name")
            host.friendly_name = _text(row, "friendly_name", "name", "hostname")
            host.ip_address = _text(row, "ip", "ip_address", limit=80)
            host.os_type = _text(row, "os_type", "operating_system", limit=120)
            host.os_version = _text(row, "os_version", limit=120)
            host.agent_version = _text(row, "agent_version", limit=120)
            host.config_version = _text(row, "config_version", limit=120)
            host.status = _text(row, "status", limit=40)
            host.effective_status = _text(row, "effective_status", "status", limit=40)
            host.reporting_state = _text(row, "reporting_state", limit=40)
            host.host_groups_json = _json_document(
                row.get("host_groups") if isinstance(row.get("host_groups"), list) else row.get("groups", []),
                limit=16000,
                label="host groups",
            )
            host.stats_json = _json_document(stats, limit=16000, label="host statistics")
            host.last_update_at = row.get("last_update")
            host.last_seen_at = row.get("last_update")
            host.last_synced_at = now
            db.flush()
            _save_packages(db, snapshot.id, host.id, provider_id, packages)
        snapshot.host_count = host_count
        snapshot.outdated_count = sum(update_counts) if all(value is not None for value in update_counts) else None
        snapshot.security_update_count = sum(security_counts) if all(value is not None for value in security_counts) else None
        snapshot.up_to_date_count = sum(value is True for value in up_to_date_values) if all(value is not None for value in up_to_date_values) else None
        snapshot.status = "complete"
        snapshot.completed_at = now
        source.last_success_at = now
        source.validation_error = None
        for missing in db.query(SecurityCentrePatchMonHost).filter(
            SecurityCentrePatchMonHost.source_id == source_id,
            SecurityCentrePatchMonHost.retired_at.is_(None),
            ~SecurityCentrePatchMonHost.provider_host_id.in_(imported_provider_ids or [""]),
        ).all():
            missing.reporting_state = "stale"
            missing.effective_status = "inactive"
        cutoff = _retention_cutoff(db, now)
        expired = db.query(SecurityCentrePatchMonSnapshot).filter(
            SecurityCentrePatchMonSnapshot.source_id == source_id,
            SecurityCentrePatchMonSnapshot.completed_at < cutoff,
        ).all()
        keep_shared_packages(db, [old.id for old in expired])
        for old in expired:
            db.delete(old)
        if not complete_lease(db, lease, checkpoint_cursor=str(snapshot.id)):
            return _fenced(db, lease)
        db.commit()
        return {"status": "complete", "snapshot_id": snapshot.id, "host_count": host_count}
    except PatchMonError as exc:
        db.rollback()
        _record_fenced_failure(db, lease, str(exc), exc.code)
        return {"status": "failed", "error": str(exc)}
    except Exception:
        db.rollback()
        logger.exception("security_centre.patchmon.sync_failed source_id=%s", source_id)
        _record_fenced_failure(db, lease, "PatchMon synchronisation failed; inspect integration health.", "internal_error")
        return {"status": "failed", "error": "PatchMon synchronisation failed."}


async def patchmon_poll_loop() -> None:
    """Poll only active, validated PatchMon sources; lease ownership fences duplicates."""
    from app.db.session import SessionLocal
    from app.models.models import SecurityCentreConfiguration
    from app.services.security_centre_restore import check_database_identity

    def run_one(source_id: int, worker_id: str) -> dict[str, object]:
        with SessionLocal() as session:
            return sync_patchmon_source(session, source_id, worker_id)

    def due_sources() -> list[int]:
        with SessionLocal() as db:
            checked = check_database_identity(db)  # a restored database is fenced before anything is polled
            if checked == "failed":
                return []  # fail closed until the database can be verified
            if checked != "unchanged":
                db.commit()
            record_interrupted_syncs(db)
            configuration = db.get(SecurityCentreConfiguration, 1)
            if not configuration or configuration.lifecycle_state != "active":
                return []
            now = datetime.utcnow()
            sources = db.query(SecurityCentreSource).filter(
                SecurityCentreSource.provider_key == "patchmon",
                SecurityCentreSource.is_enabled.is_(True),
                SecurityCentreSource.validation_state == "validated",
            ).all()
            sync_states = {
                state.source_id: state
                for state in db.query(SecurityCentreSyncState).filter(
                    SecurityCentreSyncState.source_id.in_([source.id for source in sources])
                ).all()
            }
            interval = timedelta(seconds=configuration.sync_interval_seconds)

            def is_due(source: SecurityCentreSource) -> bool:
                state = sync_states.get(source.id)
                if state and state.next_attempt_at and state.next_attempt_at > now:
                    return False
                # A request, or a retry whose delay is over, doesn't wait for the next interval.
                if state and (state.last_error_code or sync_is_requested(state, configuration.configuration_generation)):
                    return True
                return source.last_success_at is None or now - source.last_success_at >= interval

            return [source.id for source in sources if is_due(source)]

    # An error skips this pass or this source only, so polling never stops until Kaya does.
    delay = POLL_SECONDS
    while True:
        await asyncio.sleep(delay)
        delay = POLL_SECONDS
        try:
            due = await asyncio.to_thread(due_sources)
        except Exception:
            logger.exception("security_centre.patchmon.poll_failed")
            delay = POLL_ERROR_SECONDS
            continue
        for source_id in due:
            try:
                await asyncio.to_thread(run_one, source_id, f"scheduled:{id(asyncio.current_task())}")
            except Exception:
                logger.exception("security_centre.patchmon.sync_failed source_id=%s", source_id)
