"""Read-only, bounded PatchMon Integration API client and synchroniser."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
import ipaddress
import json
import logging
import socket
import ssl
from urllib.parse import urlsplit

import httpx
from sqlalchemy.orm import Session

from app.core.security import decrypt_secret, encrypt_secret
from app.models.models import (
    SecurityCentrePatchMonHost,
    SecurityCentrePatchMonPackage,
    SecurityCentrePatchMonSnapshot,
    SecurityCentreConfiguration,
    SecurityCentreSource,
)
from app.services.security_centre import acquire_lease, complete_lease

logger = logging.getLogger(__name__)

MAX_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_HOSTS = 500
MAX_PACKAGES_PER_HOST = 2000
REQUEST_TIMEOUT = httpx.Timeout(connect=5.0, read=20.0, write=5.0, pool=5.0)


class PatchMonError(ValueError):
    """Safe, user-displayable PatchMon integration failure."""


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
        raise PatchMonError("Network scope must contain at most 32 CIDR ranges.")
    result = []
    for item in values:
        try:
            result.append(ipaddress.ip_network(str(item).strip(), strict=False))
        except ValueError as exc:
            raise PatchMonError("Network scope contains an invalid CIDR range.") from exc
    return result


def validate_patchmon_endpoint(endpoint_url: str, network_scope: str | list[str] | None = None) -> str:
    clean = str(endpoint_url or "").strip().rstrip("/")
    parsed = urlsplit(clean)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise PatchMonError("PatchMon requires an HTTPS server URL without embedded credentials.")
    if parsed.port not in (None, 443):
        raise PatchMonError("PatchMon connections must use HTTPS port 443.")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise PatchMonError("PatchMon server URL must contain only the HTTPS origin.")
    allowed = _network_scope(network_scope)
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(parsed.hostname, 443, type=socket.SOCK_STREAM)}
    except OSError as exc:
        raise PatchMonError("PatchMon server DNS resolution failed.") from exc
    if not addresses:
        raise PatchMonError("PatchMon server DNS resolution returned no addresses.")
    for raw in addresses:
        try:
            address = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise PatchMonError("PatchMon server DNS returned an invalid address.") from exc
        if address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified:
            raise PatchMonError("PatchMon server resolves to a prohibited network address.")
        if (address.is_private or address.is_reserved) and not any(address in network for network in allowed):
            raise PatchMonError("Private PatchMon addresses require an explicit approved network scope.")
    return clean


def encode_patchmon_credentials(api_key: str, api_secret: str) -> str:
    api_key = str(api_key or "").strip()
    api_secret = str(api_secret or "")
    if not api_key.startswith("patchmon_ae_") or not 1 <= len(api_secret) <= 4096:
        raise PatchMonError("Enter the PatchMon API key and secret issued for host:get access.")
    return encrypt_secret(json.dumps({"api_key": api_key, "api_secret": api_secret}, separators=(",", ":")))


def _credentials(source: SecurityCentreSource) -> tuple[str, str]:
    try:
        payload = json.loads(decrypt_secret(source.encrypted_credentials))
        key, secret = payload.get("api_key"), payload.get("api_secret")
    except (TypeError, ValueError, json.JSONDecodeError):
        key = secret = None
    if not isinstance(key, str) or not isinstance(secret, str) or not key.startswith("patchmon_ae_") or not secret:
        raise PatchMonError("PatchMon credentials are incomplete or invalid.")
    return key, secret


def _ssl_context(source: SecurityCentreSource) -> ssl.SSLContext:
    context = ssl.create_default_context()
    if source.encrypted_ca_bundle:
        ca_bundle = decrypt_secret(source.encrypted_ca_bundle)
        if not ca_bundle or ca_bundle == "[decryption failed]":
            raise PatchMonError("PatchMon certificate configuration could not be decrypted.")
        try:
            context.load_verify_locations(cadata=ca_bundle)
        except (ssl.SSLError, ValueError) as exc:
            raise PatchMonError("PatchMon certificate configuration is invalid.") from exc
    return context


class PatchMonClient:
    def __init__(self, source: SecurityCentreSource):
        self.source = source
        self.base_url = validate_patchmon_endpoint(source.endpoint_url or "", source.network_scope_json)
        key, secret = _credentials(source)
        self.auth = httpx.BasicAuth(key, secret)
        self.verify = _ssl_context(source)

    def _get_json(self, path: str, params: dict[str, str] | None = None) -> dict:
        if not path.startswith("/api/v1/api/") or ".." in path:
            raise PatchMonError("PatchMon requested an unsupported API path.")
        try:
            with httpx.Client(
                auth=self.auth,
                verify=self.verify,
                timeout=REQUEST_TIMEOUT,
                follow_redirects=False,
                limits=httpx.Limits(max_connections=4, max_keepalive_connections=2),
            ) as client:
                with client.stream("GET", f"{self.base_url}{path}", params=params) as response:
                    if response.status_code != 200:
                        raise PatchMonError(f"PatchMon returned HTTP {response.status_code}.")
                    length = response.headers.get("content-length")
                    if length and int(length) > MAX_RESPONSE_BYTES:
                        raise PatchMonError("PatchMon response exceeded the configured size limit.")
                    body = bytearray()
                    for chunk in response.iter_bytes():
                        body.extend(chunk)
                        if len(body) > MAX_RESPONSE_BYTES:
                            raise PatchMonError("PatchMon response exceeded the configured size limit.")
        except PatchMonError:
            raise
        except (httpx.HTTPError, OSError, ValueError) as exc:
            raise PatchMonError("PatchMon request failed; no provider details were retained.") from exc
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
        return [row for row in rows if isinstance(row, dict)]

    def packages(self, host_id: str) -> list[dict]:
        if not isinstance(host_id, str) or not host_id or len(host_id) > 120 or "/" in host_id:
            raise PatchMonError("PatchMon returned an invalid host identifier.")
        payload = self._get_json(f"/api/v1/api/hosts/{host_id}/packages")
        rows = payload.get("packages")
        if not isinstance(rows, list) or len(rows) > MAX_PACKAGES_PER_HOST:
            raise PatchMonError("PatchMon returned an invalid or oversized package list.")
        return [row for row in rows if isinstance(row, dict)]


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
    return value


def _parse_datetime(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return None


def _security_update(row: dict) -> bool:
    value = row.get("security_update", row.get("is_security_update"))
    return value is True or (isinstance(value, str) and value.strip().lower() in {"true", "yes", "security"})


def sync_patchmon_source(db: Session, source_id: int, worker_id: str) -> dict[str, object]:
    """Synchronise one source under the Phase 1A lease and transactional fence."""
    source = db.get(SecurityCentreSource, source_id)
    if source is None or source.provider_key != "patchmon":
        return {"status": "not_found"}
    lease = acquire_lease(db, source_id, worker_id)
    if lease is None:
        db.rollback()
        return {"status": "not_claimed"}
    snapshot = SecurityCentrePatchMonSnapshot(source_id=source_id, status="running")
    db.add(snapshot)
    db.flush()
    try:
        client = PatchMonClient(source)
        hosts = client.hosts()
        rows: list[tuple[dict, list[dict]]] = [(row, client.packages(_host_id(row))) for row in hosts]
        now = datetime.utcnow()
        for row, packages in rows:
            provider_id = _host_id(row)
            host = db.query(SecurityCentrePatchMonHost).filter_by(source_id=source_id, provider_host_id=provider_id).one_or_none()
            if host is None:
                host = SecurityCentrePatchMonHost(source_id=source_id, provider_host_id=provider_id, mapping_state="unmatched")
                db.add(host)
            stats = row.get("stats") if isinstance(row.get("stats"), dict) else {}
            security_count = sum(1 for package in packages if _security_update(package))
            outdated = stats.get("outdated_packages") if isinstance(stats.get("outdated_packages"), int) else len(packages)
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
            host.host_groups_json = json.dumps(row.get("host_groups") if isinstance(row.get("host_groups"), list) else row.get("groups", []))[:16000]
            host.stats_json = json.dumps(stats)[:16000]
            host.last_update_at = _parse_datetime(row.get("last_update"))
            host.last_seen_at = _parse_datetime(row.get("last_seen"))
            host.last_synced_at = now
            db.flush()
            for package in packages:
                name = _text(package, "name", "package_name", limit=255)
                if not name:
                    continue
                db.add(SecurityCentrePatchMonPackage(
                    snapshot_id=snapshot.id,
                    host_id=host.id,
                    package_name=name,
                    installed_version=_text(package, "installed_version", "current_version", limit=255),
                    available_version=_text(package, "available_version", "new_version", limit=255),
                    package_type=_text(package, "type", "package_type", limit=80),
                    is_security_update=_security_update(package),
                    evidence_json=json.dumps({"source": "patchmon", "provider_host_id": provider_id})[:1000],
                ))
            snapshot.security_update_count += security_count
            snapshot.outdated_count = (snapshot.outdated_count or 0) + max(0, int(outdated))
        snapshot.host_count = len(rows)
        snapshot.up_to_date_count = sum(1 for row, packages in rows if not packages)
        snapshot.status = "complete"
        snapshot.completed_at = now
        source.last_success_at = now
        source.validation_error = None
        configuration = db.get(SecurityCentreConfiguration, 1)
        retention = max(1, min(3650, configuration.retention_days if configuration else 90))
        cutoff = now - timedelta(days=retention)
        for old in db.query(SecurityCentrePatchMonSnapshot).filter(
            SecurityCentrePatchMonSnapshot.source_id == source_id,
            SecurityCentrePatchMonSnapshot.completed_at < cutoff,
        ).all():
            db.delete(old)
        if not complete_lease(db, lease, checkpoint_cursor=str(snapshot.id)):
            db.rollback()
            return {"status": "fenced"}
        db.commit()
        return {"status": "complete", "snapshot_id": snapshot.id, "host_count": len(rows)}
    except PatchMonError as exc:
        db.rollback()
        source = db.get(SecurityCentreSource, source_id)
        if source:
            source.validation_error = str(exc)[:500]
            db.commit()
        return {"status": "failed", "error": str(exc)}
    except Exception:
        db.rollback()
        logger.exception("security_centre.patchmon.sync_failed source_id=%s", source_id)
        source = db.get(SecurityCentreSource, source_id)
        if source:
            source.validation_error = "PatchMon synchronisation failed; inspect integration health."
            db.commit()
        return {"status": "failed", "error": "PatchMon synchronisation failed."}


async def patchmon_poll_loop() -> None:
    """Poll only active, validated PatchMon sources; lease ownership fences duplicates."""
    from app.db.session import SessionLocal
    from app.models.models import SecurityCentreConfiguration

    def run_one(source_id: int, worker_id: str) -> dict[str, object]:
        with SessionLocal() as session:
            return sync_patchmon_source(session, source_id, worker_id)

    while True:
        await asyncio.sleep(15)
        with SessionLocal() as db:
            configuration = db.get(SecurityCentreConfiguration, 1)
            if not configuration or configuration.lifecycle_state != "active":
                continue
            now = datetime.utcnow()
            sources = db.query(SecurityCentreSource).filter(
                SecurityCentreSource.provider_key == "patchmon",
                SecurityCentreSource.is_enabled.is_(True),
                SecurityCentreSource.validation_state == "validated",
            ).all()
            due = [
                source for source in sources
                if source.last_success_at is None
                or now - source.last_success_at >= timedelta(seconds=configuration.sync_interval_seconds)
            ]
        for source in due:
            await asyncio.to_thread(run_one, source.id, f"scheduled:{id(asyncio.current_task())}")
