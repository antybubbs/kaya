from fnmatch import fnmatch
import ipaddress
import json
import logging
import re
import threading
from time import monotonic
from urllib.parse import urlparse, urlsplit

from sqlalchemy import event
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.branding import APP_BRAND_NAME
from app.models.models import OIDCProvider, RemoteManagerSetting


logger = logging.getLogger(__name__)
SECURITY_CACHE_MAX_AGE_SECONDS = 5.0
_security_cache_guard = threading.RLock()
_security_cache: tuple[dict[str, str], str | None] | None = None
_security_cache_engine_id: int | None = None
_security_cache_loaded_at = 0.0
_security_cache_stale = True
_security_cache_lock_warning_at = 0.0


DEFAULT_SITE_SETTINGS = {
    "app_name": APP_BRAND_NAME,
    "base_url": "http://localhost:8080",
    "github_repo": "antybubbs/Kaya",
    "version_check_interval_seconds": "1800",
    "timezone_region": "UTC",
    "guacd_host": "",
    "guacd_port": "",
    "max_upload_mb": "25",
    "trusted_hosts_enabled": "",
    "allowed_hosts": "",
    "csp_frame_ancestors": "none",
    "csp_frame_ancestor_sources": "",
    "hsts_enabled": "",
    "hsts_include_subdomains": "",
    "hsts_max_age": "31536000",
    "rdp_token_ttl_minutes": "10",
    "backup_storage_type": "local",
    "backup_storage_path": "/mnt/backups",
    "backup_remote_host": "",
    "backup_remote_share": "",
    "backup_remote_username": "",
    "backup_remote_password": "",
    "backup_targets_json": "[]",
    "backup_default_target_name": "",
    "dashboard_customisation_enabled": "1",
    "dashboard_monitor_mode_enabled": "1",
    "dashboard_poll_interval_seconds": "10",
    "dashboard_recent_activity_limit": "10",
    "dashboard_show_source_age": "1",
    "dashboard_attention_required": "1",
    "dashboard_globally_disabled_widgets": "",
    "network_monitor_latency_warning_ms": "100",
    "network_monitor_latency_critical_ms": "250",
    "network_monitor_packet_loss_warning_percent": "5",
    "network_monitor_packet_loss_critical_percent": "25",
    "network_monitor_degraded_threshold": "2",
    "network_monitor_failure_threshold": "3",
    "network_monitor_recovery_threshold": "3",
    "network_monitor_recovery_state_enabled": "1",
    "high_availability_enabled": "",
    "backup_manager_enabled": "1",
    "dns_manager_enabled": "1",
    "dns_collector_enabled": "1",
    "dns_refresh_interval_seconds": "300",
    "dns_known_hostnames": "[]",
    "dns_vlan_integration_enabled": "1",
    "dns_match_suggestions_enabled": "1",
    "dns_auto_link_exact_mac": "",
    "dns_auto_update_dynamic_ip": "",
    "dns_stale_client_days": "30",
    "dns_retain_client_history": "1",
    "dns_client_history_days": "365",
    "dns_observation_history_days": "30",
    "dns_dhcp_history_days": "90",
    "dns_traffic_history_days": "30",
    "dns_vlan_enrichment_enabled": "1",
    "dns_update_empty_managed_hostname": "",
    "network_scan_hostname_lookup": "",
    "network_scan_keep_days": "90",
    "asset_assignment_purge_enabled": "",
    "asset_assignment_purge_days": "7",
    "asset_assignment_purge_last_result": "",
    "asset_assignment_purge_last_scheduled": "",
    "data_integrity_schedule_hours": "24",
    "data_integrity_notify_critical": "1",
    "authentication_mode": "local_only",
    "oidc_button_label": "Sign in with SSO",
    "oidc_auto_redirect_required": "1",
    "oidc_show_local_preferred": "1",
    "oidc_post_login_path": "/dashboard",
    "oidc_post_logout_path": "/login",
    "oidc_emergency_local_enabled": "1",
    "oidc_required_risk_acknowledged": "",
    "secret_vault_oidc_mfa_policy": "either",
    "secret_vault_oidc_accepted_acr": "",
    "secure_send_enabled": "1",
    "security_centre_enabled": "",
    "secure_send_default_expiry": "24h",
    "secure_send_max_expiry_days": "7",
    "secure_send_max_upload_mb": "25",
    "secure_send_allow_one_download": "1",
    "secure_send_vault_integration": "1",
    "secure_send_gateway_hostname": "http://localhost:8999",
    "secure_send_email_notifications": "1",
    "smtp_enabled": "",
    "smtp_host": "",
    "smtp_port": "587",
    "smtp_use_tls": "1",
    "smtp_use_ssl": "",
    "smtp_username": "",
    "smtp_password": "",
    "smtp_from_email": "",
    "smtp_from_name": APP_BRAND_NAME,
    "email_include_branding": "1",
    "email_template_password_reset_subject": "Reset your {app_name} password",
    "email_template_password_reset_body": (
        "A password reset was requested for your {app_name} account.\n\n"
        "Use this link within {expiry_hours} hour to set a new password:\n"
        "{reset_link}\n\n"
        "If you did not request this, you can ignore this email."
    ),
    "email_template_secure_send_subject": "{sender_name} sent you a secure package",
    "email_template_secure_send_body": (
        "Hello {recipient_name},\n\n"
        "{sender_name} has sent you a secure package using {app_name}.\n\n"
        "Open secure package:\n"
        "{secure_link}\n\n"
        "Package: {package_title}\n"
        "Expires: {expiry_utc}\n\n"
        "For your security, obtain the PIN and passphrase from the sender separately."
    ),
    "notifications_enabled": "1",
    "notifications_in_app_enabled": "1",
    "notifications_push_enabled": "",
    "notifications_email_enabled": "",
    "notifications_allow_customisation": "1",
    "notifications_allow_push_registration": "1",
    "notifications_read_retention_days": "90",
    "notifications_unread_retention_days": "365",
    "notifications_default_severity": "info",
    "notifications_max_per_event": "250",
}

SECURITY_SETTING_KEYS = {
    "base_url",
    "trusted_hosts_enabled",
    "allowed_hosts",
    "csp_frame_ancestors",
    "csp_frame_ancestor_sources",
    "hsts_enabled",
    "hsts_include_subdomains",
    "hsts_max_age",
    "rdp_token_ttl_minutes",
}


def get_site_settings(db: Session, keys) -> dict[str, str]:
    """Bulk-load settings and retain them only for this request-scoped Session."""
    requested = set(keys)
    current_transaction = db.get_transaction()
    if db.info.get("site_settings_transaction") is not current_transaction:
        db.info.pop("site_settings", None)
    cache = db.info.setdefault("site_settings", {})
    missing = requested.difference(cache)
    if missing:
        rows = db.query(RemoteManagerSetting).filter(RemoteManagerSetting.key.in_(missing)).all()
        stored = {row.key: row.value for row in rows}
        app_settings = get_settings()
        for key in missing:
            value = stored.get(key)
            if value is not None:
                cache[key] = value
            elif key in DEFAULT_SITE_SETTINGS:
                cache[key] = DEFAULT_SITE_SETTINGS[key]
            else:
                cache[key] = str(getattr(app_settings, key, ""))
        db.info["site_settings_transaction"] = db.get_transaction()
    return {key: cache[key] for key in requested}


def get_site_setting(db: Session, key: str) -> str:
    return get_site_settings(db, {key})[key]


def load_security_settings(db: Session) -> dict[str, str]:
    return get_site_settings(db, SECURITY_SETTING_KEYS)


def oidc_form_action_source(db: Session) -> str | None:
    """Return a CSP-safe origin for the enabled provider's authorization endpoint."""
    provider = db.query(OIDCProvider).filter_by(is_enabled=True).order_by(OIDCProvider.id.asc()).first()
    if not provider:
        return None
    candidates: list[str] = []
    if provider.metadata_json:
        try:
            metadata = json.loads(provider.metadata_json)
            if isinstance(metadata, dict) and metadata.get("authorization_endpoint"):
                candidates.append(str(metadata["authorization_endpoint"]))
        except (TypeError, ValueError):
            pass
    candidates.append(provider.issuer or "")
    for candidate in candidates:
        parsed = urlsplit(candidate.strip())
        hostname = (parsed.hostname or "").lower()
        localhost = hostname in {"localhost", "127.0.0.1", "::1"}
        if not hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            continue
        if parsed.scheme != "https" and not (parsed.scheme == "http" and localhost):
            continue
        if not localhost and _invalid_host_reason(hostname):
            continue
        try:
            port = parsed.port
        except ValueError:
            continue
        host = f"[{hostname}]" if ":" in hostname else hostname
        return f"{parsed.scheme}://{host}{f':{port}' if port else ''}"
    return None


def invalidate_security_settings_cache() -> None:
    """Mark the last-known-good request security snapshot for refresh."""
    global _security_cache_stale
    with _security_cache_guard:
        _security_cache_stale = True


@event.listens_for(Session, "before_commit")
def _track_security_setting_changes(db: Session) -> None:
    changed = set(db.new).union(db.dirty).union(db.deleted)
    db.info["security_settings_changed"] = any(
        isinstance(row, OIDCProvider)
        or (
            isinstance(row, RemoteManagerSetting)
            and row.key in SECURITY_SETTING_KEYS
        )
        for row in changed
    )


@event.listens_for(Session, "after_commit")
def _invalidate_security_settings_after_commit(db: Session) -> None:
    if db.info.pop("security_settings_changed", False):
        invalidate_security_settings_cache()


@event.listens_for(Session, "after_rollback")
def _discard_security_settings_change_marker(db: Session) -> None:
    db.info.pop("security_settings_changed", None)


def cached_security_context(
    db: Session,
    *,
    max_age_seconds: float = SECURITY_CACHE_MAX_AGE_SECONDS,
) -> tuple[dict[str, str], str | None]:
    """Return validated security-header inputs with a lock-safe stale fallback.

    A transient SQLite writer may delay refresh, but it must not replace the
    last successfully loaded controls with permissive defaults.
    """
    global _security_cache, _security_cache_engine_id
    global _security_cache_loaded_at, _security_cache_stale
    global _security_cache_lock_warning_at

    now = monotonic()
    engine_id = id(db.get_bind())
    with _security_cache_guard:
        if (
            _security_cache is not None
            and _security_cache_engine_id == engine_id
            and not _security_cache_stale
            and now - _security_cache_loaded_at < max_age_seconds
        ):
            security, oidc_source = _security_cache
            return dict(security), oidc_source

    try:
        security = load_security_settings(db)
        oidc_source = oidc_form_action_source(db)
        # Do not leave a reader open after refreshing process-wide settings.
        db.rollback()
    except OperationalError:
        db.rollback()
        with _security_cache_guard:
            if _security_cache is None or _security_cache_engine_id != engine_id:
                raise
            security, oidc_source = _security_cache
            if now - _security_cache_lock_warning_at >= 30:
                logger.warning(
                    "database.contention subsystem=security_settings "
                    "operation=cache_refresh fallback=last_known_good"
                )
                _security_cache_lock_warning_at = now
            return dict(security), oidc_source

    with _security_cache_guard:
        _security_cache = (dict(security), oidc_source)
        _security_cache_engine_id = engine_id
        _security_cache_loaded_at = now
        _security_cache_stale = False
    return dict(security), oidc_source


def split_hosts(value: str) -> list[str]:
    return [
        part.strip().lower()
        for part in str(value or "").replace("\r", "\n").replace(",", "\n").split("\n")
        if part.strip()
    ]


def validate_allowed_hosts(value: str) -> list[dict[str, object]]:
    """Return line-aware validation errors without changing the stored value."""
    errors: list[dict[str, object]] = []
    entries = str(value or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for line_number, raw_entry in enumerate(entries, start=1):
        # Commas remain supported for backwards compatibility with existing settings.
        for raw_part in raw_entry.split(","):
            entry = raw_part.strip()
            if not entry:
                continue
            reason = _invalid_host_reason(entry)
            if reason:
                errors.append({"line": line_number, "value": entry, "message": reason})
    return errors


def _invalid_host_reason(entry: str) -> str | None:
    if "://" in entry:
        return "Enter only the hostname or IP address, without http:// or https://."
    if entry == "*":
        return None

    candidate = entry
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    try:
        ipaddress.ip_address(candidate)
        return None
    except ValueError:
        pass

    wildcard = candidate.startswith("*.")
    hostname = candidate[2:] if wildcard else candidate
    if "*" in hostname:
        return "A wildcard is only supported at the start of a domain, for example *.example.com."
    if not re.fullmatch(r"[A-Za-z0-9.-]+", hostname):
        return "Use letters, numbers and hyphens in each hostname label."
    if "." not in hostname:
        return "Enter a fully qualified hostname, such as kaya.example.com, or an IP address."
    if len(hostname) > 253:
        return "The hostname is too long."
    labels = hostname.rstrip(".").split(".")
    hostname_label = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
    if any(not hostname_label.fullmatch(label) for label in labels):
        return "Use letters, numbers and hyphens in each hostname label."
    return None


def host_without_port(value: str) -> str:
    host = str(value or "").strip().lower()
    if host.startswith("["):
        closing = host.find("]")
        if closing < 0:
            return ""
        remainder = host[closing + 1 :]
        if remainder and (
            not remainder.startswith(":")
            or not remainder[1:].isdigit()
            or int(remainder[1:]) > 65535
        ):
            return ""
        return host[1:closing]
    if host.count(":") == 1:
        hostname, port = host.rsplit(":", 1)
        if not port.isdigit() or int(port) > 65535:
            return ""
        return hostname
    return host


def effective_allowed_hosts(security: dict[str, str], settings: Settings | None = None) -> list[str]:
    app_settings = settings or get_settings()
    hosts = {"localhost", "127.0.0.1", "::1", "kaya", "homelab"}
    base_url_host = urlparse(security.get("base_url") or app_settings.base_url).hostname
    if base_url_host:
        hosts.add(base_url_host.lower())
    hosts.update(split_hosts(security.get("allowed_hosts", "")))
    hosts.update(split_hosts(app_settings.allowed_hosts))
    return sorted(hosts)


def host_is_allowed(host: str, allowed_hosts: list[str]) -> bool:
    clean_host = host_without_port(host)
    for pattern in allowed_hosts:
        clean_pattern = host_without_port(pattern)
        if clean_pattern == "*":
            return True
        if clean_pattern.startswith("*."):
            suffix = clean_pattern[1:]
            if clean_host.endswith(suffix) and clean_host != clean_pattern[2:]:
                return True
        if fnmatch(clean_host, clean_pattern):
            return True
    return False


def frame_ancestor_directive(security: dict[str, str]) -> str:
    # Kaya has no supported iframe embedding workflow. Keep the effective
    # policy closed even if an older database still contains the former
    # configurable ``self`` value.
    return "'none'"


def hsts_header_value(security: dict[str, str]) -> str:
    try:
        max_age = max(300, min(int(security.get("hsts_max_age") or 31536000), 63072000))
    except ValueError:
        max_age = 31536000
    value = f"max-age={max_age}"
    if security.get("hsts_include_subdomains") == "1":
        value += "; includeSubDomains"
    return value
