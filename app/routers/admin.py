import json
import logging
import os
import re
import smtplib
import socket
import tempfile
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen
from uuid import uuid4

import smbclient
from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    UploadFile,
)
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse
from fastapi import Response
from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload
from starlette import status

from app.core.branding import APP_BRAND_NAME
from app.core.config import get_settings
from app.core.csrf import csrf_context, validate_csrf_token
from app.core.templating import templates
from app.core.performance import external_call
from app.core.performance import (
    CAPTURE_COLLECTORS,
    add_capture_events,
    capture_bundle,
    capture_status,
    clear_diagnostics,
    diagnostics_snapshot,
    set_diagnostics_enabled,
    start_capture,
    stop_capture,
)
from app.core.security import (
    decrypt_secret,
    encrypt_secret,
    hash_password,
    verify_password,
)
from app.core.totp import (
    decrypted_totp_secret,
    encrypted_totp_secret,
    generate_totp_secret,
    provisioning_uri,
    qr_code_data_uri,
    verify_totp,
)
from app.db.session import get_db
from app.models.models import (
    VLAN,
    AppSession,
    AuditLog,
    BackupJob,
    BackupRecord,
    CustomField,
    CustomFieldValue,
    DHCPRange,
    DNSProviderConfig,
    ExternalIdentity,
    HACluster,
    IPAddress,
    ManagedListItem,
    NetworkMonitor,
    NetworkMonitorWallboardMembership,
    TrafficFlowCollectorGlobalState,
    TrafficFlowCollectorState,
    TrafficMonitoringConfiguration,
    TrafficSource,
    RemoteManagerSetting,
    User,
    VaultSession,
    NetworkScanSchedule,
    TrafficDiscoveryNetworkMapping,
)
from app.routers.auth import require_admin
from app.routers.remote_manager import (
    RDP_SETTING_KEYS,
    TERMINAL_SETTING_KEYS,
    VNC_SETTING_KEYS,
    clean_global_setting,
)
from app.routers.remote_manager import (
    SETTINGS as REMOTE_MANAGER_SETTINGS,
)
from app.services.about import collect_about, reported_agents
from app.services import maintenance
from app.services.audit import (
    audit_purge_query,
    get_audit_settings,
    preview_audit_purge,
    purge_audit_logs,
    save_audit_settings,
    write_audit,
)
from app.services.client_ip import (
    client_ip as trusted_client_ip,
)
from app.services.client_ip import (
    client_ip_details,
    validate_trusted_proxies,
)
from app.services.custom_fields import FIELD_TYPES, make_field_key
from app.services.dns_providers import provider_for
from app.services.exporter import export_ip_addresses_csv, export_licences_csv
from app.services.guacamole_bridge import restart_guacamole_bridge
from app.services.importer import ImportCSVError, import_csv, import_ip_addresses_csv
from app.services.mail import MailConfigurationError, render_email_template, send_mail
from app.services.managed_lists import MANAGED_LIST_MODULES, MANAGED_LISTS, list_label
from app.services.modules import (
    CAPABILITIES,
    MODULE_KEYS,
    accessible_module_keys,
    granted_capability_keys,
    enabled_modules,
    granted_module_keys,
    has_module_access,
    module_access_counts,
    replace_capability_access,
    replace_module_access,
)
from app.services.network_monitor import monitor_label, validate_threshold_values
from app.services.network_scan import HOSTNAME_SETTING, KEEP_CHOICES, KEEP_SETTING, ScanRefused, discard_vlan_observations, keep_days, vlan_network
from app.services.flow_collector import collector_settings
from app.services.table_export import export_row_matches, table_export_response, validate_export_columns, validate_export_filters, validate_export_format
from app.services.network_monitor_wallboard import (
    DISPLAY_DEFAULTS,
    PERMISSION_DEFAULTS,
    VALID_COLUMNS,
    VALID_DENSITIES,
    VALID_LIFETIMES,
    clear_attempts,
    current_public_token,
    ensure_wallboard,
    generate_public_token,
    get_wallboard,
    revoke_sessions,
    set_passcode,
    wallboard_display,
    wallboard_permissions,
)
from app.services.sessions import active_since, revoke_user_sessions
from app.services.site_settings import (
    effective_allowed_hosts,
    frame_ancestor_directive,
    get_site_setting,
    host_is_allowed,
    host_without_port,
    hsts_header_value,
    load_security_settings,
    split_hosts,
    validate_allowed_hosts,
)
from app.services.user_names import clean_name_part, first_name_contains_last_name
from app.services.asset_assignment_purge import (
    DAYS_SETTING as ASSIGNMENT_PURGE_DAYS,
    ENABLED_SETTING as ASSIGNMENT_PURGE_ENABLED,
    PurgeBusy,
    clean_days as clean_assignment_purge_days,
    purge_now as purge_assignment_history,
    purge_status as assignment_purge_status,
)
from app.services.asset_tags import (
    SETTING_DEFAULTS as ASSET_TAG_SETTING_DEFAULTS,
    next_asset_tag_preview,
    synchronise_asset_tag_sequence,
    validate_asset_tag_settings,
)

logger = logging.getLogger(__name__)

router = APIRouter()

ROLES = {"admin", "editor", "viewer"}

CUSTOM_FIELD_MODULES = {
    "ip_addresses": "VLAN/IP Manager",
    "hardware_assets": "Asset Manager",
    "licences": "License Keys",
}
INTERNAL_MODULE_KEYS = {
    "ip_addresses": "vlan_ip_manager",
    "hardware_assets": "asset_manager",
    "licences": "licence_manager",
}
MODULE_SETTINGS_TABS = {
    "module-backup-manager": "backup_manager",
    "module-dashboard": "dashboard",
    "module-dns-manager": "dns_manager",
    "module-network-monitor": "network_monitor",
    "module-network-traffic": "network_monitor",
    "module-vlan-ip-manager": "vlan_ip_manager",
    "module-remote-manager": "remote_manager",
    "module-asset-manager": "asset_manager",
    "module-secret-vault": "secret_vault",
    "module-secure-send": "secure_send",
}


def module_form_context(
    db: Session, target: User | None, selected: set[str] | None = None
) -> dict:
    return {
        "modules": enabled_modules(db),
        "selected_module_keys": (
            selected
            if selected is not None
            else (set(accessible_module_keys(db, target)) if target else set())
        ),
        "capabilities": CAPABILITIES,
        "selected_capability_keys": set(granted_capability_keys(db, target)) if target else set(),
    }


def selected_capability_keys(values) -> set[str]:
    if not isinstance(values, list):
        return set()
    if len(values) > len(CAPABILITIES):
        raise ValueError("One or more selected capabilities are invalid.")
    selected = {value for value in values if isinstance(value, str)}
    if len(selected) != len(values) or selected - set(CAPABILITIES):
        raise ValueError("One or more selected capabilities are invalid.")
    return selected


def audit_capability_changes(request: Request, db: Session, actor: User, target: User, granted: set[str], removed: set[str]) -> None:
    for action, keys in (("capability_granted", granted), ("capability_removed", removed)):
        for key in sorted(keys):
            write_audit(
                db,
                actor,
                action,
                "module_permission",
                f"{target.id}:{key}",
                trusted_client_ip(request),
                detail=f"{'Granted' if action == 'capability_granted' else 'Removed'} {key} for user {target.id}",
                metadata={"target_user_id": target.id, "capability": key},
                force=True,
            )


def selected_module_keys(values) -> set[str]:
    if not isinstance(values, list):
        return set()
    if len(values) > len(MODULE_KEYS) or any(
        not isinstance(value, str) or len(value) > 80 for value in values
    ):
        raise ValueError("One or more selected modules are invalid.")
    selected = set(values)
    if selected - MODULE_KEYS:
        raise ValueError("One or more selected modules are invalid.")
    return selected


def require_data_module(
    request: Request, db: Session, user: User, module: str
) -> tuple[str, str]:
    mapping = {
        "licences": ("licences", "licence_manager"),
        "ip-addresses": ("ip-addresses", "vlan_ip_manager"),
    }
    resolved = mapping.get(module)
    if not resolved:
        raise HTTPException(status_code=404, detail="Module not found")
    if not has_module_access(db, user, resolved[1]):
        write_audit(
            db,
            user,
            "module_access_denied",
            "module_permission",
            resolved[1],
            trusted_client_ip(request),
            detail=f"Access denied to module {resolved[1]}",
            status_code=403,
            metadata={"module_key": resolved[1]},
        )
        raise PermissionError("Module access required")
    return resolved


def require_internal_module(
    request: Request, db: Session, user: User, module: str
) -> str:
    module_key = INTERNAL_MODULE_KEYS.get(module)
    if not module_key:
        raise HTTPException(status_code=404, detail="Module not found")
    if not has_module_access(db, user, module_key):
        write_audit(
            db,
            user,
            "module_access_denied",
            "module_permission",
            module_key,
            trusted_client_ip(request),
            detail=f"Access denied to module {module_key}",
            status_code=403,
            metadata={"module_key": module_key},
        )
        raise PermissionError("Module access required")
    return module


def require_module_settings_tab(request: Request, db: Session, user: User) -> None:
    """Protect direct module-settings deep links with the module grant as well as admin RBAC."""
    tab = str(request.query_params.get("tab") or "")
    if not tab.startswith("module-"):
        return
    if len(tab) > 80:
        raise HTTPException(status_code=404, detail="Module settings not found")
    module_key = MODULE_SETTINGS_TABS.get(tab)
    if not module_key:
        raise HTTPException(status_code=404, detail="Module settings not found")
    require_module_settings_access(request, db, user, module_key)


def require_module_settings_access(
    request: Request, db: Session, user: User, module_key: str
) -> None:
    if module_key not in MODULE_KEYS:
        raise HTTPException(status_code=404, detail="Module settings not found")
    if module_key in granted_module_keys(db, user):
        return
    write_audit(
        db,
        user,
        "module_access_denied",
        "module_permission",
        module_key,
        trusted_client_ip(request),
        detail=f"Access denied to module settings {module_key}",
        status_code=403,
        metadata={"module_key": module_key},
    )
    raise PermissionError("Module access required")


def permitted_internal_modules(
    db: Session, user: User, choices: dict[str, str]
) -> dict[str, str]:
    return {
        module: label
        for module, label in choices.items()
        if has_module_access(db, user, INTERNAL_MODULE_KEYS[module])
    }


SITE_SETTING_KEYS = {
    ASSIGNMENT_PURGE_ENABLED: "",
    ASSIGNMENT_PURGE_DAYS: "7",
    "app_name": APP_BRAND_NAME,
    "base_url": "http://localhost:8080",
    "timezone_region": "UTC",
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
    "performance_diagnostics_enabled": "",
    "performance_diagnostics_enabled_at": "",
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
    "dns_default_provider_id": "",
    "dns_refresh_interval_seconds": "300",
    "dns_cache_enabled": "1",
    "dns_vlan_integration_enabled": "1",
    "dns_match_suggestions_enabled": "1",
    "dns_auto_link_exact_mac": "",
    "dns_auto_update_dynamic_ip": "",
    "dns_stale_client_days": "30",
    "dns_retain_client_history": "1",
    "dns_client_history_days": "365",
    "dns_traffic_history_days": "30",
    "dns_vlan_enrichment_enabled": "1",
    "network_scan_hostname_lookup": "",
    "network_scan_keep_days": "90",
    "dns_update_empty_managed_hostname": "",
    "secret_vault_min_pin_length": "8",
    "secret_vault_max_auto_lock_minutes": "60",
    "secret_vault_sharing_enabled": "1",
    "secret_vault_oidc_mfa_policy": "either",
    "secret_vault_oidc_accepted_acr": "",
    "secure_send_enabled": "1",
    "secure_send_default_expiry": "24h",
    "secure_send_max_expiry_days": "7",
    "secure_send_max_upload_mb": "25",
    "secure_send_allow_one_download": "1",
    "secure_send_vault_integration": "1",
    "secure_send_gateway_hostname": "http://localhost:8999",
    "secure_send_email_notifications": "1",
    **ASSET_TAG_SETTING_DEFAULTS,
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
}
SITE_SETTING_KEYS.update(REMOTE_MANAGER_SETTINGS)


def load_site_settings(db: Session) -> dict[str, str]:
    settings = SITE_SETTING_KEYS.copy()

    rows = (
        db.query(RemoteManagerSetting)
        .filter(RemoteManagerSetting.key.in_(SITE_SETTING_KEYS.keys()))
        .all()
    )

    for row in rows:
        if row.key in {"smtp_password", "backup_remote_password"}:
            settings[row.key] = ""
            settings[f"{row.key}_set"] = "1" if row.value else ""
        else:
            settings[row.key] = row.value or ""

    return settings


def save_site_setting(db: Session, key: str, value: str) -> None:
    if key not in SITE_SETTING_KEYS:
        return

    row = next(
        (
            obj
            for obj in db.new
            if isinstance(obj, RemoteManagerSetting) and obj.key == key
        ),
        None,
    )

    if not row:
        with db.no_autoflush:
            row = (
                db.query(RemoteManagerSetting)
                .filter(RemoteManagerSetting.key == key)
                .first()
            )

    if not row:
        row = RemoteManagerSetting(key=key)
        db.add(row)

    row.value = value.strip()


def save_smtp_password(db: Session, password: str) -> None:
    if not password:
        return
    save_site_setting(db, "smtp_password", encrypt_secret(password))


def save_backup_remote_password(db: Session, password: str) -> None:
    if not password:
        return
    save_site_setting(db, "backup_remote_password", encrypt_secret(password))


def dns_providers_for_admin(db: Session) -> list[DNSProviderConfig]:
    return db.query(DNSProviderConfig).order_by(DNSProviderConfig.name.asc()).all()


def ha_dns_clusters_for_admin(db: Session) -> list[HACluster]:
    return (
        db.query(HACluster)
        .filter(
            HACluster.provider_key == "pihole",
            HACluster.deleted_at.is_(None),
            HACluster.keepalived_status == "DEPLOYED",
        )
        .order_by(HACluster.name.asc())
        .all()
    )


class DNSProviderSettingsError(ValueError):
    pass


def vlan_dependents(db: Session, vlan_id: int) -> list[str]:
    """What still uses a VLAN, in words. An empty list means it can be deleted."""
    found = []
    for model, singular in (
        (IPAddress, "IP record"),
        (DHCPRange, "DHCP range"),
        (TrafficDiscoveryNetworkMapping, "Network Traffic discovery mapping"),
    ):
        count = db.query(model.id).filter(model.vlan_id == vlan_id).count()
        if count:
            found.append(f"{count} {singular}{'' if count == 1 else 's'}")
    return found


def vlan_ip_notice(db: Session, request: Request) -> dict | None:
    """Explain the last VLAN action. Only a code and a VLAN number come from the address."""
    code = request.query_params.get("vlan_notice")
    raw_id = request.query_params.get("vlan_id") or ""
    vlan = db.get(VLAN, int(raw_id)) if raw_id.isdigit() and len(raw_id) < 10 else None
    if code == "scan_settings":
        return {"kind": "success", "text": "Network Scan settings were saved."}
    if code == "deleted":
        return {"kind": "success", "text": "The VLAN was deleted."}
    if code == "subnet_changed" and vlan:
        return {"kind": "warning", "text": f"{vlan.name} was saved with its new subnet. Network Scan is now off for it, and its earlier scan results and automatic scans were removed because they belonged to the old subnet. Turn Network scan on again if you are allowed to scan the new one. Your managed records didn't change."}
    if code == "schedule_removed" and vlan:
        return {"kind": "warning", "text": f"Network Scan is now off for {vlan.name}, and its automatic scans were removed. Earlier results stay until someone deletes them."}
    if code == "scan_refused" and vlan:
        try:
            vlan_network(db, vlan)
            reason = "Try again."
        except ScanRefused as exc:
            reason = str(exc)
        return {"kind": "warning", "text": f"{vlan.name} wasn't saved because Network Scan can't be turned on for it. {reason}"}
    if code == "in_use" and vlan:
        used_by = vlan_dependents(db, vlan.id)
        if not used_by:
            return {"kind": "warning", "text": f"{vlan.name} was in use and wasn't deleted. Nothing uses it now, so you can try again."}
        mapping = " Remove mappings under Network Traffic." if any("mapping" in item for item in used_by) else ""
        return {"kind": "warning", "text": f"{vlan.name} wasn't deleted because it is still used by {', '.join(used_by)}. Move or remove them first.{mapping}"}
    return None


def vlan_audit_values(row: VLAN) -> dict:
    return {"name": row.name, "subnet_cidr": row.subnet_cidr, "description": row.description, "scan_enabled": bool(row.scan_enabled)}


def vlan_ip_admin_context(db: Session) -> dict:
    return {
        "vlan_options": db.query(VLAN).order_by(VLAN.name.asc()).all(),
        "vlan_ip_categories": db.query(ManagedListItem)
        .filter_by(module="ip_addresses", list_key="category")
        .order_by(ManagedListItem.sort_order.asc(), ManagedListItem.value.asc())
        .all(),
        "dhcp_ranges": db.query(DHCPRange).order_by(DHCPRange.name.asc()).all(),
    }


def save_dns_manager_settings(
    db: Session,
    *,
    dns_manager_enabled: str,
    dns_collector_enabled: str,
    dns_default_provider_id: str,
    dns_refresh_interval_seconds: str,
    dns_cache_enabled: str,
    dns_vlan_integration_enabled: str,
    dns_match_suggestions_enabled: str,
    dns_auto_link_exact_mac: str,
    dns_auto_update_dynamic_ip: str,
    dns_stale_client_days: str,
    dns_retain_client_history: str,
    dns_client_history_days: str,
    dns_traffic_history_days: str,
    dns_vlan_enrichment_enabled: str,
    dns_update_empty_managed_hostname: str,
    dns_provider_id: str,
    dns_provider_name: str,
    dns_provider_type: str,
    dns_provider_ha_cluster_id: str,
    dns_provider_base_url: str,
    dns_provider_auth_method: str,
    dns_provider_secret: str,
    dns_provider_ssl_verify: str,
    dns_provider_timeout_seconds: str,
    dns_provider_enabled: str,
    dns_provider_description: str,
    dns_provider_connection_mode: str = "standalone",
    dns_observation_history_days: str = "30",
    dns_dhcp_history_days: str = "90",
) -> DNSProviderConfig | None:
    save_site_setting(db, "dns_manager_enabled", "1" if dns_manager_enabled else "")
    save_site_setting(db, "dns_collector_enabled", "1" if dns_collector_enabled else "")
    save_site_setting(db, "dns_cache_enabled", "1" if dns_cache_enabled else "")
    for key, value in {
        "dns_vlan_integration_enabled": dns_vlan_integration_enabled,
        "dns_match_suggestions_enabled": dns_match_suggestions_enabled,
        "dns_auto_link_exact_mac": dns_auto_link_exact_mac,
        "dns_auto_update_dynamic_ip": dns_auto_update_dynamic_ip,
        "dns_retain_client_history": dns_retain_client_history,
        "dns_vlan_enrichment_enabled": dns_vlan_enrichment_enabled,
        "dns_update_empty_managed_hostname": dns_update_empty_managed_hostname,
    }.items():
        save_site_setting(db, key, "1" if value else "")
    try:
        stale_days = max(1, min(int(dns_stale_client_days or "30"), 3650))
    except ValueError:
        stale_days = 30
    try:
        history_days = max(1, min(int(dns_client_history_days or "365"), 3650))
    except ValueError:
        history_days = 365
    save_site_setting(db, "dns_stale_client_days", str(stale_days))
    save_site_setting(db, "dns_client_history_days", str(history_days))
    try:
        traffic_history_days = max(1, min(int(dns_traffic_history_days or "30"), 3650))
    except ValueError:
        traffic_history_days = 30
    save_site_setting(db, "dns_traffic_history_days", str(traffic_history_days))
    for key, value, default in (
        ("dns_observation_history_days", dns_observation_history_days, "30"),
        ("dns_dhcp_history_days", dns_dhcp_history_days, "90"),
    ):
        clean = str(value or "").strip().lower()
        if clean != "forever":
            try:
                clean = str(max(1, min(int(clean), 3650)))
            except ValueError:
                clean = default
        save_site_setting(db, key, clean)
    try:
        refresh = max(30, min(int(dns_refresh_interval_seconds or "300"), 86400))
    except ValueError:
        refresh = 300
    save_site_setting(db, "dns_refresh_interval_seconds", str(refresh))

    provider = None
    if dns_provider_id.strip().isdigit():
        provider = db.get(DNSProviderConfig, int(dns_provider_id.strip()))
    name = dns_provider_name.strip()
    connection_mode = dns_provider_connection_mode.strip()
    if connection_mode not in {"standalone", "ha_cluster"}:
        raise DNSProviderSettingsError("Choose a valid Pi-hole connection source.")
    requested_cluster = None
    if (
        connection_mode == "ha_cluster"
        and not dns_provider_ha_cluster_id.strip().isdigit()
    ):
        raise DNSProviderSettingsError(
            "Choose a healthy Kaya HA Pi-hole cluster before saving."
        )
    if connection_mode == "ha_cluster":
        requested_cluster = (
            db.query(HACluster)
            .filter(
                HACluster.id == int(dns_provider_ha_cluster_id),
                HACluster.provider_key == "pihole",
                HACluster.deleted_at.is_(None),
                HACluster.keepalived_status == "DEPLOYED",
                HACluster.status == "HEALTHY",
                HACluster.current_active_node_id.isnot(None),
            )
            .first()
        )
        if requested_cluster is None:
            raise DNSProviderSettingsError(
                "That HA cluster is not currently ready for DNS Manager. Confirm it is healthy, deployed, and has exactly one virtual-IP owner."
            )
    base_url = dns_provider_base_url.strip().rstrip("/")
    if requested_cluster is not None:
        base_url = (
            f"http://{requested_cluster.virtual_ip}"
            if requested_cluster.virtual_ip
            else ""
        )
    if not name or not base_url:
        save_site_setting(
            db, "dns_default_provider_id", dns_default_provider_id.strip()
        )
        if connection_mode == "ha_cluster":
            raise DNSProviderSettingsError(
                "Enter a display name and choose a cluster with a virtual IP."
            )
        return None

    if not provider:
        provider = DNSProviderConfig(
            name=name, provider_type="pihole", base_url=base_url
        )
        db.add(provider)
        db.flush()

    provider.name = name
    provider.provider_type = (
        dns_provider_type if dns_provider_type in {"pihole"} else "pihole"
    )
    provider.ha_cluster_id = (
        requested_cluster.id if requested_cluster is not None else None
    )
    provider.base_url = base_url
    if requested_cluster is None:
        provider.auth_method = (
            dns_provider_auth_method
            if dns_provider_auth_method in {"password", "api_token"}
            else "password"
        )
        if dns_provider_secret.strip():
            provider.encrypted_secret = encrypt_secret(dns_provider_secret.strip())
        provider.ssl_verify = bool(dns_provider_ssl_verify)
        try:
            provider.timeout_seconds = max(
                1, min(int(dns_provider_timeout_seconds or "10"), 60)
            )
        except ValueError:
            provider.timeout_seconds = 10
    provider.is_enabled = bool(dns_provider_enabled)
    provider.description = dns_provider_description.strip() or None
    provider.updated_at = datetime.utcnow()
    save_site_setting(db, "dns_default_provider_id", str(provider.id))
    return provider


def save_remote_manager_settings(db: Session, form) -> bool:
    previous_bridge_settings = {
        key: get_site_setting(db, key)
        for key in ("guacamole_enabled", "guacd_host", "guacd_port")
    }
    rdp_enabled = "1" if form.get("rdp_enabled") else "0"
    vnc_enabled = "1" if form.get("vnc_enabled") else "0"
    # Guacamole is infrastructure for graphical protocols, not a third
    # availability switch. Keep it enabled whenever RDP or VNC is enabled so
    # the administrator cannot save a contradictory configuration.
    guacamole_enabled = "1" if rdp_enabled == "1" or vnc_enabled == "1" or form.get("guacamole_enabled") else "0"
    guacd_host = str(form.get("guacd_host", "")).strip()
    try:
        guacd_port = max(
            1, min(int(str(form.get("guacd_port", "4822")) or "4822"), 65535)
        )
    except ValueError:
        guacd_port = 4822

    save_site_setting(db, "guacamole_enabled", guacamole_enabled)
    save_site_setting(db, "ssh_enabled", "1" if form.get("ssh_enabled") else "0")
    save_site_setting(db, "rdp_enabled", rdp_enabled)
    save_site_setting(db, "vnc_enabled", vnc_enabled)
    save_site_setting(
        db, "split_screen_enabled", "1" if form.get("split_screen_enabled") else "0"
    )
    save_site_setting(db, "guacd_host", guacd_host)
    save_site_setting(db, "guacd_port", str(guacd_port))
    for key in (
        "session_idle_timeout_minutes",
        "recording_mode",
        "recording_categories",
        "recording_pause_idle_minutes",
        *TERMINAL_SETTING_KEYS,
        *RDP_SETTING_KEYS,
        *VNC_SETTING_KEYS,
        "ssh_enabled",
        "rdp_enabled",
        "vnc_enabled",
        "vnc_input_mode_enforcement",
    ):
        save_site_setting(db, key, clean_global_setting(key, str(form.get(key, ""))))
    return previous_bridge_settings != {
        "guacamole_enabled": guacamole_enabled,
        "guacd_host": guacd_host,
        "guacd_port": str(guacd_port),
    }


def normalize_backup_targets_json(value: str) -> str:
    try:
        payload = json.loads(value or "[]")
    except (TypeError, ValueError):
        payload = []
    if not isinstance(payload, list):
        payload = []

    cleaned: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in payload:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        key = name.casefold()
        if key in seen:
            continue
        seen.add(key)
        target_type = str(item.get("type") or "local").strip().lower()
        if target_type not in {"local", "smb", "ftp", "sftp"}:
            target_type = "local"
        password = str(item.get("remote_password") or "").strip()
        password_enc = str(item.get("remote_password_enc") or "").strip()
        if password:
            password_enc = encrypt_secret(password)
        cleaned.append(
            {
                "name": name,
                "type": target_type,
                "path": str(item.get("path") or "").strip(),
                "remote_host": str(item.get("remote_host") or "").strip(),
                "remote_share": str(item.get("remote_share") or "").strip(),
                "remote_username": str(item.get("remote_username") or "").strip(),
                "remote_password_enc": password_enc,
            }
        )
    return json.dumps(cleaned, separators=(",", ":"), ensure_ascii=True)


def save_backup_settings(
    db: Session,
    *,
    backup_storage_type: str,
    backup_storage_path: str,
    backup_remote_host: str,
    backup_remote_share: str,
    backup_remote_username: str,
    backup_remote_password: str,
) -> None:
    if backup_storage_type not in {"local", "smb", "ftp", "sftp"}:
        backup_storage_type = "local"
    settings_to_save = {
        "backup_storage_type": backup_storage_type,
        "backup_storage_path": backup_storage_path,
        "backup_remote_host": backup_remote_host,
        "backup_remote_share": backup_remote_share,
        "backup_remote_username": backup_remote_username,
    }
    for key, value in settings_to_save.items():
        save_site_setting(db, key, value)
    save_backup_remote_password(db, backup_remote_password)


def read_saved_backup_password(db: Session, fallback_password: str = "") -> str:
    if fallback_password:
        return fallback_password.strip()
    return decrypt_secret(get_site_setting(db, "backup_remote_password")).strip()


def _resolve_backup_path(path_value: str, base_dir: str = "/mnt/backups") -> Path:
    base = os.path.realpath(base_dir)
    # Force user input to remain relative to base, even if an absolute path is
    # supplied. realpath also follows symbolic links before the check below.
    relative_input = (path_value or "").strip().lstrip("/\\")
    resolved = os.path.realpath(os.path.join(base, relative_input))
    if resolved == base:
        return Path(base)
    if not resolved.startswith(base + os.sep):
        raise ValueError(f"Path must stay within {base}.")
    return Path(resolved)


def resolve_backup_storage_path(path_value: str) -> tuple[Path | None, str | None]:
    try:
        target = _resolve_backup_path(path_value)
    except ValueError as exc:
        return None, str(exc)
    return target, None


def test_directory_read_write(path_value: str) -> tuple[bool, str]:
    target, validation_error = resolve_backup_storage_path(path_value)
    if validation_error:
        return False, validation_error
    if not target.exists():
        return False, f"{target} does not exist from inside Kaya."
    if not target.is_dir():
        return False, f"{target} is not a directory."

    test_file = None
    try:
        with tempfile.NamedTemporaryFile(
            "w",
            delete=False,
            dir=target,
            prefix=".kaya-storage-test-",
            suffix=".txt",
            encoding="utf-8",
        ) as handle:
            test_file = Path(handle.name)
            handle.write("kaya storage test")

        if test_file.read_text(encoding="utf-8") != "kaya storage test":
            return (
                False,
                f"Kaya wrote to {target}, but could not read the same data back.",
            )
        test_file.unlink()
    except OSError as exc:
        return (
            False,
            f"Kaya could not write, read and delete a test file in {target}: {exc}",
        )
    finally:
        if test_file and test_file.exists():
            try:
                test_file.unlink()
            except OSError:
                pass

    return True, f"Kaya can write, read and delete files in {target}."


def test_tcp_connection(host: str, port: int) -> tuple[bool, str]:
    if not host.strip():
        return False, "Remote host is required for this storage type."
    try:
        with external_call():
            with socket.create_connection((host.strip(), port), timeout=8):
                return True, f"Kaya can reach {host.strip()} on port {port}."
    except OSError as exc:
        return False, f"Kaya cannot reach {host.strip()} on port {port}: {exc}"


def smb_unc_path(host: str, remote_share: str, *children: str) -> str:
    host = host.strip().strip("\\/")
    share_path = remote_share.strip().strip("\\/")
    if not host:
        raise ValueError("Remote host is required for SMB storage.")
    if not share_path:
        raise ValueError("Remote share/path is required for SMB storage.")
    parts = [part for part in share_path.replace("\\", "/").split("/") if part]
    share = parts[0]
    path_parts = parts[1:]
    for child in children:
        path_parts.extend(
            part for part in str(child).replace("\\", "/").split("/") if part
        )
    suffix = ("\\" + "\\".join(path_parts)) if path_parts else ""
    return f"\\\\{host}\\{share}{suffix}"


def test_smb_storage(
    *,
    host: str,
    remote_share: str,
    username: str,
    password: str,
) -> tuple[bool, str]:
    try:
        target = smb_unc_path(host, remote_share)
    except ValueError as exc:
        return False, str(exc)

    marker = f".kaya-storage-test-{uuid4().hex}.txt"
    payload = b"kaya storage test"
    test_path = smb_unc_path(host, remote_share, marker)
    try:
        smbclient.register_session(
            host.strip(), username=username.strip() or None, password=password or None
        )
        with smbclient.open_file(test_path, mode="wb") as handle:
            handle.write(payload)
        with smbclient.open_file(test_path, mode="rb") as handle:
            downloaded = handle.read()
        smbclient.remove(test_path)
    except Exception as exc:
        return (
            False,
            f"Kaya could not write, read and delete a test file on SMB target {target}: {exc}",
        )
    finally:
        try:
            smbclient.delete_session(host.strip())
        except Exception:
            logger.debug("SMB verification session cleanup failed", exc_info=True)

    if downloaded != payload:
        return (
            False,
            f"Kaya wrote to SMB target {target}, but the downloaded data did not match.",
        )
    return True, f"Kaya can write, read and delete files on SMB target {target}."


def test_backup_storage_target(
    db: Session,
    *,
    storage_type: str,
    storage_path: str,
    remote_host: str,
    remote_share: str,
    remote_username: str,
    remote_password: str,
) -> tuple[bool, str]:
    storage_type = (
        storage_type if storage_type in {"local", "smb", "ftp", "sftp"} else "local"
    )

    if storage_type == "local":
        return test_directory_read_write(storage_path)

    if storage_type == "ftp":
        return (
            False,
            "Plaintext FTP is disabled because it exposes backup credentials and data. "
            "Edit this retained target and migrate it to SFTP, SMB, or a securely mounted local path.",
        )

    mounted_ok, mounted_detail = test_directory_read_write(storage_path)
    if mounted_ok:
        return (
            True,
            f"{mounted_detail} This is the path Kaya will use for {storage_type.upper()} storage.",
        )

    if storage_type == "smb":
        password = read_saved_backup_password(db, remote_password)
        return test_smb_storage(
            host=remote_host,
            remote_share=remote_share,
            username=remote_username,
            password=password,
        )

    port = 445 if storage_type == "smb" else 22
    reachable, reachable_detail = test_tcp_connection(remote_host, port)
    if reachable:
        return (
            False,
            f"{reachable_detail} Read/write was not verified because {storage_type.upper()} must be mounted at "
            f"{storage_path.strip() or '/mnt/backups'} for Kaya to test file access directly. Mount the share there, "
            "or test it from the backup agent when agent-side remote storage is enabled.",
        )
    return False, f"{mounted_detail} {reachable_detail}"


def save_email_settings(
    db: Session,
    *,
    app_name: str,
    base_url: str,
    github_repo: str,
    version_check_interval_seconds: str,
    guacd_host: str,
    guacd_port: str,
    max_upload_mb: str,
    smtp_enabled: str,
    smtp_host: str,
    smtp_port: str,
    smtp_use_tls: str,
    smtp_use_ssl: str,
    smtp_username: str,
    smtp_password: str,
    smtp_from_email: str,
    smtp_from_name: str,
    email_include_branding: str,
    email_template_password_reset_subject: str,
    email_template_password_reset_body: str,
    email_template_secure_send_subject: str,
    email_template_secure_send_body: str,
) -> None:
    settings_to_save = {
        "app_name": app_name,
        "base_url": base_url,
        "github_repo": github_repo,
        "version_check_interval_seconds": version_check_interval_seconds,
        "guacd_host": guacd_host,
        "guacd_port": guacd_port,
        "max_upload_mb": max_upload_mb,
        "smtp_enabled": "1" if smtp_enabled else "",
        "smtp_host": smtp_host,
        "smtp_port": smtp_port,
        "smtp_use_tls": "1" if smtp_use_tls else "",
        "smtp_use_ssl": "1" if smtp_use_ssl else "",
        "smtp_username": smtp_username,
        "smtp_from_email": smtp_from_email,
        "smtp_from_name": smtp_from_name,
        "email_include_branding": "1" if email_include_branding else "",
        "email_template_password_reset_subject": email_template_password_reset_subject,
        "email_template_password_reset_body": email_template_password_reset_body,
        "email_template_secure_send_subject": email_template_secure_send_subject,
        "email_template_secure_send_body": email_template_secure_send_body,
    }

    for key, value in settings_to_save.items():
        save_site_setting(db, key, value)
    save_smtp_password(db, smtp_password)


def save_security_settings(
    db: Session,
    *,
    trusted_hosts_enabled: str,
    allowed_hosts: str,
    csp_frame_ancestors: str,
    csp_frame_ancestor_sources: str,
    hsts_enabled: str,
    hsts_include_subdomains: str,
    hsts_max_age: str,
    rdp_token_ttl_minutes: str,
) -> None:
    if csp_frame_ancestors != "none":
        csp_frame_ancestors = "none"
    try:
        clean_hsts_max_age = str(max(300, min(int(hsts_max_age or 31536000), 63072000)))
    except ValueError:
        clean_hsts_max_age = "31536000"
    try:
        clean_rdp_ttl = str(max(5, min(int(rdp_token_ttl_minutes or 10), 60)))
    except ValueError:
        clean_rdp_ttl = "10"

    settings_to_save = {
        "trusted_hosts_enabled": "1" if trusted_hosts_enabled else "",
        "allowed_hosts": allowed_hosts,
        "csp_frame_ancestors": csp_frame_ancestors,
        "csp_frame_ancestor_sources": csp_frame_ancestor_sources,
        "hsts_enabled": "1" if hsts_enabled else "",
        "hsts_include_subdomains": "1" if hsts_include_subdomains else "",
        "hsts_max_age": clean_hsts_max_age,
        "rdp_token_ttl_minutes": clean_rdp_ttl,
    }
    for key, value in settings_to_save.items():
        save_site_setting(db, key, value)


def include_current_host(allowed_hosts: str, request: Request) -> str:
    host = host_without_port(request.headers.get("host", ""))

    hosts = split_hosts(allowed_hosts)

    if host and host not in hosts:
        hosts.append(host)

    return "\n".join(hosts)


def security_check_context(request: Request, db: Session) -> dict[str, object]:
    app_settings = get_settings()
    security = load_security_settings(db)
    allowed_hosts = effective_allowed_hosts(security, app_settings)
    current_host = host_without_port(request.headers.get("host", ""))
    host_filter_enabled = security.get("trusted_hosts_enabled") == "1" or bool(
        app_settings.allowed_hosts.strip()
    )
    request_is_https = (
        request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto", "").split(",", 1)[0].strip()
        == "https"
    )
    hsts_enabled = (
        security.get("hsts_enabled") == "1" or app_settings.session_cookie_secure
    )
    proxy = client_ip_details(request)
    return {
        "current_host": current_host,
        "host_filter_enabled": host_filter_enabled,
        "host_allowed": (not host_filter_enabled)
        or host_is_allowed(current_host, allowed_hosts),
        "allowed_hosts": allowed_hosts,
        "frame_ancestors": frame_ancestor_directive(security),
        "hsts_enabled": hsts_enabled,
        "hsts_active": request_is_https and hsts_enabled,
        "hsts_header": hsts_header_value(security) if hsts_enabled else "",
        "request_is_https": request_is_https,
        "rdp_token_ttl_minutes": security.get("rdp_token_ttl_minutes") or "10",
        "client_ip": proxy.client_ip,
        "immediate_ip": proxy.immediate_ip,
        "forwarded_for": proxy.forwarded_for,
        "trusted_proxy": proxy.trusted_proxy,
        "trusted_proxy_config": proxy.trusted_proxy_config,
        "trusted_proxy_config_errors": validate_trusted_proxies(
            proxy.trusted_proxy_config
        ),
        "client_ip_source": proxy.source,
    }


def lookup_public_ip() -> tuple[str, str]:
    services = [
        ("ipify", "https://api.ipify.org?format=json"),
        ("ifconfig.me", "https://ifconfig.me/ip"),
    ]
    last_error = "Public IP check failed"
    for name, url in services:
        try:
            with external_call():
                with urlopen(url, timeout=5) as response:
                    body = response.read(512).decode("utf-8", errors="replace").strip()
            if name == "ipify":
                payload = json.loads(body)
                ip_address = str(payload.get("ip", "")).strip()
            else:
                ip_address = body
            if ip_address:
                return ip_address, name
        except Exception as exc:
            last_error = f"{name}: {type(exc).__name__}"
    raise RuntimeError(last_error)


def lookup_inbound_addresses(host: str) -> list[str]:
    with external_call():
        addresses = {
            result[4][0]
            for result in socket.getaddrinfo(host, None)
            if result[4] and result[4][0]
        }
    return sorted(addresses)


@router.get("/admin")
def admin_home(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    users = db.query(User).count()
    enabled_2fa = db.query(User).filter(User.totp_enabled).count()
    audit_events = db.query(AuditLog).count()

    return templates.TemplateResponse(
        request,
        "admin.html",
        {
            "user": user,
            "users": users,
            "enabled_2fa": enabled_2fa,
            "audit_events": audit_events,
            **csrf_context(request),
        },
    )


@router.get("/team/users")
def users(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    rows = db.query(User).order_by(User.email.asc()).all()
    module_counts = module_access_counts(db, rows)
    enabled_module_count = len(enabled_modules(db))

    return templates.TemplateResponse(
        request,
        "users.html",
        {
            "user": user,
            "rows": rows,
            "module_counts": module_counts,
            "enabled_module_count": enabled_module_count,
            **csrf_context(request),
        },
    )


@router.get("/team/users/export")
def export_users_table(
    request: Request,
    format: str = Query("csv", max_length=8),
    columns: str = Query("", max_length=300),
    filters: str = Query("", max_length=2000),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    format = validate_export_format(format)
    column_map = {
        "name": ("Name", lambda row, counts, total: row.display_name),
        "email": ("Email", lambda row, counts, total: row.email),
        "login-method": ("Login method", lambda row, counts, total: row.authentication_type.replace("_", " ").title()),
        "oidc-provider": ("OIDC provider", lambda row, counts, total: row.external_identities[0].provider.name if row.external_identities else ""),
        "last-oidc-login": ("Last OIDC login", lambda row, counts, total: row.external_identities[0].last_login_at.isoformat() if row.external_identities and row.external_identities[0].last_login_at else "Never"),
        "role": ("Role", lambda row, counts, total: row.role),
        "modules": ("Modules", lambda row, counts, total: "All" if total and counts.get(row.id, 0) == total else counts.get(row.id, 0)),
        "role-source": ("Role source", lambda row, counts, total: row.role_source.title()),
        "status": ("Status", lambda row, counts, total: "Active" if row.is_active else "Disabled"),
        "break-glass": ("Break glass", lambda row, counts, total: "Yes" if row.is_break_glass else "No"),
        "two-factor": ("2FA", lambda row, counts, total: "Enabled" if row.totp_enabled else "Off"),
        "created": ("Created", lambda row, counts, total: row.created_at.isoformat() if row.created_at else ""),
    }
    selected_columns = validate_export_columns(columns, list(column_map))
    active_filters = validate_export_filters(filters, list(column_map))
    rows = db.query(User).order_by(User.email.asc()).all()
    module_counts = module_access_counts(db, rows)
    enabled_module_count = len(enabled_modules(db))
    rows = [
        row for row in rows
        if all(needle in str(column_map[key][1](row, module_counts, enabled_module_count) or "").casefold() for key, needle in active_filters.items())
    ]
    write_audit(
        db, user, "export", "users", None, trusted_client_ip(request),
        detail=f"Exported {len(rows)} user rows as {format}; columns={len(selected_columns)}",
    )
    return table_export_response(
        table_name="users",
        headers=[column_map[key][0] for key in selected_columns],
        rows=(
            [column_map[key][1](row, module_counts, enabled_module_count) for key in selected_columns]
            for row in rows
        ),
        export_format=format,
    )


@router.get("/team/users/new")
def new_user(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    return templates.TemplateResponse(
        request,
        "user_form.html",
        {
            "user": user,
            "target": None,
            "roles": sorted(ROLES),
            "error": None,
            "field_errors": {},
            "form_values": {},
            **module_form_context(db, None),
            **csrf_context(request),
        },
    )


@router.post("/team/users/new")
def create_user(
    request: Request,
    email: str = Form(..., max_length=255),
    first_name: str = Form("", max_length=120),
    last_name: str = Form("", max_length=120),
    password: str = Form(..., min_length=12, max_length=255),
    role: str = Form("viewer"),
    module_keys: list[str] = Form(default=[]),
    capability_keys: list[str] = Form(default=[]),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)

    role = role if role in ROLES else "viewer"
    try:
        selected_modules = selected_module_keys(module_keys)
        selected_capabilities = selected_capability_keys(capability_keys)
    except ValueError as exc:
        return templates.TemplateResponse(
            request,
            "user_form.html",
            {
                "user": user,
                "target": None,
                "roles": sorted(ROLES),
                "error": str(exc),
                "field_errors": {},
                "form_values": {},
                **module_form_context(db, None),
                **csrf_context(request),
            },
            status_code=400,
        )
    email = email.strip().lower()
    first_name = clean_name_part(first_name)
    last_name = clean_name_part(last_name)

    if first_name_contains_last_name(first_name, last_name):
        return templates.TemplateResponse(
            request,
            "user_form.html",
            {
                "user": user,
                "target": None,
                "roles": sorted(ROLES),
                "error": None,
                "field_errors": {
                    "first_name": "Enter only the given name here; the surname is already in the last name field."
                },
                "form_values": {
                    "email": email,
                    "first_name": first_name,
                    "last_name": last_name,
                    "role": role,
                },
                **module_form_context(db, None, selected_modules),
                **csrf_context(request),
            },
            status_code=400,
        )

    if db.query(User).filter(User.email == email).first():
        return templates.TemplateResponse(
            request,
            "user_form.html",
            {
                "user": user,
                "target": None,
                "roles": sorted(ROLES),
                "error": "A user with that email already exists.",
                "field_errors": {"email": "This email address is already in use."},
                "form_values": {
                    "email": email,
                    "first_name": first_name,
                    "last_name": last_name,
                    "role": role,
                },
                **module_form_context(db, None, selected_modules),
                **csrf_context(request),
            },
            status_code=400,
        )

    row = User(
        email=email,
        first_name=first_name,
        last_name=last_name,
        password_hash=hash_password(password),
        role=role,
        is_active=True,
    )

    db.add(row)
    db.flush()
    added_modules, _ = replace_module_access(db, row, selected_modules, user)
    added_capabilities, _ = replace_capability_access(db, row, selected_capabilities, user)
    db.commit()
    audit_capability_changes(request, db, user, row, added_capabilities, set())

    write_audit(
        db,
        user,
        "create",
        "user",
        str(row.id),
        request.client.host if request.client else None,
        detail=email,
        metadata={"module_keys": sorted(added_modules)},
    )
    for module_key in sorted(added_modules):
        write_audit(
            db,
            user,
            "module_access_granted",
            "module_permission",
            f"{row.id}:{module_key}",
            trusted_client_ip(request),
            detail=f"Granted {module_key} to user {row.id}",
            metadata={"target_user_id": row.id, "module_key": module_key},
        )

    return RedirectResponse("/team/users", status_code=303)


@router.get("/team/users/{user_id}/edit")
def edit_user(
    request: Request,
    user_id: int,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    target = db.get(User, user_id)

    if not target:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    return templates.TemplateResponse(
        request,
        "user_form.html",
        {
            "user": user,
            "target": target,
            "roles": sorted(ROLES),
            "error": None,
            "field_errors": {},
            "form_values": {},
            **module_form_context(db, target),
            **csrf_context(request),
        },
    )


@router.post("/team/users/{user_id}/edit")
def update_user(
    request: Request,
    user_id: int,
    email: str = Form(..., max_length=255),
    first_name: str = Form("", max_length=120),
    last_name: str = Form("", max_length=120),
    password: str = Form("", max_length=255),
    role: str = Form("viewer"),
    module_keys: list[str] = Form(default=[]),
    capability_keys: list[str] = Form(default=[]),
    is_active: str = Form(""),
    is_break_glass: str = Form(""),
    role_source: str = Form("local"),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)

    target = db.get(User, user_id)

    if not target:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    try:
        selected_modules = selected_module_keys(module_keys)
        selected_capabilities = selected_capability_keys(capability_keys)
    except ValueError as exc:
        return templates.TemplateResponse(
            request,
            "user_form.html",
            {
                "user": user,
                "target": target,
                "roles": sorted(ROLES),
                "error": str(exc),
                "field_errors": {},
                "form_values": {},
                **module_form_context(db, target),
                **csrf_context(request),
            },
            status_code=400,
        )

    if target.id == user.id and (role != "admin" or not is_active):
        return templates.TemplateResponse(
            request,
            "user_form.html",
            {
                "user": user,
                "target": target,
                "roles": sorted(ROLES),
                "error": "You cannot remove your own admin access or deactivate yourself.",
                **module_form_context(db, target, selected_modules),
                **csrf_context(request),
            },
            status_code=400,
        )

    role = role if role in ROLES else "viewer"
    clean_first_name = clean_name_part(first_name)
    clean_last_name = clean_name_part(last_name)
    if first_name_contains_last_name(clean_first_name, clean_last_name):
        return templates.TemplateResponse(
            request,
            "user_form.html",
            {
                "user": user,
                "target": target,
                "roles": sorted(ROLES),
                "error": None,
                "field_errors": {
                    "first_name": "Enter only the given name here; the surname is already in the last name field."
                },
                "form_values": {
                    "email": email.strip().lower(),
                    "first_name": clean_first_name,
                    "last_name": clean_last_name,
                    "role": role,
                    "is_active": bool(is_active),
                    "is_break_glass": is_break_glass == "1",
                    "role_source": role_source,
                },
                **module_form_context(db, target, selected_modules),
                **csrf_context(request),
            },
            status_code=400,
        )

    target.email = email.strip().lower()
    target.first_name = clean_first_name
    target.last_name = clean_last_name
    target.role = role
    target.is_active = bool(is_active)
    if not target.is_active:
        from app.models.models import PushSubscription
        db.query(PushSubscription).filter_by(user_id=target.id, status="active", revoked_at=None).update(
            {PushSubscription.status: "revoked", PushSubscription.revoked_at: datetime.utcnow()}, synchronize_session=False
        )
    requested_break_glass = is_break_glass == "1"
    if requested_break_glass and (
        role != "admin"
        or not target.is_active
        or not (password or target.password_hash)
    ):
        return templates.TemplateResponse(
            request,
            "user_form.html",
            {
                "user": user,
                "target": target,
                "roles": sorted(ROLES),
                "error": "Break-glass access requires an active administrator with a local password.",
                **module_form_context(db, target, selected_modules),
                **csrf_context(request),
            },
            status_code=400,
        )
    target.is_break_glass = requested_break_glass
    target.role_source = role_source if role_source in {"local", "oidc"} else "local"
    identity = db.query(ExternalIdentity).filter_by(user_id=target.id).first()
    if identity:
        identity.role_management = target.role_source

    if password:
        if len(password) < 12:
            return templates.TemplateResponse(
                request,
                "user_form.html",
                {
                    "user": user,
                    "target": target,
                    "roles": sorted(ROLES),
                    "error": "New passwords must be at least 12 characters.",
                    **module_form_context(db, target, selected_modules),
                    **csrf_context(request),
                },
                status_code=400,
            )

        target.password_hash = hash_password(password)
        target.authentication_type = "local_and_oidc" if identity else "local"

    granted_modules, removed_modules = replace_module_access(
        db, target, selected_modules, user
    )
    granted_capabilities, removed_capabilities = replace_capability_access(
        db, target, selected_capabilities, user
    )
    db.query(VaultSession).filter(
        VaultSession.user_id == target.id, VaultSession.revoked_at.is_(None)
    ).update({VaultSession.revoked_at: datetime.utcnow()}, synchronize_session=False)
    revoke_user_sessions(
        db,
        target.id,
        except_session_id=(
            request.session.get("session_id") if target.id == user.id else None
        ),
    )
    db.commit()
    audit_capability_changes(request, db, user, target, granted_capabilities, removed_capabilities)

    write_audit(
        db,
        user,
        "update",
        "user",
        str(target.id),
        request.client.host if request.client else None,
        detail=target.email,
        metadata={
            "modules_granted": sorted(granted_modules),
            "modules_removed": sorted(removed_modules),
        },
    )

    for module_key in sorted(granted_modules):
        write_audit(
            db,
            user,
            "module_access_granted",
            "module_permission",
            f"{target.id}:{module_key}",
            trusted_client_ip(request),
            detail=f"Granted {module_key} to user {target.id}",
            metadata={"target_user_id": target.id, "module_key": module_key},
        )
    for module_key in sorted(removed_modules):
        write_audit(
            db,
            user,
            "module_access_removed",
            "module_permission",
            f"{target.id}:{module_key}",
            trusted_client_ip(request),
            detail=f"Removed {module_key} from user {target.id}",
            metadata={"target_user_id": target.id, "module_key": module_key},
        )

    return RedirectResponse("/team/users", status_code=303)


@router.post("/team/users/{user_id}/reset-2fa")
def reset_user_2fa(
    request: Request,
    user_id: int,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)

    target = db.get(User, user_id)

    if not target:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    target.totp_secret = None
    target.totp_enabled = False
    db.query(VaultSession).filter(
        VaultSession.user_id == target.id, VaultSession.revoked_at.is_(None)
    ).update({VaultSession.revoked_at: datetime.utcnow()}, synchronize_session=False)
    revoke_user_sessions(
        db,
        target.id,
        except_session_id=(
            request.session.get("session_id") if target.id == user.id else None
        ),
    )
    db.commit()

    write_audit(
        db,
        user,
        "reset_2fa",
        "user",
        str(target.id),
        request.client.host if request.client else None,
        detail=target.email,
    )

    return RedirectResponse("/team/users", status_code=303)


@router.get("/data/import-export")
def import_page(
    request: Request,
    module: str = "licences",
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    active_module, _ = require_data_module(request, db, user, module)
    return templates.TemplateResponse(
        request,
        "import.html",
        {
            "user": user,
            "active_module": active_module,
            "message": None,
            "error": None,
            **csrf_context(request),
        },
    )


@router.post("/data/import-export/import/{module}")
async def import_upload(
    request: Request,
    module: str,
    file: UploadFile = File(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)

    active_module, _ = require_data_module(request, db, user, module)
    filename = file.filename or ""

    if not filename.lower().endswith(".csv"):
        return templates.TemplateResponse(
            request,
            "import.html",
            {
                "user": user,
                "active_module": active_module,
                "message": None,
                "error": "Only CSV files are currently supported.",
                **csrf_context(request),
            },
            status_code=400,
        )

    max_upload_mb = int(get_site_setting(db, "max_upload_mb"))
    max_bytes = max_upload_mb * 1024 * 1024
    contents = await file.read(max_bytes + 1)

    if len(contents) > max_bytes:
        return templates.TemplateResponse(
            request,
            "import.html",
            {
                "user": user,
                "active_module": active_module,
                "message": None,
                "error": f"CSV file is larger than {max_upload_mb} MB.",
                **csrf_context(request),
            },
            status_code=413,
        )

    with tempfile.NamedTemporaryFile(delete=False, suffix=".csv") as tmp:
        tmp.write(contents)
        tmp_path = tmp.name

    try:
        if active_module == "ip-addresses":
            count = import_ip_addresses_csv(
                db,
                user,
                tmp_path,
                request.client.host if request.client else None,
            )
            label = "IP address"
        else:
            count = import_csv(
                db,
                user,
                tmp_path,
                request.client.host if request.client else None,
            )
            label = "licence"
    except ImportCSVError as exc:
        return templates.TemplateResponse(
            request,
            "import.html",
            {
                "user": user,
                "active_module": active_module,
                "message": None,
                "error": str(exc),
                **csrf_context(request),
            },
            status_code=400,
        )
    finally:
        Path(tmp_path).unlink(missing_ok=True)

    return templates.TemplateResponse(
        request,
        "import.html",
        {
            "user": user,
            "active_module": active_module,
            "message": f"Imported or updated {count} {label} records.",
            "error": None,
            **csrf_context(request),
        },
    )


@router.post("/data/import-export/export/{module}")
def export_csv(
    request: Request,
    module: str,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    active_module, _ = require_data_module(request, db, user, module)

    if active_module == "ip-addresses":
        csv_data = export_ip_addresses_csv(db)
        entity = "ip_address"
        filename = "kaya-ip-addresses.csv"
        detail = "Exported IP address CSV"
    else:
        csv_data = export_licences_csv(db)
        entity = "licence"
        filename = "kaya-licences.csv"
        detail = "Exported licence CSV"

    write_audit(
        db,
        user,
        "export",
        entity,
        None,
        request.client.host if request.client else None,
        detail=detail,
    )

    return PlainTextResponse(
        csv_data,
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@router.get("/data/custom-fields")
def custom_fields(
    request: Request,
    module: str = "ip_addresses",
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    active_module = require_internal_module(request, db, user, module)
    available_modules = permitted_internal_modules(db, user, CUSTOM_FIELD_MODULES)

    rows = (
        db.query(CustomField)
        .filter(CustomField.module == active_module)
        .order_by(CustomField.sort_order.asc(), CustomField.label.asc())
        .all()
    )

    return templates.TemplateResponse(
        request,
        "custom_fields.html",
        {
            "user": user,
            "modules": available_modules,
            "active_module": active_module,
            "rows": rows,
            "field_types": FIELD_TYPES,
            "error": None,
            **csrf_context(request),
        },
    )


@router.post("/data/custom-fields")
def create_custom_field(
    request: Request,
    module: str = Form("ip_addresses"),
    label: str = Form(..., max_length=120),
    field_type: str = Form("text"),
    options: str = Form("", max_length=5000),
    is_required: str = Form(""),
    sort_order: int = Form(0),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)

    active_module = require_internal_module(request, db, user, module)
    available_modules = permitted_internal_modules(db, user, CUSTOM_FIELD_MODULES)
    clean_label = label.strip()
    clean_type = field_type if field_type in FIELD_TYPES else "text"
    clean_options = options.strip()

    rows = (
        db.query(CustomField)
        .filter(CustomField.module == active_module)
        .order_by(CustomField.sort_order.asc(), CustomField.label.asc())
        .all()
    )

    if not clean_label:
        return templates.TemplateResponse(
            request,
            "custom_fields.html",
            {
                "user": user,
                "modules": available_modules,
                "active_module": active_module,
                "rows": rows,
                "field_types": FIELD_TYPES,
                "error": "Field name is required.",
                **csrf_context(request),
            },
            status_code=400,
        )

    if clean_type in {"radio", "select"} and not clean_options:
        return templates.TemplateResponse(
            request,
            "custom_fields.html",
            {
                "user": user,
                "modules": available_modules,
                "active_module": active_module,
                "rows": rows,
                "field_types": FIELD_TYPES,
                "error": "List fields need one option per line.",
                **csrf_context(request),
            },
            status_code=400,
        )

    field_key = make_field_key(clean_label)

    if (
        db.query(CustomField)
        .filter(
            CustomField.module == active_module,
            CustomField.field_key == field_key,
        )
        .first()
    ):
        return templates.TemplateResponse(
            request,
            "custom_fields.html",
            {
                "user": user,
                "modules": available_modules,
                "active_module": active_module,
                "rows": rows,
                "field_types": FIELD_TYPES,
                "error": "A field with that name already exists for this module.",
                **csrf_context(request),
            },
            status_code=400,
        )

    row = CustomField(
        module=active_module,
        label=clean_label,
        field_key=field_key,
        field_type=clean_type,
        options=clean_options or None,
        is_required=bool(is_required),
        is_active=True,
        sort_order=sort_order,
    )

    db.add(row)
    db.commit()

    write_audit(
        db,
        user,
        "create",
        "custom_field",
        str(row.id),
        request.client.host if request.client else None,
        detail=f"{CUSTOM_FIELD_MODULES[active_module]}: {clean_label}",
    )

    params = urlencode({"module": active_module})

    return RedirectResponse(
        f"/data/custom-fields?{params}",
        status_code=303,
    )


@router.post("/data/custom-fields/{field_id}/toggle")
def toggle_custom_field(
    request: Request,
    field_id: int,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)

    row = db.get(CustomField, field_id)

    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Custom field not found",
        )

    require_internal_module(request, db, user, row.module)
    row.is_active = not row.is_active
    db.commit()

    write_audit(
        db,
        user,
        "update",
        "custom_field",
        str(row.id),
        request.client.host if request.client else None,
        detail=f"{row.label}: {'active' if row.is_active else 'inactive'}",
    )

    return RedirectResponse(
        f"/data/custom-fields?module={row.module}",
        status_code=303,
    )


@router.post("/data/custom-fields/{field_id}/delete")
def delete_custom_field(
    request: Request,
    field_id: int,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    row = db.get(CustomField, field_id)
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Custom field not found"
        )
    require_internal_module(request, db, user, row.module)
    module = row.module
    label = row.label
    db.query(CustomFieldValue).filter(CustomFieldValue.field_id == row.id).delete(
        synchronize_session=False
    )
    db.delete(row)
    db.commit()
    write_audit(
        db,
        user,
        "delete",
        "custom_field",
        str(field_id),
        request.client.host if request.client else None,
        detail=label,
    )
    return RedirectResponse(f"/data/custom-fields?module={module}", status_code=303)


@router.get("/data/categories")
def categories(
    request: Request,
    module: str = "hardware_assets",
    list_key: str = "category",
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    active_module = require_internal_module(request, db, user, module)
    available_modules = permitted_internal_modules(db, user, MANAGED_LIST_MODULES)
    lists = MANAGED_LISTS.get(active_module, {})
    active_list = list_key if list_key in lists else next(iter(lists))

    rows = (
        db.query(ManagedListItem)
        .filter(
            ManagedListItem.module == active_module,
            ManagedListItem.list_key == active_list,
        )
        .order_by(ManagedListItem.sort_order.asc(), ManagedListItem.value.asc())
        .all()
    )

    return templates.TemplateResponse(
        request,
        "categories.html",
        {
            "user": user,
            "modules": available_modules,
            "lists": lists,
            "active_module": active_module,
            "active_list": active_list,
            "active_list_label": list_label(active_module, active_list),
            "rows": rows,
            "error": None,
            **csrf_context(request),
        },
    )


@router.post("/data/categories")
def create_category(
    request: Request,
    module: str = Form("hardware_assets"),
    list_key: str = Form("category"),
    value: str = Form(..., max_length=120),
    sort_order: int = Form(0),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)

    active_module = require_internal_module(request, db, user, module)
    available_modules = permitted_internal_modules(db, user, MANAGED_LIST_MODULES)
    lists = MANAGED_LISTS.get(active_module, {})
    active_list = list_key if list_key in lists else next(iter(lists))
    clean_value = value.strip()

    rows = (
        db.query(ManagedListItem)
        .filter(
            ManagedListItem.module == active_module,
            ManagedListItem.list_key == active_list,
        )
        .order_by(ManagedListItem.sort_order.asc(), ManagedListItem.value.asc())
        .all()
    )

    if not clean_value:
        return templates.TemplateResponse(
            request,
            "categories.html",
            {
                "user": user,
                "modules": available_modules,
                "lists": lists,
                "active_module": active_module,
                "active_list": active_list,
                "active_list_label": list_label(active_module, active_list),
                "rows": rows,
                "error": "Name is required.",
                **csrf_context(request),
            },
            status_code=400,
        )

    if (
        db.query(ManagedListItem)
        .filter(
            ManagedListItem.module == active_module,
            ManagedListItem.list_key == active_list,
            ManagedListItem.value == clean_value,
        )
        .first()
    ):
        return templates.TemplateResponse(
            request,
            "categories.html",
            {
                "user": user,
                "modules": available_modules,
                "lists": lists,
                "active_module": active_module,
                "active_list": active_list,
                "active_list_label": list_label(active_module, active_list),
                "rows": rows,
                "error": "That value already exists.",
                **csrf_context(request),
            },
            status_code=400,
        )

    row = ManagedListItem(
        module=active_module,
        list_key=active_list,
        value=clean_value,
        is_active=True,
        sort_order=sort_order,
    )

    db.add(row)
    db.commit()

    write_audit(
        db,
        user,
        "create",
        "category",
        str(row.id),
        request.client.host if request.client else None,
        detail=f"{MANAGED_LIST_MODULES[active_module]} {list_label(active_module, active_list)}: {clean_value}",
    )

    return RedirectResponse(
        f"/data/categories?module={active_module}&list_key={active_list}",
        status_code=303,
    )


@router.post("/data/categories/{item_id}/toggle")
def toggle_category(
    request: Request,
    item_id: int,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)

    row = db.get(ManagedListItem, item_id)

    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Category not found",
        )

    require_internal_module(request, db, user, row.module)
    row.is_active = not row.is_active
    db.commit()

    write_audit(
        db,
        user,
        "update",
        "category",
        str(row.id),
        request.client.host if request.client else None,
        detail=f"{row.value}: {'active' if row.is_active else 'inactive'}",
    )

    return RedirectResponse(
        f"/data/categories?module={row.module}&list_key={row.list_key}",
        status_code=303,
    )


@router.post("/data/categories/{item_id}/edit")
def edit_category(
    request: Request,
    item_id: int,
    value: str = Form(..., max_length=120),
    sort_order: int = Form(0),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)

    row = db.get(ManagedListItem, item_id)

    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Category not found",
        )

    require_internal_module(request, db, user, row.module)
    clean_value = value.strip()

    if not clean_value:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Name is required.",
        )

    duplicate = (
        db.query(ManagedListItem)
        .filter(
            ManagedListItem.module == row.module,
            ManagedListItem.list_key == row.list_key,
            ManagedListItem.value == clean_value,
            ManagedListItem.id != row.id,
        )
        .first()
    )

    if duplicate:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="That value already exists.",
        )

    old_value = row.value
    row.value = clean_value
    row.sort_order = sort_order

    db.commit()

    write_audit(
        db,
        user,
        "update",
        "category",
        str(row.id),
        request.client.host if request.client else None,
        detail=f"{old_value} -> {row.value}",
    )

    return RedirectResponse(
        f"/data/categories?module={row.module}&list_key={row.list_key}",
        status_code=303,
    )


@router.post("/data/categories/{item_id}/delete")
def delete_category(
    request: Request,
    item_id: int,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    row = db.get(ManagedListItem, item_id)
    if not row:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Category not found"
        )
    require_internal_module(request, db, user, row.module)
    module = row.module
    list_key = row.list_key
    value = row.value
    db.delete(row)
    db.commit()
    write_audit(
        db,
        user,
        "delete",
        "category",
        str(item_id),
        request.client.host if request.client else None,
        detail=value,
    )
    return RedirectResponse(
        f"/data/categories?module={module}&list_key={list_key}", status_code=303
    )


@router.get("/admin/security")
def security(
    request: Request,
    user=Depends(require_admin),
):
    secret = (
        decrypted_totp_secret(user.totp_secret)
        if user.totp_secret and not user.totp_enabled
        else None
    )

    uri = provisioning_uri(user.email, secret) if secret else None
    qr_code = qr_code_data_uri(uri) if uri else None

    return templates.TemplateResponse(
        request,
        "security.html",
        {
            "user": user,
            "setup_secret": secret,
            "setup_uri": uri,
            "setup_qr_code": qr_code,
            "error": None,
            **csrf_context(request),
        },
    )


@router.post("/admin/security/2fa/start")
def start_2fa(
    request: Request,
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)

    secret = generate_totp_secret()
    user.totp_secret = encrypted_totp_secret(secret)
    user.totp_enabled = False

    db.commit()

    write_audit(
        db,
        user,
        "start_2fa",
        "user",
        str(user.id),
        request.client.host if request.client else None,
    )

    return RedirectResponse("/admin/security", status_code=303)


@router.post("/admin/security/2fa/enable")
def enable_2fa(
    request: Request,
    code: str = Form(...),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)

    secret = decrypted_totp_secret(user.totp_secret)

    if not secret or not verify_totp(secret, code):
        uri = provisioning_uri(user.email, secret) if secret else None
        qr_code = qr_code_data_uri(uri) if uri else None

        return templates.TemplateResponse(
            request,
            "security.html",
            {
                "user": user,
                "setup_secret": secret,
                "setup_uri": uri,
                "setup_qr_code": qr_code,
                "error": "Invalid authentication code.",
                **csrf_context(request),
            },
            status_code=400,
        )

    user.totp_enabled = True

    db.commit()

    write_audit(
        db,
        user,
        "enable_2fa",
        "user",
        str(user.id),
        request.client.host if request.client else None,
    )

    return RedirectResponse("/admin/security", status_code=303)


@router.post("/admin/security/2fa/disable")
def disable_2fa(
    request: Request,
    current_password: str = Form("", max_length=255),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)

    if not verify_password(current_password, user.password_hash):
        return templates.TemplateResponse(
            request,
            "security.html",
            {
                "user": user,
                "setup_secret": None,
                "setup_uri": None,
                "setup_qr_code": None,
                "error": "Current password is required to disable 2FA.",
                **csrf_context(request),
            },
            status_code=400,
        )

    user.totp_secret = None
    user.totp_enabled = False

    db.commit()

    write_audit(
        db,
        user,
        "disable_2fa",
        "user",
        str(user.id),
        request.client.host if request.client else None,
    )

    return RedirectResponse("/admin/security", status_code=303)


@router.get("/admin/audit")
def legacy_audit(user=Depends(require_admin)):
    return RedirectResponse("/system/audit-logs", status_code=302)


def audit_log_query(
    db: Session, *, q: str = "", category: str = "", severity: str = "",
    action: str = "", entity: str = "", actor: str = "",
    date_from: str = "", date_to: str = "",
):
    query = db.query(AuditLog)
    clean_q = q.strip()
    if clean_q:
        like = f"%{clean_q}%"
        search_fields = [
            AuditLog.action.ilike(like), AuditLog.entity.ilike(like),
            AuditLog.entity_id.ilike(like), AuditLog.detail.ilike(like),
            AuditLog.request_path.ilike(like), AuditLog.request_id.ilike(like),
            AuditLog.user.has(User.email.ilike(like)),
        ]
        search_fields.append(AuditLog.ip_address.ilike(like))
        query = query.filter(or_(*search_fields))
    if category:
        query = query.filter(AuditLog.category == category)
    if severity:
        query = query.filter(AuditLog.severity == severity)
    if action:
        query = query.filter(AuditLog.action == action)
    if entity:
        query = query.filter(AuditLog.entity == entity)
    if actor:
        query = query.filter(AuditLog.user.has(User.email == actor))
    try:
        if date_from:
            query = query.filter(AuditLog.created_at >= datetime.strptime(date_from, "%Y-%m-%d"))
    except ValueError:
        date_from = ""
    try:
        if date_to:
            query = query.filter(AuditLog.created_at < datetime.strptime(date_to, "%Y-%m-%d") + timedelta(days=1))
    except ValueError:
        date_to = ""
    return query, clean_q, date_from, date_to


@router.get("/system/audit-logs")
def audit_logs(
    request: Request,
    q: str = Query("", max_length=200),
    category: str = Query("", max_length=40),
    severity: str = Query("", max_length=20),
    action: str = Query("", max_length=80),
    entity: str = Query("", max_length=80),
    actor: str = Query("", max_length=255),
    date_from: str = Query("", max_length=10),
    date_to: str = Query("", max_length=10),
    page: int = Query(1, ge=1),
    per_page: int = Query(50, ge=25, le=100),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    if per_page not in {25, 50, 100}:
        per_page = 50
    query, clean_q, date_from, date_to = audit_log_query(
        db, q=q, category=category, severity=severity, action=action,
        entity=entity, actor=actor, date_from=date_from, date_to=date_to,
    )

    filtered_total = query.count()
    pages = max(1, (filtered_total + per_page - 1) // per_page)
    page = min(page, pages)
    logs = (
        query.options(selectinload(AuditLog.user))
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .offset((page - 1) * per_page)
        .limit(per_page)
        .all()
    )
    for log in logs:
        try:
            parsed_metadata = json.loads(log.metadata_json or "{}")
            log.metadata_data = (
                parsed_metadata
                if isinstance(parsed_metadata, dict)
                else {"value": parsed_metadata}
            )
        except json.JSONDecodeError:
            log.metadata_data = {"raw": log.metadata_json}

    now = datetime.utcnow()
    summary = {
        "total": db.query(func.count(AuditLog.id)).scalar() or 0,
        "last_24h": db.query(func.count(AuditLog.id))
        .filter(AuditLog.created_at >= now - timedelta(days=1))
        .scalar()
        or 0,
        "attention": db.query(func.count(AuditLog.id))
        .filter(AuditLog.severity.in_(["warning", "error", "critical"]))
        .scalar()
        or 0,
        "actors": db.query(func.count(func.distinct(AuditLog.user_id)))
        .filter(AuditLog.user_id.is_not(None))
        .scalar()
        or 0,
    }
    categories = [
        value
        for value, in db.query(AuditLog.category).distinct().order_by(AuditLog.category)
        if value
    ]
    actions = [
        value
        for value, in db.query(AuditLog.action).distinct().order_by(AuditLog.action)
        if value
    ]
    entities = [
        value
        for value, in db.query(AuditLog.entity).distinct().order_by(AuditLog.entity)
        if value
    ]
    actors = [
        email
        for email, in db.query(User.email)
        .join(AuditLog, AuditLog.user_id == User.id)
        .distinct()
        .order_by(User.email)
    ]
    params = {
        "q": clean_q,
        "category": category,
        "severity": severity,
        "action": action,
        "entity": entity,
        "actor": actor,
        "date_from": date_from,
        "date_to": date_to,
        "per_page": per_page,
    }
    params = {key: value for key, value in params.items() if value not in ("", None)}
    def page_url(target):
        return "/system/audit-logs?" + urlencode(
            {**params, "page": target}
        )
    return templates.TemplateResponse(
        request,
        "audit.html",
        {
            "user": user,
            "logs": logs,
            "summary": summary,
            "filtered_total": filtered_total,
            "categories": categories,
            "actions": actions,
            "entities": entities,
            "actors": actors,
            "q": clean_q,
            "active_category": category,
            "active_severity": severity,
            "active_action": action,
            "active_entity": entity,
            "active_actor": actor,
            "date_from": date_from,
            "date_to": date_to,
            "page": page,
            "pages": pages,
            "per_page": per_page,
            "previous_url": page_url(page - 1) if page > 1 else None,
            "next_url": page_url(page + 1) if page < pages else None,
            "audit_settings": get_audit_settings(db),
            **csrf_context(request),
        },
    )


@router.post("/system/audit-logs/settings")
def update_audit_settings(
    request: Request,
    capture_level: str = Form(..., max_length=20),
    retention_mode: str = Form(..., max_length=20),
    retention_days: str = Form("", max_length=5),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    try:
        old, new = save_audit_settings(
            db,
            level=capture_level,
            retention_mode=retention_mode,
            retention_days=retention_days,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if old != new:
        write_audit(
            db,
            user,
            "audit_settings_changed",
            "audit_log",
            "settings",
            trusted_client_ip(request),
            detail=(
                f"Changed capture level {old['capture_level']} -> {new['capture_level']}; "
                f"retention {old['retention_mode']} ({old['retention_days'] or 'indefinite'}) -> "
                f"{new['retention_mode']} ({new['retention_days'] or 'indefinite'})"
            ),
            metadata={
                "previous_capture_level": old["capture_level"],
                "capture_level": new["capture_level"],
                "previous_retention_mode": old["retention_mode"],
                "retention_mode": new["retention_mode"],
                "previous_retention_days": old["retention_days"],
                "retention_days": new["retention_days"],
            },
            capture_tier="essential",
            force=True,
        )
    return RedirectResponse("/system/audit-logs?settings=updated", status_code=303)


def _audit_purge_rate_limit(db: Session, user_id: int) -> None:
    recent = (
        db.query(AuditLog.id)
        .filter(
            AuditLog.user_id == user_id,
            AuditLog.action == "audit_logs_purged",
            AuditLog.created_at >= datetime.utcnow() - timedelta(minutes=10),
        )
        .count()
    )
    if recent >= 3:
        raise HTTPException(status_code=429, detail="Audit log deletion rate limit reached.")


def _audit_purge_filters(category, severity, action, entity, actor, date_from, date_to, older_than):
    return {
        "category": category, "severity": severity, "action": action,
        "entity": entity, "actor": actor, "date_from": date_from,
        "date_to": date_to, "older_than": older_than,
    }


@router.post("/system/audit-logs/purge/preview")
def preview_audit_log_purge(
    request: Request,
    category: str = Form("", max_length=80), severity: str = Form("", max_length=20),
    action: str = Form("", max_length=80), entity: str = Form("", max_length=80),
    actor: str = Form("", max_length=255), date_from: str = Form("", max_length=10),
    date_to: str = Form("", max_length=10), older_than: str = Form("", max_length=10),
    csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    try:
        result = preview_audit_purge(
            db, **_audit_purge_filters(category, severity, action, entity, actor, date_from, date_to, older_than)
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse({
        "count": result["count"],
        "oldest": result["oldest"].isoformat() if result["oldest"] else None,
        "newest": result["newest"].isoformat() if result["newest"] else None,
        "filters": result["filters"],
    })


@router.post("/system/audit-logs/purge")
def purge_filtered_audit_logs(
    request: Request,
    category: str = Form("", max_length=80), severity: str = Form("", max_length=20),
    action: str = Form("", max_length=80), entity: str = Form("", max_length=80),
    actor: str = Form("", max_length=255), date_from: str = Form("", max_length=10),
    date_to: str = Form("", max_length=10), older_than: str = Form("", max_length=10),
    confirmation: str = Form("", max_length=32), csrf_token: str = Form(...),
    db: Session = Depends(get_db), user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    filters = _audit_purge_filters(category, severity, action, entity, actor, date_from, date_to, older_than)
    if not any(str(value or "").strip() for value in filters.values()):
        raise HTTPException(status_code=400, detail="Choose at least one filter; use the separate delete-all action for all history.")
    if confirmation != "DELETE MATCHING AUDIT LOGS":
        raise HTTPException(status_code=400, detail="Type DELETE MATCHING AUDIT LOGS exactly to continue.")
    try:
        audit_purge_query(db, **filters)
        _audit_purge_rate_limit(db, user.id)
        deleted = purge_audit_logs(db, user, **filters)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail="The purge completed but could not be recorded safely.") from exc
    return RedirectResponse(f"/system/audit-logs?purged={deleted}", status_code=303)


@router.post("/system/audit-logs/purge-all")
def purge_all_audit_logs(
    request: Request, confirmation: str = Form("", max_length=32), csrf_token: str = Form(...),
    db: Session = Depends(get_db), user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    if confirmation != "DELETE ALL AUDIT LOGS":
        raise HTTPException(status_code=400, detail="Type DELETE ALL AUDIT LOGS exactly to continue.")
    _audit_purge_rate_limit(db, user.id)
    try:
        deleted = purge_audit_logs(db, user)
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail="The purge completed but could not be recorded safely.") from exc
    return RedirectResponse(f"/system/audit-logs?purged={deleted}", status_code=303)


@router.get("/system/audit-logs/export")
def export_audit_logs(
    request: Request,
    q: str = Query("", max_length=200), category: str = Query("", max_length=40),
    severity: str = Query("", max_length=20), action: str = Query("", max_length=80),
    entity: str = Query("", max_length=80), actor: str = Query("", max_length=255),
    date_from: str = Query("", max_length=10), date_to: str = Query("", max_length=10),
    format: str = Query("csv", max_length=8), columns: str = Query("", max_length=300),
    filters: str = Query("", max_length=2000),
    db: Session = Depends(get_db), user=Depends(require_admin),
):
    format = validate_export_format(format)
    column_map = {
        "time": ("Time", lambda row: row.created_at.isoformat() if row.created_at else ""),
        "level": ("Level", lambda row: row.severity),
        "actor": ("Actor", lambda row: row.user.email if row.user else "System / anonymous"),
        "event": ("Event", lambda row: f"{row.action.replace('_', ' ').title()} ({row.category.replace('_', ' ').title()})"),
        "target": ("Target", lambda row: f"{row.entity.replace('_', ' ').title()}{f' #{row.entity_id}' if row.entity_id else ''}"),
        "request": ("Request", lambda row: " ".join(value for value in (row.request_method, row.request_path, f"HTTP {row.status_code}" if row.status_code else "") if value)),
        "source": ("Source", lambda row: row.ip_address or ""),
        "detail": ("Detail", lambda row: row.detail or ""),
    }
    selected_columns = validate_export_columns(columns, list(column_map))
    active_filters = validate_export_filters(filters, list(column_map))
    query, clean_q, clean_from, clean_to = audit_log_query(
        db, q=q, category=category, severity=severity, action=action,
        entity=entity, actor=actor, date_from=date_from, date_to=date_to,
    )
    total = query.count()
    if total > 100000:
        raise HTTPException(status_code=413, detail="Narrow the audit filters before exporting more than 100,000 rows")
    rows = query.options(selectinload(AuditLog.user)).order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).all()
    rows = [row for row in rows if export_row_matches(row, column_map, active_filters)]
    write_audit(
        db, user, "export", "audit_log", None, trusted_client_ip(request),
        detail=f"Exported {len(rows)} audit rows as {format}; filters applied={any((clean_q, category, severity, action, entity, actor, clean_from, clean_to))}",
    )
    return table_export_response(
        table_name="audit-logs", headers=[column_map[key][0] for key in selected_columns],
        rows=([column_map[key][1](row) for key in selected_columns] for row in rows),
        export_format=format,
    )


@router.post("/system/about/check")
async def check_software(
    request: Request,
    csrf_token: str = Form(..., max_length=128, pattern=r"^[A-Za-z0-9_-]+$"),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    outcome = maintenance.request_check()
    event, detail = {
        "queued": ("software_check_requested", "Maintenance check queued."),
        "deferred": ("software_check_deferred", "Check active or rate limited."),
        "unwritable": (
            "software_check_unavailable",
            "Check not started. Kaya cannot write to its data directory.",
        ),
    }[outcome]
    write_audit(
        db,
        user,
        event,
        "system",
        detail=detail,
    )
    return RedirectResponse("/system/about?check=" + outcome, status_code=303)


@router.get("/system/about")
def about(
    request: Request,
    tab: str = Query(
        "overview", pattern="^(overview|components|diagnostics|sessions)$"
    ),
    check: str = Query("", pattern="^(queued|deferred|unwritable)?$"),
    focus: str = Query("", max_length=140, pattern=r"^[a-zA-Z0-9@._/+ -]*$"),
    page: int = Query(1, ge=1, le=100000),
    q: str = Query("", max_length=100),
    state: str = Query(
        "all", pattern="^(all|security|action|release|image|upstream|unknown)$"
    ),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    sessions = (
        (
            db.query(AppSession)
            .filter(
                AppSession.ended_at.is_(None),
                AppSession.last_seen_at >= active_since(),
            )
            .options(selectinload(AppSession.user))
            .order_by(AppSession.last_seen_at.desc())
            .limit(100)
            .all()
        )
        if tab == "sessions"
        else []
    )
    current_session_id = request.session.get("session_id")

    info = collect_about(db, tab)
    software = (
        maintenance.dashboard(
            info["app"]["database"], info["database_version"], reported_agents(db)
        )
        if tab in ("overview", "components")
        else {}
    )
    rows = []
    if tab == "components":
        for row in software["rows"]:
            if focus and row["name"] != focus:
                continue
            if state == "security" and not row["concern"]:
                continue
            if state == "unknown" and not row["unknown"]:
                continue
            if state in maintenance.OWNERS and state not in row["owners"]:
                continue
            searchable = [
                row["name"],
                row["purpose"],
                row["installed"],
                row["supported"],
                row.get("latest", ""),
            ]
            term = q.strip().casefold()
            if term and term not in " ".join(searchable).casefold():
                matches, others = [], []
                for finding in row.get("findings", []):
                    text = " ".join(
                        str(finding[field]) for field in ("name", "ref", "description")
                    )
                    (matches if term in text.casefold() else others).append(finding)
                if not matches:
                    continue
                # Keep the entire affected component visible, with search hits first.
                row = dict(row, matched=len(matches), findings=matches + others)
            # Keep large image reports out of the initial DOM and shared table export.
            findings = row.get("findings", [])
            start = (page - 1) * 25 if focus else 0
            rows.append(
                dict(
                    row, visible_findings=findings[start : start + (25 if focus else 3)]
                )
            )
    return templates.TemplateResponse(
        request,
        "about.html",
        {
            "user": user,
            "about": info,
            "software": software,
            "focus": focus,
            "page": page,
            "tab": tab,
            "check": check,
            "q": q,
            "state": state,
            "rows": rows,
            "sessions": sessions,
            "current_session_id": current_session_id,
            **csrf_context(request),
        },
        headers={"Cache-Control": "no-store"},
    )


@router.get("/system/about/performance")
def performance_page(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    enabled = get_site_setting(db, "performance_diagnostics_enabled") == "1"
    set_diagnostics_enabled(
        enabled,
        enabled_at=get_site_setting(db, "performance_diagnostics_enabled_at") or None,
    )
    return templates.TemplateResponse(
        request,
        "performance.html",
        {"user": user, "diagnostics": diagnostics_snapshot(), **csrf_context(request)},
    )


@router.get("/api/system/about/performance")
def performance_data(response: Response, user=Depends(require_admin)):
    response.headers["Cache-Control"] = "no-store"
    return diagnostics_snapshot()


def _capture_owner_session(request: Request) -> str:
    owner = str(request.session.get("session_id") or "")[:128]
    if not owner:
        raise HTTPException(400, "A session-scoped diagnostic owner is required")
    return owner


async def _capture_json(request: Request) -> dict:
    content_length = request.headers.get("content-length")
    try:
        if content_length and int(content_length) > 65536:
            raise HTTPException(413, "Diagnostic capture payload is too large")
    except ValueError as exc:
        raise HTTPException(400, "Invalid diagnostic capture payload") from exc
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(400, "Invalid diagnostic capture payload") from exc
    if not isinstance(payload, dict):
        raise HTTPException(400, "Invalid diagnostic capture payload")
    validate_csrf_token(request, str(request.headers.get("x-csrf-token") or payload.get("csrf_token") or ""))
    return payload


@router.post("/api/system/about/performance/capture/start")
async def performance_capture_start(request: Request, db: Session = Depends(get_db), user=Depends(require_admin)):
    payload = await _capture_json(request)
    raw_duration = payload.get("duration_seconds") or 30
    if isinstance(raw_duration, bool):
        raise HTTPException(400, "Invalid diagnostic capture duration")
    try:
        duration = int(raw_duration)
    except (TypeError, ValueError) as exc:
        raise HTTPException(400, "Invalid diagnostic capture duration") from exc
    collectors = payload.get("collectors") or sorted(CAPTURE_COLLECTORS)
    if not isinstance(collectors, list) or len(collectors) > len(CAPTURE_COLLECTORS) or any(not isinstance(item, str) or len(item) > 30 for item in collectors):
        raise HTTPException(400, "Invalid diagnostic collector selection")
    try:
        result = start_capture(owner_session_id=_capture_owner_session(request), duration=duration, collectors=collectors)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(409, str(exc)) from exc
    write_audit(db, user, "performance_capture_started", "performance_capture", result["capture_id"], detail="Started a bounded performance diagnostic capture.", metadata={"duration_seconds": duration, "collectors": result["collectors"]})
    db.commit()
    return result


@router.post("/api/system/about/performance/capture/stop")
async def performance_capture_stop(request: Request, db: Session = Depends(get_db), user=Depends(require_admin)):
    await _capture_json(request)
    result = stop_capture(_capture_owner_session(request))
    if result.get("status") == "idle":
        raise HTTPException(404, "No diagnostic capture is active")
    write_audit(db, user, "performance_capture_stopped", "performance_capture", result.get("capture_id"), detail="Stopped a bounded performance diagnostic capture.")
    db.commit()
    return result


@router.get("/api/system/about/performance/capture")
def performance_capture_status(request: Request, user=Depends(require_admin)):
    return capture_status(_capture_owner_session(request))


@router.post("/api/system/about/performance/capture/browser")
async def performance_capture_browser(request: Request, user=Depends(require_admin)):
    payload = await _capture_json(request)
    events = payload.get("events") or []
    if not isinstance(events, list):
        raise HTTPException(400, "Invalid browser diagnostic events")
    return add_capture_events(_capture_owner_session(request), events)


@router.get("/api/system/about/performance/capture/bundle")
def performance_capture_bundle(request: Request, db: Session = Depends(get_db), user=Depends(require_admin)):
    bundle = capture_bundle(_capture_owner_session(request))
    if bundle is None:
        raise HTTPException(404, "No diagnostic capture is available for this session")
    write_audit(db, user, "performance_capture_exported", "performance_capture", bundle["capture_id"], detail="Exported a performance diagnostic bundle.", metadata={"schema_version": bundle["schema_version"]})
    db.commit()
    return JSONResponse(bundle, headers={"Cache-Control": "no-store", "Content-Disposition": f'attachment; filename="kaya-performance-{bundle["capture_id"]}.json"'})


@router.post("/system/about/performance/toggle")
async def performance_toggle(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    form = await request.form()
    validate_csrf_token(request, str(form.get("csrf_token") or ""))
    enabled = str(form.get("enabled") or "") == "1"
    set_diagnostics_enabled(enabled)
    save_site_setting(db, "performance_diagnostics_enabled", "1" if enabled else "")
    save_site_setting(
        db,
        "performance_diagnostics_enabled_at",
        diagnostics_snapshot()["state"]["enabled_at"] or "",
    )
    db.commit()
    write_audit(
        db,
        user,
        "performance_diagnostics_enabled" if enabled else "performance_diagnostics_disabled",
        "performance_diagnostics",
        detail=f"Live performance diagnostics {'enabled' if enabled else 'disabled'}.",
        metadata={"enabled": enabled},
    )
    return RedirectResponse("/system/about/performance", status_code=303)


@router.post("/system/about/performance/clear")
async def performance_clear(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    form = await request.form()
    validate_csrf_token(request, str(form.get("csrf_token") or ""))
    clear_diagnostics()
    write_audit(
        db,
        user,
        "performance_diagnostics_cleared",
        "performance_diagnostics",
        detail="Cleared retained live performance diagnostics.",
    )
    return RedirectResponse("/system/about/performance", status_code=303)


def wallboard_admin_context(request: Request, db: Session) -> dict:
    wallboard = get_wallboard(db)
    wallboard_token = current_public_token(wallboard)
    wallboard_base = (
        load_site_settings(db).get("base_url") or str(request.base_url)
    ).rstrip("/")
    wallboard_memberships = {
        item.monitor_id: item.display_order
        for item in (
            db.query(NetworkMonitorWallboardMembership)
            .filter_by(wallboard_id=wallboard.id)
            .all()
            if wallboard
            else []
        )
    }
    wallboard_monitors = (
        db.query(NetworkMonitor)
        .options(selectinload(NetworkMonitor.ip_address))
        .order_by(NetworkMonitor.display_name.asc(), NetworkMonitor.id.asc())
        .all()
    )
    return {
        "wallboard": wallboard,
        "wallboard_display": wallboard_display(wallboard),
        "wallboard_permissions": wallboard_permissions(wallboard),
        "wallboard_url": (
            f"{wallboard_base}/monitoring/ip-wan-monitor/wallboard/shared/{wallboard_token}"
            if wallboard_token
            else None
        ),
        "wallboard_monitors": sorted(
            wallboard_monitors,
            key=lambda item: (
                wallboard_memberships.get(item.id, 1000000),
                monitor_label(item).lower(),
                item.id,
            ),
        ),
        "wallboard_memberships": wallboard_memberships,
        "monitor_label": monitor_label,
    }


@router.get("/system/site-administration")
def settings_page(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    require_module_settings_tab(request, db, user)
    return templates.TemplateResponse(request, "settings.html", _settings_page_context(
        request, db, user, settings=load_site_settings(db), message=None, error=None,
    ))


FLOW_HEARTBEAT_STALE_SECONDS = 15


def assignment_purge_notice(db: Session, request: Request) -> dict | None:
    """Explain the last "Purge now". Only a code comes from the address; the numbers are stored ones."""
    code = request.query_params.get("assignment_purge")
    if code == "busy":
        return {"kind": "warning", "text": "A purge is already running. Try again in a moment."}
    if code == "failed":
        return {"kind": "danger", "text": "The purge didn't finish, so nothing was removed. Check the Kaya logs, then try again."}
    last = assignment_purge_status(db)["last"] if code == "done" else None
    if not last or not last["ok"]:
        return None
    removed, kept = last["removed"], last["kept"]
    text = f"{removed} stale network assignment{'' if removed == 1 else 's'} removed." if removed else "No stale network assignments were found."
    if kept:
        text += f" {kept} older record{' was' if kept == 1 else 's were'} kept because Kaya still uses {'it' if kept == 1 else 'them'}."
    return {"kind": "success", "text": text}


def _settings_page_context(
    request: Request,
    db: Session,
    user,
    *,
    settings: dict | None = None,
    module_access: set[str] | None = None,
    message: str | None = None,
    error: str | None = None,
    **extra,
) -> dict:
    """Build the complete context required by every settings.html render path."""
    context = {
        "user": user,
        "module_access": module_access if module_access is not None else granted_module_keys(db, user),
        "network_traffic_status": _network_traffic_admin_status(db),
        "settings": settings if settings is not None else load_site_settings(db),
        "asset_tag_preview": next_asset_tag_preview(db),
        **wallboard_admin_context(request, db),
        "ha_active_cluster_count": db.query(HACluster).filter(HACluster.deleted_at.is_(None)).count(),
        "backup_preserved_item_count": db.query(BackupRecord).count() + db.query(BackupJob).count(),
        "backup_inflight_job_count": db.query(BackupJob).filter(BackupJob.status.in_(["queued", "dispatched", "running"])).count(),
        "dns_providers": dns_providers_for_admin(db),
        "ha_dns_clusters": ha_dns_clusters_for_admin(db),
        **vlan_ip_admin_context(db),
        "vlan_notice": vlan_ip_notice(db, request),
        "scan_keep_choices": KEEP_CHOICES,
        "assignment_purge": assignment_purge_status(db),
        "assignment_purge_notice": assignment_purge_notice(db, request),
        "security_check": security_check_context(request, db),
        "message": message,
        "error": error,
        **csrf_context(request),
    }
    context.update(extra)
    return context


def _network_traffic_admin_status(db: Session) -> dict:
    """Return redacted, database-backed collector health for administrators."""
    now = datetime.utcnow()
    config = db.get(TrafficMonitoringConfiguration, 1)
    flow_sources = db.query(TrafficSource).filter(
        TrafficSource.is_deleted.is_(False),
        TrafficSource.provider_key.in_(["netflow_v9", "cisco_nsel"]),
    ).order_by(TrafficSource.name.asc()).all()
    global_state = db.get(TrafficFlowCollectorGlobalState, 1)
    states = {
        row.source_id: row
        for row in db.query(TrafficFlowCollectorState).filter(
            TrafficFlowCollectorState.source_id.in_([source.id for source in flow_sources] or [-1])
        ).all()
    }
    try:
        runtime = collector_settings()
        # The application cannot observe Docker's host-side published address.
        # Do not present the collector's default bind as a verified runtime bind
        # unless the deployment explicitly supplied it.
        if "KAYA_FLOW_COLLECTOR_BIND_ADDRESS" not in os.environ:
            runtime = {**runtime, "bind_address": None}
        runtime_error = None
    except RuntimeError:
        runtime = {}
        logger.exception("Failed to validate flow collector runtime configuration")
        runtime_error = "Collector runtime configuration could not be validated."

    heartbeat = global_state.updated_at if global_state else None
    heartbeat_age = (now - heartbeat).total_seconds() if heartbeat else None
    if runtime_error:
        status = "unknown"
        status_label = "Unknown"
        status_reason = "Collector runtime configuration could not be validated."
    elif global_state is None:
        if not runtime.get("enabled"):
            status = "not_running"
            status_label = "Not running"
            status_reason = "The flow-collector deployment setting is disabled and no collector heartbeat is recorded."
        else:
            status = "not_detected"
            status_label = "Not detected"
            status_reason = "No collector heartbeat has been recorded. Start the provisioned flow-collector service."
    elif global_state.listener_state != "running":
        status = "not_running"
        status_label = "Not running"
        status_reason = f"The last recorded collector state is {global_state.listener_state}."
    elif heartbeat_age is None or heartbeat_age > FLOW_HEARTBEAT_STALE_SECONDS:
        status = "unhealthy"
        status_label = "Heartbeat stale"
        status_reason = "The collector heartbeat is older than the accepted freshness window."
    else:
        status = "healthy"
        status_label = "Running / Healthy"
        status_reason = "The collector is running and its database heartbeat is current."
        if not runtime.get("enabled"):
            status_reason += " Runtime telemetry is authoritative; the main Kaya container's optional deployment flag is disabled."

    counters = {
        "packets_received": global_state.packets_received if global_state else 0,
        "unknown_exporters": global_state.unknown_exporter_packets if global_state else 0,
        "rate_limited": global_state.rate_limited_packets if global_state else 0,
        "oversized": global_state.oversized_packets if global_state else 0,
        "packets_processed": sum(row.packets_accepted or 0 for row in states.values()),
        "packets_rejected": sum(row.packets_rejected or 0 for row in states.values()),
        "malformed": sum(row.malformed_packets or 0 for row in states.values()),
        "decode_failures": sum(row.decode_failures or 0 for row in states.values()),
        "queue_drops": sum(row.queue_drops or 0 for row in states.values()),
        "worker_errors": sum(row.persistence_failures or 0 for row in states.values()),
    }
    def authorised_exporter_count(source: TrafficSource) -> int:
        try:
            values = json.loads(source.exporter_allowlist_json or "[]")
        except (TypeError, ValueError):
            return 0
        return len(values) if isinstance(values, list) else 0

    warnings: list[str] = []
    if config and not config.is_enabled:
        warnings.append("Global Network Traffic ingestion is disabled.")
    if not flow_sources:
        warnings.append("No NetFlow v9 or Cisco NSEL sources are configured.")
    elif not any(source.is_enabled for source in flow_sources):
        warnings.append("Flow sources exist, but none are enabled.")
    if flow_sources and runtime:
        if not any(source.is_enabled and source.collector_port == runtime["port"] for source in flow_sources):
            warnings.append("No enabled flow source matches the collector UDP port.")
        if any(source.is_enabled and authorised_exporter_count(source) == 0 for source in flow_sources):
            warnings.append("An enabled flow source has no authorised exporters.")
    if status == "healthy" and counters["packets_received"] == 0:
        warnings.append("Collector heartbeat is healthy, but no packets have been received.")
    last_error = next((row.last_error_category for row in states.values() if row.last_error_category), None)
    if last_error:
        warnings.append(f"Last collector error category: {last_error}.")
    source_rows = []
    for source in flow_sources:
        source_rows.append({
            "name": source.name,
            "provider": source.provider_key,
            "enabled": bool(source.is_enabled),
            "port": source.collector_port,
            "exporter_count": authorised_exporter_count(source),
            "listener_state": states[source.id].listener_state if source.id in states else "not detected",
        })

    return {
        "status": status,
        "status_label": status_label,
        "status_reason": status_reason,
        "global_enabled": bool(config and config.is_enabled),
        "heartbeat_at": heartbeat.isoformat() + "Z" if heartbeat else None,
        "heartbeat_age_seconds": round(heartbeat_age, 1) if heartbeat_age is not None else None,
        "listener_state": global_state.listener_state if global_state else "unknown",
        "last_packet_at": global_state.last_datagram_at.isoformat() + "Z" if global_state and global_state.last_datagram_at else None,
        "runtime": runtime,
        "runtime_error": runtime_error,
        "sources": {
            "configured": len(flow_sources),
            "enabled": sum(1 for source in flow_sources if source.is_enabled),
            "matching_port": sum(1 for source in flow_sources if source.is_enabled and runtime and source.collector_port == runtime["port"]),
            "rows": source_rows,
        },
        "counters": counters,
        "warnings": warnings,
        "deployment_guidance": "Enable the existing flow-collector Compose profile and confirm its UDP bind/firewall mapping; this page does not modify Docker deployment settings.",
    }


@router.get("/system/site-administration/network-traffic")
def network_traffic_admin_page(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    require_module_settings_access(request, db, user, "network_monitor")
    return RedirectResponse("/system/site-administration?tab=module-network-traffic", status_code=303)


@router.get("/system/site-administration/network-traffic/status")
def network_traffic_admin_status(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    require_module_settings_access(request, db, user, "network_monitor")
    return JSONResponse(_network_traffic_admin_status(db), headers={"Cache-Control": "no-store"})


@router.post("/system/site-administration/experimental-features/high-availability")
async def set_high_availability_feature(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    form = await request.form()
    validate_csrf_token(request, str(form.get("csrf_token") or ""))
    enabled = str(form.get("enabled") or "") == "1"
    previous = get_site_setting(db, "high_availability_enabled") == "1"
    active_clusters = db.query(HACluster).filter(HACluster.deleted_at.is_(None)).count()
    acknowledged = str(form.get("acknowledge_ha_disable") or "") == "1"
    if not enabled and active_clusters and not acknowledged:
        return RedirectResponse(
            "/system/site-administration?tab=experimental-features&feature_error=acknowledgement-required",
            status_code=303,
        )
    save_site_setting(db, "high_availability_enabled", "1" if enabled else "")
    db.commit()
    write_audit(
        db,
        user,
        "feature_enabled" if enabled else "feature_disabled",
        "experimental_feature",
        entity_id="high_availability",
        detail=f"High Availability {'enabled' if enabled else 'disabled'}.",
        metadata={
            "feature": "high_availability",
            "previous_enabled": previous,
            "enabled": enabled,
            "preserved_cluster_count": active_clusters,
        },
    )
    state = "enabled" if enabled else "disabled"
    return RedirectResponse(
        f"/system/site-administration?tab=experimental-features&feature_status={state}",
        status_code=303,
    )


@router.post("/system/site-administration/experimental-features/backup-manager")
async def set_backup_manager_feature(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    require_module_settings_access(request, db, user, "backup_manager")
    form = await request.form()
    validate_csrf_token(request, str(form.get("csrf_token") or ""))
    enabled = str(form.get("enabled") or "") == "1"
    previous = get_site_setting(db, "backup_manager_enabled") == "1"
    preserved_items = db.query(BackupRecord).count() + db.query(BackupJob).count()
    inflight_jobs = (
        db.query(BackupJob)
        .filter(BackupJob.status.in_(["queued", "dispatched", "running"]))
        .count()
    )
    acknowledged = str(form.get("acknowledge_backup_disable") or "") == "1"
    if not enabled and preserved_items and not acknowledged:
        return RedirectResponse(
            "/system/site-administration?tab=experimental-features&feature_error=backup-acknowledgement-required",
            status_code=303,
        )
    save_site_setting(db, "backup_manager_enabled", "1" if enabled else "")
    db.commit()
    write_audit(
        db,
        user,
        "feature_enabled" if enabled else "feature_disabled",
        "experimental_feature",
        entity_id="backup_manager",
        detail=f"Backup Manager {'enabled' if enabled else 'disabled'}.",
        metadata={
            "feature": "backup_manager",
            "previous_enabled": previous,
            "enabled": enabled,
            "preserved_item_count": preserved_items,
            "inflight_job_count": inflight_jobs,
        },
    )
    state = "enabled" if enabled else "disabled"
    return RedirectResponse(
        f"/system/site-administration?tab=experimental-features&feature=backup-manager&feature_status={state}",
        status_code=303,
    )


@router.post("/system/site-administration/vlan-ip-manager")
async def manage_vlan_ip_options(
    request: Request, db: Session = Depends(get_db), user=Depends(require_admin)
):
    require_module_settings_access(request, db, user, "vlan_ip_manager")
    form = await request.form()
    validate_csrf_token(request, str(form.get("csrf_token") or ""))
    action = str(form.get("admin_action") or "")

    def clean_vlan_fields(suffix: str = "") -> tuple[str, str, str | None]:
        name = str(form.get(f"vlan_name{suffix}") or "").strip()
        description = str(form.get(f"vlan_description{suffix}") or "").strip()
        subnet = str(form.get(f"vlan_subnet{suffix}") or "").strip()
        if not name:
            raise HTTPException(status_code=400, detail="VLAN name is required.")
        if subnet:
            try:
                subnet = str(ip_network(subnet, strict=False))
            except ValueError as exc:
                raise HTTPException(
                    status_code=400,
                    detail="Enter a valid VLAN subnet in CIDR notation.",
                ) from exc
        return name, description, subnet or None

    def clean_scope_fields(
        suffix: str = "",
    ) -> tuple[str, str, str, int | None, str, bool]:
        name = str(form.get(f"scope_name{suffix}") or "").strip()
        start_raw = str(form.get(f"scope_start{suffix}") or "").strip()
        end_raw = str(form.get(f"scope_end{suffix}") or "").strip()
        description = str(form.get(f"scope_description{suffix}") or "").strip()
        vlan_raw = str(form.get(f"scope_vlan_id{suffix}") or "").strip()
        if not name or not start_raw or not end_raw:
            raise HTTPException(
                status_code=400,
                detail="DHCP range name, start address, and end address are required.",
            )
        try:
            start, end = ip_address(start_raw), ip_address(end_raw)
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail="Enter valid DHCP start and end addresses."
            ) from exc
        if start.version != end.version or int(start) > int(end):
            raise HTTPException(
                status_code=400,
                detail="The DHCP range end must be after its start and use the same IP version.",
            )
        vlan_id = int(vlan_raw) if vlan_raw.isdigit() else None
        if vlan_id and not db.get(VLAN, vlan_id):
            raise HTTPException(
                status_code=400, detail="Choose a valid VLAN for this DHCP range."
            )
        enabled = str(form.get(f"scope_enabled{suffix}") or "") == "1"
        return name, str(start), str(end), vlan_id, description, enabled

    def validate_scope_bounds(
        start_raw: str,
        end_raw: str,
        vlan_id: int | None,
        enabled: bool,
        exclude_id: int | None = None,
    ) -> None:
        start, end = ip_address(start_raw), ip_address(end_raw)
        vlan = db.get(VLAN, vlan_id) if vlan_id else None
        if vlan and vlan.subnet_cidr:
            network = ip_network(vlan.subnet_cidr, strict=False)
            if start not in network or end not in network:
                raise HTTPException(
                    status_code=400,
                    detail=f"The DHCP range must fit inside {vlan.name} ({network}).",
                )
        if not enabled:
            return
        for existing in (
            db.query(DHCPRange).filter(DHCPRange.is_enabled).all()
        ):  # noqa: E712
            if exclude_id and existing.id == exclude_id:
                continue
            try:
                existing_start, existing_end = ip_address(
                    existing.start_address
                ), ip_address(existing.end_address)
            except ValueError:
                continue
            if (
                existing_start.version == start.version
                and start <= existing_end
                and existing_start <= end
            ):
                raise HTTPException(
                    status_code=409,
                    detail=f"This range overlaps the enabled DHCP range {existing.name}.",
                )

    def settings_redirect(notice: str = "", vlan_id: int | None = None) -> RedirectResponse:
        query = f"&vlan_notice={notice}" if notice else ""
        query += f"&vlan_id={vlan_id}" if vlan_id else ""
        return RedirectResponse(
            f"/system/site-administration?tab=module-vlan-ip-manager{query}", status_code=303
        )

    def audit_vlan(verb: str, row: VLAN, before: dict | None, after: dict | None) -> None:
        """Record old and new values in the same transaction as the change."""
        changed = sorted(
            key for key in (after or before) if (before or {}).get(key) != (after or {}).get(key)
        )
        if write_audit(
            db, user, verb, "vlan", str(row.id), trusted_client_ip(request),
            detail=f"{verb.title()}d VLAN {(after or before)['name']}",
            metadata={"before": before, "after": after, "changed": changed},
            force=True, commit=False,
        ) is None:
            db.rollback()
            raise HTTPException(status_code=503, detail="The VLAN change could not be audited, so it was not saved.")

    detail = action
    notice, notice_vlan = "", None
    if action == "create_vlan":
        name, description, subnet = clean_vlan_fields()
        if db.query(VLAN).filter(func.lower(VLAN.name) == name.lower()).first():
            raise HTTPException(status_code=409, detail="That VLAN already exists.")
        row = VLAN(name=name, description=description or None, subnet_cidr=subnet)
        db.add(row)
        db.flush()
        audit_vlan("create", row, None, vlan_audit_values(row))
    elif action.startswith("update_vlan:"):
        row_id = int(action.split(":", 1)[1])
        row = db.get(VLAN, row_id)
        if not row:
            raise HTTPException(status_code=404, detail="VLAN not found.")
        name, description, subnet = clean_vlan_fields(f"_{row_id}")
        duplicate = (
            db.query(VLAN)
            .filter(func.lower(VLAN.name) == name.lower(), VLAN.id != row.id)
            .first()
        )
        if duplicate:
            raise HTTPException(status_code=409, detail="That VLAN already exists.")
        before = vlan_audit_values(row)
        scan_enabled = str(form.get(f"vlan_scan_{row_id}") or "") == "1"
        subnet_changed = row.subnet_cidr != subnet
        if scan_enabled and not row.scan_enabled and not subnet_changed:
            try:
                vlan_network(db, row)
            except ScanRefused:
                return settings_redirect("scan_refused", row_id)
        row.name, row.description, row.subnet_cidr = name, description or None, subnet
        # Permission to scan, and what was seen, belong to one subnet.
        row.scan_enabled = scan_enabled and not subnet_changed
        db.flush()
        after = vlan_audit_values(row)
        schedule = None if row.scan_enabled else db.get(NetworkScanSchedule, row_id)
        if schedule:
            # Turning scanning on again must not quietly bring automatic scans back.
            before["scan_every_hours"], after["scan_every_hours"] = schedule.interval_hours, None
            db.delete(schedule)
            notice, notice_vlan = "schedule_removed", row_id
        if subnet_changed and (discard_vlan_observations(db, row_id) or scan_enabled or schedule):
            notice, notice_vlan = "subnet_changed", row_id
        audit_vlan("update", row, before, after)
    elif action.startswith("delete_vlan:"):
        row_id = int(action.split(":", 1)[1])
        row = db.get(VLAN, row_id)
        if not row:
            raise HTTPException(status_code=404, detail="VLAN not found.")
        if vlan_dependents(db, row_id):
            return settings_redirect("in_use", row_id)
        before = vlan_audit_values(row)
        db.delete(row)
        try:
            db.flush()
        except IntegrityError:
            # Something started using the VLAN after the check above.
            db.rollback()
            return settings_redirect("in_use", row_id)
        audit_vlan("delete", row, before, None)
        notice = "deleted"
    elif action == "create_category":
        value = str(form.get("category_value") or "").strip()
        if not value:
            raise HTTPException(status_code=400, detail="Category name is required.")
        if (
            db.query(ManagedListItem)
            .filter(
                ManagedListItem.module == "ip_addresses",
                ManagedListItem.list_key == "category",
                func.lower(ManagedListItem.value) == value.lower(),
            )
            .first()
        ):
            raise HTTPException(status_code=409, detail="That Category already exists.")
        order = (
            db.query(func.max(ManagedListItem.sort_order))
            .filter_by(module="ip_addresses", list_key="category")
            .scalar()
            or 0
        )
        db.add(
            ManagedListItem(
                module="ip_addresses",
                list_key="category",
                value=value,
                sort_order=order + 10,
                is_active=True,
            )
        )
    elif action.startswith("update_category:"):
        row_id = int(action.split(":", 1)[1])
        row = db.get(ManagedListItem, row_id)
        if not row or row.module != "ip_addresses" or row.list_key != "category":
            raise HTTPException(status_code=404, detail="Category not found.")
        value = str(form.get(f"category_value_{row_id}") or "").strip()
        if not value:
            raise HTTPException(status_code=400, detail="Category name is required.")
        duplicate = (
            db.query(ManagedListItem)
            .filter(
                ManagedListItem.module == "ip_addresses",
                ManagedListItem.list_key == "category",
                func.lower(ManagedListItem.value) == value.lower(),
                ManagedListItem.id != row.id,
            )
            .first()
        )
        if duplicate:
            raise HTTPException(status_code=409, detail="That Category already exists.")
        old = row.value
        row.value = value
        row.is_active = str(form.get(f"category_enabled_{row_id}") or "") == "1"
        if old != value:
            db.query(IPAddress).filter(IPAddress.category == old).update(
                {IPAddress.category: value}, synchronize_session=False
            )
    elif action.startswith("delete_category:"):
        row_id = int(action.split(":", 1)[1])
        row = db.get(ManagedListItem, row_id)
        if not row or row.module != "ip_addresses" or row.list_key != "category":
            raise HTTPException(status_code=404, detail="Category not found.")
        if db.query(IPAddress).filter_by(category=row.value).first():
            raise HTTPException(
                status_code=409,
                detail="Reassign records before deleting this Category. You can disable it instead.",
            )
        db.delete(row)
    elif action == "create_scope":
        name, start, end, vlan_id, description, enabled = clean_scope_fields()
        validate_scope_bounds(start, end, vlan_id, enabled)
        if (
            db.query(DHCPRange)
            .filter(func.lower(DHCPRange.name) == name.lower())
            .first()
        ):
            raise HTTPException(
                status_code=409, detail="That DHCP range already exists."
            )
        db.add(
            DHCPRange(
                name=name,
                start_address=start,
                end_address=end,
                vlan_id=vlan_id,
                description=description or None,
                is_enabled=enabled,
            )
        )
    elif action.startswith("update_scope:"):
        row_id = int(action.split(":", 1)[1])
        row = db.get(DHCPRange, row_id)
        if not row:
            raise HTTPException(status_code=404, detail="DHCP range not found.")
        name, start, end, vlan_id, description, enabled = clean_scope_fields(
            f"_{row_id}"
        )
        validate_scope_bounds(start, end, vlan_id, enabled, row_id)
        duplicate = (
            db.query(DHCPRange)
            .filter(func.lower(DHCPRange.name) == name.lower(), DHCPRange.id != row.id)
            .first()
        )
        if duplicate:
            raise HTTPException(
                status_code=409, detail="That DHCP range already exists."
            )
        row.name, row.start_address, row.end_address = name, start, end
        row.vlan_id, row.description, row.is_enabled = (
            vlan_id,
            description or None,
            enabled,
        )
    elif action.startswith("delete_scope:"):
        row = db.get(DHCPRange, int(action.split(":", 1)[1]))
        if not row:
            raise HTTPException(status_code=404, detail="DHCP range not found.")
        db.delete(row)
    elif action == "update_network_scan":
        old = {"hostname_lookup": get_site_setting(db, HOSTNAME_SETTING) == "1", "keep_days": keep_days(db)}
        new = {"hostname_lookup": str(form.get(HOSTNAME_SETTING) or "") == "1", "keep_days": str(form.get(KEEP_SETTING) or old["keep_days"])}
        if new["keep_days"] not in KEEP_CHOICES:
            raise HTTPException(status_code=400, detail="Choose how long to keep addresses that stopped replying.")
        save_site_setting(db, HOSTNAME_SETTING, "1" if new["hostname_lookup"] else "")
        save_site_setting(db, KEEP_SETTING, new["keep_days"])
        if write_audit(
            db, user, "update", "network_scan_settings", None, trusted_client_ip(request),
            detail="Changed Network Scan settings",
            metadata={"before": old, "after": new}, force=True, commit=False,
        ) is None:
            db.rollback()
            raise HTTPException(status_code=503, detail="The change could not be audited, so it was not saved.")
        notice = "scan_settings"
    else:
        raise HTTPException(status_code=400, detail="Choose a VLAN/IP Manager action.")

    db.commit()
    if action != "update_network_scan" and not action.partition(":")[0].endswith("_vlan"):
        write_audit(
            db,
            user,
            "update",
            "vlan_ip_settings",
            None,
            trusted_client_ip(request),
            detail=detail,
        )
    return settings_redirect(notice, notice_vlan)


@router.post("/system/site-administration/ip-wan-monitor")
async def save_network_monitor_defaults(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    require_module_settings_access(request, db, user, "network_monitor")
    form = await request.form()
    validate_csrf_token(request, str(form.get("csrf_token") or ""))
    try:
        values = validate_threshold_values(
            {
                "latency_warning_ms": int(
                    str(form.get("network_monitor_latency_warning_ms") or "")
                ),
                "latency_critical_ms": int(
                    str(form.get("network_monitor_latency_critical_ms") or "")
                ),
                "packet_loss_warning_percent": int(
                    str(form.get("network_monitor_packet_loss_warning_percent") or "")
                ),
                "packet_loss_critical_percent": int(
                    str(form.get("network_monitor_packet_loss_critical_percent") or "")
                ),
                "degraded_threshold": int(
                    str(form.get("network_monitor_degraded_threshold") or "")
                ),
                "failure_threshold": int(
                    str(form.get("network_monitor_failure_threshold") or "")
                ),
                "recovery_threshold": int(
                    str(form.get("network_monitor_recovery_threshold") or "")
                ),
                "recovery_state_enabled": str(
                    form.get("network_monitor_recovery_state_enabled") or ""
                )
                == "1",
            }
        )
    except (TypeError, ValueError) as exc:
        message = (
            str(exc)
            if isinstance(exc, ValueError) and str(exc)
            else "Enter valid numeric monitor thresholds."
        )
        raise HTTPException(status_code=400, detail=message) from exc
    setting_map = {
        "latency_warning_ms": "network_monitor_latency_warning_ms",
        "latency_critical_ms": "network_monitor_latency_critical_ms",
        "packet_loss_warning_percent": "network_monitor_packet_loss_warning_percent",
        "packet_loss_critical_percent": "network_monitor_packet_loss_critical_percent",
        "degraded_threshold": "network_monitor_degraded_threshold",
        "failure_threshold": "network_monitor_failure_threshold",
        "recovery_threshold": "network_monitor_recovery_threshold",
        "recovery_state_enabled": "network_monitor_recovery_state_enabled",
    }
    old_values = {
        key: get_site_setting(db, setting_key)
        for key, setting_key in setting_map.items()
    }
    for key, setting_key in setting_map.items():
        value = (
            "1"
            if key == "recovery_state_enabled" and values[key]
            else "" if key == "recovery_state_enabled" else str(values[key])
        )
        save_site_setting(db, setting_key, value)
    db.commit()
    write_audit(
        db,
        user,
        "update",
        "network_monitor_defaults",
        None,
        trusted_client_ip(request),
        detail="Updated inherited Uptime health thresholds",
        metadata={"old": old_values, "new": values},
    )
    return RedirectResponse(
        "/system/site-administration?tab=module-network-monitor", status_code=303
    )


@router.post("/system/site-administration/ip-wan-monitor/wallboard")
async def save_network_monitor_wallboard(
    request: Request,
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    require_module_settings_access(request, db, user, "network_monitor")
    form = await request.form()
    validate_csrf_token(request, str(form.get("csrf_token") or ""))
    action = str(form.get("wallboard_action") or "save")
    row = ensure_wallboard(db, user.id)
    audit_action = "wallboard_configuration_updated"
    audit_detail = "Updated shared IP/WAN Wallboard configuration"
    additional_audits = []
    generated_token = None
    regenerated = False

    if action in {"generate", "regenerate"}:
        existed = bool(row.public_token_hash)
        revoke_sessions(db, row, bump_revision=False)
        generated_token = generate_public_token(row)
        regenerated = existed
        row.updated_by = user.id
        db.commit()
        audit_action = (
            "wallboard_url_regenerated" if existed else "wallboard_url_generated"
        )
        audit_detail = (
            "Regenerated shared Wallboard URL"
            if existed
            else "Generated shared Wallboard URL"
        )
    elif action == "revoke":
        revoke_sessions(db, row, bump_revision=True)
        row.public_token_hash = None
        row.encrypted_public_token = None
        row.enabled = False
        row.updated_by = user.id
        db.commit()
        audit_action, audit_detail = (
            "wallboard_url_revoked",
            "Revoked shared Wallboard URL and sessions",
        )
    elif action == "invalidate_sessions":
        count = revoke_sessions(db, row)
        audit_action, audit_detail = (
            "wallboard_sessions_invalidated",
            f"Invalidated {count} shared Wallboard sessions",
        )
    elif action == "clear_lockout":
        count = clear_attempts(db, row.id)
        audit_action, audit_detail = (
            "wallboard_lockout_cleared",
            f"Cleared {count} shared Wallboard lockout records",
        )
    elif action == "save":
        old_memberships = [
            item.monitor_id
            for item in db.query(NetworkMonitorWallboardMembership)
            .filter_by(wallboard_id=row.id)
            .order_by(NetworkMonitorWallboardMembership.display_order)
            .all()
        ]
        old_display = wallboard_display(row)
        old_permissions = wallboard_permissions(row)
        old_scope_all = row.all_active_monitors
        name = str(form.get("wallboard_name") or "").strip()
        if not name or len(name) > 120:
            raise HTTPException(
                status_code=400,
                detail="Wallboard name must contain 1 to 120 characters.",
            )
        columns = str(form.get("wallboard_columns") or "auto")
        density = str(form.get("wallboard_density") or "comfortable")
        if columns not in VALID_COLUMNS or density not in VALID_DENSITIES:
            raise HTTPException(
                status_code=400, detail="Choose a supported Wallboard layout."
            )
        try:
            lifetime = int(str(form.get("wallboard_session_lifetime") or "86400"))
            remembered_lifetime = int(
                str(form.get("wallboard_remember_lifetime") or "2592000")
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=400, detail="Choose a supported session lifetime."
            ) from exc
        if lifetime not in VALID_LIFETIMES or remembered_lifetime not in {
            86400,
            604800,
            2592000,
        }:
            raise HTTPException(
                status_code=400, detail="Choose a supported session lifetime."
            )
        new_passcode = str(form.get("wallboard_passcode") or "")
        if new_passcode:
            if new_passcode != str(form.get("wallboard_passcode_confirm") or ""):
                raise HTTPException(
                    status_code=400, detail="The Wallboard passcodes do not match."
                )
            set_passcode(
                row, new_passcode, str(form.get("wallboard_passcode_type") or "numeric")
            )
            revoke_sessions(db, row, bump_revision=False)
            audit_action = "wallboard_passcode_changed"
            audit_detail = "Changed shared Wallboard passcode and invalidated sessions"
        requested_ids = []
        for value in form.getlist("wallboard_monitor_ids")[:1000]:
            try:
                monitor_id = int(str(value))
            except ValueError:
                continue
            if monitor_id > 0 and monitor_id not in requested_ids:
                requested_ids.append(monitor_id)
        scope_all = str(form.get("wallboard_monitor_scope") or "all") == "all"
        if scope_all:
            requested_ids = [
                item
                for item, in db.query(NetworkMonitor.id)
                .order_by(NetworkMonitor.display_name.asc(), NetworkMonitor.id.asc())
                .all()
            ]
        existing_ids = {
            item
            for item, in db.query(NetworkMonitor.id)
            .filter(NetworkMonitor.id.in_(requested_ids or [-1]))
            .all()
        }
        if any(item not in existing_ids for item in requested_ids):
            raise HTTPException(
                status_code=400, detail="One or more selected monitors no longer exist."
            )
        order_values = []
        for value in str(form.get("wallboard_monitor_order") or "").split(","):
            try:
                monitor_id = int(value)
            except ValueError:
                continue
            if monitor_id in requested_ids and monitor_id not in order_values:
                order_values.append(monitor_id)
        order_values.extend(item for item in requested_ids if item not in order_values)
        db.query(NetworkMonitorWallboardMembership).filter_by(
            wallboard_id=row.id
        ).delete(synchronize_session=False)
        for position, monitor_id in enumerate(order_values, 1):
            db.add(
                NetworkMonitorWallboardMembership(
                    wallboard_id=row.id, monitor_id=monitor_id, display_order=position
                )
            )
        display = {
            key: str(form.get(f"wallboard_{key}") or "") == "1"
            for key in DISPLAY_DEFAULTS
        }
        permissions = {
            key: str(form.get(f"wallboard_{key}") or "") == "1"
            for key in PERMISSION_DEFAULTS
        }
        enabled = str(form.get("wallboard_enabled") or "") == "1"
        if enabled and (not row.public_token_hash or not row.passcode_hash):
            raise HTTPException(
                status_code=400,
                detail="Generate a Wallboard URL and configure a passcode before enabling sharing.",
            )
        if row.enabled and not enabled:
            revoke_sessions(db, row)
            audit_action, audit_detail = (
                "wallboard_disabled",
                "Disabled shared Wallboard and invalidated sessions",
            )
        elif not row.enabled and enabled:
            audit_action, audit_detail = "wallboard_enabled", "Enabled shared Wallboard"
        row.name, row.enabled = name, enabled
        row.default_columns, row.default_density = columns, density
        row.display_options_json = json.dumps(display, separators=(",", ":"))
        row.permissions_json = json.dumps(permissions, separators=(",", ":"))
        row.session_lifetime_seconds = lifetime
        row.remember_display_enabled = (
            str(form.get("wallboard_remember_enabled") or "") == "1"
        )
        row.remember_display_lifetime_seconds = remembered_lifetime
        row.all_active_monitors = scope_all
        row.show_paused_monitors = (
            str(form.get("wallboard_show_paused_monitors") or "") == "1"
        )
        row.updated_by = user.id
        db.commit()
        if old_memberships != order_values or old_scope_all != scope_all:
            additional_audits.append(
                (
                    "wallboard_monitor_membership_changed",
                    "Changed shared Wallboard monitor membership and order",
                    {"monitor_ids": order_values, "all_active": scope_all},
                )
            )
        if old_permissions != permissions:
            additional_audits.append(
                (
                    "wallboard_permissions_changed",
                    "Changed shared Wallboard action permissions",
                    {"permissions": permissions},
                )
            )
        new_display = {"columns": columns, "density": density, **display}
        if old_display != new_display:
            additional_audits.append(
                (
                    "wallboard_defaults_changed",
                    "Changed shared Wallboard display defaults",
                    {"display": new_display},
                )
            )
    else:
        raise HTTPException(
            status_code=400, detail="Choose a supported Wallboard action."
        )

    write_audit(
        db,
        user,
        audit_action,
        "network_monitor_wallboard",
        str(row.id),
        trusted_client_ip(request),
        category="security",
        detail=audit_detail,
    )
    for event_action, event_detail, event_metadata in additional_audits:
        write_audit(
            db,
            user,
            event_action,
            "network_monitor_wallboard",
            str(row.id),
            trusted_client_ip(request),
            category="security",
            detail=event_detail,
            metadata=event_metadata,
        )
    if generated_token and request.headers.get("x-requested-with") == "XMLHttpRequest":
        wallboard_base = (
            load_site_settings(db).get("base_url") or str(request.base_url)
        ).rstrip("/")
        return JSONResponse(
            {
                "ok": True,
                "url": f"{wallboard_base}/monitoring/ip-wan-monitor/wallboard/shared/{generated_token}",
                "regenerated": regenerated,
            },
            headers={"Cache-Control": "no-store"},
        )
    return RedirectResponse(
        "/system/site-administration?tab=module-network-monitor", status_code=303
    )


@router.get("/system/site-administration/security/public-ip")
def public_ip_check(user=Depends(require_admin)):
    try:
        ip_address, source = lookup_public_ip()
    except RuntimeError:
        return JSONResponse(
            {"ok": False, "error": "Public IP lookup failed."},
            status_code=status.HTTP_502_BAD_GATEWAY,
        )
    return {"ok": True, "ip": ip_address, "source": source}


@router.get("/system/site-administration/security/inbound")
def inbound_check(request: Request, user=Depends(require_admin)):
    host = host_without_port(request.headers.get("host", ""))
    if not host:
        return JSONResponse(
            {
                "ok": False,
                "error": "Kaya could not read a Host header from this request.",
            },
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    try:
        addresses = lookup_inbound_addresses(host)
    except OSError as exc:
        return JSONResponse(
            {
                "ok": False,
                "host": host,
                "error": f"DNS lookup failed: {type(exc).__name__}",
            },
            status_code=status.HTTP_502_BAD_GATEWAY,
        )

    if not addresses:
        return JSONResponse(
            {"ok": False, "host": host, "error": "DNS lookup returned no addresses."},
            status_code=status.HTTP_502_BAD_GATEWAY,
        )

    return {"ok": True, "host": host, "addresses": addresses}


@router.post("/system/site-administration")
async def save_settings(
    request: Request,
    app_name: str = Form(APP_BRAND_NAME),
    base_url: str = Form("http://localhost:8080"),
    timezone_region: str = Form("UTC"),
    github_repo: str = Form("antybubbs/Kaya"),
    version_check_interval_seconds: str = Form("1800"),
    guacd_host: str = Form(""),
    guacd_port: str = Form(""),
    max_upload_mb: str = Form("25"),
    trusted_hosts_enabled: str = Form(""),
    allowed_hosts: str = Form(""),
    csp_frame_ancestors: str = Form("none"),
    csp_frame_ancestor_sources: str = Form(""),
    hsts_enabled: str = Form(""),
    hsts_include_subdomains: str = Form(""),
    hsts_max_age: str = Form("31536000"),
    rdp_token_ttl_minutes: str = Form("10"),
    backup_storage_type: str = Form("local"),
    backup_storage_path: str = Form("/mnt/backups"),
    backup_remote_host: str = Form(""),
    backup_remote_share: str = Form(""),
    backup_remote_username: str = Form(""),
    backup_remote_password: str = Form(""),
    backup_targets_json: str = Form("[]"),
    backup_default_target_name: str = Form(""),
    dashboard_customisation_enabled: str = Form(""),
    dashboard_monitor_mode_enabled: str = Form(""),
    dashboard_poll_interval_seconds: str = Form("10"),
    dashboard_recent_activity_limit: str = Form("10"),
    dashboard_show_source_age: str = Form(""),
    dashboard_attention_required: str = Form(""),
    dashboard_globally_disabled_widgets: str = Form(""),
    secret_vault_min_pin_length: str = Form("8"),
    secret_vault_max_auto_lock_minutes: str = Form("60"),
    secret_vault_sharing_enabled: str = Form(""),
    secret_vault_oidc_mfa_policy: str = Form("either"),
    secret_vault_oidc_accepted_acr: str = Form(""),
    secure_send_enabled: str = Form(""),
    secure_send_default_expiry: str = Form("24h"),
    secure_send_max_expiry_days: str = Form("7"),
    secure_send_max_upload_mb: str = Form("25"),
    secure_send_allow_one_download: str = Form(""),
    secure_send_vault_integration: str = Form(""),
    secure_send_gateway_hostname: str = Form("http://localhost:8999"),
    secure_send_email_notifications: str = Form(""),
    asset_tags_auto_generate: str = Form(""),
    asset_tags_prefix: str = Form("HAL"),
    asset_tags_separator: str = Form("-"),
    asset_tags_padding: str = Form("4"),
    asset_tags_start_number: str = Form("1"),
    asset_assignment_purge_enabled: str = Form(""),
    asset_assignment_purge_days: str = Form(""),
    dns_manager_enabled: str = Form(""),
    dns_collector_enabled: str = Form(""),
    dns_default_provider_id: str = Form(""),
    dns_refresh_interval_seconds: str = Form("300"),
    dns_cache_enabled: str = Form(""),
    dns_vlan_integration_enabled: str = Form(""),
    dns_match_suggestions_enabled: str = Form(""),
    dns_auto_link_exact_mac: str = Form(""),
    dns_auto_update_dynamic_ip: str = Form(""),
    dns_stale_client_days: str = Form("30"),
    dns_retain_client_history: str = Form(""),
    dns_client_history_days: str = Form("365"),
    dns_observation_history_days: str = Form("30"),
    dns_dhcp_history_days: str = Form("90"),
    dns_traffic_history_days: str = Form("30"),
    dns_vlan_enrichment_enabled: str = Form(""),
    dns_update_empty_managed_hostname: str = Form(""),
    dns_provider_id: str = Form(""),
    dns_provider_name: str = Form(""),
    dns_provider_type: str = Form("pihole"),
    dns_provider_connection_mode: str = Form("standalone"),
    dns_provider_ha_cluster_id: str = Form(""),
    dns_provider_base_url: str = Form(""),
    dns_provider_auth_method: str = Form("password"),
    dns_provider_secret: str = Form(""),
    dns_provider_ssl_verify: str = Form(""),
    dns_provider_timeout_seconds: str = Form("10"),
    dns_provider_enabled: str = Form(""),
    dns_provider_description: str = Form(""),
    smtp_enabled: str = Form(""),
    smtp_host: str = Form(""),
    smtp_port: str = Form("587"),
    smtp_use_tls: str = Form(""),
    smtp_use_ssl: str = Form(""),
    smtp_username: str = Form(""),
    smtp_password: str = Form(""),
    smtp_from_email: str = Form(""),
    smtp_from_name: str = Form(APP_BRAND_NAME),
    email_include_branding: str = Form(""),
    email_template_password_reset_subject: str = Form(""),
    email_template_password_reset_body: str = Form(""),
    email_template_secure_send_subject: str = Form(""),
    email_template_secure_send_body: str = Form(""),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    form = await request.form()
    module_settings_access = granted_module_keys(db, user)
    previous_asset_tag_settings = {
        key: get_site_setting(db, key) or default
        for key, default in ASSET_TAG_SETTING_DEFAULTS.items()
    }
    if "remote_manager" not in module_settings_access:
        guacd_host = get_site_setting(db, "guacd_host")
        guacd_port = get_site_setting(db, "guacd_port")
    timezone_region = timezone_region.strip()
    if (
        not timezone_region
        or len(timezone_region) > 100
        or not re.fullmatch(r"[A-Za-z0-9_+\-/]+", timezone_region)
    ):
        timezone_region = "UTC"
    save_site_setting(db, "timezone_region", timezone_region)

    allowed_host_errors = validate_allowed_hosts(allowed_hosts)
    if trusted_hosts_enabled and not split_hosts(allowed_hosts):
        allowed_host_errors.insert(
            0,
            {
                "line": None,
                "value": "",
                "message": (
                    "Host restriction is enabled but no allowed hosts have been configured. "
                    "At least one hostname or IP address must be added before this setting can be enabled."
                ),
            },
        )
    if allowed_host_errors:
        submitted_settings = load_site_settings(db)
        for key, value in form.items():
            if key in submitted_settings and key not in {"csrf_token", "smtp_password"}:
                submitted_settings[key] = str(value)
        submitted_settings["trusted_hosts_enabled"] = (
            "1" if trusted_hosts_enabled else ""
        )
        submitted_settings["allowed_hosts"] = allowed_hosts
        return templates.TemplateResponse(
            request,
            "settings.html",
            _settings_page_context(
                request, db, user, module_access=module_settings_access,
                settings=submitted_settings,
                allowed_host_errors=allowed_host_errors,
                message=None,
                error="Review the highlighted allowed-host entries before saving.",
            ),
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        )

    save_email_settings(
        db,
        app_name=app_name,
        base_url=base_url,
        github_repo=github_repo,
        version_check_interval_seconds=version_check_interval_seconds,
        guacd_host=guacd_host,
        guacd_port=guacd_port,
        max_upload_mb=max_upload_mb,
        smtp_enabled=smtp_enabled,
        smtp_host=smtp_host,
        smtp_port=smtp_port,
        smtp_use_tls=smtp_use_tls,
        smtp_use_ssl=smtp_use_ssl,
        smtp_username=smtp_username,
        smtp_password=smtp_password,
        smtp_from_email=smtp_from_email,
        smtp_from_name=smtp_from_name,
        email_include_branding=email_include_branding,
        email_template_password_reset_subject=email_template_password_reset_subject,
        email_template_password_reset_body=email_template_password_reset_body,
        email_template_secure_send_subject=email_template_secure_send_subject,
        email_template_secure_send_body=email_template_secure_send_body,
    )
    save_security_settings(
        db,
        trusted_hosts_enabled=trusted_hosts_enabled,
        allowed_hosts=allowed_hosts,
        csp_frame_ancestors=csp_frame_ancestors,
        csp_frame_ancestor_sources=csp_frame_ancestor_sources,
        hsts_enabled=hsts_enabled,
        hsts_include_subdomains=hsts_include_subdomains,
        hsts_max_age=hsts_max_age,
        rdp_token_ttl_minutes=rdp_token_ttl_minutes,
    )
    if "backup_manager" in module_settings_access:
        save_backup_settings(
            db,
            backup_storage_type=backup_storage_type,
            backup_storage_path=backup_storage_path,
            backup_remote_host=backup_remote_host,
            backup_remote_share=backup_remote_share,
            backup_remote_username=backup_remote_username,
            backup_remote_password=backup_remote_password,
        )
        save_site_setting(
            db,
            "backup_targets_json",
            normalize_backup_targets_json(backup_targets_json),
        )
        save_site_setting(
            db, "backup_default_target_name", backup_default_target_name.strip()
        )
    if "dashboard" in module_settings_access:
        save_site_setting(
            db,
            "dashboard_customisation_enabled",
            "1" if dashboard_customisation_enabled else "",
        )
        save_site_setting(
            db,
            "dashboard_monitor_mode_enabled",
            "1" if dashboard_monitor_mode_enabled else "",
        )
        save_site_setting(
            db, "dashboard_show_source_age", "1" if dashboard_show_source_age else ""
        )
        save_site_setting(
            db,
            "dashboard_attention_required",
            "1" if dashboard_attention_required else "",
        )
        disabled_widget_keys = ",".join(
            sorted(
                {
                    key.strip()
                    for key in dashboard_globally_disabled_widgets.split(",")
                    if re.fullmatch(r"[a-z0-9_]+", key.strip())
                }
            )
        )
        save_site_setting(
            db, "dashboard_globally_disabled_widgets", disabled_widget_keys
        )
        try:
            dashboard_poll_interval_seconds = str(int(dashboard_poll_interval_seconds))
        except ValueError:
            dashboard_poll_interval_seconds = "10"
        if dashboard_poll_interval_seconds not in {"10", "30", "60", "300"}:
            dashboard_poll_interval_seconds = "10"
        try:
            dashboard_recent_activity_limit = str(
                max(1, min(int(dashboard_recent_activity_limit), 20))
            )
        except ValueError:
            dashboard_recent_activity_limit = "10"
        save_site_setting(
            db, "dashboard_poll_interval_seconds", dashboard_poll_interval_seconds
        )
        save_site_setting(
            db, "dashboard_recent_activity_limit", dashboard_recent_activity_limit
        )
    if "secret_vault" in module_settings_access:
        try:
            vault_min_pin = str(max(6, min(int(secret_vault_min_pin_length), 20)))
        except ValueError:
            vault_min_pin = "8"
        if secret_vault_max_auto_lock_minutes not in {"5", "10", "15", "30", "60"}:
            secret_vault_max_auto_lock_minutes = "60"
        save_site_setting(db, "secret_vault_min_pin_length", vault_min_pin)
        save_site_setting(
            db, "secret_vault_max_auto_lock_minutes", secret_vault_max_auto_lock_minutes
        )
        save_site_setting(
            db,
            "secret_vault_sharing_enabled",
            "1" if secret_vault_sharing_enabled else "",
        )
        if secret_vault_oidc_mfa_policy not in {"kaya_totp", "idp_mfa", "either"}:
            secret_vault_oidc_mfa_policy = "either"
        save_site_setting(
            db, "secret_vault_oidc_mfa_policy", secret_vault_oidc_mfa_policy
        )
        save_site_setting(
            db,
            "secret_vault_oidc_accepted_acr",
            secret_vault_oidc_accepted_acr.strip()[:500],
        )
    if "secure_send" in module_settings_access:
        save_site_setting(db, "secure_send_enabled", "1" if secure_send_enabled else "")
        save_site_setting(
            db,
            "secure_send_default_expiry",
            (
                secure_send_default_expiry
                if secure_send_default_expiry in {"15m", "1h", "4h", "24h", "3d", "7d"}
                else "24h"
            ),
        )
        try:
            secure_send_max_expiry_days = str(
                max(1, min(int(secure_send_max_expiry_days), 30))
            )
        except ValueError:
            secure_send_max_expiry_days = "7"
        try:
            secure_send_max_upload_mb = str(
                max(1, min(int(secure_send_max_upload_mb), 250))
            )
        except ValueError:
            secure_send_max_upload_mb = "25"
        save_site_setting(
            db, "secure_send_max_expiry_days", secure_send_max_expiry_days
        )
        save_site_setting(db, "secure_send_max_upload_mb", secure_send_max_upload_mb)
        save_site_setting(
            db,
            "secure_send_allow_one_download",
            "1" if secure_send_allow_one_download else "",
        )
        save_site_setting(
            db,
            "secure_send_vault_integration",
            "1" if secure_send_vault_integration else "",
        )
        save_site_setting(
            db,
            "secure_send_email_notifications",
            "1" if secure_send_email_notifications else "",
        )
        gateway_hostname = secure_send_gateway_hostname.strip().rstrip("/")[:500]
        if not re.fullmatch(r"https?://[^\s/]+(?::\d+)?", gateway_hostname):
            gateway_hostname = "http://localhost:8999"
        save_site_setting(db, "secure_send_gateway_hostname", gateway_hostname)
    if "asset_manager" in module_settings_access:
        asset_tag_values, asset_tag_error = validate_asset_tag_settings(
            {
                "asset_tags_auto_generate": asset_tags_auto_generate,
                "asset_tags_prefix": asset_tags_prefix,
                "asset_tags_separator": asset_tags_separator,
                "asset_tags_padding": asset_tags_padding,
                "asset_tags_start_number": asset_tags_start_number,
            }
        )
        # A form without this card keeps the saved values.
        purge_values = {}
        if asset_assignment_purge_days:
            try:
                purge_values = {
                    ASSIGNMENT_PURGE_ENABLED: "1" if asset_assignment_purge_enabled == "1" else "",
                    ASSIGNMENT_PURGE_DAYS: clean_assignment_purge_days(asset_assignment_purge_days),
                }
            except ValueError as exc:
                asset_tag_error = asset_tag_error or str(exc)
        if asset_tag_error:
            db.rollback()
            submitted_settings = load_site_settings(db)
            for key, value in form.items():
                if key in submitted_settings and key != "csrf_token":
                    submitted_settings[key] = str(value)
            return templates.TemplateResponse(
                request,
                "settings.html",
                _settings_page_context(
                    request, db, user, module_access=module_settings_access,
                    settings=submitted_settings, message=None, error=asset_tag_error,
                ),
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            )
        for key, value in asset_tag_values.items():
            save_site_setting(db, key, value)
        synchronise_asset_tag_sequence(db, asset_tag_values)
        changed_asset_tag_keys = [
            key
            for key, value in asset_tag_values.items()
            if previous_asset_tag_settings.get(key, "") != value
        ]
        if changed_asset_tag_keys:
            write_audit(
                db,
                user,
                "update",
                "asset_tag_settings",
                None,
                trusted_client_ip(request),
                detail="Updated Asset Tag generation settings",
                metadata={"changed_keys": changed_asset_tag_keys},
            )
        previous_purge_values = {key: get_site_setting(db, key) for key in purge_values}
        for key, value in purge_values.items():
            save_site_setting(db, key, value)
        if purge_values != previous_purge_values:
            write_audit(
                db,
                user,
                "update",
                "asset_assignment_purge_settings",
                None,
                trusted_client_ip(request),
                detail="Updated network assignment history settings",
                metadata={"previous": previous_purge_values, "new": purge_values},
                force=True,
            )
    if "dns_manager" in module_settings_access:
        try:
            save_dns_manager_settings(
                db,
                dns_manager_enabled=dns_manager_enabled,
                dns_collector_enabled=dns_collector_enabled,
                dns_default_provider_id=dns_default_provider_id,
                dns_refresh_interval_seconds=dns_refresh_interval_seconds,
                dns_cache_enabled=dns_cache_enabled,
                dns_vlan_integration_enabled=dns_vlan_integration_enabled,
                dns_match_suggestions_enabled=dns_match_suggestions_enabled,
                dns_auto_link_exact_mac=dns_auto_link_exact_mac,
                dns_auto_update_dynamic_ip=dns_auto_update_dynamic_ip,
                dns_stale_client_days=dns_stale_client_days,
                dns_retain_client_history=dns_retain_client_history,
                dns_client_history_days=dns_client_history_days,
                dns_observation_history_days=dns_observation_history_days,
                dns_dhcp_history_days=dns_dhcp_history_days,
                dns_traffic_history_days=dns_traffic_history_days,
                dns_vlan_enrichment_enabled=dns_vlan_enrichment_enabled,
                dns_update_empty_managed_hostname=dns_update_empty_managed_hostname,
                dns_provider_id=dns_provider_id,
                dns_provider_name=dns_provider_name,
                dns_provider_type=dns_provider_type,
                dns_provider_connection_mode=dns_provider_connection_mode,
                dns_provider_ha_cluster_id=dns_provider_ha_cluster_id,
                dns_provider_base_url=dns_provider_base_url,
                dns_provider_auth_method=dns_provider_auth_method,
                dns_provider_secret=dns_provider_secret,
                dns_provider_ssl_verify=dns_provider_ssl_verify,
                dns_provider_timeout_seconds=dns_provider_timeout_seconds,
                dns_provider_enabled=dns_provider_enabled,
                dns_provider_description=dns_provider_description,
            )
        except DNSProviderSettingsError as exc:
            db.rollback()
            return templates.TemplateResponse(
                request,
                "settings.html",
                _settings_page_context(
                    request, db, user, module_access=module_settings_access,
                    message=None, error=str(exc),
                ),
                status_code=422,
            )
    guacamole_bridge_changed = (
        save_remote_manager_settings(db, form)
        if "remote_manager" in module_settings_access
        else False
    )

    db.commit()
    if guacamole_bridge_changed:
        restart_guacamole_bridge()

    write_audit(
        db,
        user,
        "update",
        "settings",
        None,
        request.client.host if request.client else None,
        detail="Updated application settings",
    )

    return templates.TemplateResponse(
        request,
        "settings.html",
        _settings_page_context(
            request, db, user, module_access=module_settings_access,
            message="Settings saved successfully.", error=None,
        ),
    )


@router.post("/system/site-administration/purge-network-assignments")
def purge_network_assignments(
    request: Request,
    retention_days: str = Form("", max_length=4),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    require_module_settings_access(request, db, user, "asset_manager")
    validate_csrf_token(request, csrf_token)
    try:
        days = clean_assignment_purge_days(retention_days)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        purge_assignment_history(db, user, days, ip_address=trusted_client_ip(request))
        result = "done"
    except PurgeBusy:
        result = "busy"
    except Exception:
        # The service has rolled back, logged the traceback and recorded the failure.
        result = "failed"
    return RedirectResponse(f"/system/site-administration?tab=module-asset-manager&assignment_purge={result}", status_code=303)


@router.post("/system/site-administration/test-backup-storage")
def test_backup_storage(
    request: Request,
    backup_storage_type: str = Form("local"),
    backup_storage_path: str = Form("/mnt/backups"),
    backup_remote_host: str = Form(""),
    backup_remote_share: str = Form(""),
    backup_remote_username: str = Form(""),
    backup_remote_password: str = Form(""),
    backup_remote_password_enc: str = Form(""),
    backup_targets_json: str = Form("[]"),
    backup_default_target_name: str = Form(""),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    require_module_settings_access(request, db, user, "backup_manager")
    validate_csrf_token(request, csrf_token)

    effective_remote_password = backup_remote_password.strip()
    if not effective_remote_password and backup_remote_password_enc.strip():
        effective_remote_password = decrypt_secret(backup_remote_password_enc).strip()

    save_backup_settings(
        db,
        backup_storage_type=backup_storage_type,
        backup_storage_path=backup_storage_path,
        backup_remote_host=backup_remote_host,
        backup_remote_share=backup_remote_share,
        backup_remote_username=backup_remote_username,
        backup_remote_password="",
    )
    save_site_setting(
        db, "backup_targets_json", normalize_backup_targets_json(backup_targets_json)
    )
    save_site_setting(
        db, "backup_default_target_name", backup_default_target_name.strip()
    )
    db.commit()

    passed, detail = test_backup_storage_target(
        db,
        storage_type=backup_storage_type,
        storage_path=backup_storage_path,
        remote_host=backup_remote_host,
        remote_share=backup_remote_share,
        remote_username=backup_remote_username,
        remote_password=effective_remote_password,
    )
    write_audit(
        db,
        user,
        "test_backup_storage",
        "settings",
        None,
        request.client.host if request.client else None,
        detail=detail,
        severity="info" if passed else "warning",
    )
    db.commit()

    return templates.TemplateResponse(
        request,
        "settings.html",
        {
            "user": user,
            "module_access": granted_module_keys(db, user),
            "settings": load_site_settings(db),
            "dns_providers": dns_providers_for_admin(db),
            "ha_dns_clusters": ha_dns_clusters_for_admin(db),
            **vlan_ip_admin_context(db),
            "security_check": security_check_context(request, db),
            "message": f"Backup storage test passed: {detail}" if passed else None,
            "error": None if passed else f"Backup storage test failed: {detail}",
            **csrf_context(request),
        },
    )


@router.post("/system/site-administration/test-dns-provider")
def test_dns_provider(
    request: Request,
    dns_manager_enabled: str = Form(""),
    dns_collector_enabled: str = Form(""),
    dns_default_provider_id: str = Form(""),
    dns_refresh_interval_seconds: str = Form("300"),
    dns_cache_enabled: str = Form(""),
    dns_vlan_integration_enabled: str = Form(""),
    dns_match_suggestions_enabled: str = Form(""),
    dns_auto_link_exact_mac: str = Form(""),
    dns_auto_update_dynamic_ip: str = Form(""),
    dns_stale_client_days: str = Form("30"),
    dns_retain_client_history: str = Form(""),
    dns_client_history_days: str = Form("365"),
    dns_observation_history_days: str = Form("30"),
    dns_dhcp_history_days: str = Form("90"),
    dns_traffic_history_days: str = Form("30"),
    dns_vlan_enrichment_enabled: str = Form(""),
    dns_update_empty_managed_hostname: str = Form(""),
    dns_provider_id: str = Form(""),
    dns_provider_name: str = Form(""),
    dns_provider_type: str = Form("pihole"),
    dns_provider_connection_mode: str = Form("standalone"),
    dns_provider_ha_cluster_id: str = Form(""),
    dns_provider_base_url: str = Form(""),
    dns_provider_auth_method: str = Form("password"),
    dns_provider_secret: str = Form(""),
    dns_provider_ssl_verify: str = Form(""),
    dns_provider_timeout_seconds: str = Form("10"),
    dns_provider_enabled: str = Form(""),
    dns_provider_description: str = Form(""),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    require_module_settings_access(request, db, user, "dns_manager")
    validate_csrf_token(request, csrf_token)
    try:
        save_dns_manager_settings(
            db,
            dns_manager_enabled=dns_manager_enabled,
            dns_collector_enabled=dns_collector_enabled,
            dns_default_provider_id=dns_default_provider_id,
            dns_refresh_interval_seconds=dns_refresh_interval_seconds,
            dns_cache_enabled=dns_cache_enabled,
            dns_vlan_integration_enabled=dns_vlan_integration_enabled,
            dns_match_suggestions_enabled=dns_match_suggestions_enabled,
            dns_auto_link_exact_mac=dns_auto_link_exact_mac,
            dns_auto_update_dynamic_ip=dns_auto_update_dynamic_ip,
            dns_stale_client_days=dns_stale_client_days,
            dns_retain_client_history=dns_retain_client_history,
            dns_client_history_days=dns_client_history_days,
            dns_observation_history_days=dns_observation_history_days,
            dns_dhcp_history_days=dns_dhcp_history_days,
            dns_traffic_history_days=dns_traffic_history_days,
            dns_vlan_enrichment_enabled=dns_vlan_enrichment_enabled,
            dns_update_empty_managed_hostname=dns_update_empty_managed_hostname,
            dns_provider_id=dns_provider_id,
            dns_provider_name=dns_provider_name,
            dns_provider_type=dns_provider_type,
            dns_provider_connection_mode=dns_provider_connection_mode,
            dns_provider_ha_cluster_id=dns_provider_ha_cluster_id,
            dns_provider_base_url=dns_provider_base_url,
            dns_provider_auth_method=dns_provider_auth_method,
            dns_provider_secret=dns_provider_secret,
            dns_provider_ssl_verify=dns_provider_ssl_verify,
            dns_provider_timeout_seconds=dns_provider_timeout_seconds,
            dns_provider_enabled=dns_provider_enabled,
            dns_provider_description=dns_provider_description,
        )
    except DNSProviderSettingsError as exc:
        db.rollback()
        return templates.TemplateResponse(
            request,
            "settings.html",
            _settings_page_context(request, db, user, message=None, error=str(exc)),
            status_code=422,
        )
    db.commit()

    provider_id = (get_site_setting(db, "dns_default_provider_id") or "").strip()
    provider = (
        db.get(DNSProviderConfig, int(provider_id)) if provider_id.isdigit() else None
    )
    if not provider:
        passed = False
        detail = (
            "DNS provider settings were saved, but no provider is configured to test."
        )
    else:
        result = provider_for(provider).test_connection()
        passed = result.ok
        detail = result.message
        provider.last_status = "online" if passed else "error"
        provider.last_error = "" if passed else detail
        provider.last_checked_at = datetime.utcnow()
        db.commit()

    write_audit(
        db,
        user,
        "test_connection",
        "dns_provider",
        str(provider.id) if provider else None,
        request.client.host if request.client else None,
        detail=detail,
        severity="info" if passed else "warning",
    )
    db.commit()
    return templates.TemplateResponse(
        request,
        "settings.html",
        _settings_page_context(request, db, user, message=detail if passed else None, error=None if passed else detail),
    )


@router.post("/system/site-administration/save-dns-provider")
def save_dns_provider(
    request: Request,
    dns_provider_id: str = Form(""),
    dns_provider_name: str = Form(""),
    dns_provider_type: str = Form("pihole"),
    dns_provider_connection_mode: str = Form("standalone"),
    dns_provider_ha_cluster_id: str = Form(""),
    dns_provider_base_url: str = Form(""),
    dns_provider_auth_method: str = Form("password"),
    dns_provider_secret: str = Form(""),
    dns_provider_ssl_verify: str = Form(""),
    dns_provider_timeout_seconds: str = Form("10"),
    dns_provider_enabled: str = Form(""),
    dns_provider_description: str = Form(""),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    require_module_settings_access(request, db, user, "dns_manager")
    validate_csrf_token(request, csrf_token)
    current = load_site_settings(db)
    try:
        provider = save_dns_manager_settings(
            db,
            dns_manager_enabled=current.get("dns_manager_enabled", ""),
            dns_collector_enabled=current.get("dns_collector_enabled", ""),
            dns_default_provider_id=current.get("dns_default_provider_id", ""),
            dns_refresh_interval_seconds=current.get(
                "dns_refresh_interval_seconds", "300"
            ),
            dns_cache_enabled=current.get("dns_cache_enabled", ""),
            dns_vlan_integration_enabled=current.get(
                "dns_vlan_integration_enabled", ""
            ),
            dns_match_suggestions_enabled=current.get(
                "dns_match_suggestions_enabled", ""
            ),
            dns_auto_link_exact_mac=current.get("dns_auto_link_exact_mac", ""),
            dns_auto_update_dynamic_ip=current.get("dns_auto_update_dynamic_ip", ""),
            dns_stale_client_days=current.get("dns_stale_client_days", "30"),
            dns_retain_client_history=current.get("dns_retain_client_history", ""),
            dns_client_history_days=current.get("dns_client_history_days", "365"),
            dns_observation_history_days=current.get(
                "dns_observation_history_days", "30"
            ),
            dns_dhcp_history_days=current.get("dns_dhcp_history_days", "90"),
            dns_traffic_history_days=current.get("dns_traffic_history_days", "30"),
            dns_vlan_enrichment_enabled=current.get("dns_vlan_enrichment_enabled", ""),
            dns_update_empty_managed_hostname=current.get(
                "dns_update_empty_managed_hostname", ""
            ),
            dns_provider_id=dns_provider_id,
            dns_provider_name=dns_provider_name,
            dns_provider_type=dns_provider_type,
            dns_provider_connection_mode=dns_provider_connection_mode,
            dns_provider_ha_cluster_id=dns_provider_ha_cluster_id,
            dns_provider_base_url=dns_provider_base_url,
            dns_provider_auth_method=dns_provider_auth_method,
            dns_provider_secret=dns_provider_secret,
            dns_provider_ssl_verify=dns_provider_ssl_verify,
            dns_provider_timeout_seconds=dns_provider_timeout_seconds,
            dns_provider_enabled=dns_provider_enabled,
            dns_provider_description=dns_provider_description,
        )
        if provider is None:
            raise DNSProviderSettingsError(
                "Enter a display name and Pi-hole connection details before saving."
            )
        db.commit()
    except DNSProviderSettingsError as exc:
        db.rollback()
        return templates.TemplateResponse(
            request,
            "settings.html",
            _settings_page_context(request, db, user, message=None, error=str(exc)),
            status_code=422,
        )
    write_audit(
        db,
        user,
        "update",
        "dns_provider",
        str(provider.id),
        request.client.host if request.client else None,
        detail=f"Saved DNS provider {provider.name}.",
        metadata={
            "ha_cluster_id": (
                provider.ha_cluster.public_id if provider.ha_cluster else None
            ),
            "history_preserved": True,
        },
    )
    return RedirectResponse(
        "/system/site-administration?tab=module-dns-manager&provider_saved=1",
        status_code=303,
    )


@router.post("/system/site-administration/test-email")
def send_test_email(
    request: Request,
    app_name: str = Form(APP_BRAND_NAME),
    base_url: str = Form("http://localhost:8080"),
    github_repo: str = Form("antybubbs/Kaya"),
    version_check_interval_seconds: str = Form("1800"),
    guacd_host: str = Form(""),
    guacd_port: str = Form(""),
    max_upload_mb: str = Form("25"),
    trusted_hosts_enabled: str = Form(""),
    allowed_hosts: str = Form(""),
    csp_frame_ancestors: str = Form("none"),
    csp_frame_ancestor_sources: str = Form(""),
    hsts_enabled: str = Form(""),
    hsts_include_subdomains: str = Form(""),
    hsts_max_age: str = Form("31536000"),
    rdp_token_ttl_minutes: str = Form("10"),
    smtp_enabled: str = Form(""),
    smtp_host: str = Form(""),
    smtp_port: str = Form("587"),
    smtp_use_tls: str = Form(""),
    smtp_use_ssl: str = Form(""),
    smtp_username: str = Form(""),
    smtp_password: str = Form(""),
    smtp_from_email: str = Form(""),
    smtp_from_name: str = Form(APP_BRAND_NAME),
    email_include_branding: str = Form(""),
    email_template_password_reset_subject: str = Form(""),
    email_template_password_reset_body: str = Form(""),
    email_template_secure_send_subject: str = Form(""),
    email_template_secure_send_body: str = Form(""),
    test_email_to: str = Form(""),
    csrf_token: str = Form(...),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    module_settings_access = granted_module_keys(db, user)
    if "remote_manager" not in module_settings_access:
        guacd_host = get_site_setting(db, "guacd_host")
        guacd_port = get_site_setting(db, "guacd_port")

    save_email_settings(
        db,
        app_name=app_name,
        base_url=base_url,
        github_repo=github_repo,
        version_check_interval_seconds=version_check_interval_seconds,
        guacd_host=guacd_host,
        guacd_port=guacd_port,
        max_upload_mb=max_upload_mb,
        smtp_enabled=smtp_enabled,
        smtp_host=smtp_host,
        smtp_port=smtp_port,
        smtp_use_tls=smtp_use_tls,
        smtp_use_ssl=smtp_use_ssl,
        smtp_username=smtp_username,
        smtp_password=smtp_password,
        smtp_from_email=smtp_from_email,
        smtp_from_name=smtp_from_name,
        email_include_branding=email_include_branding,
        email_template_password_reset_subject=email_template_password_reset_subject,
        email_template_password_reset_body=email_template_password_reset_body,
        email_template_secure_send_subject=email_template_secure_send_subject,
        email_template_secure_send_body=email_template_secure_send_body,
    )
    if trusted_hosts_enabled:
        allowed_hosts = include_current_host(allowed_hosts, request)
    save_security_settings(
        db,
        trusted_hosts_enabled=trusted_hosts_enabled,
        allowed_hosts=allowed_hosts,
        csp_frame_ancestors=csp_frame_ancestors,
        csp_frame_ancestor_sources=csp_frame_ancestor_sources,
        hsts_enabled=hsts_enabled,
        hsts_include_subdomains=hsts_include_subdomains,
        hsts_max_age=hsts_max_age,
        rdp_token_ttl_minutes=rdp_token_ttl_minutes,
    )
    db.commit()

    recipient = (test_email_to or user.email).strip()
    template_values = {
        "app_name": app_name.strip() or APP_BRAND_NAME,
        "expiry_hours": "1",
        "reset_link": f"{(base_url.strip() or 'http://localhost:8080').rstrip('/')}/reset-password?token=example-test-token",
        "user_email": recipient,
    }
    subject = render_email_template(
        email_template_password_reset_subject
        or SITE_SETTING_KEYS["email_template_password_reset_subject"],
        **template_values,
    )
    body = render_email_template(
        email_template_password_reset_body
        or SITE_SETTING_KEYS["email_template_password_reset_body"],
        **template_values,
    )

    try:
        send_mail(db, recipient, f"[Test] {subject}", body)
        write_audit(
            db,
            user,
            "test_email_sent",
            "settings",
            None,
            request.client.host if request.client else None,
            detail=f"Sent test email to {recipient}",
        )
        message = f"Test email sent to {recipient}."
        error = None
    except (MailConfigurationError, OSError, ValueError, smtplib.SMTPException) as exc:
        write_audit(
            db,
            user,
            "test_email_failed",
            "settings",
            None,
            request.client.host if request.client else None,
            detail=type(exc).__name__,
            severity="warning",
        )
        message = None
        error = f"Test email failed: {exc}"

    return templates.TemplateResponse(
        request,
        "settings.html",
        {
            "user": user,
            "module_access": module_settings_access,
            "settings": load_site_settings(db),
            "dns_providers": dns_providers_for_admin(db),
            "ha_dns_clusters": ha_dns_clusters_for_admin(db),
            **vlan_ip_admin_context(db),
            "security_check": security_check_context(request, db),
            "message": message,
            "error": error,
            "test_email_to": recipient,
            **csrf_context(request),
        },
    )
