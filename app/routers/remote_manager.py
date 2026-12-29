import asyncio
import base64
import hashlib
import json
import logging
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from threading import BoundedSemaphore
from urllib.parse import urlencode, urlparse
from uuid import uuid4

from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, selectinload
from starlette import status
from starlette.concurrency import run_in_threadpool

from app.core import ffmpeg_sandbox
from app.core.config import get_settings
from app.core.csrf import csrf_context, validate_csrf_token
from app.core.templating import templates
from app.core.security import encrypt_secret
from app.db.session import SessionLocal, get_db
from app.models.models import (
    RemoteAccess,
    RemoteManagerSetting,
    RemoteSessionRecording,
    User,
)
from app.routers.auth import (
    require_admin,
    require_editor,
    require_module_access,
    require_user,
)
from app.services.audit import write_audit
from app.services.rdp_certificate_discovery import (
    RdpCertificateCandidate,
    discover_rdp_certificate,
)
from app.services.remote_endpoint_trust import update_remote_endpoint
from app.services.guacamole_bridge import (
    GuacamoleBridgeError,
    is_guacamole_bridge_ready,
    restart_guacamole_bridge,
    start_guacamole_bridge,
)
from app.services.sessions import active_user_session
from app.services.site_settings import (
    effective_allowed_hosts,
    get_site_setting,
    host_is_allowed,
    host_without_port,
    load_security_settings,
)
from app.services.client_ip import client_ip as trusted_client_ip
from app.services.table_export import (
    export_row_matches,
    table_export_response,
    validate_export_columns,
    validate_export_filters,
    validate_export_format,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/remote-manager", dependencies=[Depends(require_module_access("remote_manager"))])

PROTOCOLS = {"ssh", "rdp", "vnc"}
SSH_HOST_KEY_ALGORITHMS = {
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-rsa",
}
SSH_SHA256_FINGERPRINT = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")
RDP_SHA256_FINGERPRINT = re.compile(r"^sha256:((?:[0-9a-fA-F]{2}:){31}[0-9a-fA-F]{2}|[0-9a-fA-F]{64})$")
MAX_RDP_CERT_FINGERPRINTS = 3
SETTINGS = {
    "guacamole_enabled": "0",
    "ssh_enabled": "1",
    "rdp_enabled": "1",
    "vnc_enabled": "1",
    "split_screen_enabled": "1",
    "guacd_host": "",
    "guacd_port": "4822",
    "session_idle_timeout_minutes": "0",
    "recording_mode": "manual",
    "recording_categories": "",
    "recording_pause_idle_minutes": "5",
    "terminal_theme": "kaya",
    "terminal_font_family": "Caskaydia Cove Nerd Font Mono",
    "terminal_font_size": "14",
    "terminal_cursor_style": "bar",
    "terminal_letter_spacing": "0",
    "terminal_line_height": "1",
    "terminal_bell_style": "none",
    "terminal_backspace_mode": "normal",
    "terminal_cursor_blink": "1",
    "terminal_right_click_selects_word": "0",
    "terminal_syntax_highlighting": "1",
    "terminal_scrollback": "10000",
    "rdp_disable_audio": "0",
    "rdp_enable_audio_input": "0",
    "rdp_enable_wallpaper": "1",
    "rdp_enable_theming": "0",
    "rdp_enable_font_smoothing": "1",
    "rdp_enable_full_window_drag": "0",
    "rdp_enable_desktop_composition": "0",
    "rdp_enable_menu_animations": "0",
    "rdp_disable_bitmap_caching": "0",
    "rdp_disable_offscreen_caching": "0",
    "rdp_disable_glyph_caching": "0",
    # The GFX pipeline can stall on lossy/high-latency VPN paths. The classic
    # bitmap pipeline is the safer default and still supports bitmap caching.
    "rdp_enable_gfx": "0",
    "rdp_resize_method": "display-update",
    "rdp_enable_printing": "0",
    "rdp_enable_drive": "0",
    "vnc_read_only": "0",
    "vnc_clipboard": "1",
    "vnc_cursor": "remote",
    "vnc_resize_method": "display-update",
    "vnc_input_mode_enforcement": "guacamole",
}
TERMINAL_SETTING_KEYS = [key for key in SETTINGS if key.startswith("terminal_")]
RDP_SETTING_KEYS = [key for key in SETTINGS if key.startswith("rdp_")]
VNC_SETTING_KEYS = [key for key in SETTINGS if key.startswith("vnc_")]
SETTING_KEYS = set(SETTINGS)
DEFAULT_RDP_TOKEN_TTL_MINUTES = 10
GUACAMOLE_LITE_URL = "ws://127.0.0.1:30008"
RECORDING_ROOT = Path(get_settings().recording_dir)
FFMPEG_SANDBOX = Path(ffmpeg_sandbox.__file__)
MP4_EXPORT_SLOT = BoundedSemaphore(1)
WEBM_SIGNATURE = b"\x1a\x45\xdf\xa3"  # The EBML header that starts every WebM file.


@dataclass
class GuacamoleSessionToken:
    remote_id: int
    user_id: int
    protocol: str
    created_at: float


guacamole_tokens: dict[str, GuacamoleSessionToken] = {}
# Kept as an internal compatibility alias for existing RDP tests/integrations.
rdp_tokens = guacamole_tokens




def remote_label(row: RemoteAccess) -> str:
    if row.display_name:
        return row.display_name
    if row.ip_address and row.ip_address.name:
        return row.ip_address.name
    return row.ip_address.address if row.ip_address else "Remote host"


def clean_protocol(value: str) -> str:
    value = value.lower().strip()
    return value if value in PROTOCOLS else "ssh"


def protocol_enabled(protocol: str, settings: dict[str, str]) -> bool:
    """Return the administrator-controlled availability of a remote protocol."""
    return settings.get(f"{protocol}_enabled", "1") == "1"


def require_enabled_protocol(row: RemoteAccess, settings: dict[str, str]) -> None:
    if not protocol_enabled(row.protocol, settings):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"{row.protocol.upper()} is disabled by the Remote Manager administrator.",
        )


def default_port(protocol: str) -> int:
    return {"ssh": 22, "rdp": 3389, "vnc": 5900}.get(protocol, 22)


def clean_port(value: int, protocol: str) -> int:
    if 1 <= value <= 65535:
        return value
    return default_port(protocol)


def clean_dimension(value: int, default: int, minimum: int, maximum: int) -> int:
    if minimum <= value <= maximum:
        return value
    return default


def normalise_rdp_cert_fingerprints(value: str | None) -> list[str]:
    entries = [entry.strip() for entry in re.split(r"[\r\n,]+", str(value or "")) if entry.strip()]
    if len(entries) > MAX_RDP_CERT_FINGERPRINTS:
        raise ValueError(f"At most {MAX_RDP_CERT_FINGERPRINTS} RDP certificate fingerprints are permitted.")
    normalised = []
    for entry in entries:
        match = RDP_SHA256_FINGERPRINT.fullmatch(entry)
        if not match:
            raise ValueError("RDP fingerprints must use sha256 followed by exactly 32 hexadecimal bytes.")
        fingerprint = f"sha256:{match.group(1).replace(':', '').lower()}"
        if fingerprint not in normalised:
            normalised.append(fingerprint)
    return normalised


def freerdp_rdp_cert_fingerprint(fingerprint: str) -> str:
    """Render a validated canonical pin in FreeRDP 2.x's wire format."""
    algorithm, digest = fingerprint.split(":", 1)
    return f"{algorithm}:{':'.join(digest[index:index + 2] for index in range(0, len(digest), 2))}"


def rdp_certificate_settings(row: RemoteAccess) -> dict[str, object]:
    settings: dict[str, object] = {"ignore-cert": False, "cert-tofu": False}
    if row.protocol != "rdp":
        return settings
    if getattr(row, "rdp_trust_invalidated_at", None) is not None:
        raise ValueError("RDP certificate trust must be re-authorized after the endpoint changed.")
    fingerprints = normalise_rdp_cert_fingerprints(row.rdp_cert_fingerprints)
    if fingerprints:
        settings["cert-fingerprints"] = ",".join(
            freerdp_rdp_cert_fingerprint(fingerprint) for fingerprint in fingerprints
        )
    return settings


def rdp_identity_view(value: object) -> str:
    """Allow only known post-action destinations; never accept a return URL."""
    candidate = str(value or "").strip().casefold()
    return candidate if candidate in {"panel", "session"} else "settings"


def rdp_identity_destination(row_id: int, view: str, *, trusted: bool = False) -> str:
    view = rdp_identity_view(view)
    suffix = "?rdp_cert_trusted=1" if trusted else ""
    if view == "panel":
        return f"/remote-manager/{row_id}/panel{suffix}"
    if view == "session":
        return f"/remote-manager/{row_id}/session{suffix}"
    return f"/remote-manager/{row_id}/settings{suffix}#rdp-certificate-trust"


def rdp_pin_count(row: RemoteAccess) -> int:
    if row.protocol != "rdp":
        return 0
    return len(normalise_rdp_cert_fingerprints(row.rdp_cert_fingerprints)) if row.rdp_cert_fingerprints else 0


def rdp_identity_response(
    request: Request,
    row: RemoteAccess,
    user,
    *,
    view: str = "panel",
    candidate: RdpCertificateCandidate | None = None,
    comparison: bool = False,
    error: str | None = None,
    status_code: int = 200,
):
    return templates.TemplateResponse(
        request,
        "remote_rdp_certificate_identity.html",
        {
            "user": user,
            "remote": row,
            "remote_label": remote_label(row),
            "rdp_cert_candidate": candidate,
            "rdp_cert_comparison": comparison,
            "rdp_cert_error": error,
            "rdp_cert_view": view,
            "rdp_cert_return_path": rdp_identity_destination(row.id, view),
            "rdp_cert_pin_count": rdp_pin_count(row),
            **csrf_context(request),
        },
        status_code=status_code,
    )


def int_payload(payload: dict, key: str, default: int) -> int:
    try:
        return int(payload.get(key) or default)
    except (TypeError, ValueError):
        return default


def clean_bool_text(value: str) -> str:
    return "1" if str(value) in {"1", "true", "on", "yes"} else "0"


def clean_choice(value: str, allowed: set[str], default: str) -> str:
    value = str(value or "").strip()
    return value if value in allowed else default


def clean_recording_categories(value: str) -> str:
    parts = [part.strip() for part in str(value or "").replace("\r", "\n").replace(",", "\n").split("\n")]
    return "\n".join(dict.fromkeys(part for part in parts if part))


def recording_category_set(value: str) -> set[str]:
    return {part.strip().casefold() for part in str(value or "").replace("\r", "\n").replace(",", "\n").split("\n") if part.strip()}


def remote_category(row: RemoteAccess) -> str:
    return (row.ip_address.category if row.ip_address and row.ip_address.category else "Uncategorised").strip() or "Uncategorised"


def recording_auto_enabled(row: RemoteAccess, settings: dict[str, str]) -> bool:
    mode = settings.get("recording_mode", SETTINGS["recording_mode"])
    if mode == "all":
        return True
    if mode == "categories":
        return remote_category(row).casefold() in recording_category_set(settings.get("recording_categories", ""))
    return False


def recording_controls_enabled(settings: dict[str, str]) -> bool:
    return settings.get("recording_mode", SETTINGS["recording_mode"]) != "off"


def recording_extension(content_type: str, protocol: str) -> str:
    if content_type.startswith("video/webm") or protocol in {"rdp", "vnc"}:
        return ".webm"
    return ".txt"


async def stream_recording_upload(file: UploadFile, path: Path, signature: bytes = b"") -> int:
    app_settings = get_settings()
    max_bytes = max(1, int(app_settings.max_recording_upload_mb)) * 1024 * 1024
    min_free_bytes = max(0, int(app_settings.min_recording_free_mb)) * 1024 * 1024
    probe_path = RECORDING_ROOT if RECORDING_ROOT.exists() else RECORDING_ROOT.parent
    available_bytes = max(0, shutil.disk_usage(probe_path).free - min_free_bytes)
    partial_path = path.with_suffix(f"{path.suffix}.part")
    total = 0
    try:
        with partial_path.open("xb") as handle:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                if total == 0 and not chunk.startswith(signature):
                    raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Graphical recordings must be WebM video")
                total += len(chunk)
                if total > max_bytes:
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail=f"Recording is larger than the {app_settings.max_recording_upload_mb} MB limit",
                    )
                if total > available_bytes:
                    raise HTTPException(
                        status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
                        detail="Not enough free storage to save this recording",
                    )
                handle.write(chunk)
        if total == 0:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Recording is empty")
        partial_path.replace(path)
        return total
    except Exception:
        try:
            partial_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def recording_path(recording: RemoteSessionRecording) -> Path:
    return RECORDING_ROOT / recording.stored_filename


def recording_download_name(recording: RemoteSessionRecording, extension: str) -> str:
    started = recording.started_at or recording.created_at or datetime.utcnow()
    label = "".join(char if char.isalnum() or char in {"-", "_"} else "-" for char in recording.remote_label.lower()).strip("-")
    return f"{started:%Y%m%d-%H%M}-{label or 'remote-session'}-{recording.protocol}.{extension}"


def safe_recording_file(recording: RemoteSessionRecording) -> Path:
    path = recording_path(recording)
    try:
        path.relative_to(RECORDING_ROOT)
    except ValueError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recording not found")
    if not path.exists() or not path.is_file():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recording file not found")
    return path


def parse_client_datetime(value: str | None) -> datetime:
    if not value:
        return datetime.utcnow()
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return datetime.utcnow()


def clean_int_text(value: str, default: int, minimum: int, maximum: int) -> str:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = default
    return str(clean_dimension(parsed, default, minimum, maximum))


def clean_float_text(value: str, default: float, minimum: float, maximum: float) -> str:
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        parsed = default
    parsed = max(minimum, min(maximum, parsed))
    return f"{parsed:g}"


def clean_global_setting(key: str, value: str) -> str:
    if key in {
        "split_screen_enabled",
        "terminal_cursor_blink",
        "terminal_right_click_selects_word",
        "terminal_syntax_highlighting",
        "rdp_disable_audio",
        "rdp_enable_audio_input",
        "rdp_enable_wallpaper",
        "rdp_enable_theming",
        "rdp_enable_font_smoothing",
        "rdp_enable_full_window_drag",
        "rdp_enable_desktop_composition",
        "rdp_enable_menu_animations",
        "rdp_disable_bitmap_caching",
        "rdp_disable_offscreen_caching",
        "rdp_disable_glyph_caching",
        "rdp_enable_gfx",
        "rdp_enable_printing",
        "rdp_enable_drive",
        "vnc_read_only",
        "vnc_clipboard",
        "ssh_enabled",
        "rdp_enabled",
        "vnc_enabled",
    }:
        return clean_bool_text(value)
    if key == "terminal_font_size":
        return clean_int_text(value, 14, 8, 28)
    if key == "session_idle_timeout_minutes":
        return clean_int_text(value, 0, 0, 1440)
    if key == "recording_mode":
        return clean_choice(value, {"off", "manual", "all", "categories"}, SETTINGS[key])
    if key == "recording_categories":
        return clean_recording_categories(value)
    if key == "recording_pause_idle_minutes":
        return clean_int_text(value, 5, 0, 1440)
    if key == "terminal_letter_spacing":
        return clean_int_text(value, 0, 0, 4)
    if key == "terminal_scrollback":
        return clean_int_text(value, 10000, 1000, 100000)
    if key == "rdp_resize_method":
        return clean_choice(value, {"display-update", "reconnect"}, SETTINGS[key])
    if key == "vnc_cursor":
        return clean_choice(value, {"remote", "local", "hidden"}, SETTINGS[key])
    if key == "vnc_resize_method":
        return clean_choice(value, {"display-update", "reconnect", "none"}, SETTINGS[key])
    if key == "vnc_input_mode_enforcement":
        return clean_choice(value, {"guacamole", "live"}, SETTINGS[key])
    if key == "terminal_line_height":
        return clean_float_text(value, 1, 0.8, 2)
    if key == "terminal_theme":
        legacy_themes = {
            "termix": "kaya",
            "termixDark": "kayaDark",
            "termixLight": "kayaLight",
            "homelab": "kaya",
            "homelabDark": "kayaDark",
            "homelabLight": "kayaLight",
            "night-owl": "nightOwl",
            "one-dark": "oneDark",
            "gruvbox": "gruvboxDark",
            "solarized-dark": "solarizedDark",
        }
        value = legacy_themes.get(value, value)
        return clean_choice(value, {"kaya", "kayaDark", "kayaLight", "dracula", "monokai", "nord", "gruvboxDark", "gruvboxLight", "solarizedDark", "solarizedLight", "oneDark", "tokyoNight", "ayuDark", "materialTheme", "palenight", "oceanicNext", "nightOwl", "synthwave84", "cobalt2", "snazzy", "atomOneDark", "catppuccinMocha"}, SETTINGS[key])
    if key == "terminal_cursor_style":
        return clean_choice(value, {"bar", "block", "underline"}, SETTINGS[key])
    if key == "terminal_bell_style":
        return clean_choice(value, {"none", "sound", "visual"}, SETTINGS[key])
    if key == "terminal_backspace_mode":
        return clean_choice(value, {"normal", "bs"}, SETTINGS[key])
    return str(value or "").strip()


def decode_settings_blob(value: str | None) -> dict[str, str]:
    if not value:
        return {}
    try:
        payload = json.loads(value)
    except (TypeError, ValueError):
        return {}
    if not isinstance(payload, dict):
        return {}
    return {str(key): str(val) for key, val in payload.items() if val is not None}


def encode_settings_blob(values: dict[str, str]) -> str | None:
    clean_values = {key: value for key, value in values.items() if value != ""}
    if not clean_values:
        return None
    return json.dumps(clean_values, separators=(",", ":"), sort_keys=True)


def effective_remote_settings(row: RemoteAccess, global_settings: dict[str, str]) -> dict[str, dict[str, str]]:
    terminal = {key: global_settings.get(key, SETTINGS[key]) for key in TERMINAL_SETTING_KEYS}
    rdp = {key: global_settings.get(key, SETTINGS[key]) for key in RDP_SETTING_KEYS}
    vnc = {key: global_settings.get(key, SETTINGS[key]) for key in VNC_SETTING_KEYS}
    terminal.update({key: clean_global_setting(key, value) for key, value in decode_settings_blob(row.terminal_settings).items() if key in terminal})
    rdp.update({key: clean_global_setting(key, value) for key, value in decode_settings_blob(row.rdp_settings).items() if key in rdp})
    vnc.update({key: clean_global_setting(key, value) for key, value in decode_settings_blob(row.rdp_settings).items() if key in vnc})
    return {"terminal": terminal, "rdp": rdp, "vnc": vnc}


def remote_override_settings(form, keys: list[str]) -> dict[str, str]:
    values: dict[str, str] = {}
    for key in keys:
        value = str(form.get(f"override_{key}", ""))
        if value != "":
            values[key] = clean_global_setting(key, value)
    return values


def remote_host_settings_context(row: RemoteAccess, db: Session) -> dict:
    terminal_overrides = decode_settings_blob(row.terminal_settings)
    rdp_overrides = decode_settings_blob(row.rdp_settings)
    return {
        "remote": row,
        "remote_label": remote_label(row),
        "remote_defaults": settings_map(db),
        "remote_terminal_overrides": {
            key: clean_global_setting(key, value)
            for key, value in terminal_overrides.items()
            if key in TERMINAL_SETTING_KEYS
        },
        "remote_rdp_overrides": {
            key: clean_global_setting(key, value)
            for key, value in rdp_overrides.items()
            if key in RDP_SETTING_KEYS
        },
        "remote_vnc_overrides": {
            key: clean_global_setting(key, value)
            for key, value in rdp_overrides.items()
            if key in VNC_SETTING_KEYS
        },
    }


def ssh_host_identity_view(value: object) -> str:
    """Allow only known post-action destinations; never accept a return URL."""
    candidate = str(value or "").strip().casefold()
    return candidate if candidate in {"panel", "session"} else "settings"


def ssh_host_identity_destination(row_id: int, view: str, *, trusted: bool = False) -> str:
    view = ssh_host_identity_view(view)
    suffix = "?host_key_trusted=1" if trusted else ""
    if view == "panel":
        return f"/remote-manager/{row_id}/panel{suffix}"
    if view == "session":
        return f"/remote-manager/{row_id}/session{suffix}"
    return f"/remote-manager/{row_id}/settings{suffix}#ssh-host-identity"


def ssh_host_identity_response(
    request: Request,
    row: RemoteAccess,
    user,
    *,
    view: str = "panel",
    candidate: str | None = None,
    error: str | None = None,
    status_code: int = 200,
):
    return templates.TemplateResponse(
        request,
        "remote_ssh_host_identity.html",
        {
            "user": user,
            "remote": row,
            "remote_label": remote_label(row),
            "host_key_candidate": candidate,
            "host_key_error": error,
            "host_key_view": view,
            "host_key_return_path": ssh_host_identity_destination(row.id, view),
            **csrf_context(request),
        },
        status_code=status_code,
    )


def settings_map(db: Session) -> dict[str, str]:
    values = SETTINGS.copy()
    for row in db.query(RemoteManagerSetting).all():
        if row.key in SETTING_KEYS:
            values[row.key] = clean_global_setting(row.key, row.value or "")
    app_settings = get_settings()
    env_guacd_host = getattr(app_settings, "guacd_host", "")
    env_guacd_port = getattr(app_settings, "guacd_port", "")
    if env_guacd_host:
        values["guacamole_enabled"] = "1"
        values["guacd_host"] = env_guacd_host
    if env_guacd_port:
        values["guacd_port"] = str(env_guacd_port)
    for key in ("split_screen_enabled", "recording_mode", "recording_categories", "recording_pause_idle_minutes", "ssh_enabled", "rdp_enabled", "vnc_enabled", "vnc_input_mode_enforcement", *TERMINAL_SETTING_KEYS, *RDP_SETTING_KEYS, *VNC_SETTING_KEYS):
        values[key] = clean_global_setting(key, values.get(key, SETTINGS[key]))
    return values


def set_setting(db: Session, key: str, value: str) -> None:
    row = db.query(RemoteManagerSetting).filter(RemoteManagerSetting.key == key).first()
    if not row:
        row = RemoteManagerSetting(key=key)
        db.add(row)
    row.value = value


def cleanup_rdp_tokens() -> None:
    now = time.time()
    expired = [token for token, session in guacamole_tokens.items() if now - session.created_at > rdp_token_ttl_seconds()]
    for token in expired:
        guacamole_tokens.pop(token, None)


def rdp_token_ttl_seconds() -> int:
    db = SessionLocal()
    try:
        minutes = int(get_site_setting(db, "rdp_token_ttl_minutes") or DEFAULT_RDP_TOKEN_TTL_MINUTES)
    except ValueError:
        minutes = DEFAULT_RDP_TOKEN_TTL_MINUTES
    finally:
        db.close()
    return max(5, min(minutes, 60)) * 60


def guac_element(value: object) -> str:
    text = str(value)
    return f"{len(text)}.{text}"


def guac_instruction(opcode: str, *args: object) -> str:
    return ",".join([guac_element(opcode), *(guac_element(arg) for arg in args)]) + ";"


class GuacParser:
    def __init__(self) -> None:
        self.buffer = ""
        self.elements: list[str] = []
        self.offset = 0
        self.element_end = -1

    def receive(self, data: str) -> list[tuple[str, list[str]]]:
        self.buffer += data
        instructions: list[tuple[str, list[str]]] = []
        while True:
            if self.element_end >= self.offset:
                element = self.buffer[self.offset:self.element_end]
                terminator = self.buffer[self.element_end:self.element_end + 1]
                if not terminator:
                    break
                self.elements.append(element)
                self.offset = self.element_end + 1
                self.element_end = -1
                if terminator == ";":
                    opcode = self.elements[0]
                    instructions.append((opcode, self.elements[1:]))
                    self.elements = []
                elif terminator != ",":
                    raise ValueError("Invalid Guacamole instruction terminator")
            dot = self.buffer.find(".", self.offset)
            if dot == -1:
                break
            raw_length = self.buffer[self.offset:dot]
            if not raw_length.isdigit():
                raise ValueError("Invalid Guacamole element length")
            length = int(raw_length)
            start = dot + 1
            end = start + length
            if len(self.buffer) <= end:
                break
            self.offset = start
            self.element_end = end
        if self.offset > 4096:
            consumed = self.offset
            self.buffer = self.buffer[self.offset:]
            self.offset = 0
            if self.element_end >= 0:
                self.element_end -= consumed
        return instructions


async def read_guac_instruction(reader: asyncio.StreamReader) -> tuple[str, list[str]]:
    parser = GuacParser()
    while True:
        data = await reader.read(1)
        if not data:
            raise ConnectionError("guacd closed the connection during handshake")
        instructions = parser.receive(data.decode("utf-8", errors="strict"))
        if instructions:
            return instructions[0]


VNC_AUTH_STALL_MESSAGE = (
    "The VNC server stopped responding during authentication. "
    "If this is a Mac using Screen Sharing, enter the Mac account username and password."
)
# Guacamole protocol status UPSTREAM_TIMEOUT (0x0202).
GUACAMOLE_STATUS_UPSTREAM_TIMEOUT = 514
# guacamole-lite closes its WebSocket with 1011 for every error close, including
# "guacd was inactive for too long"; the original error is logged by the bridge.
GUACAMOLE_LITE_ERROR_CLOSE_CODE = 1011


class GuacamoleTunnelProgress:
    """Track whether a proxied Guacamole stream reached a rendered display frame.

    Only opcodes are inspected; instruction arguments (which may carry
    clipboard or display data) are never retained or logged.
    """

    def __init__(self) -> None:
        self.display_ready = False
        self.error_forwarded = False
        self._parser: GuacParser | None = GuacParser()

    def observe(self, message: str | bytes) -> None:
        if self.display_ready or self._parser is None:
            return
        text = message.decode("utf-8", errors="replace") if isinstance(message, bytes) else message
        try:
            instructions = self._parser.receive(text)
        except ValueError:
            # Stop inspecting a stream we cannot parse; the browser still receives it unchanged.
            self._parser = None
            return
        for opcode, _args in instructions:
            if opcode == "error":
                self.error_forwarded = True
            elif opcode == "sync":
                self.display_ready = True
                self._parser = None
                return


def vnc_stall_error_instruction(protocol: str, progress: GuacamoleTunnelProgress, upstream_close_code: int | None) -> str | None:
    """Map a VNC tunnel that failed before its first display frame to actionable guidance."""
    if protocol != "vnc" or progress.display_ready or progress.error_forwarded:
        return None
    if upstream_close_code != GUACAMOLE_LITE_ERROR_CLOSE_CODE:
        return None
    return guac_instruction("error", VNC_AUTH_STALL_MESSAGE, GUACAMOLE_STATUS_UPSTREAM_TIMEOUT)


def encrypt_guacamole_token(token_object: dict[str, object]) -> str:
    plaintext = json.dumps(token_object, separators=(",", ":")).encode("utf-8")
    return encrypt_secret(plaintext.decode("utf-8"))


def create_guacamole_token(
    row: RemoteAccess,
    protocol: str,
    username: str,
    password: str,
    width: int,
    height: int,
    dpi: int,
    timezone: str,
    protocol_settings: dict[str, str],
) -> str:
    if protocol not in {"rdp", "vnc"}:
        raise ValueError("Unsupported graphical protocol")

    if protocol == "vnc":
        settings = {
            "hostname": row.ip_address.address,
            "port": row.port,
            "username": username,
            "password": password,
            "width": width,
            "height": height,
            "read-only": protocol_settings.get("vnc_read_only", SETTINGS["vnc_read_only"]) == "1",
            "cursor": protocol_settings.get("vnc_cursor", SETTINGS["vnc_cursor"]),
            "disable-display-resize": protocol_settings.get("vnc_resize_method", SETTINGS["vnc_resize_method"]) == "none",
            "disable-copy": protocol_settings.get("vnc_clipboard", SETTINGS["vnc_clipboard"]) != "1",
            "disable-paste": protocol_settings.get("vnc_clipboard", SETTINGS["vnc_clipboard"]) != "1",
        }
        return encrypt_guacamole_token({"connection": {"type": "vnc", "settings": settings}})

    def enabled(key: str) -> bool:
        return protocol_settings.get(key, SETTINGS[key]) == "1"

    certificate_settings = rdp_certificate_settings(row)
    return encrypt_guacamole_token(
        {
            "connection": {
                "type": "rdp",
                "settings": {
                    "hostname": row.ip_address.address,
                    "port": row.port,
                    "username": username,
                    "password": password,
                    "width": width,
                    "height": height,
                    "dpi": dpi,
                    "timezone": timezone,
                    "security": "nla",
                    **certificate_settings,
                    "disable-audio": enabled("rdp_disable_audio"),
                    "enable-audio-input": enabled("rdp_enable_audio_input"),
                    "enable-wallpaper": enabled("rdp_enable_wallpaper"),
                    "enable-theming": enabled("rdp_enable_theming"),
                    "enable-font-smoothing": enabled("rdp_enable_font_smoothing"),
                    "enable-full-window-drag": enabled("rdp_enable_full_window_drag"),
                    "enable-desktop-composition": enabled("rdp_enable_desktop_composition"),
                    "enable-menu-animations": enabled("rdp_enable_menu_animations"),
                    "disable-bitmap-caching": enabled("rdp_disable_bitmap_caching"),
                    "disable-offscreen-caching": enabled("rdp_disable_offscreen_caching"),
                    "disable-glyph-caching": enabled("rdp_disable_glyph_caching"),
                    "enable-gfx": enabled("rdp_enable_gfx"),
                    "enable-printing": enabled("rdp_enable_printing"),
                    "enable-drive": enabled("rdp_enable_drive"),
                    "resize-method": protocol_settings.get("rdp_resize_method", SETTINGS["rdp_resize_method"]),
                },
            }
        }
    )


def create_rdp_guacamole_token(row: RemoteAccess, username: str, password: str, width: int, height: int, dpi: int, timezone: str, rdp_settings: dict[str, str]) -> str:
    """Backward-compatible RDP wrapper retaining the existing public helper."""
    return create_guacamole_token(row, "rdp", username, password, width, height, dpi, timezone, rdp_settings)


def require_remote_session(db: Session, remote_id: int) -> RemoteAccess:
    row = db.get(RemoteAccess, remote_id)
    if not row or not row.is_enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remote access entry not found")
    return row


def authenticated_websocket_user(db: Session, websocket: WebSocket) -> User | None:
    if not hasattr(websocket, "session"):
        return None
    user_id = websocket.session.get("user_id")
    session_id = websocket.session.get("session_id")
    user = db.query(User).filter(User.id == user_id, User.is_active).first() if user_id else None
    app_session = active_user_session(db, session_id, user.id if user else None)
    if not user or not app_session:
        return None
    app_session.last_seen_at = datetime.utcnow()
    db.commit()
    return user


def scan_ssh_host_key(row: RemoteAccess) -> str:
    if row.protocol != "ssh":
        raise ValueError("SSH host-key enrolment is only available for SSH connections.")
    scanner = shutil.which("ssh-keyscan")
    if not scanner:
        raise ValueError("SSH host-key scanning is unavailable in this Kaya image.")
    try:
        result = subprocess.run(
            [scanner, "-T", "5", "-p", str(row.port), row.ip_address.address],
            check=True,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError("Kaya could not retrieve the SSH host key. Confirm the address, port, and SSH service.") from exc
    candidates: list[tuple[int, str]] = []
    preference = {"ssh-ed25519": 0, "ecdsa-sha2-nistp256": 1, "ecdsa-sha2-nistp384": 2, "ecdsa-sha2-nistp521": 3, "ssh-rsa": 4}
    for line in result.stdout.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3 or parts[1] not in preference:
            continue
        try:
            key_bytes = base64.b64decode(parts[2], validate=True)
        except (ValueError, TypeError):
            continue
        digest = base64.b64encode(hashlib.sha256(key_bytes).digest()).decode("ascii").rstrip("=")
        candidates.append((preference[parts[1]], f"{parts[1]} SHA256:{digest}"))
    if not candidates:
        raise ValueError("The SSH service did not provide a supported host key.")
    return min(candidates, key=lambda item: item[0])[1]


def trusted_ssh_host_key(row: RemoteAccess) -> tuple[str, str] | None:
    """Return a strictly validated enrolled key without contacting the host."""
    return parsed_ssh_host_key(row.host_key_fingerprint)


def parsed_ssh_host_key(value: str | None) -> tuple[str, str] | None:
    """Parse Kaya's bounded algorithm-and-SHA256 host-key representation."""
    stored = (value or "").strip()
    if len(stored) > 128 or " " not in stored:
        return None
    algorithm, fingerprint = stored.split(" ", 1)
    if algorithm not in SSH_HOST_KEY_ALGORITHMS or not SSH_SHA256_FINGERPRINT.fullmatch(fingerprint):
        return None
    return algorithm, fingerprint


def websocket_origin_allowed(websocket: WebSocket, db: Session) -> bool:
    origin = websocket.headers.get("origin")
    if not origin:
        return False
    parsed = urlparse(origin)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return False
    request_host = websocket.headers.get("host", "")
    app_settings = get_settings()
    security = load_security_settings(db)
    host_filter_enabled = security.get("trusted_hosts_enabled") == "1" or bool(
        app_settings.allowed_hosts.strip()
    )
    if host_filter_enabled:
        allowed_hosts = effective_allowed_hosts(security, app_settings)
        return host_is_allowed(request_host, allowed_hosts) and host_is_allowed(
            parsed.hostname, allowed_hosts
        )

    # Preserve compatibility when host filtering is deliberately disabled,
    # but do not accept an origin unrelated to the browser's current host.
    request_host_without_port = host_without_port(request_host)
    return bool(request_host_without_port) and parsed.hostname.casefold() == request_host_without_port.casefold()


async def tcp_check(host: str, port: int, timeout: float = 5) -> tuple[bool, str]:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return True, "reachable"
    except Exception as exc:
        return False, str(exc)


@router.get("")
def remote_list(request: Request, db: Session = Depends(get_db), user=Depends(require_user)):
    rows = db.query(RemoteAccess).filter(RemoteAccess.is_enabled).options(selectinload(RemoteAccess.ip_address)).order_by(RemoteAccess.protocol.asc(), RemoteAccess.display_name.asc(), RemoteAccess.id.asc()).all()
    settings = settings_map(db)
    return templates.TemplateResponse(request, "remote_manager.html", {"user": user, "rows": rows, "settings": settings, "remote_label": remote_label, "split_screen_enabled": settings.get("split_screen_enabled", "1") == "1", **csrf_context(request)})


@router.get("/settings")
def remote_settings(request: Request, db: Session = Depends(get_db), user=Depends(require_admin)):
    return RedirectResponse("/system/site-administration?tab=module-remote-manager", status_code=303)


@router.post("/settings")
async def save_remote_settings(request: Request, csrf_token: str = Form(...), guacamole_enabled: str = Form(""), guacd_host: str = Form("", max_length=255), guacd_port: int = Form(4822), db: Session = Depends(get_db), user=Depends(require_admin)):
    validate_csrf_token(request, csrf_token)
    form = await request.form()
    for key in ("ssh_enabled", "rdp_enabled", "vnc_enabled"):
        set_setting(db, key, "1" if form.get(key) else "0")
    graphical_enabled = bool(form.get("rdp_enabled") or form.get("vnc_enabled"))
    set_setting(db, "guacamole_enabled", "1" if graphical_enabled or guacamole_enabled else "0")
    set_setting(db, "vnc_input_mode_enforcement", clean_global_setting("vnc_input_mode_enforcement", str(form.get("vnc_input_mode_enforcement", "guacamole"))))
    set_setting(db, "split_screen_enabled", "1" if form.get("split_screen_enabled") else "0")
    set_setting(db, "guacd_host", guacd_host.strip())
    set_setting(db, "guacd_port", str(clean_port(guacd_port, "rdp")))
    set_setting(db, "session_idle_timeout_minutes", clean_global_setting("session_idle_timeout_minutes", str(form.get("session_idle_timeout_minutes", "0"))))
    set_setting(db, "recording_mode", clean_global_setting("recording_mode", str(form.get("recording_mode", "manual"))))
    set_setting(db, "recording_categories", clean_global_setting("recording_categories", str(form.get("recording_categories", ""))))
    set_setting(db, "recording_pause_idle_minutes", clean_global_setting("recording_pause_idle_minutes", str(form.get("recording_pause_idle_minutes", "5"))))
    for key in TERMINAL_SETTING_KEYS + RDP_SETTING_KEYS + VNC_SETTING_KEYS:
        set_setting(db, key, clean_global_setting(key, str(form.get(key, ""))))
    db.commit()
    restart_guacamole_bridge()
    write_audit(db, user, "update", "remote_manager_settings", ip_address=request.client.host if request.client else None, detail="Updated Remote Manager settings")
    return RedirectResponse("/system/site-administration?tab=module-remote-manager", status_code=303)


@router.get("/recordings")
def recording_list(request: Request, db: Session = Depends(get_db), user=Depends(require_admin)):
    rows = (
        db.query(RemoteSessionRecording)
        .options(selectinload(RemoteSessionRecording.user), selectinload(RemoteSessionRecording.remote))
        .order_by(RemoteSessionRecording.started_at.desc(), RemoteSessionRecording.id.desc())
        .limit(250)
        .all()
    )
    return templates.TemplateResponse(request, "remote_recordings.html", {"user": user, "recordings": rows, "mp4_problem": mp4_export_problem(), **csrf_context(request)})


@router.get("/recordings/export")
def export_recordings_table(
    request: Request,
    format: str = Query("csv", max_length=8),
    columns: str = Query("", max_length=300),
    filters: str = Query("", max_length=2000),
    db: Session = Depends(get_db),
    user=Depends(require_admin),
):
    format = validate_export_format(format)
    column_map = {
        "started": ("Started", lambda row: (row.started_at or row.created_at).isoformat() if (row.started_at or row.created_at) else ""),
        "host": ("Host", lambda row: row.remote_label or ""),
        "protocol": ("Protocol", lambda row: (row.protocol or "").upper()),
        "category": ("Category", lambda row: row.category or "Uncategorised"),
        "user": ("User", lambda row: row.user.email if row.user else "Unknown"),
        "duration": ("Duration", lambda row: f"{round(row.duration_seconds or 0)}s"),
        "size": ("Size", lambda row: f"{round((row.size_bytes or 0) / 1048576, 2)} MB"),
    }
    selected_columns = validate_export_columns(columns, list(column_map))
    active_filters = validate_export_filters(filters, list(column_map))
    rows = (
        db.query(RemoteSessionRecording)
        .options(selectinload(RemoteSessionRecording.user), selectinload(RemoteSessionRecording.remote))
        .order_by(RemoteSessionRecording.started_at.desc(), RemoteSessionRecording.id.desc())
        .limit(100000)
        .all()
    )
    rows = [row for row in rows if export_row_matches(row, column_map, active_filters)]
    write_audit(
        db, user, "export", "remote_session_recording", None, trusted_client_ip(request),
        detail=f"Exported {len(rows)} recording rows as {format}",
    )
    return table_export_response(
        table_name="remote-recordings",
        headers=[column_map[key][0] for key in selected_columns],
        rows=([column_map[key][1](row) for key in selected_columns] for row in rows),
        export_format=format,
    )


@router.get("/recordings/{recording_id}")
def recording_detail(request: Request, recording_id: int, db: Session = Depends(get_db), user=Depends(require_admin)):
    row = db.get(RemoteSessionRecording, recording_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recording not found")
    transcript = None
    path = safe_recording_file(row)
    if (row.content_type or "").startswith("text/") and path.exists():
        transcript = path.read_text(encoding="utf-8", errors="replace")
    write_audit(db, user, "playback", "remote_session_recording", entity_id=str(row.id), ip_address=request.client.host if request.client else None, detail=f"Opened recording playback for {row.remote_label}")
    return templates.TemplateResponse(request, "remote_recording_detail.html", {"user": user, "recording": row, "transcript": transcript, "mp4_problem": mp4_export_problem(), **csrf_context(request)})


def mp4_export_problem() -> str:
    """Why this server cannot export MP4, or an empty string if it can."""
    if not shutil.which("ffmpeg"):
        return "MP4 export is unavailable because ffmpeg is not installed."
    if not ffmpeg_sandbox.can_protect():
        return (
            "MP4 export is off because this server cannot keep the video converter away from Kaya's other files. "
            "It needs Linux 6.2 or later with Landlock. You can still watch recordings and download them as WebM."
        )
    return ""


def convert_recording_to_mp4(ffmpeg: str, source: Path, target: Path) -> None:
    """Convert in a private folder, so FFmpeg cannot reach other recordings and no unfinished file is served."""
    with tempfile.TemporaryDirectory(prefix=".export-", dir=source.parent) as folder:
        output = Path(folder) / "recording.mp4"
        subprocess.run(
            [
                sys.executable,
                "-I",
                str(FFMPEG_SANDBOX),
                str(source),
                folder,
                ffmpeg,
                "-nostdin",
                "-y",
                # Read the upload only as the WebM video that Kaya records. Without
                # this, ffmpeg guesses the format, and a disguised playlist can
                # make it open other files.
                "-protocol_whitelist",
                "file",
                "-codec_whitelist",
                "vp8,vp9",
                "-threads",
                "4",
                "-f",
                "matroska",
                "-i",
                str(source),
                "-map",
                "0:v:0",
                "-c:v",
                "libx264",
                "-threads",
                "4",
                "-preset",
                "veryfast",
                "-pix_fmt",
                "yuv420p",
                "-movflags",
                "+faststart",
                "-an",
                str(output),
            ],
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=300,
            # Kaya's own environment contains its keys.
            env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
        )
        output.replace(target)


@router.get("/recordings/{recording_id}/download.mp4")
def recording_download_mp4(request: Request, recording_id: int, db: Session = Depends(get_db), user=Depends(require_admin)):
    row = db.get(RemoteSessionRecording, recording_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recording not found")
    if not (row.content_type or "").startswith("video/"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only video recordings can be downloaded as MP4")
    source = safe_recording_file(row)
    if problem := mp4_export_problem():
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=problem)
    ffmpeg = shutil.which("ffmpeg")
    target = source.with_suffix(".mp4")
    if not MP4_EXPORT_SLOT.acquire(timeout=30):
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Another recording is being exported. Try again in a few minutes.")
    try:
        if not target.exists() or target.stat().st_mtime < source.stat().st_mtime:
            convert_recording_to_mp4(ffmpeg, source, target)
    except (subprocess.SubprocessError, OSError) as exc:
        logger.warning("MP4 export failed recording_id=%s error=%s", row.id, type(exc).__name__)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="MP4 export failed. The recording may be damaged or not a WebM video.") from exc
    finally:
        MP4_EXPORT_SLOT.release()
    write_audit(db, user, "export", "remote_session_recording", entity_id=str(row.id), ip_address=request.client.host if request.client else None, detail=f"Downloaded MP4 recording for {row.remote_label}")
    return FileResponse(target, media_type="video/mp4", filename=recording_download_name(row, "mp4"))


@router.get("/recordings/{recording_id}/media")
def recording_media(request: Request, recording_id: int, db: Session = Depends(get_db), user=Depends(require_admin)):
    row = db.get(RemoteSessionRecording, recording_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recording not found")
    path = safe_recording_file(row)
    write_audit(db, user, "playback", "remote_session_recording", entity_id=str(row.id), ip_address=request.client.host if request.client else None, detail=f"Streamed recording media for {row.remote_label}")
    return FileResponse(path, media_type=row.content_type or "application/octet-stream", filename=row.original_filename or path.name)


@router.post("/recordings/{recording_id}/delete")
def delete_recording(request: Request, recording_id: int, csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_admin)):
    validate_csrf_token(request, csrf_token)
    row = db.get(RemoteSessionRecording, recording_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Recording not found")
    label = row.remote_label
    path = recording_path(row)
    try:
        path.relative_to(RECORDING_ROOT)
    except ValueError:
        path = None
    if path and path.exists() and path.is_file():
        path.unlink()
        mp4_path = path.with_suffix(".mp4")
        if mp4_path.exists() and mp4_path.is_file():
            mp4_path.unlink()
    db.delete(row)
    db.commit()
    write_audit(db, user, "delete", "remote_session_recording", entity_id=str(recording_id), ip_address=request.client.host if request.client else None, detail=f"Deleted recording for {label}")
    return RedirectResponse("/remote-manager/recordings", status_code=303)


@router.get("/{remote_id}/session")
def remote_session(request: Request, remote_id: int, db: Session = Depends(get_db), user=Depends(require_user)):
    row = require_remote_session(db, remote_id)
    rows = db.query(RemoteAccess).filter(RemoteAccess.is_enabled).options(selectinload(RemoteAccess.ip_address)).order_by(RemoteAccess.protocol.asc(), RemoteAccess.display_name.asc(), RemoteAccess.id.asc()).all()
    settings = settings_map(db)
    require_enabled_protocol(row, settings)
    remote_settings = effective_remote_settings(row, settings)
    title = remote_label(row)
    return templates.TemplateResponse(request, "remote_session.html", {"user": user, "remote": row, "rows": rows, "remote_label": title, "remote_label_fn": remote_label, "settings": settings, "remote_settings": remote_settings, "ssh_host_key_ready": trusted_ssh_host_key(row) is not None, "ssh_host_identity_view": "session", "rdp_cert_identity_view": "session", "recording_enabled": recording_controls_enabled(settings), "recording_auto_enabled": recording_auto_enabled(row, settings), "remote_category": remote_category(row), **csrf_context(request)})


@router.get("/{remote_id}/settings")
def remote_host_settings(request: Request, remote_id: int, db: Session = Depends(get_db), user=Depends(require_editor)):
    row = db.get(RemoteAccess, remote_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remote access entry not found")
    return templates.TemplateResponse(
        request,
        "remote_host_settings.html",
        {"user": user, **remote_host_settings_context(row, db), **csrf_context(request)},
    )


@router.get("/{remote_id}/ssh/host-key")
def remote_ssh_host_identity(request: Request, remote_id: int, db: Session = Depends(get_db), user=Depends(require_editor)):
    row = db.get(RemoteAccess, remote_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remote access entry not found")
    if row.protocol != "ssh":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Host-key verification is only available for SSH connections.")
    view = ssh_host_identity_view(request.query_params.get("view"))
    return ssh_host_identity_response(request, row, user, view=view)


@router.get("/{remote_id}/rdp/certificate")
def remote_rdp_certificate_identity(request: Request, remote_id: int, db: Session = Depends(get_db), user=Depends(require_admin)):
    row = db.get(RemoteAccess, remote_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remote access entry not found")
    if row.protocol != "rdp":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Certificate discovery is only available for RDP connections.")
    view = rdp_identity_view(request.query_params.get("view"))
    return rdp_identity_response(request, row, user, view=view)


@router.post("/{remote_id}/settings")
async def save_remote_host_settings(request: Request, remote_id: int, csrf_token: str = Form(...), remote_display_name: str = Form("", max_length=255), remote_protocol: str = Form("ssh"), remote_port: int = Form(22), remote_username: str = Form("", max_length=120), db: Session = Depends(get_db), user=Depends(require_editor)):
    validate_csrf_token(request, csrf_token)
    row = db.get(RemoteAccess, remote_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remote access entry not found")
    form = await request.form()
    row.display_name = remote_display_name.strip() or None
    row.is_enabled = bool(form.get("remote_enabled"))
    previous_protocol, previous_port = row.protocol, row.port
    next_protocol = clean_protocol(remote_protocol)
    next_port = clean_port(remote_port, next_protocol)
    update_remote_endpoint(
        db, row.ip_address, remote=row, protocol=next_protocol, port=next_port,
        actor=user, audit_ip=request.client.host if request.client else None, reason="remote_host_editor",
    )
    if next_protocol != previous_protocol or next_port != previous_port:
        row.host_key_fingerprint = None
    row.username = remote_username.strip() or None
    row.terminal_settings = encode_settings_blob(remote_override_settings(form, TERMINAL_SETTING_KEYS))
    row.rdp_settings = encode_settings_blob(remote_override_settings(form, [*RDP_SETTING_KEYS, *VNC_SETTING_KEYS]))
    db.commit()
    write_audit(db, user, "update", "remote_access", entity_id=str(row.id), ip_address=request.client.host if request.client else None, detail=f"Updated Remote Manager settings for {remote_label(row)}")
    return RedirectResponse("/remote-manager", status_code=303)


def _rdp_certificate_discover_response(
    request: Request, row: RemoteAccess, user, db: Session, view: str,
    candidate: RdpCertificateCandidate | None, error: str | None, status_code: int,
):
    if view == "settings":
        return templates.TemplateResponse(
            request,
            "remote_host_settings.html",
            {
                "user": user,
                **remote_host_settings_context(row, db),
                "rdp_cert_candidate": candidate,
                "rdp_cert_discover_error": error,
                **csrf_context(request),
            },
            status_code=status_code,
        )
    return rdp_identity_response(
        request, row, user, view=view, candidate=candidate, error=error, status_code=status_code,
    )


@router.post("/{remote_id}/rdp/certificate/discover")
def discover_remote_rdp_certificate(
    request: Request, remote_id: int, csrf_token: str = Form(...),
    rdp_cert_view: str = Form("settings"), db: Session = Depends(get_db), user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    view = rdp_identity_view(rdp_cert_view)
    row = db.get(RemoteAccess, remote_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remote access entry not found")
    if row.protocol != "rdp":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Certificate discovery is only available for RDP connections.")
    try:
        candidate = discover_rdp_certificate(row.ip_address.address, row.port, timeout=8.0)
        error = None
    except ValueError as exc:
        candidate = None
        error = str(exc)
    write_audit(
        db, user, "rdp_certificate_discovered", "remote_access", entity_id=str(row.id),
        ip_address=request.client.host if request.client else None,
        detail=f"Discovered RDP certificate for {remote_label(row)}; certificate was not trusted automatically",
        severity="warning" if error else "info",
    )
    return _rdp_certificate_discover_response(request, row, user, db, view, candidate, error, 400 if error else 200)


@router.post("/{remote_id}/rdp/certificate/trust")
def trust_remote_rdp_certificate(
    request: Request, remote_id: int, csrf_token: str = Form(...),
    rdp_cert_candidate: str = Form(...), rdp_cert_mode: str = Form("trust"),
    rdp_cert_view: str = Form("settings"), db: Session = Depends(get_db), user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    view = rdp_identity_view(rdp_cert_view)
    row = db.get(RemoteAccess, remote_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remote access entry not found")
    if row.protocol != "rdp":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Certificate trust is only available for RDP connections.")
    mode = rdp_cert_mode if rdp_cert_mode in {"trust", "replace", "append"} else "trust"
    try:
        submitted = normalise_rdp_cert_fingerprints(rdp_cert_candidate)
    except ValueError:
        submitted = []
    if len(submitted) != 1:
        write_audit(
            db, user, "rdp_certificate_trust_rejected", "remote_access", entity_id=str(row.id),
            ip_address=request.client.host if request.client else None,
            detail=f"Rejected invalid RDP certificate trust submission for {remote_label(row)}", severity="warning",
        )
        return _rdp_certificate_discover_response(
            request, row, user, db, view, None,
            "The submitted certificate could not be validated. Discover the certificate again.", 400,
        )
    submitted_fingerprint = submitted[0]
    # Re-verify live, immediately before persisting: closes the gap between
    # "shown to the administrator" and "saved to the trust store" (mirrors
    # trust_remote_host_key's re-scan for SSH).
    try:
        current = discover_rdp_certificate(row.ip_address.address, row.port, timeout=8.0)
    except ValueError as exc:
        return _rdp_certificate_discover_response(
            request, row, user, db, view, None,
            f"Kaya could not re-verify the certificate before trusting it: {exc}", 400,
        )
    if current.fingerprint != submitted_fingerprint:
        write_audit(
            db, user, "rdp_certificate_changed_during_enrolment", "remote_access", entity_id=str(row.id),
            ip_address=request.client.host if request.client else None,
            detail=f"RDP certificate changed while enrolling {remote_label(row)}", severity="critical",
        )
        return rdp_identity_response(
            request, row, user, view=view, candidate=current, comparison=True,
            error="The certificate changed since it was reviewed. Nothing was trusted; review the new certificate below.",
            status_code=409,
        )
    existing = normalise_rdp_cert_fingerprints(row.rdp_cert_fingerprints) if row.rdp_cert_fingerprints else []
    if mode == "append" and existing:
        new_pins = existing if submitted_fingerprint in existing else (existing + [submitted_fingerprint])[:MAX_RDP_CERT_FINGERPRINTS]
    else:
        new_pins = [submitted_fingerprint]
    previous_count = len(existing)
    row.rdp_cert_fingerprints = "\n".join(new_pins)
    row.rdp_trust_invalidated_at = None
    row.rdp_trust_invalidated_reason = None
    db.commit()
    write_audit(
        db, user, "rdp_certificate_trust_updated", "remote_access", entity_id=str(row.id),
        ip_address=request.client.host if request.client else None,
        detail=f"Updated RDP certificate trust for {remote_label(row)}; pin count changed from {previous_count} to {len(new_pins)}",
        severity="warning", metadata={"mode": mode},
    )
    return RedirectResponse(rdp_identity_destination(row.id, view, trusted=True), status_code=303)


@router.post("/{remote_id}/rdp/certificate/remove")
def remove_remote_rdp_certificate_trust(
    request: Request, remote_id: int, csrf_token: str = Form(...),
    db: Session = Depends(get_db), user=Depends(require_admin),
):
    validate_csrf_token(request, csrf_token)
    row = db.get(RemoteAccess, remote_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remote access entry not found")
    if row.protocol != "rdp":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Certificate trust is only available for RDP connections.")
    previous_count = rdp_pin_count(row)
    row.rdp_cert_fingerprints = None
    row.rdp_trust_invalidated_at = None
    row.rdp_trust_invalidated_reason = None
    db.commit()
    write_audit(
        db, user, "rdp_certificate_trust_updated", "remote_access", entity_id=str(row.id),
        ip_address=request.client.host if request.client else None,
        detail=f"Updated RDP certificate trust for {remote_label(row)}; pin count changed from {previous_count} to 0",
        severity="warning", metadata={"mode": "remove"},
    )
    return RedirectResponse(f"/remote-manager/{row.id}/settings?rdp_cert_removed=1", status_code=303)


@router.post("/{remote_id}/ssh/host-key/scan")
async def scan_remote_host_key(request: Request, remote_id: int, db: Session = Depends(get_db), user=Depends(require_editor)):
    form = await request.form()
    validate_csrf_token(request, str(form.get("csrf_token") or ""))
    view = ssh_host_identity_view(form.get("host_key_view"))
    row = db.get(RemoteAccess, remote_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remote access entry not found")
    try:
        candidate = scan_ssh_host_key(row)
        error = None
    except ValueError as exc:
        candidate = None
        error = str(exc)
    write_audit(
        db,
        user,
        "scan_host_key",
        "remote_access",
        entity_id=str(row.id),
        ip_address=request.client.host if request.client else None,
        detail=f"Scanned SSH host key for {remote_label(row)}; key was not trusted automatically",
        severity="warning" if error else "info",
    )
    if view == "panel":
        return ssh_host_identity_response(
            request,
            row,
            user,
            view=view,
            candidate=candidate,
            error=error,
            status_code=400 if error else 200,
        )
    return templates.TemplateResponse(
        request,
        "remote_host_settings.html",
        {
            "user": user,
            **remote_host_settings_context(row, db),
            "host_key_candidate": candidate,
            "host_key_error": error,
            **csrf_context(request),
        },
        status_code=400 if error else 200,
    )


@router.post("/{remote_id}/ssh/host-key/trust")
async def trust_remote_host_key(request: Request, remote_id: int, db: Session = Depends(get_db), user=Depends(require_editor)):
    form = await request.form()
    validate_csrf_token(request, str(form.get("csrf_token") or ""))
    view = ssh_host_identity_view(form.get("host_key_view"))
    row = db.get(RemoteAccess, remote_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remote access entry not found")
    candidate = str(form.get("host_key_candidate") or "").strip()
    if parsed_ssh_host_key(candidate) is None:
        write_audit(
            db,
            user,
            "host_key_enrolment_rejected",
            "remote_access",
            entity_id=str(row.id),
            ip_address=request.client.host if request.client else None,
            detail=f"Rejected invalid SSH host-key approval for {remote_label(row)}",
            severity="warning",
        )
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="The scanned SSH identity is invalid. Nothing was trusted.")
    try:
        current = scan_ssh_host_key(row)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    if not candidate or not secrets.compare_digest(candidate, current):
        write_audit(
            db,
            user,
            "host_key_changed_during_enrolment",
            "remote_access",
            entity_id=str(row.id),
            ip_address=request.client.host if request.client else None,
            detail=f"SSH host key changed while enrolling {remote_label(row)}",
            severity="critical",
        )
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="The SSH host key changed after it was scanned. Nothing was trusted.")
    previous = row.host_key_fingerprint
    row.host_key_fingerprint = current
    db.commit()
    write_audit(
        db,
        user,
        "trust_host_key",
        "remote_access",
        entity_id=str(row.id),
        ip_address=request.client.host if request.client else None,
        detail=f"{'Replaced' if previous else 'Enrolled'} verified SSH host key for {remote_label(row)}",
        severity="warning" if previous and previous != current else "info",
    )
    return RedirectResponse(ssh_host_identity_destination(row.id, view, trusted=True), status_code=303)


@router.post("/{remote_id}/delete")
def delete_remote_host(request: Request, remote_id: int, csrf_token: str = Form(...), db: Session = Depends(get_db), user=Depends(require_editor)):
    validate_csrf_token(request, csrf_token)
    row = db.get(RemoteAccess, remote_id)
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Remote access entry not found")
    label = remote_label(row)
    db.query(RemoteSessionRecording).filter(RemoteSessionRecording.remote_access_id == row.id).update(
        {RemoteSessionRecording.remote_access_id: None}, synchronize_session=False
    )
    db.delete(row)
    db.commit()
    write_audit(db, user, "delete", "remote_access", entity_id=str(remote_id), ip_address=request.client.host if request.client else None, detail=label)
    return RedirectResponse("/remote-manager", status_code=303)


@router.get("/{remote_id}/panel")
def remote_session_panel(request: Request, remote_id: int, db: Session = Depends(get_db), user=Depends(require_user)):
    row = require_remote_session(db, remote_id)
    settings = settings_map(db)
    require_enabled_protocol(row, settings)
    remote_settings = effective_remote_settings(row, settings)
    title = remote_label(row)
    return templates.TemplateResponse(request, "remote_session_panel.html", {"user": user, "remote": row, "remote_label": title, "settings": settings, "remote_settings": remote_settings, "ssh_host_key_ready": trusted_ssh_host_key(row) is not None, "ssh_host_identity_view": "panel", "rdp_cert_identity_view": "panel", "recording_enabled": recording_controls_enabled(settings), "recording_auto_enabled": recording_auto_enabled(row, settings), "remote_category": remote_category(row), **csrf_context(request)})


@router.post("/{remote_id}/recordings/upload")
async def upload_recording(
    request: Request,
    remote_id: int,
    csrf_token: str = Form(...),
    protocol: str = Form(...),
    trigger: str = Form("manual"),
    started_at: str = Form(""),
    ended_at: str = Form(""),
    duration_seconds: float = Form(0),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user=Depends(require_user),
):
    validate_csrf_token(request, csrf_token)
    row = require_remote_session(db, remote_id)
    settings = settings_map(db)
    if not recording_controls_enabled(settings):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Session recording is disabled")
    clean_trigger = clean_choice(trigger, {"manual", "auto"}, "manual")
    if clean_trigger == "auto" and not recording_auto_enabled(row, settings):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Auto recording is not enabled for this host")
    clean_protocol = protocol.lower().strip()
    if clean_protocol != row.protocol:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Recording protocol does not match remote host")
    content_type = (file.content_type or "application/octet-stream").split(";", 1)[0].strip().lower()
    if content_type not in {"video/webm", "text/plain", "application/json", "application/octet-stream"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported recording type")
    if row.protocol in {"rdp", "vnc"} and content_type not in {"video/webm", "application/octet-stream"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Graphical recordings must be WebM video")
    if row.protocol == "ssh" and content_type not in {"text/plain", "application/json", "application/octet-stream"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="SSH recordings must be text")

    now = datetime.utcnow()
    folder = Path(f"{now:%Y/%m}")
    target_dir = RECORDING_ROOT / folder
    target_dir.mkdir(parents=True, exist_ok=True)
    extension = recording_extension(content_type, row.protocol)
    stored_name = str(folder / f"{uuid4().hex}{extension}").replace("\\", "/")
    path = RECORDING_ROOT / stored_name
    signature = WEBM_SIGNATURE if row.protocol in {"rdp", "vnc"} else b""
    size_bytes = await stream_recording_upload(file, path, signature)

    recording = RemoteSessionRecording(
        remote_access_id=row.id,
        user_id=user.id,
        remote_label=remote_label(row),
        remote_address=row.ip_address.address if row.ip_address else None,
        protocol=row.protocol,
        category=remote_category(row),
        trigger=clean_trigger,
        status="complete",
        stored_filename=stored_name,
        original_filename=(file.filename or "")[:255] or None,
        content_type="video/webm" if row.protocol in {"rdp", "vnc"} else "text/plain",
        size_bytes=size_bytes,
        duration_seconds=max(0, float(duration_seconds or 0)),
        started_at=parse_client_datetime(started_at),
        ended_at=parse_client_datetime(ended_at),
    )
    db.add(recording)
    try:
        db.commit()
    except SQLAlchemyError as exc:
        db.rollback()
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise HTTPException(status_code=status.HTTP_507_INSUFFICIENT_STORAGE, detail="Recording could not be saved") from exc
    write_audit(db, user, "start", "remote_session_recording", entity_id=str(recording.id), ip_address=request.client.host if request.client else None, detail=f"{row.protocol.upper()} recording started for {remote_label(row)}")
    write_audit(db, user, "stop", "remote_session_recording", entity_id=str(recording.id), ip_address=request.client.host if request.client else None, detail=f"{row.protocol.upper()} recording stopped for {remote_label(row)}")
    write_audit(db, user, "record", "remote_session_recording", entity_id=str(recording.id), ip_address=request.client.host if request.client else None, detail=f"Saved {row.protocol.upper()} recording for {remote_label(row)}")
    return JSONResponse({"ok": True, "recording_id": recording.id})


@router.post("/{remote_id}/rdp/check")
async def rdp_check(request: Request, remote_id: int, db: Session = Depends(get_db), user=Depends(require_user)):
    payload = await request.json()
    validate_csrf_token(request, str(payload.get("csrf_token", "")))
    row = require_remote_session(db, remote_id)
    if row.protocol != "rdp":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Remote entry is not configured for RDP")
    settings = settings_map(db)
    require_enabled_protocol(row, settings)
    logs = []
    logs.append(f"Starting RDP pre-flight for {row.ip_address.address}:{row.port}.")
    if not payload.get("username"):
        logs.append("No username was provided.")
    if not payload.get("password"):
        logs.append("No password was provided. It is not stored by Kaya.")
    if settings.get("guacamole_enabled") != "1":
        logs.append("Guacamole is disabled in Remote Manager Settings.")
        return JSONResponse({"ok": False, "logs": logs})
    guacd_host = settings.get("guacd_host", "").strip()
    if not guacd_host:
        logs.append("No guacd host is configured.")
        return JSONResponse({"ok": False, "logs": logs})
    try:
        raw_guacd_port = int(settings.get("guacd_port") or 4822)
    except ValueError:
        raw_guacd_port = 4822
    guacd_port = clean_port(raw_guacd_port, "rdp")
    logs.append(f"Checking guacd at {guacd_host}:{guacd_port}.")
    guacd_ok, guacd_result = await tcp_check(guacd_host, guacd_port)
    logs.append(f"guacd check: {guacd_result}.")
    logs.append(f"Checking target RDP port at {row.ip_address.address}:{row.port}.")
    target_ok, target_result = await tcp_check(row.ip_address.address, row.port)
    logs.append(f"target RDP check: {target_result}.")
    if guacd_ok and target_ok:
        logs.append("Pre-flight checks passed. Browser RDP display transport is the next piece to wire in.")
    else:
        logs.append("Pre-flight checks failed. Fix the failed network check before the browser RDP display can connect.")
    return JSONResponse({"ok": guacd_ok and target_ok, "logs": logs})


@router.post("/{remote_id}/rdp/start")
async def rdp_start(request: Request, remote_id: int, db: Session = Depends(get_db), user=Depends(require_user)):
    payload = await request.json()
    validate_csrf_token(request, str(payload.get("csrf_token", "")))
    row = require_remote_session(db, remote_id)
    if row.protocol != "rdp":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Remote entry is not configured for RDP")
    settings = settings_map(db)
    require_enabled_protocol(row, settings)
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))
    if not username or not password:
        return JSONResponse({"ok": False, "logs": ["Username and password are required for RDP."]}, status_code=400)
    settings = settings_map(db)
    remote_settings = effective_remote_settings(row, settings)
    logs = [f"Preparing RDP session for {row.ip_address.address}:{row.port}."]
    if settings.get("guacamole_enabled") != "1" or not settings.get("guacd_host", "").strip():
        logs.append("Guacamole is not enabled or guacd is not configured.")
        return JSONResponse({"ok": False, "logs": logs}, status_code=400)
    if row.rdp_cert_fingerprints and row.rdp_trust_invalidated_at is None:
        try:
            stored_pins = normalise_rdp_cert_fingerprints(row.rdp_cert_fingerprints)
        except ValueError:
            stored_pins = []
        if stored_pins:
            # Best-effort early warning only: guacd/FreeRDP's cert-fingerprints
            # check remains the sole authoritative enforcement. A short
            # timeout keeps this from delaying the common (unchanged) case,
            # and any discovery failure here falls through to the normal
            # connection attempt unchanged rather than blocking it.
            try:
                live = await run_in_threadpool(
                    discover_rdp_certificate, row.ip_address.address, row.port, timeout=2.5
                )
            except ValueError:
                live = None
            if live is not None and live.fingerprint not in stored_pins:
                write_audit(
                    db, user, "rdp_certificate_mismatch_detected", "remote_access", entity_id=str(row.id),
                    ip_address=request.client.host if request.client else None,
                    detail=f"Blocked RDP session for {remote_label(row)}: presented certificate no longer matches the trusted pin",
                    severity="critical",
                )
                return JSONResponse(
                    {
                        "ok": False,
                        "certificate_changed": True,
                        "review_url": f"/remote-manager/{row.id}/rdp/certificate?view=session",
                        "logs": ["The RDP certificate has changed since it was trusted. Review it before connecting."],
                    },
                    status_code=409,
                )
    try:
        await run_in_threadpool(start_guacamole_bridge)
    except GuacamoleBridgeError:
        logs.append("Kaya's Guacamole bridge is not ready. The RDP session was not started.")
        return JSONResponse({"ok": False, "logs": logs}, status_code=status.HTTP_503_SERVICE_UNAVAILABLE)
    cleanup_rdp_tokens()
    width = clean_dimension(int_payload(payload, "width", 1280), 1280, 640, 7680)
    height = clean_dimension(int_payload(payload, "height", 720), 720, 480, 4320)
    dpi = clean_dimension(int_payload(payload, "dpi", 96), 96, 72, 240)
    timezone = str(payload.get("timezone", ""))[:80]
    try:
        token = create_rdp_guacamole_token(row, username, password, width, height, dpi, timezone, remote_settings["rdp"])
    except ValueError:
        write_audit(
            db, user, "rdp_session_rejected", "remote_access", entity_id=str(row.id),
            ip_address=request.client.host if request.client else None,
            detail=f"Rejected RDP session for {remote_label(row)} because certificate trust configuration is invalid",
            severity="warning",
        )
        return JSONResponse({"ok": False, "logs": ["RDP certificate trust is invalid. Ask an administrator to review this host."]}, status_code=400)
    now = time.time()
    guacamole_tokens[token] = GuacamoleSessionToken(
        remote_id=row.id,
        user_id=user.id,
        protocol="rdp",
        created_at=now,
    )
    write_audit(
        db,
        user,
        "start",
        "remote_rdp_session",
        entity_id=str(row.id),
        ip_address=request.client.host if request.client else None,
        detail=f"Prepared RDP session for {remote_label(row)} ({row.ip_address.address}:{row.port}) as {username}",
    )
    logs.append("Session token created. Opening browser display tunnel.")
    return JSONResponse({"ok": True, "token": token, "logs": logs})


@router.post("/{remote_id}/vnc/start")
async def vnc_start(request: Request, remote_id: int, db: Session = Depends(get_db), user=Depends(require_user)):
    payload = await request.json()
    validate_csrf_token(request, str(payload.get("csrf_token", "")))
    row = require_remote_session(db, remote_id)
    if row.protocol != "vnc":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Remote entry is not configured for VNC")
    settings = settings_map(db)
    require_enabled_protocol(row, settings)
    username = str(payload.get("username", "")).strip()
    password = str(payload.get("password", ""))
    requested_read_only = payload.get("read_only")
    mode_change_from = payload.get("mode_change_from")
    if requested_read_only is not None and not isinstance(requested_read_only, bool):
        return JSONResponse({"ok": False, "logs": ["VNC input mode is invalid."]}, status_code=400)
    if mode_change_from is not None and mode_change_from not in {"interactive", "view-only"}:
        return JSONResponse({"ok": False, "logs": ["VNC mode transition is invalid."]}, status_code=400)
    if len(username) > 120 or len(password) > 1024:
        return JSONResponse({"ok": False, "logs": ["VNC credentials are too long."]}, status_code=400)
    if not password:
        return JSONResponse({"ok": False, "logs": ["A VNC password is required for this session."]}, status_code=400)
    settings = settings_map(db)
    if settings.get("guacamole_enabled") != "1" or not settings.get("guacd_host", "").strip():
        return JSONResponse({"ok": False, "logs": ["Guacamole is not enabled or guacd is not configured."]}, status_code=400)
    try:
        await run_in_threadpool(start_guacamole_bridge)
    except GuacamoleBridgeError:
        return JSONResponse({"ok": False, "logs": ["Kaya's Guacamole bridge is not ready. The VNC session was not started."]}, status_code=503)
    cleanup_rdp_tokens()
    width = clean_dimension(int_payload(payload, "width", 1280), 1280, 640, 7680)
    height = clean_dimension(int_payload(payload, "height", 720), 720, 480, 4320)
    vnc_settings = effective_remote_settings(row, settings)["vnc"]
    if requested_read_only is not None:
        vnc_settings["vnc_read_only"] = "1" if requested_read_only else "0"
    input_mode = "view-only" if vnc_settings.get("vnc_read_only") == "1" else "interactive"
    if settings.get("vnc_input_mode_enforcement", "guacamole") == "live":
        vnc_settings["vnc_read_only"] = "0"
    try:
        token = create_guacamole_token(row, "vnc", username, password, width, height, 96, "", vnc_settings)
    except ValueError:
        return JSONResponse({"ok": False, "logs": ["VNC connection settings are invalid."]}, status_code=400)
    guacamole_tokens[token] = GuacamoleSessionToken(remote_id=row.id, user_id=user.id, protocol="vnc", created_at=time.time())
    audit_action = "mode_changed" if mode_change_from and mode_change_from != input_mode else "start"
    audit_detail = (
        f"Changed VNC input mode for {remote_label(row)} from {mode_change_from} to {input_mode}"
        if audit_action == "mode_changed"
        else f"Prepared VNC session for {remote_label(row)} ({row.ip_address.address}:{row.port}) in {input_mode} mode"
    )
    write_audit(db, user, audit_action, "remote_vnc_session", entity_id=str(row.id), ip_address=request.client.host if request.client else None, detail=audit_detail)
    return JSONResponse({"ok": True, "token": token, "input_mode": input_mode, "logs": ["Session token created. Opening browser display tunnel."]})


@router.websocket("/{remote_id}/ssh/ws")
async def ssh_websocket(websocket: WebSocket, remote_id: int):
    db = SessionLocal()
    try:
        if not websocket_origin_allowed(websocket, db):
            await websocket.close(code=1008)
            return
        user = authenticated_websocket_user(db, websocket)
        if not user:
            await websocket.close(code=1008)
            return
        remote = db.get(RemoteAccess, remote_id)
        if not remote or not remote.is_enabled or remote.protocol != "ssh" or not remote.username:
            await websocket.close(code=1008)
            return
        if not protocol_enabled("ssh", settings_map(db)):
            await websocket.close(code=1008)
            return
        trusted_host_key = trusted_ssh_host_key(remote)
        if trusted_host_key is None:
            await websocket.accept()
            await websocket.send_json({
                "type": "error",
                "message": "SSH host verification is required. Use Verify SSH host, compare the scanned fingerprint with the server console, and trust it before connecting.",
            })
            await websocket.close(code=1008, reason="SSH host verification required")
            return
        host = remote.ip_address.address
        port = remote.port
        username = remote.username
        host_key_algorithm, host_key_fingerprint = trusted_host_key
    finally:
        db.close()
    await websocket.accept()
    upstream = None
    try:
        import websockets

        try:
            upstream = await websockets.connect("ws://127.0.0.1:30009", open_timeout=10)
        except Exception as exc:
            logger.warning("Remote Manager SSH upstream session could not be established (%s)", type(exc).__name__)
            await websocket.send_json({"type": "session_error", "message": "Remote Manager session could not be established. Try again."})
            await websocket.close(code=1011)
            return

        await websocket.send_json({"type": "ready", "message": "Remote Manager session ready"})
        payload = await websocket.receive_json()
        if payload.get("type") == "connectToHost":
            connect_data = payload.get("data") or {}
        else:
            connect_data = payload
        password = connect_data.get("password", "")
        if not password:
            await websocket.send_json({"type": "error", "message": "Password is required."})
            await websocket.close(code=1008)
            return
        try:
            cols = clean_dimension(int_payload(connect_data, "cols", 120), 120, 40, 500)
            rows = clean_dimension(int_payload(connect_data, "rows", 34), 34, 10, 200)
            await upstream.send(json.dumps({
                "type": "connectToHost",
                "data": {
                    "host": host,
                    "port": port,
                    "username": username,
                    "password": password,
                    "cols": cols,
                    "rows": rows,
                    "hostKeyAlgorithm": host_key_algorithm,
                    "hostKeyFingerprint": host_key_fingerprint,
                },
            }))
        except Exception as exc:
            logger.warning("Remote Manager SSH upstream session could not be established (%s)", type(exc).__name__)
            await websocket.send_json({"type": "session_error", "message": "Remote Manager session could not be established. Try again."})
            await websocket.close(code=1011)
            return

        async def read_loop():
            try:
                while True:
                    message = await upstream.recv()
                    await websocket.send_text(message)
            except Exception:
                logger.debug("SSH upstream read loop ended", exc_info=True)

        async def write_loop():
            try:
                while True:
                    payload = await websocket.receive_json()
                    await upstream.send(json.dumps(payload))
            except WebSocketDisconnect:
                pass

        tasks = {asyncio.create_task(read_loop()), asyncio.create_task(write_loop())}
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in tasks:
            if not task.done():
                task.cancel()
    finally:
        if upstream:
            try:
                await upstream.close()
            except Exception:
                logger.debug("SSH upstream cleanup failed", exc_info=True)


async def _guacamole_websocket(websocket: WebSocket, remote_id: int, protocol: str):
    token = websocket.query_params.get("token", "")
    db = SessionLocal()
    remote_label_text = "Remote host"
    remote_address = ""
    remote_port = 3389 if protocol == "rdp" else 5900
    try:
        if not websocket_origin_allowed(websocket, db):
            await websocket.close(code=1008)
            return
        user = authenticated_websocket_user(db, websocket)
        if not user:
            await websocket.close(code=1008)
            return
        cleanup_rdp_tokens()
        session = rdp_tokens.get(token)
        if not session or session.user_id != user.id or session.remote_id != remote_id or session.protocol != protocol:
            await websocket.close(code=1008)
            return
        remote = db.get(RemoteAccess, remote_id)
        if not remote or not remote.is_enabled or remote.protocol != protocol:
            await websocket.close(code=1008)
            return
        settings = settings_map(db)
        if not protocol_enabled(protocol, settings):
            await websocket.close(code=1008)
            return
        remote_label_text = remote_label(remote)
        remote_address = remote.ip_address.address
        remote_port = remote.port
    finally:
        db.close()

    if not await run_in_threadpool(is_guacamole_bridge_ready):
        await websocket.accept(subprotocol="guacamole")
        await websocket.send_text(guac_instruction("error", "Kaya's Guacamole bridge is not ready. Try starting the RDP session again.", 512))
        await websocket.close(code=1011)
        return

    await websocket.accept(subprotocol="guacamole")
    upstream = None
    connected = False
    try:
        import websockets

        upstream_params = {"token": token}
        width = websocket.query_params.get("width")
        height = websocket.query_params.get("height")
        if width:
            upstream_params["width"] = width
        if height:
            upstream_params["height"] = height
        upstream_url = f"{GUACAMOLE_LITE_URL}?{urlencode(upstream_params)}"
        try:
            upstream = await websockets.connect(upstream_url, subprotocols=["guacamole"], open_timeout=10)
            if websocket.query_params.get("handoff") == "1":
                rdp_tokens.pop(token, None)
        except Exception as exc:
            logger.warning("Guacamole bridge RDP tunnel failed (%s)", type(exc).__name__)
            audit_db = SessionLocal()
            try:
                audit_user = audit_db.get(User, user.id)
                if protocol == "rdp":
                    write_audit(
                        audit_db, audit_user, "error", "remote_rdp_session", entity_id=str(remote_id),
                        ip_address=websocket.client.host if websocket.client else None,
                        detail=f"RDP connection failed for {remote_label_text} ({remote_address}:{remote_port}); Kaya's Guacamole bridge rejected the tunnel",
                    )
                else:
                    write_audit(
                        audit_db, audit_user, "error", "remote_vnc_session", entity_id=str(remote_id),
                        ip_address=websocket.client.host if websocket.client else None,
                        detail=f"VNC connection failed for {remote_label_text} ({remote_address}:{remote_port}); Kaya's Guacamole bridge rejected the tunnel",
                    )
            finally:
                audit_db.close()
            if protocol == "rdp":
                await websocket.send_text(guac_instruction("error", "Kaya's Guacamole bridge could not open the RDP tunnel.", 512))
            else:
                await websocket.send_text(guac_instruction("error", "Kaya's Guacamole bridge could not open the VNC tunnel.", 512))
            await websocket.close(code=1011)
            return
        audit_db = SessionLocal()
        try:
            audit_user = audit_db.get(User, user.id)
            write_audit(
                audit_db,
                audit_user,
                "connect",
                f"remote_{protocol}_session",
                entity_id=str(remote_id),
                ip_address=websocket.client.host if websocket.client else None,
                detail=f"{protocol.upper()} session connected for {remote_label_text} ({remote_address}:{remote_port})",
            )
        finally:
            audit_db.close()
        connected = True
        progress = GuacamoleTunnelProgress()

        async def upstream_to_browser():
            try:
                async for message in upstream:
                    progress.observe(message)
                    if isinstance(message, bytes):
                        await websocket.send_bytes(message)
                    else:
                        await websocket.send_text(message)
            except Exception:
                logger.debug("RDP upstream read loop ended", exc_info=True)
            stall_error = vnc_stall_error_instruction(protocol, progress, upstream.close_code)
            if stall_error:
                logger.warning(
                    "VNC tunnel for remote %s closed before the first display frame (bridge close code %s); "
                    "see the Guacamole bridge log for the original guacd error",
                    remote_id,
                    upstream.close_code,
                )
                try:
                    await websocket.send_text(stall_error)
                except Exception:
                    logger.debug("VNC stall error could not be delivered to the browser", exc_info=True)

        async def browser_to_upstream():
            try:
                while True:
                    message = await websocket.receive()
                    if message.get("text") is not None:
                        await upstream.send(message["text"])
                    elif message.get("bytes") is not None:
                        await upstream.send(message["bytes"])
                    else:
                        break
            except WebSocketDisconnect:
                pass
            except Exception:
                logger.debug("RDP browser write loop ended", exc_info=True)

        tasks = {asyncio.create_task(upstream_to_browser()), asyncio.create_task(browser_to_upstream())}
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for task in tasks:
            if not task.done():
                task.cancel()
    finally:
        if upstream:
            try:
                await upstream.close()
            except Exception:
                logger.debug("RDP upstream cleanup failed", exc_info=True)
        if connected:
            audit_db = SessionLocal()
            try:
                audit_user = audit_db.get(User, user.id)
                write_audit(
                    audit_db,
                    audit_user,
                    "disconnect",
                    f"remote_{protocol}_session",
                    entity_id=str(remote_id),
                    ip_address=websocket.client.host if websocket.client else None,
                    detail=f"{protocol.upper()} session disconnected for {remote_label_text} ({remote_address}:{remote_port})",
                )
            finally:
                audit_db.close()


@router.websocket("/{remote_id}/rdp/ws")
async def rdp_websocket(websocket: WebSocket, remote_id: int):
    await _guacamole_websocket(websocket, remote_id, "rdp")


@router.websocket("/{remote_id}/vnc/ws")
async def vnc_websocket(websocket: WebSocket, remote_id: int):
    await _guacamole_websocket(websocket, remote_id, "vnc")
