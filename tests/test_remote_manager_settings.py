"""The Remote Manager section of Settings: every option is shown, checked and saved."""

from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from app.db.session import Base
from app.models.models import RemoteManagerSetting
from app.routers import admin
from app.routers.remote_manager import SETTINGS

ROOT = Path(__file__).resolve().parents[1]
# Kaya turns this on by itself when RDP or VNC is on.
AUTOMATIC = {"guacamole_enabled"}
# Set for each host instead.
PER_HOST = {"vnc_read_only", "vnc_clipboard", "vnc_cursor", "vnc_resize_method"}


@pytest.fixture()
def db():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine, tables=[RemoteManagerSetting.__table__])
    with Session(engine) as session:
        yield session


def save(db, **form):
    changed = admin.save_remote_manager_settings(db, form)
    db.commit()
    return changed, {row.key: row.value for row in db.query(RemoteManagerSetting)}


def test_every_setting_is_on_the_settings_page_and_is_saved(db):
    page = (ROOT / "app/templates/settings.html").read_text(encoding="utf-8")
    panel = page.split('data-settings-panel="module-remote-manager"', 1)[1].split("</section>", 1)[0]
    host = (ROOT / "app/templates/remote_host_settings.html").read_text(encoding="utf-8")
    for key in set(SETTINGS) - AUTOMATIC:
        shown = host if key in PER_HOST else panel
        assert f'"{key}"' in shown or f"'{key}'" in shown, f"{key} cannot be changed"
    assert set(save(db)[1]) == set(SETTINGS)


def test_valid_choices_are_saved_and_unsafe_ones_replaced(db):
    _, saved = save(db, ssh_enabled="on", recording_mode="all", recording_pause_idle_minutes="15", terminal_font_size="18",
                    vnc_input_mode_enforcement="live", guacd_host=" guacd ", guacd_port="4900")
    assert (saved["ssh_enabled"], saved["rdp_enabled"], saved["vnc_enabled"]) == ("1", "0", "0")
    assert (saved["recording_mode"], saved["recording_pause_idle_minutes"], saved["terminal_font_size"]) == ("all", "15", "18")
    assert (saved["vnc_input_mode_enforcement"], saved["guacd_host"], saved["guacd_port"]) == ("live", "guacd", "4900")
    _, saved = save(db, recording_mode="<script>", recording_pause_idle_minutes="99999", terminal_font_size="900",
                    vnc_input_mode_enforcement="unsafe", guacd_port="not-a-port")
    assert (saved["recording_mode"], saved["recording_pause_idle_minutes"], saved["terminal_font_size"]) == ("manual", "5", "14")
    assert (saved["vnc_input_mode_enforcement"], saved["guacd_port"]) == ("guacamole", "4822")


@pytest.mark.parametrize(("form", "expected"), [({}, "0"), ({"ssh_enabled": "on"}, "0"), ({"rdp_enabled": "on"}, "1"), ({"vnc_enabled": "on"}, "1")])
def test_remote_desktop_service_follows_rdp_and_vnc(db, form, expected):
    assert save(db, **form)[1]["guacamole_enabled"] == expected


def test_bridge_restarts_only_when_its_connection_changes(db):
    form = {"rdp_enabled": "on", "guacd_host": "guacd", "guacd_port": "4822"}
    assert save(db, **form)[0] is True
    assert save(db, **form, terminal_font_size="20")[0] is False
    assert save(db, **{**form, "guacd_host": "other"})[0] is True
