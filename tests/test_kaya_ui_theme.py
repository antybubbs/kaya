"""Kaya UI (Option A) shell, theme and stylesheet contracts.

These are static checks on the shipped templates, scripts and stylesheet sources.
"""
from __future__ import annotations

import re
from pathlib import Path

from markupsafe import Markup

from app.core.icons import icon

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / "app" / "templates"
DELETED_STYLESHEETS = (
    "app.css", "kaya.css", "kaya-refresh.css", "responsive.css", "sidebar.css", "fonts.css",
    "asset_detail.css", "authentication.css", "dashboard.css", "data_integrity.css", "imports.css",
    "login.css", "network_monitor_wallboard.css", "network_traffic.css", "network_traffic_admin.css",
    "notifications.css", "performance.css", "remote.css", "secret_vault.css", "secure-send.css",
    "secure-send-gateway.css",
)
STANDALONE_PAGES = (
    "network_monitor_wallboard.html", "network_monitor_wallboard_challenge.html",
    "remote_session_panel.html", "remote_ssh_host_identity.html", "remote_rdp_certificate_identity.html",
)


def test_theme_script_migrates_old_values_and_keys_to_kaya_ui_theme():
    script = (ROOT / "app" / "static" / "js" / "theme.js").read_text(encoding="utf-8")
    assert 'var KEY = "kaya.ui.theme";' in script
    # Old names map onto the two current themes.
    assert 'value === "light-ops") return "light";' in script
    assert 'value === "command") return "dark";' in script
    # The Wallboard's old key and the original key are read once, then removed.
    assert 'normalise(read("kaya-theme"))' in script and 'read("homelab.theme")' in script
    assert 'localStorage.removeItem("kaya-theme");' in script
    assert 'localStorage.removeItem("homelab.theme");' in script
    assert "kaya:themechange" in script and "window.KayaTheme" in script


def test_base_template_loads_only_kaya_ui_and_theme_script_in_head():
    base = (TEMPLATES / "base.html").read_text(encoding="utf-8")
    head = base[base.index("<head>"):base.index("</head>")]
    stylesheets = re.findall(r'<link rel="stylesheet" href="([^"?]+)', head)
    assert stylesheets == ["/static/css/kaya-ui.css"]
    assert head.index("/static/js/theme.js") < head.index("/static/css/kaya-ui.css")
    assert "data-theme=" not in base and "light-ops" not in base


def test_no_template_or_script_references_a_deleted_stylesheet():
    static_css = ROOT / "app" / "static" / "css"
    assert sorted(path.name for path in static_css.glob("*.css")) == ["kaya-ui.css"]
    sources = list(TEMPLATES.rglob("*.html")) + list((ROOT / "app" / "static" / "js").glob("*.js"))
    sources.append(ROOT / "app" / "static" / "service-worker.js")
    for path in sources:
        text = path.read_text(encoding="utf-8")
        for name in DELETED_STYLESHEETS:
            assert f"css/{name}" not in text, f"{path.name} still references {name}"


def test_standalone_pages_use_kaya_ui_and_have_no_inline_scripts_or_handlers():
    for name in STANDALONE_PAGES:
        template = (TEMPLATES / name).read_text(encoding="utf-8")
        assert "/static/css/kaya-ui.css" in template and "/static/js/theme.js" in template, name
        assert "<script>" not in template, name
        assert not re.search(r"\son[a-z]+=", template), name


def test_templates_have_no_inline_event_handlers_or_hardcoded_colours():
    for path in TEMPLATES.rglob("*.html"):
        text = path.read_text(encoding="utf-8")
        assert not re.search(r"<[^>]+\son(click|change|submit|load|input)=", text), path.name
        assert not re.search(r'style="[^"]*(#[0-9a-fA-F]{3,6}\b|rgba?\()', text), path.name


def test_module_stylesheets_use_theme_tokens_not_literal_colours():
    allowed = {"kaya.css"}  # token definitions live here
    for path in (ROOT / "frontend").rglob("*.css"):
        if path.name in allowed:
            continue
        css = re.sub(r"/\*.*?\*/", "", path.read_text(encoding="utf-8"), flags=re.S)
        assert not re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(\s*\d", css), path.name
        assert "light-ops" not in css and "data-theme=" not in css, path.name


def test_icon_helper_escapes_label_and_class():
    rendered = icon("server", cls='size-4" onload="alert(1)', label='<img src=x onerror="alert(1)">')
    assert isinstance(rendered, Markup)
    assert "<img" not in rendered and 'onload="' not in rendered and 'onerror="' not in rendered
    assert "&lt;img" in rendered
    assert "&#34;" in rendered or "&quot;" in rendered
    assert 'role="img"' in rendered
    unlabelled = icon("server")
    assert 'aria-hidden="true"' in unlabelled
    assert icon("does-not-exist").count("<path") == 0
