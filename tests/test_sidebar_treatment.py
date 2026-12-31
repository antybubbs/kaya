from pathlib import Path
from types import SimpleNamespace

import pytest

from app.core.templating import templates
from app.services import version


ROOT = Path(__file__).resolve().parents[1]


def test_sidebar_shell_is_loaded_from_the_single_kaya_ui_stylesheet():
    base = (ROOT / "app" / "templates" / "base.html").read_text(encoding="utf-8")
    assert "css/kaya-ui.css" in base
    assert "css/sidebar.css" not in base
    assert 'class="sidebar" id="app-navigation"' in base


def test_sidebar_keeps_collapsed_rail_mobile_drawer_and_reduced_states():
    shell = (ROOT / "frontend" / "kaya.css").read_text(encoding="utf-8")
    # Desktop collapse to an icon rail.
    assert "body.sidebar-collapsed .sidebar { @apply w-16; }" in shell
    # Below the desktop breakpoint the sidebar becomes an off-canvas drawer with an overlay.
    narrow = shell[shell.index("@media (max-width: 1023px) {"):]
    assert ".sidebar { transform: translateX(-100%);" in narrow
    assert "body.mobile-nav-open .sidebar { transform: none; }" in narrow
    assert "body.mobile-nav-open .mobile-nav-overlay { display: block; }" in narrow
    assert "padding-left: env(safe-area-inset-left, 0px)" in shell


@pytest.mark.parametrize(
    ("installed", "latest", "state", "label"),
    [
        ("v0.40.1", "v0.41.0", "Update available", "Latest"),
        ("v0.41.0", "v0.41.0", "Stable", "Latest"),
        ("v0.41.0", None, "Stable", "Latest"),
        ("dev", "v0.41.0", "Development", "Latest stable"),
        ("v0.41.1-rc.10", "v0.41.0", "Development", "Latest stable"),
        ("c" * 40, "v0.41.0", "Development", "Latest stable"),
    ],
)
def test_the_version_card_shows_both_versions_in_full(
    monkeypatch, installed, latest, state, label
):
    url = f"https://github.com/antybubbs/kaya/releases/tag/{latest}"
    settings = SimpleNamespace(app_version=installed, github_repo="antybubbs/kaya")
    monkeypatch.setattr(version, "get_settings", lambda: settings)
    monkeypatch.setattr(version, "latest_release", lambda: (latest, url))
    card = templates.get_template("components/version_card.html").render(
        version_status=version.version_status()
    )
    shown = latest or "Unknown"
    assert f'>Installed</span><strong class="version-text">{installed}<' in card
    assert f'>{label}</span><strong class="version-text">{shown}<' in card
    assert state in card
    # Only an available update links to its release notes.
    update = state == "Update available"
    assert (f'href="{url}" target="_blank" rel="noopener noreferrer"' in card) == update
    assert ("<a " in card) == update


def test_the_version_card_never_cuts_a_version_and_keeps_updates_in_the_rail():
    shell = (ROOT / "frontend" / "kaya.css").read_text(encoding="utf-8")
    rules = [line for line in shell.splitlines() if ".version-card" in line]
    assert not any("truncate" in rule for rule in rules)
    assert "overflow-wrap: anywhere" in "".join(rules)
    assert ".version-card:not(.update)" in "".join(rules)
