from pathlib import Path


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
