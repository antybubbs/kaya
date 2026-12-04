import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "app" / "static"


def test_manifest_is_installable_and_icons_exist():
    manifest = json.loads((STATIC / "manifest.webmanifest").read_text(encoding="utf-8"))
    assert manifest["name"] == "Kaya"
    assert manifest["display"] == "standalone"
    assert manifest["start_url"] == "./"
    assert manifest["scope"] == "./"
    assert {"192x192", "512x512"}.issubset({icon["sizes"] for icon in manifest["icons"]})
    assert any("maskable" in icon["purpose"] for icon in manifest["icons"])
    for icon in manifest["icons"]:
        assert (ROOT / "app" / icon["src"]).is_file()


def test_service_worker_only_caches_safe_get_assets():
    worker = (STATIC / "service-worker.js").read_text(encoding="utf-8")
    assert 'request.method !== "GET"' in worker
    assert 'request.mode === "navigate"' in worker
    assert "caches.match(OFFLINE_URL)" in worker
    assert "CACHE_VERSION" in worker
    assert "caches.delete" in worker
    assert "/api/" not in worker
    assert "login" not in worker.lower()
    assert "session" not in worker.lower()


def test_mobile_shell_and_pwa_metadata_are_global():
    base = (ROOT / "app" / "templates" / "base.html").read_text(encoding="utf-8")
    shell = (ROOT / "frontend" / "kaya.css").read_text(encoding="utf-8")
    content = (ROOT / "frontend" / "content.css").read_text(encoding="utf-8")
    assert 'viewport-fit=cover' in base
    assert 'rel="manifest"' in base
    assert "data-mobile-nav-toggle" in base
    assert "data-mobile-nav-overlay" in base
    assert "data-install-kaya" in base
    assert "data-ios-install-guide" in base
    assert "Add to Home Screen" in base
    assert "@media (max-width: 1023px)" in shell
    assert ".sidebar { transform: translateX(-100%);" in shell
    assert ".mobile-menu-button { @apply lg:hidden; }" in shell
    # Tables scroll inside their card rather than the page, and inputs never trigger iOS zoom.
    assert ".table-wrap, .table-scroll" in content and "overflow-x-auto" in content
    assert "@media (max-width: 640px) { input, select, textarea { font-size: 16px; } }" in shell


def test_shared_mobile_interactions_are_covered_by_the_kaya_ui_sources():
    base = (ROOT / "app" / "templates" / "base.html").read_text(encoding="utf-8")
    content = (ROOT / "frontend" / "content.css").read_text(encoding="utf-8")
    # One stylesheet: there is no load order between legacy sheets left to get wrong.
    assert base.count('rel="stylesheet"') == 1 and "css/kaya-ui.css" in base
    narrow = content[content.index("@media (max-width: 1023px) {"):]
    assert ".module-nav__pages { overflow-y: hidden; overscroll-behavior-inline: contain; }" in narrow
    assert ".module-nav__pages > a, .module-nav__actions > a { min-height: 44px; }" in narrow
    assert ".settings-internal-sidebar { max-height: min(42dvh, 360px); overflow: auto; }" in narrow
    assert ".content pre { @apply overflow-x-auto" in content
    assert ".module-header, .topbar, .page-heading { @apply mb-6 flex flex-wrap" in content


def test_offline_page_contains_no_infrastructure_data_or_inline_script():
    offline = (STATIC / "offline.html").read_text(encoding="utf-8")
    assert "requires a network connection" not in offline  # wording may change
    assert "needs a network connection" in offline
    assert "No saved infrastructure data" in offline
    assert "<script" not in offline
    assert "onclick=" not in offline
