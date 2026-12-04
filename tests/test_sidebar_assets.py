from pathlib import Path


def test_sidebar_uses_the_kaya_logo_and_theme_tokens():
    base = Path("app/templates/base.html").read_text(encoding="utf-8")
    shell = Path("frontend/kaya.css").read_text(encoding="utf-8")
    assert '<img class="brand-logo" src="{{ brand.icon }}"' in base
    # The sidebar surface and its active rail come from theme tokens, so it follows light and dark.
    assert ".sidebar { @apply fixed inset-y-0 left-0 z-40 flex w-64 flex-col border-r border-line bg-shell;" in shell
    assert ".nav-children .nav-link.active::before" in shell and "bg-accent" in shell


def test_service_worker_precaches_the_current_stylesheet_and_rotates_its_cache():
    worker = Path("app/static/service-worker.js").read_text(encoding="utf-8")

    assert 'CACHE_VERSION = "kaya-static-v5"' in worker
    assert "`${staticPath}/css/kaya-ui.css`" in worker
    assert "sidebar.css" not in worker and "images/sidebar" not in worker
