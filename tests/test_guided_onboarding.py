from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_shared_guided_empty_state_component_has_progressive_guidance():
    component = (ROOT / "app/templates/components/guided_empty_state.html").read_text(encoding="utf-8")
    for marker in ("Before you begin", "Getting started", "Setup checklist", "Security and troubleshooting", "target=\"_blank\"", "rel=\"noopener noreferrer\""):
        assert marker in component


def test_guided_onboarding_uses_shared_layout_contract():
    component = (ROOT / "app/templates/components/guided_empty_state.html").read_text(encoding="utf-8")
    stylesheet = (ROOT / "frontend/content.css").read_text(encoding="utf-8")
    dashboard_styles = (ROOT / "frontend/modules/dashboard.css").read_text(encoding="utf-8")
    assert '<section class="guided-empty-state' in component
    assert 'class="guided-empty-grid"' in component
    assert 'class="guided-empty-list guided-empty-prerequisites"' in component
    assert 'class="guided-empty-list guided-empty-steps"' in component
    assert "icon('circle-dot'" in component
    assert "icon('circle-check'" not in component
    for selector in (".guided-empty-state", ".guided-empty-grid", ".guided-empty-prerequisites", ".guided-empty-steps", ".guided-checklist", ".guided-empty-compact"):
        assert selector in stylesheet
    for selector in (".dashboard-getting-started", ".dashboard-getting-started-body"):
        assert selector in dashboard_styles


def test_priority_modules_use_shared_onboarding_and_canonical_guides():
    for template in (
        "dashboard.html", "network_monitor.html", "network_traffic.html", "secure_send.html",
        "remote_manager.html", "hardware_assets.html", "ip_addresses.html", "dns_manager.html",
        "licences.html", "backup_manager.html", "high_availability.html", "runbooks.html",
        "users.html", "remote_recordings.html", "notifications.html",
    ):
        text = (ROOT / "app/templates" / template).read_text(encoding="utf-8")
        assert 'components/guided_empty_state.html' in text
    for guide in (
        "uptime.md", "network-traffic.md", "secure-send.md", "remote-manager.md", "asset-manager.md",
        "vlan-ip-manager.md", "dns-manager.md", "domain-manager.md", "license-keys.md",
        "backup-and-restore.md", "secret-vault.md", "runbooks-and-documentation.md", "team-management.md",
        "notifications.md", "integrations.md",
    ):
        assert (ROOT / "docs/guides" / guide).is_file()


def test_network_traffic_onboarding_separates_independent_collection_paths():
    template = (ROOT / "app/templates/network_traffic.html").read_text(encoding="utf-8")
    script = (ROOT / "app/static/js/network_traffic.js").read_text(encoding="utf-8")
    assert 'data-onboarding-path="wan"' in template
    assert 'data-onboarding-path="flow"' in template
    assert 'configuredProviders.has("snmpv3")' in script
    assert 'configuredProviders.has("netflow_v9")' in script
    assert 'configuredProviders.has("cisco_nsel")' in script


def test_network_traffic_onboarding_is_server_initialised_and_refresh_stable():
    template = (ROOT / "app/templates/network_traffic.html").read_text(encoding="utf-8")
    script = (ROOT / "app/static/js/network_traffic.js").read_text(encoding="utf-8")
    router = (ROOT / "app/routers/network_monitor.py").read_text(encoding="utf-8")
    assert 'data-onboarding-state="{{ traffic_onboarding.wan }}"' in template
    assert 'data-onboarding-state="{{ traffic_onboarding.flow }}"' in template
    assert 'traffic_sources = db.query(TrafficSource.provider_key)' in router
    assert 'panel.dataset.onboardingState !== "unconfigured"' in script
    assert 'panel.hidden = true' in script
