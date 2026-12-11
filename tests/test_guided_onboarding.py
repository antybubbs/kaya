from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_shared_guided_empty_state_component_has_progressive_guidance():
    component = (ROOT / "app/templates/components/guided_empty_state.html").read_text(encoding="utf-8")
    for marker in ("Before you begin", "Getting started", "Setup checklist", "Security and troubleshooting", "target=\"_blank\"", "rel=\"noopener noreferrer\""):
        assert marker in component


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
