from pathlib import Path

from tests.css_source import compact_css


class _RemoteCss:
    def read_text(self, encoding="utf-8"):
        return compact_css("frontend/modules/remote.css")


REMOTE_CSS = _RemoteCss()
HOST_RAIL_TEMPLATE = Path(__file__).parents[1] / "app" / "templates" / "_remote_host_rail.html"


def test_remote_host_typography_uses_fluid_rail_container_units():
    css = REMOTE_CSS.read_text(encoding="utf-8")

    assert ".remote-host-rail{" in css
    assert "container-type:inline-size" in css
    assert "font-size:clamp(12px,calc(7.7px + 2.15cqi),15px)" in css
    assert css.count("font-size:clamp(10px,calc(7.15px + 1.425cqi),12px)") == 1
    assert "@container (max-width:280px)" not in css
    assert "@media(max-width:1023px){.remote-host-main strong" not in css


def test_wide_remote_host_typography_stays_unchanged():
    css = REMOTE_CSS.read_text(encoding="utf-8")

    assert ".remote-host-main strong{color:var(--ui-strong);display:block;font-size:15px" in css
    assert (
        ".remote-host-main span{color:var(--ui-muted);"
        "display:block;font-size:12px"
    ) in css


def test_fluid_remote_typography_bounds_across_supported_rail_widths():
    def fluid(width, minimum, intercept, cqi_rate, maximum):
        return max(minimum, min(intercept + cqi_rate * width / 100, maximum))

    hostname = [round(fluid(width, 12, 7.7, 2.15, 15), 3) for width in (200, 310, 340, 520)]
    secondary = [round(fluid(width, 10, 7.15, 1.425, 12), 3) for width in (200, 310, 340, 520)]

    assert hostname == [12, 14.365, 15, 15]
    assert secondary == [10, 11.568, 11.995, 12]


def test_remote_workspace_is_contained_below_desktop_header():
    css = REMOTE_CSS.read_text(encoding="utf-8")

    assert "@media(min-width:851px)" in css
    assert ".content.remote-main{box-sizing:border-box;height:calc(100dvh - 56px);min-height:0;overflow:hidden;padding:0}" in css
    assert ".remote-workspace{height:100%;min-height:0}" in css
    assert ".remote-tab-workspace,.remote-tab-panels,.remote-session-frame,.ssh-session,.rdp-session{min-width:0;min-height:0}" in css
    assert ".remote-tab-panels{overflow:hidden}" in css


def test_rdp_host_cards_use_compact_accessible_certificate_shields():
    css = REMOTE_CSS.read_text(encoding="utf-8")
    template = HOST_RAIL_TEMPLATE.read_text(encoding="utf-8")

    assert "remote-cert-badge" not in template
    assert '<div class="remote-host-status">' in template
    assert '<div class="remote-host-copy">' in template
    assert "remote-cert-shield {{ 'is-pinned' if row.rdp_cert_fingerprints else 'is-system-ca' }}" in template
    assert 'aria-label="{{ \'Certificate pinned\' if row.rdp_cert_fingerprints else \'System CA\' }}"' in template
    assert ".remote-host-status{align-items:center;display:flex;flex-direction:column" in css
    assert ".remote-host-copy{display:grid;grid-column:2;grid-row:1" in css
    assert ".remote-host-status .remote-cert-shield{align-items:center;color:var(--ui-muted)" in css
    assert ".remote-host-status .remote-cert-shield.is-pinned{color:var(--ui-good)}" in css
