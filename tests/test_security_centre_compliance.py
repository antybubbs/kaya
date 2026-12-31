"""Patch Compliance: filtering, sorting, paging, export and what each viewer may see."""
import csv
from datetime import datetime, timedelta
import html
import io
import json
import re

import pytest

from app.models.models import AuditLog, SecurityCentreSyncState, UserModulePermission
from app.services.security_centre_views import page_numbers, parse_sort
from tests.test_security_centre_overview import site  # noqa: F401 - shared fixture

PATH = "/security-centre/patch-compliance"


@pytest.fixture()
def fleet(site):  # noqa: F811
    now = datetime.utcnow()

    def add(name, total, security, *, group=None, ip=None, os=("Exampix", "1"), reboot=None, minutes=5, **fields):
        stats = {"updates_count": total, "security_updates_count": security}
        if reboot is not None:
            stats["needs_reboot"] = reboot
        site.add_host(
            name, stats_json=json.dumps(stats), ip_address=ip, os_type=os[0], os_version=os[1],
            host_groups_json=json.dumps([{"name": group}] if group else []),
            last_update_at=now - timedelta(minutes=minutes), **fields,
        )

    add("alpha", 0, 0, group="Edge & Core", ip="192.0.2.10", minutes=30, asset_id=None)
    add("bravo", 6, 5, group="Edge & Core", ip="192.0.2.20", reboot=True, minutes=20)
    add("charlie", 3, 0, group="Lab", ip="198.51.100.30", os=("Debian GNU/Linux", "13 (trixie)"), minutes=10)
    add("delta", 9, 2, ip="198.51.100.40", reporting_state="stale", minutes=5000)
    return site


def _get(client, **params):
    response = client.get(PATH, params=params)
    assert response.status_code == 200
    return response.text


def _names(page):
    return re.findall(r'<a class="sc-host-link[^"]*" href="/security-centre/hosts/\d+">([^<]+)<', page)


@pytest.mark.parametrize(("params", "expected"), [
    ({}, ["bravo", "delta", "charlie", "alpha"]),
    ({"q": "BRAV"}, ["bravo"]),
    ({"q": "192.0.2."}, ["bravo", "alpha"]),
    ({"q": "%"}, []),
    ({"group": "Edge & Core"}, ["bravo", "alpha"]),
    ({"os": "Debian GNU/Linux 13 (trixie)"}, ["charlie"]),
    ({"patch": "attention"}, ["bravo", "delta", "charlie"]),
    ({"patch": "unknown"}, ["delta"]),
    ({"freshness": "current", "group": "Lab"}, ["charlie"]),
    ({"reboot": "1"}, ["bravo"]),
    ({"sort": "name"}, ["alpha", "bravo", "charlie", "delta"]),
    ({"sort": "name-desc"}, ["delta", "charlie", "bravo", "alpha"]),
    ({"sort": "total-desc"}, ["delta", "bravo", "charlie", "alpha"]),
    ({"sort": "reporting"}, ["delta", "alpha", "bravo", "charlie"]),
])
def test_filters_and_sorting(fleet, params, expected):
    assert _names(_get(fleet, **params)) == expected


@pytest.mark.parametrize("params", [
    {"patch": "bogus"}, {"freshness": "<script>"}, {"group": "Nowhere"}, {"os": "Nothing"}, {"reboot": "yes"},
    {"sort": "password"}, {"sort": "name-asc"}, {"sort": "name-"}, {"rows": "9999"}, {"rows": "-1"},
    {"page": "0"}, {"page": "-3"}, {"page": "abc"}, {"page": "٣"},
])
def test_values_outside_the_allow_list_are_ignored(fleet, params):
    page = _get(fleet, **params)
    assert _names(page) == ["bravo", "delta", "charlie", "alpha"]
    assert "<script>\"" not in page and "bogus" not in page and "Reset to priority order" not in page


def test_oversized_and_hostile_input_is_contained(fleet):
    assert fleet.get(PATH, params={"q": "x" * 1001}).status_code == 422
    page = _get(fleet, q='"><script>alert(1)</script>')
    assert "<script>alert(1)" not in page and "No hosts match these filters" in page and "Clear filters" in page


def test_sort_state_is_announced_and_can_be_reset(fleet):
    default = _get(fleet)
    assert default.count('aria-sort="none"') == 7 and "sorted by priority (security first)" in default
    assert 'name="sort" value="security-desc"' in default
    page = _get(fleet, sort="security-desc", group="Edge & Core")
    assert page.count('aria-sort="descending"') == 1 and 'name="sort" value="security"' in page
    assert "sorted by security, descending" in page
    assert f'href="{PATH}?group=Edge+%26+Core">Reset to priority order' in page


def test_paging_keeps_filters_and_sort(fleet):
    for number in range(23):
        fleet.add_host(f"extra-{number:02}", 1, 1)
    page = _get(fleet, q="extra", sort="name-desc", rows="10", page="2")
    assert _names(page) == [f"extra-{number:02}" for number in range(12, 2, -1)]
    assert "11–20 of 23" in page and 'aria-current="page">2<' in page
    links = {html.unescape(link) for link in re.findall(rf'href="({PATH}\?[^"]*page=\d+)"', page)}
    assert links == {f"{PATH}?q=extra&sort=name-desc&rows=10&page={number}" for number in (1, 2, 3)}
    assert "21–23 of 23" in _get(fleet, q="extra", rows="10", page="999999")
    assert "1–15 of 27" in _get(fleet)


def test_quick_filters_keep_other_filters_and_toggle_off(fleet):
    page = _get(fleet)
    assert re.search(r'name="patch" value="security" aria-pressed="false"', page) and "Filtered" not in page
    page = _get(fleet, patch="security", q="bravo")
    assert re.search(r'is-active" type="submit" name="patch" value="" aria-pressed="true"', page)
    assert page.count("Filtered") == 1 and '<input type="hidden" name="q" value="bravo">' in page


def test_non_current_counts_are_marked_and_explained(fleet):
    page = _get(fleet)
    assert "Some evidence isn&#39;t current." in page and "Counts marked * are last-known values." in page
    assert '9<span aria-hidden="true">*</span>' in page
    fleet.db.add(SecurityCentreSyncState(source_id=fleet.source.id, last_error_code="provider_failure"))
    fleet.db.commit()
    page = _get(fleet)
    assert "the last synchronisation failed" in page and "No current evidence" in page
    assert "chip-good" not in page.split("<main", 1)[1]


def test_row_details(fleet):
    page = _get(fleet, os="Debian GNU/Linux 13 (trixie)")
    assert 'text-strong">Debian 13</span>' in page and ">trixie<" in page
    assert "Reboot required" in _get(fleet, q="bravo")


def _allow_asset_manager(client):
    client.db.add(UserModulePermission(user_id=client.user.id, module_key="asset_manager", allowed=True))
    client.db.commit()
    client.user._accessible_module_keys = None


def test_asset_names_need_asset_manager_access(fleet):
    page = _get(fleet)
    assert "fixture-private-asset" not in page and ">Mapped<" in page and ">Not mapped<" in page
    export = fleet.get(f"{PATH}/export").text
    assert "fixture-private-asset" not in export and "Not mapped" in export
    _allow_asset_manager(fleet)
    assert "fixture-private-asset" in _get(fleet)
    assert "fixture-private-asset" in fleet.get(f"{PATH}/export").text


def test_export_covers_every_match_and_is_audited(fleet):
    for number in range(20):
        fleet.add_host(f"=extra-{number:02}", 1, 1)
    response = fleet.get(f"{PATH}/export", params={"q": "extra", "sort": "name", "page": "2"})
    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    rows = list(csv.DictReader(io.StringIO(response.content.decode("utf-8-sig"))))
    assert len(rows) == 20 and rows[0]["Host"] == "'=extra-00"
    stale = next(csv.DictReader(io.StringIO(fleet.get(f"{PATH}/export", params={"q": "delta"}).content.decode("utf-8-sig"))))
    assert (stale["Patch status"], stale["Counts"], stale["Reboot"]) == ("Unknown", "Last known", "Unknown")
    entries = fleet.db.query(AuditLog).filter_by(action="export").all()
    assert len(entries) == 2 and "extra" not in (entries[0].detail or "")


def test_empty_module_and_available_controls(site):  # noqa: F811
    assert "No hosts imported yet" in _get(site)
    site.add_host("fixture-risky", 6, 5)
    page = _get(site)
    assert "alert-" not in page.split("<main", 1)[1]  # everything is current
    posts = re.findall(r'<form method="post" action="([^"]+)"', page.split("<main", 1)[1])
    assert sorted(posts) == ["/security-centre/hosts/1/retire", "/security-centre/sources/1/sync"]


def test_paging_and_sort_helpers():
    assert page_numbers(1, 1) == [1]
    assert page_numbers(5, 9) == [1, None, 4, 5, 6, None, 9]
    assert parse_sort("total-desc") == ("total", True) and parse_sort("") is None and parse_sort("__class__") is None
