"""A rule that admits only the addresses Akamai connects from is judged by the access rules at Akamai."""

import json

import pytest
from conftest import DEMO, FakeClient, OfflineResolver, group_xml, panorama, rule

from exposure_inventory import pipeline
from exposure_inventory.collectors import akamai_ranges
from exposure_inventory.collectors.akamai_client import AkamaiError
from exposure_inventory.config import load_config
from exposure_inventory.netset import IPSet

SITE_SHIELD = "/siteshield/v1/maps"
OPEN, LIMITED = "198.51.100.10", "198.51.100.11"  # Origins of www (for everyone) and intranet (for the trusted range)


@pytest.fixture
def go(tmp_path):
    def run(sources, akamai="", site_shield=None):
        data = json.loads((DEMO / "akamai.json").read_text())
        if site_shield is not None:
            data[SITE_SHIELD] = site_shield
        rules = rule("open", sources, OPEN) + rule("limited", sources, LIMITED)
        (tmp_path / "pan.xml").write_text(panorama(group_xml("DG", rules)))
        (tmp_path / "c.yaml").write_text(
            f"firewall: {{xml_path: pan.xml}}\nakamai: {{{akamai}}}\n"
            "trusted_public_ranges: [203.0.113.0/24]\nowned_public_ranges: [198.51.100.0/24]\n"
        )
        config = load_config(tmp_path / "c.yaml")
        report = pipeline.run(config, "2026-01-01T00:00:00+00:00", FakeClient(data), OfflineResolver())
        assets = {a["name"]: a for a in report["assets"]}
        found = [assets[f"origin-{name}.example.com"] for name in ("www", "intranet")]
        return report, [a["status"] for a in found], found[0]["reasons"]

    return run


INHERITED = ["exposed_via_akamai", "restricted"]
EXPOSED = ["exposed_direct", "exposed_direct"]


@pytest.mark.parametrize(
    "sources",
    [
        "192.0.2.0/25",  # Site Shield
        "192.0.2.200",  # Site Shield, proposed
        "23.32.0.0/11",
        akamai_ranges.ORIGIN_IP_ACL,
        ["184.24.0.0/13", "192.0.2.0/24", "203.0.113.0/24", "10.0.0.0/8"],
    ],
)
def test_access_rules_of_akamai_are_inherited(go, sources):
    assert go(sources)[1] == INHERITED


@pytest.mark.parametrize(
    "sources,reason",
    [
        ("any", "outside the trusted range"),
        ("23.0.0.0/8", "outside the trusted range"),
        (["23.32.0.0/11", "8.8.8.8"], "besides Akamai, 8.8.8.8"),
        (["23.32.0.0/11", "104.64.0.0/10"], "no longer uses"),
        ("104.64.0.0/10", "no longer uses"),
    ],
)
def test_other_sources_are_direct_exposure(go, sources, reason):
    _, statuses, reasons = go(sources)
    assert statuses == EXPOSED and any(reason in r for r in reasons)


def test_any_next_to_akamai_is_not_listed_in_parts(go):
    assert not any("besides" in r for r in go(["23.32.0.0/11", "any"])[2])


def test_published_list_can_be_turned_off(go):
    assert go("23.32.0.0/11", "origin_ip_acl: false")[1] == EXPOSED
    assert go("192.0.2.0/24", "origin_ip_acl: false")[1] == INHERITED


@pytest.mark.parametrize("response", [False, {"siteShieldMaps": [{"currentCidrs": ["x"]}]}, ["unexpected"]])
def test_unreadable_site_shield_is_a_warning(go, response):
    if response is False:
        response = AkamaiError("GET returned HTTP 403", 403)
    report, statuses, _ = go("192.0.2.0/24", site_shield=response)
    assert statuses == EXPOSED
    source = report["sources"]["akamai_property"]
    assert source["status"] == "ok" and any("Site Shield" in w for w in source["warnings"])


def test_ranges_are_in_the_report(go):
    settings = go("any")[0]["settings"]
    assert settings["akamai_site_shield_ranges"] == ["192.0.2.0/24"]
    assert settings["akamai_origin_ip_acl_ranges"] == akamai_ranges.ORIGIN_IP_ACL


def test_former_ranges_do_not_overlap_the_current_ones():
    assert not akamai_ranges.FORMER_ORIGIN_IP_ACL.overlaps(IPSet.parse(*akamai_ranges.ORIGIN_IP_ACL))
