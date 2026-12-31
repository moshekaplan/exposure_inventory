"""A rule that only trusted sources can use is never an issue, whatever its destination is."""

import pytest
from conftest import group_xml, panorama, rule

from exposure_inventory import pipeline, snapshot
from exposure_inventory.report import html_report

NOW = "2026-01-01T00:00:00+00:00"
OBJECTS = """<address><entry name="gone"><fqdn>gone.example.com</fqdn></entry>
<entry name="wild"><ip-wildcard>198.51.100.0/0.0.0.255</ip-wildcard></entry></address>
<address-group><entry name="dynamic"><dynamic><filter>'web'</filter></dynamic></entry></address-group>"""
TRUSTED = ["203.0.113.0/24", "198.51.100.0/24"]


@pytest.fixture
def go(env):
    def run(rules):
        e = env(panorama(group_xml("DG", rules), OBJECTS))
        report = pipeline.run(e.config, NOW, resolver=e.resolver)
        _, changes, stale = snapshot.apply(report["assets"], snapshot.load(e.path / "none"), NOW, set())
        report = pipeline.finish(report, changes, stale)
        html_report.render(report)
        return report, {a["id"]: a["status"] for a in report["assets"]}

    return run


@pytest.mark.parametrize(
    "destination",
    [
        "gone",
        "wild",
        "dynamic",
        "some-list",
        "US",
        "10.0.0.10",
        "9.9.9.9",
        "any",
        "198.51.100.10",
        ["gone", "10.0.0.1"],
    ],
)
@pytest.mark.parametrize("to_zone", ["DMZ", "External", "any"])
@pytest.mark.parametrize("from_zone", ["External", "Partner", "any"])
def test_destination_is_irrelevant(go, destination, to_zone, from_zone):
    report, assets = go(rule("office", TRUSTED, destination, from_zone, to_zone))
    assert set(assets.values()) <= {"restricted"}
    summary = report["summary"]
    assert summary["needs_review"] == summary["matching_firewall_rules"] == 0
    assert summary["excluded_private_destination_rules"] == summary["external_destination_rules"] == []
    assert not any("ruled out" in w for w in report["sources"]["firewall"]["warnings"])
    assert [r["category"] for r in report["evidence"]["firewall_rules"].values()] == ["trusted_only"]


@pytest.mark.parametrize("destination", ["gone", "dynamic", "some-list"])
def test_unknown_destination_adds_no_asset(go, destination):
    assert go(rule("office", TRUSTED, destination))[1] == {}


def test_blocked_rule_is_not_an_issue_either(go):
    _, assets = go(rule("deny", action="deny", destination="any", to_zone="any") + rule("office", TRUSTED))
    assert assets == {"address:198.51.100.10": "restricted"}


@pytest.mark.parametrize("source", ["any", "some-list", ["203.0.113.0/24", "8.8.8.8"]])
def test_other_sources_still_need_a_known_destination(go, source):
    _, assets = go(rule("office", TRUSTED, "gone") + rule("open", source, "gone"))
    assert assets == {"host:gone.example.com": "needs_review"}
