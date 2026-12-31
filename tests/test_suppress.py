"""Suppressed findings disappear from the inventory, but not from the record."""

import json
import shutil

import pytest
from conftest import DEMO, OfflineResolver, group_xml, panorama, rule

from exposure_inventory import cli, pipeline, snapshot
from exposure_inventory.config import ConfigError, load_config
from exposure_inventory.report import html_report

BASE = """
firewall: {xml_path: pan.xml}
trusted_public_ranges: [203.0.113.0/24]
owned_public_ranges: [198.51.100.0/24]
akamai: {enabled: false}
dns_sources: [{type: zone_file, files: {example.com: zone}}]
"""
ZONE = "app 60 IN A 198.51.100.7\nboth 60 IN A 198.51.100.7\nboth 60 IN A 198.51.100.8\ncdn 60 IN A 192.0.2.77\n"
RULES = (
    rule("web", "any", "198.51.100.7")
    + rule("web-admin", "203.0.113.0/24", "198.51.100.7")
    + rule("other", "any", "198.51.100.8")
    + rule("second", "any", "198.51.100.8")
    + rule("elsewhere", "any", "192.0.2.77")
)


@pytest.fixture
def go(tmp_path):
    state = [snapshot.load(tmp_path / "none")]

    def run(suppress="[]", rules=RULES, settings=""):
        (tmp_path / "pan.xml").write_text(panorama(group_xml("DG", rules)))
        (tmp_path / "zone").write_text(ZONE)
        (tmp_path / "c.yaml").write_text(f"{BASE}suppress: {suppress}\n{settings}")
        report = pipeline.run(load_config(tmp_path / "c.yaml"), "2026-01-01T00:00:00+00:00", resolver=OfflineResolver())
        state[0], changes, stale = snapshot.apply(
            report["assets"], state[0], "2026-01-01T00:00:00+00:00", pipeline.incomplete_sources(report)
        )
        return json.loads(json.dumps(pipeline.finish(report, changes, stale)))

    return run


def statuses(report, key="assets"):
    return {a["id"]: a["status"] for a in report[key]}


def test_suppressed_rule_never_makes_a_system_look_safe(go):
    """Without 'web', only the trusted-range rule is left, which alone would mean 'restricted'."""
    report = go("[{rule: web, reason: accepted}]")
    assert statuses(report, "suppressed_assets") == {
        "host:app.example.com": "exposed_direct",
    }
    assert "restricted" not in statuses(report).values()
    (asset,) = report["suppressed_assets"]
    assert asset["grouped"] == ["address:198.51.100.7"]
    assert asset["suppressed_by"] == ["rule web"]
    evidence = next(r for r in report["evidence"]["firewall_rules"].values() if r["name"] == "web")
    assert evidence["suppressed_by"] == ["rule web"] and "host:app.example.com" in evidence["assets"]
    assert report["suppressions"][0]["matched"] == [evidence["id"]]
    assert report["summary"]["matching_firewall_rules"] == 2


def test_other_exposure_keeps_the_system_listed(go):
    report = go("[{rule: other}]")
    asset = next(a for a in report["assets"] if a["id"] == "host:both.example.com")
    assert asset["status"] == "exposed_direct"
    assert "Rule 'second' allows sources outside the trusted range" in asset["reasons"]
    assert "Rule 'other' allows sources outside the trusted range" not in asset["reasons"]
    assert len(asset["suppressed_rules"]) == 1 and not report["suppressed_assets"]


def test_address_covered_only_by_a_suppressed_rule_is_not_presumed_hosted_elsewhere(go):
    report = go("[{rule: else*}]", settings="exclude_external_systems: false")
    assert set(statuses(report, "suppressed_assets")) == {"host:cdn.example.com"}


def test_address_covers_hostnames_that_point_only_there(go):
    report = go("[{address: 198.51.100.7/32}]")
    assert set(statuses(report, "suppressed_assets")) == {"host:app.example.com"}
    assert report["suppressions"][0]["matched"] == ["host:app.example.com"]
    assert statuses(report)["host:both.example.com"] == "exposed_direct"


def test_hostname_leaves_its_address_listed(go):
    report = go("[{hostname: APP.example.com.}]")
    assert set(statuses(report, "suppressed_assets")) == {"host:app.example.com"}
    both = next(a for a in report["assets"] if a["id"] == "host:both.example.com")
    assert "address:198.51.100.7" in both["grouped"]
    report = go("[{hostname: APP.example.com.}, {hostname: both.example.com}]")
    assert "address:198.51.100.7" in statuses(report)


def test_rule_scope_and_uuid(go):
    assert not go("[{rule: web, device_group: Other}]")["suppressed_assets"]
    assert go("[{rule: web, device_group: DG}]")["suppressed_assets"]
    with_uuid = RULES.replace('name="web"', 'name="web" uuid="u-1"')
    assert with_uuid != RULES and go("[{rule: u-1}]", with_uuid)["suppressed_assets"]


def test_history(go):
    go()
    report = go("[{address: 198.51.100.7}]")
    changes = report["changes"]
    assert not changes["removed"] and not changes["new"]
    assert {c["id"]: c["details"] for c in changes["changed"]}["host:app.example.com"] == {
        "suppressed_by": {"before": [], "after": ["address 198.51.100.7"]}
    }
    assert not go("[{address: 198.51.100.7}]")["changes"]["changed"]
    changes = go()["changes"]
    assert not changes["new"] and len(changes["changed"]) == 1
    go("[{address: 198.51.100.7}]")
    gone = go("[{address: 198.51.100.7}]", rule("other", "any", "198.51.100.8"))["changes"]
    assert not gone["removed"]


def test_unused_suppression_is_reported(go, caplog):
    report = go("[{rule: typo}]")
    assert "rule typo matches nothing" in caplog.text
    assert "nothing</em>" in html_report.render(report)


def test_html_and_cli(tmp_path, capsys):
    """In the demo, hostnames behind Akamai use origins that rules expose directly."""
    demo = tmp_path / "demo"
    shutil.copytree(DEMO, demo, ignore=shutil.ignore_patterns("reports"))
    config = demo / "config.yaml"
    config.write_text(
        config.read_text()
        + "\nsuppress: [{rule: portal-any, reason: 'Accepted <b>risk</b>'}, {address: 198.51.100.1}]\n"
    )
    assert cli.main(["-c", str(config)]) == cli.EXIT_OK
    assert "Suppressed: " in capsys.readouterr().out
    html = (demo / "reports" / "inventory-latest.html").read_text()
    assert 'id="suppressed"' in html and "Accepted &lt;b&gt;risk" in html
    report = json.loads((demo / "reports" / "inventory-latest.json").read_text())
    hidden = statuses(report, "suppressed_assets")
    assert "host:origin-portal.example.com" in hidden
    assert sum(i.startswith("firewall_service:") for i in hidden) == 2
    everything = report["assets"] + report["suppressed_assets"]
    ids = [i for a in everything for i in [a["id"], *a["grouped"]]]
    assert len(ids) == len(set(ids)) == 23


@pytest.mark.parametrize(
    "text,message",
    [
        ("{rule: a}", "must be a list"),
        ("[{reason: x}]", "exactly one of"),
        ("[{rule: a, address: 192.0.2.1}]", "exactly one of"),
        ("[{hostname: a, firewall: b}]", "Unknown setting"),
        ("[{rule: 5}]", "put numbers in quotes"),
        ("[{address: nonsense}]", "invalid range"),
        ("[{address: 0.0.0.0/0}]", "whole internet"),
        ("[{rule: '*'}]", "match everything"),
        ("[{rule: a, firewall: nope}]", "not the 'name'"),
    ],
)
def test_config_errors(tmp_path, text, message):
    (tmp_path / "c.yaml").write_text(f"{BASE}suppress: {text}\n")
    with pytest.raises(ConfigError, match=message):
        load_config(tmp_path / "c.yaml")
