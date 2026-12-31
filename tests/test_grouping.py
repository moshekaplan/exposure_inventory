"""An address and the hostnames that point to it are one entry, without losing anything."""

import json

import pytest
from conftest import OfflineResolver, group_xml, panorama, rule

from exposure_inventory import pipeline, snapshot
from exposure_inventory.config import load_config
from exposure_inventory.report import html_report

BASE = """
firewall: {xml_path: pan.xml}
trusted_public_ranges: [203.0.113.0/24]
owned_public_ranges: [198.51.100.0/24]
akamai: {enabled: false}
dns_sources: [{type: zone_file, files: {example.com: zone}}]
overrides_path: overrides.yaml
"""


@pytest.fixture
def go(tmp_path):
    state = {"now": snapshot.load(tmp_path / "none"), "run": 0}

    def run(rules, zone="", nats="", objects="", hosts=None, overrides=""):
        (tmp_path / "pan.xml").write_text(panorama(group_xml("DG", rules, nat=nats), objects))
        (tmp_path / "zone").write_text(zone)
        (tmp_path / "overrides.yaml").write_text(overrides)
        (tmp_path / "c.yaml").write_text(BASE)
        state["run"] += 1
        now = f"2026-01-{state['run']:02}T00:00:00+00:00"
        report = pipeline.run(load_config(tmp_path / "c.yaml"), now, resolver=OfflineResolver(hosts=hosts))
        state["now"], changes, stale = snapshot.apply(
            report["assets"], state["now"], now, pipeline.incomplete_sources(report)
        )
        report = json.loads(json.dumps(pipeline.finish(report, changes, stale)))
        html_report.render(report)
        return report, {a["id"]: a for a in report["assets"]}

    return run


OPEN = rule("web", "any", ["198.51.100.7", "198.51.100.8"])
NAT = """<entry name="n"><from><member>External</member></from><destination><member>198.51.100.7</member></destination>
  <destination-translation><translated-address>10.0.0.7</translated-address></destination-translation></entry>"""


def test_hostname_with_several_addresses_is_one_entry(go):
    report, assets = go(OPEN, "app 60 IN A 198.51.100.7\napp 60 IN A 198.51.100.8\n", NAT)
    asset = assets.pop("host:app.example.com")
    assert not assets
    assert asset["addresses"] == ["198.51.100.7-198.51.100.8"]
    assert asset["grouped"] == ["address:198.51.100.7", "address:198.51.100.8"]
    assert asset["internal_systems"] == ["10.0.0.7"] and asset["evidence"]["nat_rules"]
    (evidence,) = report["evidence"]["firewall_rules"].values()
    assert evidence["assets"] == ["host:app.example.com"]
    assert report["summary"]["by_status"]["exposed_direct"] == 1


def test_address_without_a_hostname_keeps_its_entry(go):
    _, assets = go(OPEN, "app 60 IN A 198.51.100.7\n")
    assert set(assets) == {"host:app.example.com", "address:198.51.100.8"}


def test_hostnames_that_share_an_address_both_include_it(go):
    _, assets = go(rule("web"), "a 60 IN A 198.51.100.10\nb 60 IN CNAME a\n")
    assert set(assets) == {"host:a.example.com", "host:b.example.com"}
    assert all(a["grouped"] == ["address:198.51.100.10"] for a in assets.values())
    assert assets["host:a.example.com"]["related_assets"] in ([], ["host:b.example.com"])


def test_range_is_kept_unless_every_address_has_a_hostname(go):
    wide = rule("wide", "any", "198.51.100.8/31")
    assert "address:198.51.100.8/31" in go(wide, "a 60 IN A 198.51.100.8\n")[1]
    _, assets = go(wide, "a 60 IN A 198.51.100.8\nb 60 IN A 198.51.100.9\n")
    assert set(assets) == {"host:a.example.com", "host:b.example.com"}


def test_address_that_only_the_firewall_resolves_to(go):
    """Public DNS can show another address than the firewall's own DNS server."""
    objects = "<address><entry name='o'><fqdn>app.example.com</fqdn></entry></address>"
    hosts = {"app.example.com": ["198.51.100.20"]}
    _, assets = go(rule("r", "any", "o"), "app 60 IN A 198.51.100.7\n", objects=objects, hosts=hosts)
    assert set(assets) == {"host:app.example.com"}
    assert assets["host:app.example.com"]["status"] == "exposed_direct"
    assert assets["host:app.example.com"]["addresses"] == ["198.51.100.7", "198.51.100.20"]


def test_owner_of_the_address_is_kept(go):
    zone = "app 60 IN A 198.51.100.7\napp 60 IN A 198.51.100.8\n"
    _, assets = go(OPEN, zone, overrides="- {match: 198.51.100.8, owner: Ops}")
    assert assets["host:app.example.com"]["owner"] == "Ops"


def test_moving_under_a_hostname_and_back_is_not_a_removal_or_a_new_exposure(go):
    one, zone = rule("web"), "app 60 IN A 198.51.100.10\n"
    go(one)
    report, _ = go(one, zone)
    assert [c["id"] for c in report["changes"]["new"]] == ["host:app.example.com"]
    assert not report["changes"]["removed"]
    report, assets = go(one)
    assert not report["changes"]["new"]
    assert [c["id"] for c in report["changes"]["removed"]] == ["host:app.example.com"]
    assert assets["address:198.51.100.10"]["first_seen"].startswith("2026-01-01")


def test_address_that_returns_after_it_was_gone_is_new(go):
    one, zone = rule("web"), "app 60 IN A 198.51.100.10\n"
    go(one, zone)
    go("")
    report, _ = go(one)
    assert [c["id"] for c in report["changes"]["new"]] == ["address:198.51.100.10"]
