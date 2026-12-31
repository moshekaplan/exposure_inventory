"""Correlation, history and reports, mostly through the complete pipeline."""

import json
import os
import shutil
import stat

import pytest
from conftest import DEMO, FakeClient, OfflineResolver, group_xml, panorama, rule

from exposure_inventory import cli, pipeline, snapshot
from exposure_inventory.collectors.akamai_client import AkamaiError
from exposure_inventory.config import ConfigError, load_config
from exposure_inventory.netset import IntervalIndex, IPSet
from exposure_inventory.report import html_report

NOW = "2026-01-01T00:00:00+00:00"


@pytest.fixture
def demo(tmp_path):
    shutil.copytree(DEMO, tmp_path / "demo", ignore=shutil.ignore_patterns("reports"))
    return tmp_path / "demo"


def demo_report(path):
    return json.loads((path / "reports" / "inventory-latest.json").read_text())


def by_id(report):
    return {a["id"]: a for a in report["assets"]}


def run(e, client=None):
    report = pipeline.run(e.config, NOW, client=client, resolver=e.resolver)
    return report, {a["id"]: a for a in report["assets"]}


def test_demo_statuses(demo):
    assert cli.main(["-c", str(demo / "config.yaml")]) == 0
    status = {i: a["status"] for i, a in by_id(demo_report(demo)).items()}
    assert {h.split(":")[1].split(".")[0]: s for h, s in status.items() if h.startswith("host:")} == {
        "www": "exposed_via_akamai",
        "origin-www": "exposed_via_akamai",
        "intranet": "restricted",
        "origin-intranet": "restricted",
        "portal": "exposed_direct",
        "origin-portal": "exposed_direct",  # WAF restricted, but the origin is open
        "vpn": "exposed_direct",
        "scada": "exposed_direct",
        "ftp": "exposed_direct",
        "admin": "restricted",
        "old": "needs_review",
        "unused": "no_exposure_found",
        "internal": "no_exposure_found",
    }


def test_demo_is_traceable_in_both_directions(demo):
    cli.main(["-c", str(demo / "config.yaml")])
    report = demo_report(demo)
    evidence, asset = report["evidence"], by_id(report)["host:portal.example.com"]
    rules = [evidence["firewall_rules"][r["id"]] for r in asset["evidence"]["firewall_rules"]]
    assert [r["name"] for r in rules] == ["portal-any"] and rules[0]["uuid"].endswith("2")
    assert asset["id"] in rules[0]["assets"]
    waf = evidence["akamai_waf"][asset["evidence"]["akamai_waf"][0]]
    assert (waf["config_name"], waf["config_version"], waf["state"]) == ("Main WAF", 5, "restricted")
    assert evidence["network_lists"][asset["evidence"]["network_lists"][0]]["name"] == "Office addresses"
    assert evidence["akamai_properties"][asset["evidence"]["akamai_properties"][0]]["name"] == "portal"
    # The origin, which includes the address behind the hostname, leads to the same evidence.
    origin = by_id(report)["host:origin-portal.example.com"]
    assert origin["grouped"] == ["address:198.51.100.12"]
    assert origin["evidence"]["akamai_waf"] == asset["evidence"]["akamai_waf"]
    for record in report["assets"]:
        for kind, references in record["evidence"].items():
            for reference in references:
                key = reference["id"] if isinstance(reference, dict) else reference
                assert record["id"] in evidence[kind][key]["assets"]


def test_nat_shows_the_internal_system(demo):
    cli.main(["-c", str(demo / "config.yaml")])
    asset = by_id(demo_report(demo))["host:scada.example.com"]
    assert asset["internal_systems"] == ["10.20.0.5"]


def test_overrides_add_owner_and_notes(demo):
    cli.main(["-c", str(demo / "config.yaml")])
    asset = by_id(demo_report(demo))["host:admin.example.com"]
    assert (asset["owner"], asset["notes"]) == ("Infrastructure team", "Confirmed during the annual review")


def test_history_across_runs(demo):
    config = ["-c", str(demo / "config.yaml")]
    cli.main(config)
    assert demo_report(demo)["changes"]["baseline"]
    xml = demo / "panorama.xml"
    text = xml.read_text()
    xml.write_text(
        text.replace("<source><member>office</member></source>", "<source><member>any</member></source>").replace(
            "<destination><member>published-hosts</member>", "<destination><member>198.51.100.60</member>"
        )
    )
    cli.main(config)
    changes = demo_report(demo)["changes"]
    assert [c["id"] for c in changes["new"]] == ["address:198.51.100.60"]
    assert {c["id"] for c in changes["removed"]} >= {"address:198.51.100.50"}
    changed = {c["id"]: c["details"] for c in changes["changed"]}
    assert changed["host:admin.example.com"]["status"] == {"before": "restricted", "after": "exposed_direct"}
    xml.write_text(text)
    cli.main(config)
    assert {"id": "address:198.51.100.50", "status": "exposed_direct", "reappeared": True} in demo_report(demo)[
        "changes"
    ]["new"]


def test_failed_source_keeps_assets_as_stale(demo, capsys):
    config = ["-c", str(demo / "config.yaml")]
    cli.main(config)
    (demo / "akamai.json").rename(demo / "gone.json")
    assert cli.main(config) == cli.EXIT_INCOMPLETE
    report = demo_report(demo)
    assets = by_id(report)
    assert not report["complete"] and assets["host:unused.example.com"]["presence"] == "stale"
    assert not any(c["id"] == "host:unused.example.com" for c in report["changes"]["removed"])
    assert "incomplete" in (demo / "reports" / "inventory-latest.html").read_text()
    (demo / "gone.json").rename(demo / "akamai.json")
    assert cli.main(config) == 0
    assert by_id(demo_report(demo))["host:unused.example.com"]["presence"] == "current"


def test_firewall_failure_never_yields_restricted_or_clear(demo):
    (demo / "panorama.xml").write_text("broken")
    assert cli.main(["-c", str(demo / "config.yaml")]) == cli.EXIT_INCOMPLETE
    assets = by_id(demo_report(demo))
    for name in ("admin", "unused", "intranet", "scada"):
        assert assets[f"host:{name}.example.com"]["status"] == "needs_review"


@pytest.mark.parametrize("path", ["/appsec/v1/configs", "/papi/v1/groups"])
def test_akamai_failure_never_yields_restricted(demo, path):
    config = load_config(demo / "config.yaml")
    data = json.loads((demo / "akamai.json").read_text())
    data[path] = AkamaiError("HTTP 403", 403)
    report = pipeline.run(config, NOW, client=FakeClient(data), resolver=OfflineResolver(hosts=config.dns.hosts))
    assert by_id(report)["host:intranet.example.com"]["status"] == "needs_review"


def test_any_destination_covers_published_addresses(env):
    nat = """<entry name="n"><from><member>External</member></from><destination><member>198.51.100.10</member></destination>
      <destination-translation><translated-address>10.0.0.10</translated-address></destination-translation></entry>"""
    _, assets = run(env(panorama(group_xml("DG", rule("wide", destination="any"), nat=nat))))
    assert assets["broad:Any address in zone DMZ"]["status"] == "exposed_direct"
    assert assets["address:198.51.100.10"]["internal_systems"] == ["10.0.0.10"]


KEEP_PRIVATE = "  exclude_private_external_destinations: false"


def template(interface="ethernet1/1", body='<ip><entry name="198.51.100.1/24"/></ip>', zone="layer3"):
    return f"""<template><entry name="T"><config><devices><entry name="localhost.localdomain">
      <network><interface><ethernet><entry name="ethernet1/1"><layer3>{body}</layer3></entry></ethernet></interface></network>
      <vsys><entry name="vsys1"><zone><entry name="External"><network><{zone}><member>{interface}</member></{zone}></network>
      </entry></zone></entry></vsys></entry></devices></config></entry></template>"""


def finished(e):
    report, assets = run(e)
    _, changes, stale = snapshot.apply(report["assets"], snapshot.load(e.path / "none"), NOW, set())
    return pipeline.finish(report, changes, stale), assets


@pytest.mark.parametrize("source", ["any", "8.8.8.8", "203.0.113.5", "panw-known-ip-list"])
def test_private_destination_from_the_internet_is_excluded_but_listed(env, source):
    rules = rule("mixed", source, ["10.0.0.10", "198.51.100.10"]) + rule("leftover", source, "10.0.0.11")
    e = env(panorama(group_xml("DG", rules), templates=template()))
    report, assets = finished(e)
    assert set(assets) == {"address:198.51.100.10"}
    trusted = source == "203.0.113.5"
    assert report["summary"]["excluded_private_destination_rules"] == ([] if trusted else ["leftover", "mixed"])
    assert report["summary"]["matching_firewall_rules"] == (0 if trusted else 1)
    assert not any("ruled out" in w for w in report["sources"]["firewall"]["warnings"])
    assert ("leftovers" in html_report.render(report)) is not trusted


def test_private_destination_setting_can_be_turned_off(env):
    report, assets = finished(env(panorama(group_xml("DG", rule("r", destination="10.0.0.10"))), firewall=KEEP_PRIVATE))
    assert assets["address:10.0.0.10"]["status"] == "needs_review"
    assert report["summary"]["excluded_private_destination_rules"] == []


@pytest.mark.parametrize(
    "arguments,reason",
    [
        ({"interface": "tunnel.5"}, "tunnel interface tunnel.5"),
        ({"body": '<ip><entry name="10.9.0.4/24"/></ip>'}, "private address 10.9.0.4/24"),
        ({"body": "<dhcp-client/>"}, "dynamic address"),
        ({"zone": "virtual-wire"}, "virtual wire"),
    ],
)
def test_private_destination_is_kept_if_there_is_another_way_in(env, arguments, reason):
    _, assets = run(env(panorama(group_xml("DG", rule("r", destination="10.0.0.10")), templates=template(**arguments))))
    asset = assets["address:10.0.0.10"]
    assert asset["status"] == "needs_review" and reason in asset["reasons"][0]


def test_missing_template_data_is_reported_when_something_is_excluded(env):
    report, _ = run(env(panorama(group_xml("DG", rule("r", destination="10.0.0.10")))))
    assert any("could not be ruled out" in w for w in report["sources"]["firewall"]["warnings"])
    report, _ = run(env(panorama(group_xml("DG", rule("r")))))
    assert not any("could not be ruled out" in w for w in report["sources"]["firewall"]["warnings"])


@pytest.mark.parametrize("zone,explained", [("Partner", False), ("any", True), (["External", "Partner"], True)])
def test_private_destination_from_partner_zone_stays_exposed(env, zone, explained):
    _, assets = run(
        env(panorama(group_xml("DG", rule("r", destination="10.0.0.10", from_zone=zone)), templates=template()))
    )
    asset = assets["address:10.0.0.10"]
    assert asset["status"] == "exposed_direct"
    assert ("through the partner zone rather than from the internet" in asset["reasons"][0]) is explained


def test_partner_rule_keeps_an_address_that_an_external_rule_excludes(env):
    rules = rule("ext", destination="10.0.0.10") + rule("par", destination="10.0.0.10", from_zone="Partner")
    _, assets = run(env(panorama(group_xml("DG", rules), templates=template())))
    asset = assets["address:10.0.0.10"]
    assert asset["status"] == "exposed_direct" and len(asset["evidence"]["firewall_rules"]) == 2


def test_fqdn_destination_with_a_private_address_is_excluded(env):
    shared = "<address><entry name='f'><fqdn>app.example.com</fqdn></entry></address>"
    xml = panorama(group_xml("DG", rule("r", destination="f")), shared, templates=template())
    assert run(env(xml, {"app.example.com": ["10.0.0.10"]}))[1] == {}
    assert set(run(env(xml, {"app.example.com": ["10.0.0.10", "198.51.100.10"]}))[1]) == {"host:app.example.com"}


def test_public_nat_address_is_unaffected(env):
    nat = """<entry name="n"><from><member>External</member></from><destination><member>198.51.100.10</member></destination>
      <destination-translation><translated-address>10.0.0.10</translated-address></destination-translation></entry>"""
    _, assets = run(env(panorama(group_xml("DG", rule("r"), nat=nat), templates=template())))
    assert assets["address:198.51.100.10"]["status"] == "exposed_direct"
    assert assets["address:198.51.100.10"]["internal_systems"] == ["10.0.0.10"]


def test_rule_that_uses_the_post_nat_address(env):
    nat = """<entry name="n"><from><member>External</member></from><destination><member>198.51.100.10</member></destination>
      <destination-translation><translated-address>10.0.0.10</translated-address></destination-translation></entry>"""
    _, assets = run(env(panorama(group_xml("DG", rule("r", destination="10.0.0.10"), nat=nat)), firewall=KEEP_PRIVATE))
    assert assets["address:10.0.0.10"]["status"] == "needs_review"
    assert "post-NAT" in assets["address:10.0.0.10"]["reasons"][0]


def test_partner_access_to_the_internet_is_not_an_exposed_system(env):
    xml = panorama(group_xml("DG", rule("out", "9.9.9.9", "any", "Partner", "External")))
    assert run(env(xml))[1] == {}
    _, assets = run(env(xml, settings="exclude_external_systems: false\n"))
    assert assets["broad:Any address in zone External"]["status"] == "needs_review"


def test_fully_blocked_rule_needs_review(env):
    rules = rule("deny", action="deny", destination="any", to_zone="any") + rule("r")
    _, assets = run(env(panorama(group_xml("DG", rules))))
    assert assets["address:198.51.100.10"]["status"] == "needs_review"


def test_unresolvable_destination_keeps_its_rule(env):
    shared = "<address><entry name='f'><fqdn>gone.example.com</fqdn></entry></address>"
    _, assets = run(env(panorama(group_xml("DG", rule("r", destination="f")), shared)))
    asset = assets["host:gone.example.com"]
    assert asset["status"] == "needs_review" and len(asset["evidence"]["firewall_rules"]) == 1


def test_akamai_only_rule_without_known_hostname_needs_review(env):
    _, assets = run(env(panorama(group_xml("DG", rule("r", "192.0.2.0/24")))))
    assert assets["address:198.51.100.10"]["status"] == "needs_review"


def test_html_escapes_untrusted_names(env):
    evil = '&lt;script&gt;alert(1)&lt;/script&gt;" onmouseover=&quot;x'
    e = env(panorama(group_xml("DG", rule(evil.replace('"', "&quot;")))))
    report = pipeline.run(e.config, NOW, resolver=e.resolver)
    _, changes, stale = snapshot.apply(report["assets"], snapshot.load(e.path / "none"), NOW, set())
    html = html_report.render(pipeline.finish(report, changes, stale))
    assert "<script>alert" not in html and "&lt;script&gt;alert" in html
    assert html.count("<script>") == 1 and "http://" not in html and "https://" not in html


def test_reports_are_private_and_state_is_protected(demo, capsys):
    config = ["-c", str(demo / "config.yaml")]
    cli.main(config)
    for file in (demo / "reports").iterdir():
        # Windows has no such permission bits; files inherit access from their folder.
        assert os.name == "nt" or stat.S_IMODE(file.stat().st_mode) == 0o600
    (demo / "reports" / "state.json").write_text("{")
    assert cli.main(config) == cli.EXIT_ERROR
    assert "state.json" in capsys.readouterr().err


@pytest.mark.parametrize(
    "text,message",
    [
        ("firewall: {xml_path: x, xml_pth: y}", "Unknown setting"),
        ("firewal: {}", "Unknown top-level"),
        ("firewall: {}", "xml_path"),
        ("firewall: {xml_path: x}\ntrusted_public_ranges: [0.0.0.0/0]", "whole internet"),
        ("firewall: {xml_path: x}\ntrusted_public_ranges: [nope]", "invalid range"),
        ("firewall: {xml_path: x, exclude_private_partner_sources: 'no'}", "must be a bool"),
        ("firewall: {xml_path: x, zones: {dmz: [a]}}", "zones"),
        ("firewall: {xml_path: x}\noutput: {formats: [pdf]}", "formats"),
    ],
)
def test_config_errors(tmp_path, text, message):
    (tmp_path / "c.yaml").write_text(text)
    with pytest.raises(ConfigError, match=message):
        load_config(tmp_path / "c.yaml")


def test_ipset_arithmetic():
    net = IPSet.parse("10.0.0.0/24")
    assert (net - IPSet.parse("10.0.0.10-10.0.0.20")).to_strings() == ["10.0.0.0-10.0.0.9", "10.0.0.21-10.0.0.255"]
    assert (net & IPSet.parse("10.0.0.128/25", "11.0.0.0/8")).to_strings() == ["10.0.0.128/25"]
    assert net.complement().complement() == net
    assert not IPSet.parse("0.0.0.1").overlaps(IPSet.parse("::1"))
    with pytest.raises(ValueError):
        IPSet.parse("10.0.0.9-10.0.0.1")


def test_interval_index_matches_brute_force():
    import random

    random.seed(1)
    sets = [IPSet([(4, s, s + random.choice([0, 5, 500]))]) for s in (random.randrange(5000) for _ in range(300))]
    index = IntervalIndex([(s, n) for n, s in enumerate(sets)])
    for query in sets[:100]:
        assert index.overlapping(query) == [n for n, s in enumerate(sets) if s.overlaps(query)]


def test_rule_limited_to_trusted_and_owned_ranges_is_restricted(env):
    """Services of the firewall itself and Akamai IP restrictions are judged by the same config.trusted."""
    e = env(panorama(group_xml("DG", rule("office", ["203.0.113.0/24", "198.51.100.0/24"]))))
    report, assets = finished(e)
    assert assets["address:198.51.100.10"]["status"] == "restricted"
    assert report["summary"]["matching_firewall_rules"] == 0
    assert IPSet.parse("203.0.113.0/24", "198.51.100.0/24") == e.config.trusted


def test_html_leaves_restricted_systems_out_of_the_default_view(env):
    e = env(panorama(group_xml("DG", rule("open") + rule("office", "203.0.113.0/24", "198.51.100.20"))))
    report = pipeline.run(e.config, NOW, resolver=e.resolver)
    _, changes, stale = snapshot.apply(report["assets"], {"version": 1, "last_run": NOW, "assets": {}}, NOW, set())
    html = html_report.render(pipeline.finish(report, changes, stale))
    assert '<option value="">All except restricted</option>' in html
    listed = html[html.index('id="changes"') : html.index('id="assets"')]
    assert "198.51.100.10" in listed and "198.51.100.20" not in listed
    assert "1 new or removed restricted asset(s)" in listed
    assert "address:198.51.100.20" in [a["id"] for a in report["assets"]]
