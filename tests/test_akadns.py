"""Akamai's own names, such as GTM names in akadns.net, are part of the website that uses them."""

import json

import pytest
from conftest import DEMO, FakeClient, OfflineResolver, group_xml, panorama, rule

from exposure_inventory import pipeline, snapshot
from exposure_inventory.config import load_config
from exposure_inventory.report import html_report

NOW = "2026-01-01T00:00:00+00:00"
GTM = "intranet.gtm.akadns.net"  # The origin of intranet.example.com, which Akamai limits to the trusted range
AKAMAI_ONLY = rule("akamai", "192.0.2.0/24", "198.51.100.11")


@pytest.fixture
def go(tmp_path):
    def run(rules, addresses=("198.51.100.11",), origin=GTM, records=None, settings="", objects=""):
        data = json.loads((DEMO / "akamai.json").read_text())
        key = "/papi/v1/properties/prp_2/versions/3/rules"
        data[key] = json.loads(json.dumps(data[key]).replace("origin-intranet.example.com", origin))
        data["/config-dns/v2/zones/example.com/recordsets"]["recordsets"] = [
            {"name": f"{name}.example.com", "type": kind, "rdata": [value]}
            for name, kind, value in records or [("intranet", "CNAME", "intranet.example.com.edgekey.net.")]
        ]
        (tmp_path / "pan.xml").write_text(panorama(group_xml("DG", rules), objects))
        (tmp_path / "c.yaml").write_text(
            "firewall: {xml_path: pan.xml}\nakamai: {origin_access_ranges: [192.0.2.0/24]}\n"
            f"trusted_public_ranges: [203.0.113.0/24]\nowned_public_ranges: [198.51.100.0/24]\n{settings}"
        )
        resolver = OfflineResolver(hosts={GTM: list(addresses)})
        report = pipeline.run(load_config(tmp_path / "c.yaml"), NOW, client=FakeClient(data), resolver=resolver)
        _, changes, stale = snapshot.apply(report["assets"], snapshot.load(tmp_path / "none"), NOW, set())
        report = json.loads(json.dumps(pipeline.finish(report, changes, stale)))
        html_report.render(report)
        # The other websites of the demo are not of interest here.
        others = ("host:www.", "host:portal.", "host:origin-")
        return report, {a["id"]: a for a in report["assets"] if not a["id"].startswith(others)}

    return run


def test_protected_website_and_origin_are_one_restricted_entry(go):
    _, assets = go(AKAMAI_ONLY)
    assert {i: a["status"] for i, a in assets.items()} == {"host:intranet.example.com": "restricted"}
    asset = assets["host:intranet.example.com"]
    assert asset["grouped"] == ["address:198.51.100.11", f"host:{GTM}"]
    assert [r["effect"] for r in asset["evidence"]["firewall_rules"]] == ["akamai_only"]


def test_exposed_origin_is_reported_once_with_the_website(go):
    _, assets = go(AKAMAI_ONLY + rule("open", "any", "198.51.100.11"))
    assert {i: a["status"] for i, a in assets.items()} == {"host:intranet.example.com": "exposed_direct"}
    assert "Rule 'open'" in assets["host:intranet.example.com"]["reasons"][0]


def test_unknown_origin_still_needs_review(go):
    """The address keeps its entry, because nothing shows that it belongs to the website."""
    _, assets = go(AKAMAI_ONLY, addresses=())
    assert {i: a["status"] for i, a in assets.items()} == {
        "host:intranet.example.com": "needs_review",
        "address:198.51.100.11": "needs_review",
    }


def test_origin_that_is_another_akamai_edge_name(go):
    _, assets = go(AKAMAI_ONLY, origin="other.example.com.edgekey.net")
    assert set(assets) == {"host:intranet.example.com", "address:198.51.100.11"}


def test_gtm_name_that_leads_straight_to_your_server(go):
    """GTM only answers DNS queries, so such a website is not behind Akamai's servers."""
    _, assets = go(rule("open", "any", "198.51.100.11"), origin="x.example.com", records=[("app", "CNAME", f"{GTM}.")])
    asset = assets["host:app.example.com"]
    assert asset["status"] == "exposed_direct" and asset["dns_chain"] == [GTM]
    assert asset["addresses"] == ["198.51.100.11"]
    assert asset["grouped"] == ["address:198.51.100.11"]


def test_suppressing_the_website_covers_its_akamai_name(go):
    report, assets = go(AKAMAI_ONLY, settings="suppress: [{hostname: intranet.example.com}]")
    assert f"host:{GTM}" not in assets and "host:intranet.example.com" not in assets
    assert [a["id"] for a in report["suppressed_assets"]] == ["host:intranet.example.com"]


def test_akamai_name_without_a_website_is_kept(go):
    """For example, if only a firewall rule mentions it."""
    objects = f"<address><entry name='gtm'><fqdn>{GTM}</fqdn></entry></address>"
    _, assets = go(rule("open", "any", "gtm"), origin="x.example.com", objects=objects)
    assert assets[f"host:{GTM}"]["status"] == "exposed_direct"


def test_akamai_name_is_shown_and_found_in_the_report(go):
    report, _ = go(AKAMAI_ONLY + rule("open", "any", "198.51.100.11"))
    html = html_report.render(report)
    assert f'<th scope="row">Includes</th><td>{GTM}</td>' in html
