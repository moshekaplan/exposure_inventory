"""Several sources at once, and what it takes to add a new type."""

import json
from dataclasses import dataclass
from pathlib import Path

import pytest
from conftest import FakeClient, OfflineResolver, group_xml, panorama, rule

from exposure_inventory import collectors, pipeline, snapshot
from exposure_inventory.collectors.base import SourceError, SourceType, path_option
from exposure_inventory.config import ConfigError, load_config
from exposure_inventory.models import DnsData, DnsRecord, FirewallData, Leaf, NatRule, ParsedRule, Policy, Side, step
from exposure_inventory.netset import IPSet
from exposure_inventory.report import html_report

NOW = "2026-01-01T00:00:00+00:00"
RANGES = "trusted_public_ranges: [203.0.113.0/24]\nowned_public_ranges: [198.51.100.0/24]\n"


# A complete collector for an imaginary vendor. Its file has lines such as
# "allow Internet DMZ any 198.51.100.7" and "nat Internet 198.51.100.7 10.0.0.7".


@dataclass
class ToyOptions:
    path: str = path_option()

    def validate(self):
        if not self.path:
            raise ValueError("'path' is required")


def toy_side(text):
    addresses = IPSet.everything() if text == "any" else IPSet.parse(text)
    return Side([text], (Leaf("toy", text, addresses, (step("address", text),)),))


def toy_collect(options, settings, resolver):
    data, rules = FirewallData(unchecked_zones=set(settings.external_zones)), []
    try:
        lines = Path(options.path).read_text().splitlines()
    except OSError as exc:
        raise SourceError(f"Cannot read toy firewall: {exc}") from exc
    for number, line in enumerate(lines, 1):
        action, zone, *rest = line.split()
        if action == "nat":
            data.nat_rules.append(NatRule(f"line {number}", [zone], IPSet.parse(rest[0]), IPSet.parse(rest[1])))
        else:
            to_zone, source, destination = rest
            name = f"line {number}"
            rules.append(ParsedRule(name, action, [zone], [to_zone], toy_side(source), toy_side(destination)))
    data.policies = [Policy("toy", rules)]
    return data


@pytest.fixture(autouse=True)
def toy_types(monkeypatch):
    monkeypatch.setitem(collectors.FIREWALL_TYPES, "toy", SourceType("Toy firewall", ToyOptions, toy_collect))


def run(tmp_path, config, client=None, **files):
    for name, content in files.items():
        (tmp_path / name).write_text(content)
    akamai = "" if client else "\nakamai: {enabled: false}\n"
    (tmp_path / "config.yaml").write_text(RANGES + config + akamai)
    config = load_config(tmp_path / "config.yaml")
    report = pipeline.run(config, NOW, client=client, resolver=OfflineResolver())
    return report, {a["id"]: a for a in report["assets"]}


def html(report):
    _, changes, stale = snapshot.apply(report["assets"], snapshot.load("/nonexistent"), NOW, set())
    return html_report.render(pipeline.finish(json.loads(json.dumps(report)), changes, stale))


def test_new_firewall_type_needs_only_a_collector(tmp_path):
    lines = """deny Internet DMZ any 198.51.100.9
allow Internet DMZ any 198.51.100.7
allow Internet DMZ 203.0.113.0/24 198.51.100.8
allow Internet DMZ any 198.51.100.9
allow Internet DMZ any 10.0.0.5
allow Inside DMZ any 198.51.100.6
nat Internet 198.51.100.7 10.0.0.7"""
    config = "firewall: {type: toy, path: toy.txt, zones: {external: [Internet], partner: []}}"
    report, assets = run(tmp_path, config, **{"toy.txt": lines})
    assert {i: a["status"] for i, a in assets.items()} == {
        "address:198.51.100.7": "exposed_direct",
        "address:198.51.100.8": "restricted",
        "address:198.51.100.9": "needs_review",  # blocked by the first rule
    }
    assert assets["address:198.51.100.7"]["internal_systems"] == ["10.0.0.7"]
    assert any("could not be ruled out" in w for w in report["sources"]["firewall"]["warnings"])
    assert "Toy firewall" in html(report) and "Panorama configuration" not in html(report)


MIXED = """
firewall:
  - {type: panorama, xml_path: pan.xml}
  - {type: toy, name: plant, path: toy.txt, zones: {external: [Internet], partner: []}}
"""
PAN = panorama(group_xml("DG", rule("line 1", "203.0.113.0/24", "198.51.100.7") + rule("pan", "any", "198.51.100.20")))


def test_firewalls_of_different_types_are_combined(tmp_path):
    toy = "allow Internet DMZ any 198.51.100.7\nallow External DMZ any 198.51.100.30\nallow Internet DMZ any any"
    report, assets = run(tmp_path, MIXED, **{"pan.xml": PAN, "toy.txt": toy})
    asset = assets["address:198.51.100.7"]
    # Restricted by one firewall, exposed by the other, with same-named rules kept apart.
    assert asset["status"] == "exposed_direct" and len(asset["evidence"]["firewall_rules"]) == 3
    assert asset["discovered_by"] == ["firewall", "firewall:plant"]
    assert "Rule 'line 1' on plant allows sources outside the trusted range" in asset["reasons"]
    # "External" is an outside zone only on the Panorama firewall.
    assert "address:198.51.100.30" not in assets
    assert "broad:Any address in zone DMZ on plant" in assets
    assert "Toy firewall (plant)" in html(report)


def test_one_failed_firewall_leaves_no_false_assurance(tmp_path):
    report, assets = run(tmp_path, MIXED, **{"pan.xml": PAN})
    assert [report["sources"][k]["status"] for k in ("firewall", "firewall:plant")] == ["ok", "failed"]
    assert assets["address:198.51.100.7"]["status"] == "needs_review"  # restricted, as far as the other one knows
    assert assets["address:198.51.100.20"]["status"] == "exposed_direct"


ZONE = """$TTL 300
app      IN A     198.51.100.20
www      IN CNAME app
lab      IN NS    ns1.lab-dns.test.
_dmarc   IN TXT   "v=DMARC1"
"""
ONE = "firewall: {xml_path: pan.xml}\n"


def test_zone_files_as_the_only_dns_source(tmp_path):
    config = ONE + "dns_sources: [{type: zone_file, files: {Example.NET.: net.zone}}]"
    report, assets = run(tmp_path, config, **{"pan.xml": PAN, "net.zone": ZONE})
    assert report["sources"]["dns:zone_file"]["status"] == "ok"
    hosts = {i: a for i, a in assets.items() if i.startswith("host:")}
    assert {i: a["status"] for i, a in hosts.items()} == {
        "host:app.example.net": "exposed_direct",
        "host:www.example.net": "exposed_direct",
    }
    assert hosts["host:www.example.net"]["dns_chain"] == ["app.example.net"]
    assert hosts["host:app.example.net"]["discovered_by"] == ["dns:zone_file", "firewall"]
    assert any("lab.example.net" in w for w in report["sources"]["dns:zone_file"]["warnings"])
    assert "DNS zone files" in html(report)


def test_dns_sources_complement_each_other(tmp_path):
    """A subdomain delegated by Akamai is followed into the source that holds it."""
    akamai = {
        "/config-dns/v2/zones": {"zones": [{"zone": "example.com"}]},
        "/config-dns/v2/zones/example.com/recordsets": {
            "recordsets": [
                {"name": "lab.example.com", "type": "NS", "rdata": ["ns.other.test."]},
                {"name": "x.example.com", "type": "CNAME", "rdata": ["app.lab.example.com."]},
            ]
        },
        "/papi/v1/groups": {"groups": {}},
        "/appsec/v1/configs": {"configurations": []},
    }
    config = ONE + "dns_sources: [{type: zone_file, name: lab, files: {lab.example.com: lab.zone}}]"
    files = {"pan.xml": PAN, "lab.zone": "app 60 IN A 198.51.100.20"}
    report, assets = run(tmp_path, config, FakeClient(akamai), **files)
    assert not any("delegated" in w for w in report["sources"]["akamai_dns"]["warnings"])
    assert assets["host:x.example.com"]["status"] == "exposed_direct"
    assert assets["host:x.example.com"]["discovered_by"] == ["akamai_dns", "dns:lab", "firewall"]


def test_unreadable_zone_file_is_partial(tmp_path):
    config = ONE + "dns_sources: [{type: zone_file, files: {a.test: a.zone, b.test: b.zone, c.test: c.zone}}]"
    files = {"pan.xml": PAN, "a.zone": "h 60 IN A 198.51.100.20", "b.zone": "$INCLUDE /etc/passwd"}
    report, assets = run(tmp_path, config, **files)
    source = report["sources"]["dns:zone_file"]
    assert source["status"] == "partial" and len(source["warnings"]) >= 2
    assert "host:h.a.test" in assets


def test_new_dns_type_needs_only_a_collector(tmp_path, monkeypatch):
    @dataclass
    class Options:
        zone: str = ""

    def collect(options):
        records = [DnsRecord(options.zone, f"api.{options.zone}", "A", ["198.51.100.20"])]
        return DnsData(zones=[{"zone": options.zone}], records=records)

    monkeypatch.setitem(collectors.DNS_TYPES, "cloud", SourceType("Cloud DNS", Options, collect))
    config = ONE + "dns_sources: [{type: cloud, zone: example.org}]"
    _, assets = run(tmp_path, config, **{"pan.xml": PAN})
    assert assets["host:api.example.org"]["status"] == "exposed_direct"


def test_unexpected_collector_error_does_not_stop_the_run(tmp_path, monkeypatch):
    def broken(options, settings, resolver):
        raise KeyError("surprise")

    monkeypatch.setitem(collectors.FIREWALL_TYPES, "toy", SourceType("Toy firewall", ToyOptions, broken))
    report, assets = run(tmp_path, MIXED, **{"pan.xml": PAN})
    assert report["sources"]["firewall:plant"]["status"] == "failed" and assets


@pytest.mark.parametrize(
    "text,message",
    [
        ("firewall: {type: nope}", r"'firewall.type' must be one of: panorama, toy"),
        ("firewall: {type: toy}", "'path' is required"),
        ("firewall: {type: toy, path: x, xml_path: y}", "Unknown setting.*xml_path"),
        ("firewall: [{xml_path: a}, {xml_path: b}]", "needs its own 'name'"),
        ("firewall: [{xml_path: a}, 5]", r"'firewall\[1\]' must be a mapping"),
        (ONE + "dns_sources: [{files: {a: b}}]", r"dns_sources\[0\].type' must be one of: zone_file"),
        (ONE + "dns_sources: [{type: zone_file}]", "at least one zone"),
    ],
)
def test_source_config_errors(tmp_path, text, message):
    (tmp_path / "c.yaml").write_text(text)
    with pytest.raises(ConfigError, match=message):
        load_config(tmp_path / "c.yaml")


def test_option_paths_are_relative_to_the_config_file(tmp_path):
    (tmp_path / "c.yaml").write_text(ONE + "dns_sources: [{type: zone_file, files: {a.test: zones/a}}]")
    config = load_config(tmp_path / "c.yaml")
    assert config.firewalls[0].options.xml_path == str(tmp_path / "pan.xml")
    assert config.dns_sources[0].options.files == {"a.test": str(tmp_path / "zones/a")}
