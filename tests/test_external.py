"""Only systems in RFC1918 or the organization's public ranges belong in the inventory."""

import json

import pytest
from conftest import FakeClient, OfflineResolver, group_xml, panorama, rule

from exposure_inventory import pipeline, snapshot
from exposure_inventory.config import load_config
from exposure_inventory.report import html_report

NOW = "2026-01-01T00:00:00+00:00"
OBJECTS = """<address><entry name="saas"><fqdn>api.saas.test</fqdn></entry><entry name="app"><fqdn>app.example.com</fqdn></entry>
<entry name="gone"><fqdn>gone.saas.test</fqdn></entry></address>"""


def nat(original, translated, zone="External"):
    return f"""<entry name="n"><from><member>{zone}</member></from><destination><member>{original}</member></destination>
      <destination-translation><translated-address>{translated}</translated-address></destination-translation></entry>"""


@pytest.fixture
def go(env):
    def run(rules, hosts=None, nats="", settings="", client=None):
        e = env(panorama(group_xml("DG", rules, nat=nats), OBJECTS), hosts, settings, akamai=bool(client))
        report = pipeline.run(e.config, NOW, client=client, resolver=e.resolver)
        _, changes, stale = snapshot.apply(report["assets"], snapshot.load(e.path / "none"), NOW, set())
        report = json.loads(json.dumps(pipeline.finish(report, changes, stale)))
        html_report.render(report)
        return report, {a["id"]: a for a in report["assets"]}

    return run


@pytest.mark.parametrize("destination", ["9.9.9.9", "9.9.9.0/24", "saas"])
@pytest.mark.parametrize("to_zone", ["External", "DMZ", "any"])
def test_external_source_and_destination_is_not_an_asset(go, destination, to_zone):
    report, assets = go(rule("transit", "8.8.8.8", destination, "any", to_zone), {"api.saas.test": ["9.9.9.9"]})
    assert assets == {}
    assert report["summary"]["matching_firewall_rules"] == 0
    assert report["summary"]["external_destination_rules"] == ["transit"]
    (evidence,) = report["evidence"]["firewall_rules"].values()
    assert evidence["external_destinations"] == ["9.9.9.0/24" if "/" in destination else "9.9.9.9"]
    assert 'id="external"' in html_report.render(report)


def test_own_destinations_of_the_same_rule_stay(go):
    _, assets = go(rule("mixed", "any", ["9.9.9.9", "198.51.100.10"]))
    assert set(assets) == {"address:198.51.100.10"}


def test_only_the_own_part_of_a_range_is_reported(go):
    _, assets = go(rule("wide", "any", "198.51.0.0/16"))
    assert set(assets) == {"address:198.51.100.0/24"}
    assert assets["address:198.51.100.0/24"]["status"] == "exposed_direct"


@pytest.mark.parametrize("destination", ["any", "gone", "some-list", "US"])
def test_unknown_destination_depends_on_where_the_rule_leads(go, destination):
    assert go(rule("out", "any", destination, "any", "External"))[1] == {}
    assert go(rule("in", "any", destination, "any", "DMZ"))[1]


def test_everything_except_own_ranges_is_external(go):
    own = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "198.51.100.0/24", "203.0.113.0/24"]
    negate = "</destination><negate-destination>yes</negate-destination>"
    assert go(rule("r", "any", own).replace("</destination>", negate))[1] == {}
    assert go(rule("r", "any", own[:3]).replace("</destination>", negate))[1]


def test_nat_address_outside_the_ranges_is_kept_with_a_warning(go):
    """Forgetting to configure a range must not hide a published system."""
    report, assets = go(rule("r", "any", "192.88.0.10"), nats=nat("192.88.0.10", "10.0.0.10"))
    assert assets["address:192.88.0.10"]["status"] == "exposed_direct"
    assert any("not in owned_public_ranges" in w for w in report["sources"]["firewall"]["warnings"])
    assert go(rule("r", "any", "192.88.0.10"), nats=nat("192.88.0.10", "9.9.9.9"))[1] == {}


def test_setting_and_missing_ranges_keep_everything(go, tmp_path):
    rules = rule("r", "any", "9.9.9.9")
    assert set(go(rules, settings="exclude_external_systems: false\n")[1]) == {"address:9.9.9.9"}
    text = (tmp_path / "config.yaml").read_text().replace("exclude_external_systems: false\n", "")
    (tmp_path / "config.yaml").write_text(text.replace("owned_public_ranges: [198.51.100.0/24]", ""))
    report = pipeline.run(load_config(tmp_path / "config.yaml"), NOW, resolver=OfflineResolver())
    assert [a["id"] for a in report["assets"]] == ["address:9.9.9.9"]


def client(records):
    return FakeClient(
        {
            "/config-dns/v2/zones": {"zones": [{"zone": "example.com"}]},
            "/config-dns/v2/zones/example.com/recordsets": {
                "recordsets": [{"name": f"{n}.example.com", "type": t, "rdata": v} for n, t, v in records]
            },
            "/papi/v1/groups": {"groups": {}},
            "/appsec/v1/configs": {"configurations": []},
        }
    )


def test_hostnames(go):
    records = [
        ("cloud", "A", ["9.9.9.9"]),
        ("shop", "CNAME", ["api.saas.test."]),
        ("own", "A", ["198.51.100.10"]),
        ("both", "A", ["198.51.100.11", "9.9.9.9"]),
        ("dangling", "CNAME", ["missing.saas.test."]),
        ("cdn", "CNAME", ["cdn.edgekey.net."]),
        ("app", "A", ["9.9.9.9"]),
    ]
    hosts = {"api.saas.test": ["9.9.9.9"], "app.example.com": ["198.51.100.12"]}
    rules = rule("office", "203.0.113.0/24", ["198.51.100.11", "app"])
    report, assets = go(rules, hosts, client=client(records))
    status = {i[5:].split(".")[0]: a["status"] for i, a in assets.items() if i.startswith("host:")}
    assert status == {
        "own": "no_exposure_found",
        "both": "restricted",  # judged on its own address only
        "dangling": "needs_review",
        "cdn": "exposed_via_akamai",
        "app": "restricted",  # the firewall sees another address than public DNS shows
    }
    assert [h["name"] for h in report["excluded_external_hosts"]] == ["cloud.example.com", "shop.example.com"]


def test_nothing_is_left_out_if_a_firewall_is_missing(env):
    e = env(panorama(group_xml("DG", "")), akamai=True)
    (e.path / "pan.xml").unlink()
    report = pipeline.run(e.config, NOW, client=client([("x", "A", ["9.9.9.9"])]), resolver=e.resolver)
    assert [(a["name"], a["status"]) for a in report["assets"]] == [("x.example.com", "needs_review")]
